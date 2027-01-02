//! Phase P4 CLI end-to-end tests (`P4.1`–`P4.5`) and local packaging / upgrade /
//! backup-restore / checksum rehearsal (`P4.6`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use corro_kernel::evidence::{ANCHOR_SCHEMA, Anchor};
use corro_kernel::identity::OperatorKey;
use corro_kernel::p4::verify_tombstone_and_checkpoint;
use corro_kernel::{Operation, ResourceRef, aup, authn};
use corro_model::hash::{domains, to_hex};
use corro_model::{
    AuditDraft, AuditOutcome, ChainHead, Clock, Digest32, EngagementId, EngagementStatus,
    EvidenceDraft, EvidenceLink, RetentionClass, ScanRunId, SystemClock, sha256,
    to_canonical_value_bytes,
};
use corro_store::{
    BlobWrite, CoverageStatus, EngagementRecord, ScanRunRecord, ScanStatus, Store, UnitOfWork,
    Write,
};
use corro_store_sqlite::{MIGRATIONS, SqliteSettings, SqliteStore};
use serde_json::json;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_corro")
}

fn run_corro(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn write_config(dir: &Path, name: &str, data_dir: &Path) -> PathBuf {
    let cfg = dir.join(name);
    let data = data_dir.to_str().unwrap().replace('\\', "/");
    fs::write(&cfg, format!("data_dir = \"{data}\"\n")).unwrap();
    cfg
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn p4_cli_fleet_incident_response_cloud_and_data_governance() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let cfg = write_config(tmp.path(), "corro.toml", &data_dir);
    let cfg_s = cfg.to_str().unwrap();
    let project = tmp.path().join("repo");
    fs::create_dir_all(&project).unwrap();

    // 1. Init & local quickstart engagement.
    let init = run_corro(&[
        "--config",
        cfg_s,
        "init",
        "--non-interactive",
        "--accept-aup",
        aup::current().version,
    ]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    let eng_out = Command::new(bin())
        .current_dir(&project)
        .args(["--config", cfg_s, "engagement", "new", "--local-quickstart"])
        .output()
        .unwrap();
    assert_eq!(eng_out.status.code(), Some(0), "{}", stderr(&eng_out));
    let eng_id = fs::read_to_string(data_dir.join("current_engagement"))
        .unwrap()
        .trim()
        .to_owned();

    // 2. Fleet token, agents list, canary rollout, and downgrade rejection (`P4.1`, `INV-75..77`).
    let tok = run_corro(&["--config", cfg_s, "fleet", "token", "--group", "canary"]);
    assert_eq!(tok.status.code(), Some(0), "{}", stderr(&tok));
    assert!(stdout(&tok).contains("\tcanary\t"));

    let agents = run_corro(&["--config", cfg_s, "fleet", "agents"]);
    assert_eq!(agents.status.code(), Some(0), "{}", stderr(&agents));

    let rollout = run_corro(&[
        "--config",
        cfg_s,
        "fleet",
        "rollout",
        "create",
        "--current",
        "0.1.0",
        "--target",
        "0.2.0",
        "--floor",
        "0.1.0",
        "--canary-group",
        "canary",
    ]);
    assert_eq!(rollout.status.code(), Some(0), "{}", stderr(&rollout));
    assert!(stdout(&rollout).contains("\tcanary"));

    let downgrade = run_corro(&[
        "--config",
        cfg_s,
        "fleet",
        "rollout",
        "create",
        "--current",
        "0.2.0",
        "--target",
        "0.1.9",
        "--floor",
        "0.1.0",
        "--canary-group",
        "canary",
    ]);
    assert_eq!(downgrade.status.code(), Some(5), "{}", stderr(&downgrade));

    let rlist = run_corro(&["--config", cfg_s, "fleet", "rollout", "list"]);
    assert_eq!(rlist.status.code(), Some(0), "{}", stderr(&rlist));
    assert!(stdout(&rlist).contains("0.2.0"));

    // 3. Runtime detections, poison-pill DLQ isolation, correlation & incident transitions (`P4.2`).
    let good_det = tmp.path().join("det-good.json");
    fs::write(
        &good_det,
        r#"{"correlation_key":"host-1:proc","detail":"unexpected child"}"#,
    )
    .unwrap();
    let bad_det = tmp.path().join("det-poison.json");
    fs::write(&bad_det, r#"{"detail":"malformed without key"}"#).unwrap();

    let ing1 = run_corro(&[
        "--config",
        cfg_s,
        "incident",
        "ingest",
        "--source-event-id",
        "ev-1",
        "--kind",
        "process.anomaly",
        "--severity",
        "high",
        "--payload-file",
        good_det.to_str().unwrap(),
    ]);
    assert_eq!(ing1.status.code(), Some(0), "{}", stderr(&ing1));

    let ing2 = run_corro(&[
        "--config",
        cfg_s,
        "incident",
        "ingest",
        "--source-event-id",
        "ev-2",
        "--kind",
        "poison.malformed",
        "--severity",
        "low",
        "--payload-file",
        bad_det.to_str().unwrap(),
    ]);
    assert_eq!(ing2.status.code(), Some(0), "{}", stderr(&ing2));

    let corr = run_corro(&[
        "--config",
        cfg_s,
        "incident",
        "correlate",
        "--storm-limit",
        "10",
    ]);
    assert_eq!(corr.status.code(), Some(0), "{}", stderr(&corr));
    let corr_out = stdout(&corr);
    assert!(corr_out.contains("processed=1"), "{corr_out}");
    assert!(corr_out.contains("dead_lettered=1"), "{corr_out}");

    let ilist = run_corro(&["--config", cfg_s, "incident", "list"]);
    assert_eq!(ilist.status.code(), Some(0), "{}", stderr(&ilist));
    let inc_id = stdout(&ilist)
        .lines()
        .next()
        .unwrap()
        .split('\t')
        .next()
        .unwrap()
        .to_owned();

    let tr = run_corro(&[
        "--config",
        cfg_s,
        "incident",
        "transition",
        &inc_id,
        "--state",
        "acknowledged",
        "--note",
        "triaged in rehearsal",
    ]);
    assert_eq!(tr.status.code(), Some(0), "{}", stderr(&tr));
    let ishow = run_corro(&["--config", cfg_s, "incident", "show", &inc_id]);
    assert_eq!(ishow.status.code(), Some(0), "{}", stderr(&ishow));
    assert!(stdout(&ishow).contains("acknowledged"));

    // 4. Governed defensive response, self-approval refusal & separate halt fence (`P4.3`).
    let prop = run_corro(&[
        "--config",
        cfg_s,
        "response",
        "propose",
        "--incident",
        &inc_id,
        "--action",
        "isolate-network-fixture",
        "--target",
        "fixture-net-1",
        "--idempotency-key",
        "rsp-key-1",
    ]);
    assert_eq!(prop.status.code(), Some(0), "{}", stderr(&prop));
    let rsp_id = stdout(&prop).split('\t').next().unwrap().to_owned();

    let self_app = run_corro(&["--config", cfg_s, "response", "approve", &rsp_id]);
    assert_eq!(self_app.status.code(), Some(5), "{}", stderr(&self_app));
    assert!(stderr(&self_app).contains("self-approval-forbidden"));

    let halt = run_corro(&["--config", cfg_s, "response", "halt", "--reason", "drill"]);
    assert_eq!(halt.status.code(), Some(0), "{}", stderr(&halt));
    assert!(stdout(&halt).contains("halted=true"));

    let resume = run_corro(&[
        "--config", cfg_s, "response", "halt", "--resume", "--reason", "clear",
    ]);
    assert_eq!(resume.status.code(), Some(0), "{}", stderr(&resume));
    assert!(stdout(&resume).contains("halted=false"));

    let rsplist = run_corro(&["--config", cfg_s, "response", "list"]);
    assert_eq!(rsplist.status.code(), Some(0), "{}", stderr(&rsplist));
    assert!(stdout(&rsplist).contains(&rsp_id));

    // 5. Read-only cloud posture allowlist + credential leak refusal (`P4.4`, `INV-84`).
    let snap_ok = tmp.path().join("cloud-ok.json");
    fs::write(
        &snap_ok,
        r#"{"coverage":"complete","resources":[{"id":"bucket-a","encrypted":true},{"id":"bucket-b","encrypted":false}]}"#,
    )
    .unwrap();
    let cloud_ok = run_corro(&[
        "--config",
        cfg_s,
        "cloud",
        "posture",
        "--provider",
        "aws",
        "--operation",
        "read_storage_encryption",
        "--snapshot",
        snap_ok.to_str().unwrap(),
    ]);
    assert_eq!(cloud_ok.status.code(), Some(0), "{}", stderr(&cloud_ok));
    let co = stdout(&cloud_ok);
    assert!(co.contains("coverage=complete"), "{co}");
    assert!(co.contains("bucket-a\tpass"), "{co}");
    assert!(co.contains("bucket-b\tfail"), "{co}");

    let cloud_write = run_corro(&[
        "--config",
        cfg_s,
        "cloud",
        "posture",
        "--provider",
        "aws",
        "--operation",
        "delete_bucket",
        "--snapshot",
        snap_ok.to_str().unwrap(),
    ]);
    assert_eq!(
        cloud_write.status.code(),
        Some(5),
        "{}",
        stderr(&cloud_write)
    );

    let secret_val = "ULTRA_SECRET_KEY_VALUE_123456";
    let snap_cred = tmp.path().join("cloud-cred.json");
    fs::write(
        &snap_cred,
        format!(r#"{{"coverage":"complete","secret_access_key":"{secret_val}","resources":[]}}"#),
    )
    .unwrap();
    let cloud_cred = run_corro(&[
        "--config",
        cfg_s,
        "cloud",
        "posture",
        "--provider",
        "aws",
        "--operation",
        "read_storage_encryption",
        "--snapshot",
        snap_cred.to_str().unwrap(),
    ]);
    assert_eq!(cloud_cred.status.code(), Some(5), "{}", stderr(&cloud_cred));
    assert!(!stdout(&cloud_cred).contains(secret_val));
    assert!(!stderr(&cloud_cred).contains(secret_val));

    // 6. Data governance: holds, export, projection-only erasure, 7-year chain expiry (`P4.5`).
    let hold = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "hold",
        "--subject-kind",
        "engagement",
        "--subject-id",
        &eng_id,
        "--reason",
        "litigation hold",
    ]);
    assert_eq!(hold.status.code(), Some(0), "{}", stderr(&hold));
    let hold_id = stdout(&hold).split('\t').next().unwrap().to_owned();

    let blocked_erase = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "erase",
        "--subject-kind",
        "engagement",
        "--subject-id",
        &eng_id,
    ]);
    assert_eq!(
        blocked_erase.status.code(),
        Some(5),
        "{}",
        stderr(&blocked_erase)
    );

    let chain_erase = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "erase",
        "--subject-kind",
        "evidence",
        "--subject-id",
        &eng_id,
    ]);
    assert_eq!(
        chain_erase.status.code(),
        Some(5),
        "{}",
        stderr(&chain_erase)
    );

    let export_path = tmp.path().join("subject-export.json");
    let exp = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "export",
        "--subject-kind",
        "engagement",
        "--subject-id",
        &eng_id,
        "--out",
        export_path.to_str().unwrap(),
    ]);
    assert_eq!(exp.status.code(), Some(0), "{}", stderr(&exp));
    let exp_bytes = fs::read(&export_path).unwrap();
    let exp_sha = sha256(&exp_bytes).to_string();
    assert!(stdout(&exp).contains(&exp_sha), "{}", stdout(&exp));

    let rel = run_corro(&["--config", cfg_s, "governance", "release-hold", &hold_id]);
    assert_eq!(rel.status.code(), Some(0), "{}", stderr(&rel));

    let ok_erase = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "erase",
        "--subject-kind",
        "engagement",
        "--subject-id",
        &eng_id,
    ]);
    assert_eq!(ok_erase.status.code(), Some(0), "{}", stderr(&ok_erase));
    assert!(stdout(&ok_erase).contains("\tcompleted\t"));

    // Evidence & audit chains must stay intact after projection-only erasure (`INV-92`).
    let ev_ok = run_corro(&["--config", cfg_s, "evidence", "verify", "--full"]);
    assert_eq!(ev_ok.status.code(), Some(0), "{}", stderr(&ev_ok));
    let au_ok = run_corro(&["--config", cfg_s, "audit", "verify", "--full"]);
    assert_eq!(au_ok.status.code(), Some(0), "{}", stderr(&au_ok));

    // 7-year floor enforced on whole-chain expiry (`INV-104`, `P5-F05`).
    let too_recent = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "expire-chain",
        "--chain-kind",
        "audit",
        "--cutoff",
        "2026-01-01T00:00:00.000000Z",
    ]);
    assert_eq!(too_recent.status.code(), Some(5), "{}", stderr(&too_recent));

    // Old cutoff cannot expire newly written links (chain-contains-unexpired-links).
    let unexpired = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "expire-chain",
        "--chain-kind",
        "audit",
        "--cutoff",
        "2015-01-01T00:00:00.000000Z",
    ]);
    assert_eq!(unexpired.status.code(), Some(5), "{}", stderr(&unexpired));
    assert!(
        stderr(&unexpired).contains("chain-contains-unexpired-links"),
        "{}",
        stderr(&unexpired)
    );

    // After 7+ years have elapsed past all links, expiry signs a verifiable tombstone+checkpoint.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let now_future =
            corro_model::UtcTimestamp::parse_canonical("2035-06-01T00:00:00.000000Z").unwrap();
        let cutoff =
            corro_model::UtcTimestamp::parse_canonical("2028-01-01T00:00:00.000000Z").unwrap();
        let store = SqliteStore::open(&data_dir.join("corro.db"), now_future)
            .await
            .unwrap();
        let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
        let op_key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
        let who = authn::authenticate(&store, &boundary, &op_key, now_future)
            .await
            .unwrap();
        let authz = corro_kernel::Authorizer::built_in().unwrap();
        let auth = authz
            .decide_operation_audited(
                &store,
                &who,
                Operation::CredentialsManage,
                &ResourceRef {
                    boundary: boundary.clone(),
                },
                now_future,
            )
            .await
            .unwrap();
        corro_kernel::p4::expire_chain_after_seven_years(
            &store,
            &auth,
            &op_key,
            corro_model::ChainKind::Audit,
            None,
            cutoff,
            now_future,
        )
        .await
        .unwrap();
        let mut trusted = BTreeSet::new();
        trusted.insert(to_hex(&op_key.public_key()));
        let tbs = store.chain_tombstones(&boundary).await.unwrap();
        let cps = store.expiry_checkpoints(&boundary).await.unwrap();
        assert_eq!(tbs.len(), 1);
        assert_eq!(cps.len(), 1);
        assert!(verify_tombstone_and_checkpoint(&tbs[0], &cps[0], &trusted));
        store.close().await;
    });
}

#[test]
fn p4_6_fresh_upgrade_backup_restore_and_checksum_rehearsal() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("p0-data");
    let keys_dir = data_dir.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let cfg = write_config(tmp.path(), "p0.toml", &data_dir);
    let cfg_s = cfg.to_str().unwrap();

    // 1. Seed a populated P0 (`MIGRATIONS[..1]`) SQLite database.
    let now = SystemClock.now().unwrap();
    let install_key = OperatorKey::generate().unwrap();
    let operator_key = OperatorKey::generate().unwrap();
    install_key.save(&keys_dir.join("install.key")).unwrap();
    operator_key.save(&keys_dir.join("operator.key")).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (eng_id, head) = rt.block_on(async {
        let db_path = data_dir.join("corro.db");
        let store =
            SqliteStore::open_with(&db_path, &SqliteSettings::default(), &MIGRATIONS[..1], now)
                .await
                .unwrap();
        let init = authn::initialise(&store, &install_key, &operator_key, "p0-operator", now)
            .await
            .unwrap();
        let authd = authn::authenticate(&store, &init.boundary, &operator_key, now)
            .await
            .unwrap();
        let authz = corro_kernel::Authorizer::built_in().unwrap();
        let res = ResourceRef {
            boundary: init.boundary.clone(),
        };
        let aup_auth = authz
            .decide_operation_audited(&store, &authd, Operation::AupAccept, &res, now)
            .await
            .unwrap();
        aup::record_acceptance(&store, &aup_auth, aup::current().version, now)
            .await
            .unwrap();

        let eng_id =
            EngagementId::derive(&json!({"boundary": init.boundary, "slug": "p0-legacy"})).unwrap();
        let run_id = ScanRunId::derive(&json!({"engagement": eng_id, "ordinal": 1})).unwrap();
        let policy = r#"{"slug":"p0-legacy"}"#.to_owned();
        let blob_bytes = b"{\"p0\":\"legacy-evidence\"}".to_vec();
        let (blob_sha, blob_b3) = corro_kernel::evidence::hash_content(&blob_bytes);
        let link = EvidenceLink::build(
            &init.boundary,
            &eng_id,
            None,
            EvidenceDraft {
                content_sha256: blob_sha,
                content_blake3: blob_b3,
                content_type: "application/json".to_owned(),
                size: blob_bytes.len() as u64,
                captured_at: now,
                producer: "corro".to_owned(),
                retention_class: RetentionClass::Custody,
                idempotency_key: "p0-ev-1".to_owned(),
            },
        )
        .unwrap();
        let head = ChainHead {
            seq: link.seq,
            link_hash: link.link_hash,
        };
        let uow = UnitOfWork::new()
            .with(Write::PutEngagement {
                record: EngagementRecord {
                    id: eng_id.clone(),
                    slug: "p0-legacy".to_owned(),
                    status: EngagementStatus::Active,
                    version: 1,
                    policy_sha256: sha256(policy.as_bytes()),
                    policy_jcs: policy,
                    created_at: now,
                    archived_at: None,
                },
                expected_version: None,
            })
            .with(Write::PutScanRun(ScanRunRecord {
                id: run_id,
                engagement: eng_id.clone(),
                ordinal: 1,
                target: "legacy-repo".to_owned(),
                status: ScanStatus::Completed,
                admitted_at: now,
                finished_at: Some(now),
                run_manifest_sha256: None,
                coverage_status: Some(CoverageStatus::Complete),
            }))
            .with(Write::PutBlob(BlobWrite {
                blake3: blob_b3,
                sha256: blob_sha,
                bytes: blob_bytes,
                retention_class: RetentionClass::Custody,
                created_at: now,
            }))
            .with(Write::AppendEvidence {
                expected_head: None,
                link,
            });
        store
            .commit(
                &init.boundary,
                uow,
                AuditDraft::new(
                    authd.principal_id().clone(),
                    "p0.seed",
                    eng_id.as_str(),
                    AuditOutcome::Recorded,
                    now,
                ),
            )
            .await
            .unwrap();
        store.close().await;
        (eng_id, head)
    });

    // 2. Forward-only P0 (`0001`) -> P4 (`0005`) upgrade preserves rows & custody chains.
    let eng_list = run_corro(&["--config", cfg_s, "engagement", "list"]);
    assert_eq!(eng_list.status.code(), Some(0), "{}", stderr(&eng_list));
    assert!(stdout(&eng_list).contains("p0-legacy"));

    let ev_upgraded = run_corro(&[
        "--config",
        cfg_s,
        "evidence",
        "verify",
        eng_id.as_str(),
        "--full",
    ]);
    assert_eq!(
        ev_upgraded.status.code(),
        Some(0),
        "{}",
        stderr(&ev_upgraded)
    );

    let au_upgraded = run_corro(&["--config", cfg_s, "audit", "verify", "--full"]);
    assert_eq!(
        au_upgraded.status.code(),
        Some(0),
        "{}",
        stderr(&au_upgraded)
    );

    // Export detached signed anchor before backup.
    let anchor_path = tmp.path().join("anchor.json");
    let anch = run_corro(&[
        "--config",
        cfg_s,
        "evidence",
        "anchor",
        eng_id.as_str(),
        "--out",
        anchor_path.to_str().unwrap(),
    ]);
    assert_eq!(anch.status.code(), Some(0), "{}", stderr(&anch));

    // 3. Backup & restore into a completely separate clean directory.
    let restored_dir = tmp.path().join("restored");
    let restored_keys = restored_dir.join("keys");
    fs::create_dir_all(&restored_keys).unwrap();
    fs::copy(data_dir.join("corro.db"), restored_dir.join("corro.db")).unwrap();
    for suffix in ["-wal", "-shm"] {
        let src = data_dir.join(format!("corro.db{suffix}"));
        if src.exists() {
            fs::copy(&src, restored_dir.join(format!("corro.db{suffix}"))).unwrap();
        }
    }
    fs::copy(
        keys_dir.join("install.key"),
        restored_keys.join("install.key"),
    )
    .unwrap();
    fs::copy(
        keys_dir.join("operator.key"),
        restored_keys.join("operator.key"),
    )
    .unwrap();
    let restored_cfg = write_config(tmp.path(), "restored.toml", &restored_dir);
    let rcfg_s = restored_cfg.to_str().unwrap();

    // On Windows, raw `fs::copy` inherits broad parent DACLs; verify `corro` refuses the
    // over-permissive key file fail-closed (ADR 0007), then re-save with strict owner-only ACL.
    #[cfg(windows)]
    {
        let loose = run_corro(&["--config", rcfg_s, "audit", "verify", "--full"]);
        assert_eq!(loose.status.code(), Some(1), "{}", stderr(&loose));
        assert!(stderr(&loose).contains("DACL"), "{}", stderr(&loose));
        fs::remove_file(restored_keys.join("install.key")).unwrap();
        fs::remove_file(restored_keys.join("operator.key")).unwrap();
        install_key
            .save(&restored_keys.join("install.key"))
            .unwrap();
        operator_key
            .save(&restored_keys.join("operator.key"))
            .unwrap();
    }

    let ev_restored = run_corro(&[
        "--config",
        rcfg_s,
        "evidence",
        "verify",
        eng_id.as_str(),
        "--full",
        "--anchor",
        anchor_path.to_str().unwrap(),
    ]);
    assert_eq!(
        ev_restored.status.code(),
        Some(0),
        "{}",
        stderr(&ev_restored)
    );

    let au_restored = run_corro(&["--config", rcfg_s, "audit", "verify", "--full"]);
    assert_eq!(
        au_restored.status.code(),
        Some(0),
        "{}",
        stderr(&au_restored)
    );

    // 4. Post-restore custody tamper detection (exit 6 + non-suppressible CRITICAL: under --quiet).
    let bad_hash = Digest32::from_bytes([0xab; 32]);
    let bad_payload = to_canonical_value_bytes(&json!({
        "schema": ANCHOR_SCHEMA,
        "engagement": eng_id,
        "seq": head.seq,
        "link_hash": bad_hash,
        "signed_at": now,
    }))
    .unwrap();
    let bad_sig = operator_key.sign(domains::EVIDENCE_ANCHOR, &bad_payload);
    let bad_anchor = Anchor {
        schema: ANCHOR_SCHEMA.to_owned(),
        engagement: eng_id.clone(),
        seq: head.seq,
        link_hash: bad_hash,
        signed_at: now,
        signer: format!("ed25519:{}", to_hex(&operator_key.public_key())),
        signature: to_hex(&bad_sig),
    };
    let bad_anchor_path = tmp.path().join("bad-anchor.json");
    fs::write(&bad_anchor_path, bad_anchor.to_canonical_json().unwrap()).unwrap();

    let tampered = run_corro(&[
        "--config",
        rcfg_s,
        "--quiet",
        "evidence",
        "verify",
        eng_id.as_str(),
        "--full",
        "--anchor",
        bad_anchor_path.to_str().unwrap(),
    ]);
    assert_eq!(tampered.status.code(), Some(6), "{}", stderr(&tampered));
    assert!(
        stderr(&tampered).contains("CRITICAL:"),
        "{}",
        stderr(&tampered)
    );

    // 5. Local SHA256SUMS packaging checksum verification rehearsal.
    let bin_bytes = fs::read(bin()).unwrap();
    let actual_digest = to_hex(sha256(&bin_bytes).as_bytes());
    let sums = format!("{actual_digest}  corro\n");
    let sums_path = tmp.path().join("SHA256SUMS");
    fs::write(&sums_path, &sums).unwrap();
    let line = fs::read_to_string(&sums_path).unwrap();
    let (expected_hex, file_name) = line.trim().split_once("  ").unwrap();
    assert_eq!(file_name, "corro");
    assert_eq!(expected_hex, actual_digest);
    let mutated = format!("{}  corro\n", "0".repeat(64));
    assert_ne!(mutated.split_once("  ").unwrap().0, actual_digest);
}
