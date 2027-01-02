//! CLI integration tests (M7.4) and exit-code contract tests (M7.5: codes 0–6 + doc-sync).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use corro::exit::{Exit, reference_table};
use corro::gate::{GateCondition, evaluate_gate, exit_for_outcome};
use corro_advisory::catalogue::{ImportContext, import_epss, import_kev, import_osv};
use corro_export::{CoverageStatus as ExportCoverageStatus, GateOutcome};
use corro_kernel::evidence::{ANCHOR_SCHEMA, Anchor, TAMPER_DETECTED};
use corro_kernel::identity::OperatorKey;
use corro_kernel::scope::Target;
use corro_kernel::{Authorizer, Permit, RefusalReason, SandboxProbe, ScaAnalyze};
use corro_model::hash::{domains, to_hex};
use corro_model::risk_order::coverage_reasons;
use corro_model::{
    ChainHead, Clock, Digest32, Ecosystem, EngagementId, Severity, SystemClock,
    to_canonical_value_bytes,
};
use corro_pipeline::documents::raw_output_bytes;
use corro_pipeline::{
    AnalysisOutput, Analyzer, AnalyzerError, LocalScheduler, Operator, PipelineSettings,
    ProducerInfo, SandboxLimits, ScanOutcome, ScanRequest, load_report, next_ordinal, submit,
};
use corro_store::Store;
use corro_store_sqlite::{MIGRATIONS, Migration, SqliteSettings, SqliteStore};
use corro_testkit::analyzer::{FAKE_PRODUCER, FAKE_VERSION, FakeAnalyzer, FakeOutcome};
use corro_testkit::{at_seconds, fixture_path};
use serde_json::{Value, json};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_corro")
}

fn run_corro(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn write_config(dir: &Path, name: &str, data_dir: &Path, extra: &str) -> PathBuf {
    let config_path = dir.join(name);
    let data = data_dir.to_str().unwrap().replace('\\', "/");
    fs::write(&config_path, format!("data_dir = \"{data}\"\n{extra}")).unwrap();
    config_path
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

struct FakePort(FakeAnalyzer);
impl Analyzer for FakePort {
    fn producer(&self) -> ProducerInfo {
        ProducerInfo {
            name: FAKE_PRODUCER.to_owned(),
            version: FAKE_VERSION.to_owned(),
            contract: "corroborant:sca@0.1.0".to_owned(),
            component_sha256: None,
            limits: SandboxLimits {
                fuel: 1_000_000,
                memory_bytes: 64 << 20,
                wall_clock_ms: 10_000,
                output_bytes: 4 << 20,
            },
        }
    }

    fn analyze(
        &self,
        permit: Permit<ScaAnalyze>,
        target: Target,
        files: Vec<corro_pipeline::analyzer::InputFile>,
    ) -> Result<AnalysisOutput, AnalyzerError> {
        assert_eq!(&target, permit.target());
        drop(permit);
        match self.0.analyze(&files) {
            FakeOutcome::Completed(output) => {
                let raw =
                    raw_output_bytes(&output).map_err(|e| AnalyzerError::Failed(e.to_string()))?;
                Ok(AnalysisOutput {
                    output,
                    limit: None,
                    fuel_consumed: 10,
                    raw,
                })
            }
            FakeOutcome::FuelExhausted => Err(AnalyzerError::ResourceLimit {
                limit: "fuel".to_owned(),
            }),
        }
    }
}

struct OkProbe;
impl SandboxProbe for OkProbe {
    fn probe(&self) -> Result<(), RefusalReason> {
        Ok(())
    }
}

async fn populate_scan_run(
    data_dir: &Path,
    eng_id: &EngagementId,
    target: &Path,
    with_kev_epss: bool,
) -> corro_model::ScanRunId {
    let now = SystemClock.now().unwrap();
    let store = SqliteStore::open(&data_dir.join("corro.db"), now)
        .await
        .unwrap();
    let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
    let op_key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
    let who = corro_kernel::authn::authenticate(&store, &boundary, &op_key, now)
        .await
        .unwrap();
    let ctx = ImportContext {
        store: &store,
        boundary: &boundary,
        actor: who.principal_id(),
        now,
    };
    for (eco, folder) in [
        (Ecosystem::Cargo, "osv/cargo"),
        (Ecosystem::Npm, "osv/npm"),
        (Ecosystem::Go, "osv/golang"),
        (Ecosystem::PyPi, "osv/pypi"),
    ] {
        import_osv(&ctx, Some(eco), &fixture_path(folder))
            .await
            .unwrap();
    }
    if with_kev_epss {
        import_kev(&ctx, &fs::read(fixture_path("kev.json")).unwrap())
            .await
            .unwrap();
        import_epss(&ctx, &fs::read(fixture_path("epss.csv")).unwrap())
            .await
            .unwrap();
    }
    let ordinal = next_ordinal(&store, &boundary, eng_id).await.unwrap();
    submit(
        &store,
        &boundary,
        who.principal_id(),
        &ScanRequest {
            engagement: eng_id.clone(),
            ordinal,
            target: target.to_path_buf(),
        },
        now,
    )
    .await
    .unwrap();
    let sched = LocalScheduler::new(
        store,
        Arc::new(FakePort(FakeAnalyzer::new())),
        Arc::new(OkProbe),
        Operator::new(op_key),
        Authorizer::built_in().unwrap(),
        PipelineSettings::default(),
    );
    let outcome = &sched.run_until_idle(now).await.unwrap()[0].outcome;
    let ScanOutcome::Completed(res) = outcome else {
        panic!("expected completed scan, got {outcome:?}");
    };
    res.scan_run_id.clone()
}

#[test]
fn exit_codes_doc_and_cli_table_match_code() {
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/exit-codes.md");
    let expected = reference_table();
    let actual = fs::read_to_string(&doc_path).unwrap();
    assert_eq!(
        actual, expected,
        "docs/reference/exit-codes.md is out of sync with corro::exit::reference_table()"
    );
    let output = run_corro(&["exit-codes"]);
    assert_eq!(output.status.code(), Some(0));
    let expected_lines: Vec<String> = Exit::ALL
        .iter()
        .map(|e| format!("{}\t{}", e.code(), e.name()))
        .collect();
    let actual_lines: Vec<&str> = stdout_lines(&output);
    assert_eq!(actual_lines, expected_lines);
}

fn stdout_lines(output: &Output) -> Vec<&str> {
    let text = std::str::from_utf8(&output.stdout).unwrap();
    text.lines().collect()
}

#[test]
fn full_cli_onboarding_exports_warnings_and_exit_codes_0_to_6() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();
    let demo = fixture_path("demo-app");
    let cfg = write_config(tmp.path(), "corro.toml", &data_dir, "");
    let cfg_s = cfg.to_str().unwrap();

    // Exit 2: usage errors (unknown flag, missing --accept-aup, unknown config key, retention floor).
    assert_eq!(run_corro(&["--no-such-flag"]).status.code(), Some(2));
    assert_eq!(
        run_corro(&["--config", cfg_s, "init", "--non-interactive"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "init",
            "--non-interactive",
            "--accept-aup",
            "999"
        ])
        .status
        .code(),
        Some(2)
    );
    let bad_cfg = write_config(tmp.path(), "bad.toml", &data_dir, "no_such_key = 1\n");
    assert_eq!(
        run_corro(&["--config", bad_cfg.to_str().unwrap(), "config", "check"])
            .status
            .code(),
        Some(2)
    );
    let ret_cfg = write_config(
        tmp.path(),
        "ret.toml",
        &data_dir,
        "[retention]\nraw_output = \"P7D\"\n",
    );
    assert_eq!(
        run_corro(&["--config", ret_cfg.to_str().unwrap(), "config", "check"])
            .status
            .code(),
        Some(2)
    );

    // Exit 1: uninitialised store runtime error & retention run on missing store.
    assert_eq!(
        run_corro(&["--config", cfg_s, "engagement", "list"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run_corro(&["--config", cfg_s, "retention", "run"])
            .status
            .code(),
        Some(1)
    );

    // Exit 0: init, aup show, config check, engagement quickstart, scope test allowed.
    let init = run_corro(&[
        "--config",
        cfg_s,
        "init",
        "--non-interactive",
        "--accept-aup",
        "1",
    ]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert_eq!(
        run_corro(&["--config", cfg_s, "config", "check"])
            .status
            .code(),
        Some(0)
    );
    let aup_out = run_corro(&["--config", cfg_s, "aup", "show"]);
    assert_eq!(aup_out.status.code(), Some(0));
    assert!(stdout(&aup_out).contains("version: 1"));

    let eng_out = run_corro(&[
        "--config",
        cfg_s,
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        demo.to_str().unwrap(),
    ]);
    assert_eq!(eng_out.status.code(), Some(0), "{}", stderr(&eng_out));
    let eng_id_str = stdout(&eng_out).trim().to_owned();
    let eng_id = EngagementId::parse(&eng_id_str).unwrap();

    let scope_ok = run_corro(&["--config", cfg_s, "scope", "test", demo.to_str().unwrap()]);
    assert_eq!(scope_ok.status.code(), Some(0), "{}", stderr(&scope_ok));
    assert!(stdout(&scope_ok).contains("allowed (allow #0)"));

    // Exit 5: scope outside allowlist, zero sandbox limit, missing trusted keys.
    let scope_no = run_corro(&[
        "--config",
        cfg_s,
        "scope",
        "test",
        outside_dir.to_str().unwrap(),
    ]);
    assert_eq!(scope_no.status.code(), Some(5));
    assert!(stderr(&scope_no).contains("scope-not-allowed"));

    let zero_cfg = write_config(tmp.path(), "zero.toml", &data_dir, "[sandbox]\nfuel = 0\n");
    let zero_out = run_corro(&[
        "--config",
        zero_cfg.to_str().unwrap(),
        "gate",
        "ci",
        demo.to_str().unwrap(),
    ]);
    assert_eq!(zero_out.status.code(), Some(5), "{}", stderr(&zero_out));
    assert!(stderr(&zero_out).contains("resource-limits-unavailable"));

    let no_keys_out = run_corro(&["--config", cfg_s, "gate", "ci", demo.to_str().unwrap()]);
    assert_eq!(
        no_keys_out.status.code(),
        Some(5),
        "{}",
        stderr(&no_keys_out)
    );
    assert!(stderr(&no_keys_out).contains("plugin-signature-invalid"));

    // Populate a scan run without KEV/EPSS so we can verify decision 0002 §6 warnings on stderr
    // across table, json and sarif formats, even with --quiet.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let run_id = rt.block_on(populate_scan_run(&data_dir, &eng_id, &demo, false));

    for format in ["table", "json", "sarif"] {
        let out = run_corro(&[
            "--config",
            cfg_s,
            "--quiet",
            "findings",
            "list",
            "--run",
            run_id.as_str(),
            "--format",
            format,
        ]);
        assert_eq!(out.status.code(), Some(0), "{format}: {}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains("kev-catalogue-not-imported")
                && err.contains("epss-catalogue-not-imported"),
            "{format} missing warning on stderr: {err}"
        );
    }

    // Export SBOM in all 3 formats.
    for format in ["cyclonedx", "cyclonedx-1.6", "spdx"] {
        let sbom_file = tmp.path().join(format!("{format}.json"));
        let out = run_corro(&[
            "--config",
            cfg_s,
            "sbom",
            "export",
            "--run",
            run_id.as_str(),
            "--format",
            format,
            "--out",
            sbom_file.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(0), "{format}: {}", stderr(&out));
        let parsed: Value = serde_json::from_slice(&fs::read(&sbom_file).unwrap()).unwrap();
        assert!(parsed.is_object());
    }

    // Vuln import & status via CLI (runs on tokio runtime).
    let vuln_out = run_corro(&[
        "--config",
        cfg_s,
        "vuln",
        "import",
        "--source",
        "kev",
        fixture_path("kev.json").to_str().unwrap(),
    ]);
    assert_eq!(vuln_out.status.code(), Some(0), "{}", stderr(&vuln_out));
    let status_out = run_corro(&["--config", cfg_s, "vuln", "status"]);
    assert_eq!(status_out.status.code(), Some(0), "{}", stderr(&status_out));
    assert!(stdout(&status_out).contains("kev"));

    // Evidence anchor & verify (exit 0) and audit verify (exit 0).
    let anchor_file = tmp.path().join("anchor.json");
    let anchor_out = run_corro(&[
        "--config",
        cfg_s,
        "evidence",
        "anchor",
        "--out",
        anchor_file.to_str().unwrap(),
    ]);
    assert_eq!(anchor_out.status.code(), Some(0), "{}", stderr(&anchor_out));
    let verify_ok = run_corro(&[
        "--config",
        cfg_s,
        "evidence",
        "verify",
        "--anchor",
        anchor_file.to_str().unwrap(),
    ]);
    assert_eq!(verify_ok.status.code(), Some(0), "{}", stderr(&verify_ok));
    let audit_ok = run_corro(&["--config", cfg_s, "audit", "verify"]);
    assert_eq!(audit_ok.status.code(), Some(0), "{}", stderr(&audit_ok));

    // Exit 6: valid anchor pointing to a missing tail link (INV-48 tail truncation),
    // printed to stderr even with --quiet, and recorded as evidence.tamper_detected!
    let fake_anchor_path = tmp.path().join("truncated-anchor.json");
    let op_key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
    let head = ChainHead {
        seq: 999,
        link_hash: Digest32::from_bytes([0xab; 32]),
    };
    let signed_at = at_seconds(1_767_500_000);
    let payload = to_canonical_value_bytes(&json!({
        "schema": ANCHOR_SCHEMA,
        "engagement": eng_id,
        "seq": head.seq,
        "link_hash": head.link_hash,
        "signed_at": signed_at,
    }))
    .unwrap();
    let sig = op_key.sign(domains::EVIDENCE_ANCHOR, &payload);
    let fake_anchor = Anchor {
        schema: ANCHOR_SCHEMA.to_owned(),
        engagement: eng_id.clone(),
        seq: head.seq,
        link_hash: head.link_hash,
        signed_at,
        signer: format!("ed25519:{}", to_hex(&op_key.public_key())),
        signature: to_hex(&sig),
    };
    fs::write(&fake_anchor_path, fake_anchor.to_canonical_json().unwrap()).unwrap();
    let broken = run_corro(&[
        "--config",
        cfg_s,
        "--quiet",
        "evidence",
        "verify",
        "--anchor",
        fake_anchor_path.to_str().unwrap(),
    ]);
    assert_eq!(broken.status.code(), Some(6), "{}", stderr(&broken));
    assert!(
        stderr(&broken).contains("CRITICAL:") && stderr(&broken).contains("anchor-missing"),
        "expected critical warning even with --quiet, got: {}",
        stderr(&broken)
    );
    let tamper_recorded = rt.block_on(async {
        let store = SqliteStore::open(&data_dir.join("corro.db"), at_seconds(1_767_500_000))
            .await
            .unwrap();
        let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
        let links = store.audit_links(&boundary, 1, 200).await.unwrap();
        links.iter().any(|l| l.action == TAMPER_DETECTED)
    });
    assert!(
        tamper_recorded,
        "evidence.tamper_detected audit entry must be written"
    );

    // Exit 3 & 4 contract via gate evaluator (including decision 0002 §7 KEV-dependent policy).
    let report = rt.block_on(async {
        let store = SqliteStore::open(&data_dir.join("corro.db"), at_seconds(1_767_500_000))
            .await
            .unwrap();
        let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
        load_report(
            &store,
            &boundary,
            &run_id,
            corro_export::Tool {
                name: "corro".to_owned(),
                version: "0.0.0".to_owned(),
            },
        )
        .await
        .unwrap()
    });
    // Exit 4: demo-app has critical/high findings over threshold, wins over missing KEV/EPSS.
    let over = evaluate_gate(
        &GateCondition {
            fail_at: Severity::High,
            strict_coverage: true,
            requires_kev: true,
            requires_epss: true,
        },
        &report,
    );
    assert_eq!(over.outcome, GateOutcome::FindingsOverThreshold);
    assert_eq!(exit_for_outcome(over.outcome), Exit::FindingsOverThreshold);

    // Exit 3: KEV-dependent policy with no KEV catalogue, strict_coverage = false.
    let mut no_kev_clean = report.clone();
    no_kev_clean.findings.findings.clear();
    no_kev_clean.summary.coverage.status = ExportCoverageStatus::Complete;
    no_kev_clean.findings.policy.ordering_reasons =
        vec![coverage_reasons::KEV_NOT_IMPORTED.to_owned()];
    let missing_kev = evaluate_gate(
        &GateCondition {
            fail_at: Severity::High,
            strict_coverage: false,
            requires_kev: true,
            requires_epss: false,
        },
        &no_kev_clean,
    );
    assert_eq!(missing_kev.outcome, GateOutcome::IncompleteCoverage);
    assert_eq!(
        exit_for_outcome(missing_kev.outcome),
        Exit::IncompleteCoverage
    );
}

#[test]
fn newer_database_schema_exits_with_code_2() {
    let mut future = MIGRATIONS.to_vec();
    future.push(Migration {
        version: u32::try_from(MIGRATIONS.len()).unwrap() + 1,
        name: "future",
        sql: "SELECT 1;",
    });
    let v_future: &'static [Migration] = Box::leak(future.into_boxed_slice());
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = SqliteStore::open_with(
            &data_dir.join("corro.db"),
            &SqliteSettings::default(),
            v_future,
            at_seconds(1_767_500_000),
        )
        .await
        .unwrap();
        store.close().await;
    });
    let cfg = write_config(tmp.path(), "corro.toml", &data_dir, "");
    let out = run_corro(&["--config", cfg.to_str().unwrap(), "config", "check"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("newer"));
}

#[test]
fn retention_policy_load_authorises_shortened_config_and_run_is_idempotent() {
    use corro_config::{RetentionRule, SignedRetentionPolicy};
    use corro_model::{CanonDuration, RetentionClass};

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let cfg_default = write_config(tmp.path(), "default.toml", &data_dir, "");
    let cfg_short = write_config(
        tmp.path(),
        "short.toml",
        &data_dir,
        "[retention]\nraw_output = \"P7D\"\n",
    );

    // Init store + operator key (enrolled with Administrator role).
    let init = run_corro(&[
        "--config",
        cfg_default.to_str().unwrap(),
        "init",
        "--non-interactive",
        "--accept-aup",
        "1",
    ]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Shortening without a signed policy fails config check with exit 2.
    let refused = run_corro(&["--config", cfg_short.to_str().unwrap(), "config", "check"]);
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));

    // Unsigned / bogus policy file fails with exit 2.
    let bad_policy = tmp.path().join("bad-policy.json");
    fs::write(&bad_policy, b"{}").unwrap();
    let bad_load = run_corro(&[
        "--config",
        cfg_default.to_str().unwrap(),
        "retention",
        "load-policy",
        bad_policy.to_str().unwrap(),
    ]);
    assert_eq!(bad_load.status.code(), Some(2), "{}", stderr(&bad_load));

    // Sign a valid retention policy with the enrolled Administrator operator key.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let boundary = rt.block_on(async {
        let store = SqliteStore::open(&data_dir.join("corro.db"), SystemClock.now().unwrap())
            .await
            .unwrap();
        let b = store.list_boundaries().await.unwrap()[0].id.clone();
        store.close().await;
        b
    });
    let key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
    let now = SystemClock.now().unwrap();
    let policy = SignedRetentionPolicy::sign(
        boundary,
        vec![RetentionRule {
            class: RetentionClass::RawOutput,
            duration: CanonDuration::from_days(7),
            reason: "short-lived CI runner disk".to_owned(),
        }],
        now,
        None,
        &key,
    )
    .unwrap();
    let policy_path = tmp.path().join("policy.json");
    fs::write(&policy_path, policy.to_canonical_bytes().unwrap()).unwrap();

    // Load policy and verify config check now passes with exit 0.
    let loaded = run_corro(&[
        "--config",
        cfg_default.to_str().unwrap(),
        "retention",
        "load-policy",
        policy_path.to_str().unwrap(),
    ]);
    assert_eq!(loaded.status.code(), Some(0), "{}", stderr(&loaded));
    assert!(stdout(&loaded).contains("approved_by:"));

    let ok_cfg = run_corro(&["--config", cfg_short.to_str().unwrap(), "config", "check"]);
    assert_eq!(ok_cfg.status.code(), Some(0), "{}", stderr(&ok_cfg));

    // `retention run` runs cleanly and idempotently on an empty store.
    let run_out = run_corro(&["--config", cfg_short.to_str().unwrap(), "retention", "run"]);
    assert_eq!(run_out.status.code(), Some(0), "{}", stderr(&run_out));
    assert!(stdout(&run_out).contains("purged_blobs: 0"));
}

#[test]
fn retention_status_and_run_honor_signed_shortened_policy_end_to_end() {
    use corro_config::{RetentionRule, SignedRetentionPolicy};
    use corro_kernel::evidence::{self, SealRequest};
    use corro_model::{CanonDuration, RetentionClass};

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let demo = fixture_path("demo-app");
    let cfg_default = write_config(tmp.path(), "default.toml", &data_dir, "");
    let cfg_short = write_config(
        tmp.path(),
        "short.toml",
        &data_dir,
        "[retention]\nraw_output = \"P7D\"\n",
    );
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_default.to_str().unwrap(),
            "init",
            "--non-interactive",
            "--accept-aup",
            "1",
        ])
        .status
        .code(),
        Some(0)
    );
    let eng_out = run_corro(&[
        "--config",
        cfg_default.to_str().unwrap(),
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        demo.to_str().unwrap(),
    ]);
    assert_eq!(eng_out.status.code(), Some(0), "{}", stderr(&eng_out));
    let eng_id = EngagementId::parse(stdout(&eng_out).trim()).unwrap();

    let now = SystemClock.now().unwrap();
    let ten_days_ago = now.checked_add_seconds(-10 * 86_400).unwrap();
    let key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let boundary = rt.block_on(async {
        let store = SqliteStore::open(&data_dir.join("corro.db"), now)
            .await
            .unwrap();
        let b = store.list_boundaries().await.unwrap()[0].id.clone();
        let who = corro_kernel::authn::authenticate(&store, &b, &key, now)
            .await
            .unwrap();
        evidence::seal(
            &store,
            &b,
            who.principal_id(),
            &SealRequest {
                engagement: eng_id.clone(),
                content: b"{\"raw\":true}".to_vec(),
                content_type: "application/json".into(),
                producer: "test/1".into(),
                retention_class: RetentionClass::RawOutput,
                idempotency_key: "ten-day-blob".into(),
            },
            ten_days_ago,
        )
        .await
        .unwrap();
        store.close().await;
        b
    });

    // Sign and load P7D policy dated 10 days ago (so loaded_at <= purged_at).
    let policy = SignedRetentionPolicy::sign(
        boundary,
        vec![RetentionRule {
            class: RetentionClass::RawOutput,
            duration: CanonDuration::from_days(7),
            reason: "short retention runner".to_owned(),
        }],
        ten_days_ago,
        None,
        &key,
    )
    .unwrap();
    let policy_path = tmp.path().join("short-policy.json");
    fs::write(&policy_path, policy.to_canonical_bytes().unwrap()).unwrap();
    let loaded = run_corro(&[
        "--config",
        cfg_default.to_str().unwrap(),
        "retention",
        "load-policy",
        policy_path.to_str().unwrap(),
    ]);
    assert_eq!(loaded.status.code(), Some(0), "{}", stderr(&loaded));

    // Status uses the effective P7D policy and reports 1 due blob.
    let status = run_corro(&[
        "--config",
        cfg_short.to_str().unwrap(),
        "retention",
        "status",
    ]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    let status_text = stdout(&status);
    assert!(
        status_text.contains("effective=P7D"),
        "expected effective=P7D in status: {status_text}"
    );
    assert!(
        status_text.contains("due_raw_output: 1"),
        "expected due_raw_output: 1 in status: {status_text}"
    );

    // Run purges the 10-day blob and leaves the evidence chain intact.
    let run_out = run_corro(&["--config", cfg_short.to_str().unwrap(), "retention", "run"]);
    assert_eq!(run_out.status.code(), Some(0), "{}", stderr(&run_out));
    assert!(
        stdout(&run_out).contains("purged_blobs: 1"),
        "expected purged_blobs: 1, got: {}",
        stdout(&run_out)
    );
    let verify_out = run_corro(&[
        "--config",
        cfg_short.to_str().unwrap(),
        "evidence",
        "verify",
        "--full",
    ]);
    assert_eq!(verify_out.status.code(), Some(0), "{}", stderr(&verify_out));
}

#[test]
fn scan_refuses_tampered_chain_with_exit_6() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let demo = fixture_path("demo-app");
    let cfg = write_config(tmp.path(), "corro.toml", &data_dir, "");
    let cfg_s = cfg.to_str().unwrap();
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "init",
            "--non-interactive",
            "--accept-aup",
            "1"
        ])
        .status
        .code(),
        Some(0)
    );
    let eng_out = run_corro(&[
        "--config",
        cfg_s,
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        demo.to_str().unwrap(),
    ]);
    assert_eq!(eng_out.status.code(), Some(0), "{}", stderr(&eng_out));
    let eng_id = EngagementId::parse(stdout(&eng_out).trim()).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let _ = populate_scan_run(&data_dir, &eng_id, &demo, false).await;
        let now = SystemClock.now().unwrap();
        let store = SqliteStore::open(&data_dir.join("corro.db"), now)
            .await
            .unwrap();
        let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
        let op_key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
        let who = corro_kernel::authn::authenticate(&store, &boundary, &op_key, now)
            .await
            .unwrap();
        let audit = corro_kernel::audit::AuditBuilder::new(
            who.principal_id(),
            corro_kernel::evidence::SCAN_COMPLETED,
            eng_id.as_str(),
            corro_model::AuditOutcome::Recorded,
            now,
        )
        .detail(
            "evidence_head",
            json!({
                "seq": 999,
                "link_hash": Digest32::from_bytes([0xcd; 32]),
            }),
        )
        .build();
        store.append_audit(&boundary, audit).await.unwrap();
        store.close().await;
    });

    let scan_out = run_corro(&["--config", cfg_s, "--quiet", "scan", demo.to_str().unwrap()]);
    assert_eq!(scan_out.status.code(), Some(6), "{}", stderr(&scan_out));
    assert!(
        stderr(&scan_out).contains("CRITICAL:"),
        "{}",
        stderr(&scan_out)
    );
}

#[test]
fn local_quickstart_supports_multiple_projects_and_init_writes_starter_config() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("custom-data");
    let p1 = tmp.path().join("proj-one");
    let p2 = tmp.path().join("proj-two");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();

    // P0-B4: init --data-dir without --config writes <data-dir>/corro.toml.
    let init = run_corro(&[
        "init",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--non-interactive",
        "--accept-aup",
        "1",
    ]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    let starter = data_dir.join("corro.toml");
    assert!(
        starter.exists(),
        "expected starter config at {}",
        starter.display()
    );
    let cfg_s = starter.to_str().unwrap();
    assert_eq!(
        run_corro(&["--config", cfg_s, "config", "check"])
            .status
            .code(),
        Some(0)
    );

    // P0-B3: onboarding a second project with --local-quickstart succeeds with a distinct slug.
    let e1 = run_corro(&[
        "--config",
        cfg_s,
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        p1.to_str().unwrap(),
    ]);
    assert_eq!(e1.status.code(), Some(0), "{}", stderr(&e1));
    let e2 = run_corro(&[
        "--config",
        cfg_s,
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        p2.to_str().unwrap(),
    ]);
    assert_eq!(e2.status.code(), Some(0), "{}", stderr(&e2));
    assert_ne!(stdout(&e1).trim(), stdout(&e2).trim());
    let list = run_corro(&["--config", cfg_s, "engagement", "list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    let list_text = stdout(&list);
    assert!(list_text.contains("local-quickstart\t"), "{list_text}");
    assert!(list_text.contains("local-quickstart-"), "{list_text}");
}

#[test]
fn findings_triage_lifecycle_rescan_and_concurrency_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let demo = fixture_path("demo-app");
    let cfg = write_config(tmp.path(), "corro.toml", &data_dir, "");
    let cfg_s = cfg.to_str().unwrap();

    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "init",
            "--non-interactive",
            "--accept-aup",
            "1",
        ])
        .status
        .code(),
        Some(0)
    );
    let eng_out = run_corro(&[
        "--config",
        cfg_s,
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        demo.to_str().unwrap(),
    ]);
    assert_eq!(eng_out.status.code(), Some(0), "{}", stderr(&eng_out));
    let eng_id = EngagementId::parse(stdout(&eng_out).trim()).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let run1 = rt.block_on(populate_scan_run(&data_dir, &eng_id, &demo, false));
    let (finding_id, operator_id) = rt.block_on(async {
        let store = SqliteStore::open(&data_dir.join("corro.db"), SystemClock.now().unwrap())
            .await
            .unwrap();
        let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
        let op_key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
        let who = corro_kernel::authn::authenticate(
            &store,
            &boundary,
            &op_key,
            SystemClock.now().unwrap(),
        )
        .await
        .unwrap();
        let findings = store.findings(&boundary, &eng_id).await.unwrap();
        assert!(!findings.is_empty());
        let f_id = findings[0].id.as_str().to_owned();
        let p_id = who.principal_id().as_str().to_owned();
        store.close().await;
        (f_id, p_id)
    });

    // Show initial finding state.
    let show1 = run_corro(&["--config", cfg_s, "findings", "show", &finding_id, "--json"]);
    assert_eq!(show1.status.code(), Some(0), "{}", stderr(&show1));
    let v1: Value = serde_json::from_slice(&show1.stdout).unwrap();
    assert_eq!(v1["status"], "new");
    assert_eq!(v1["version"], 1);
    assert_eq!(v1["first_seen_run"], run1.as_str());

    // Triage: new -> triaging (v1 -> v2).
    let t1 = run_corro(&[
        "--config",
        cfg_s,
        "findings",
        "triage",
        &finding_id,
        "--status",
        "triaging",
        "--expected-version",
        "1",
    ]);
    assert_eq!(t1.status.code(), Some(0), "{}", stderr(&t1));

    // Rescan must preserve finding ID, triage status, and version while updating last_seen_run.
    let run2 = rt.block_on(populate_scan_run(&data_dir, &eng_id, &demo, false));
    assert_ne!(run1, run2);
    let after_rescan = run_corro(&["--config", cfg_s, "findings", "show", &finding_id, "--json"]);
    assert_eq!(
        after_rescan.status.code(),
        Some(0),
        "{}",
        stderr(&after_rescan)
    );
    let vr: Value = serde_json::from_slice(&after_rescan.stdout).unwrap();
    assert_eq!(vr["id"], finding_id);
    assert_eq!(vr["status"], "triaging");
    assert_eq!(vr["version"], 2);
    assert_eq!(vr["first_seen_run"], run1.as_str());
    assert_eq!(vr["last_seen_run"], run2.as_str());

    // Confirm (v2 -> v3), remediate (v3 -> v4), comment (redacted), assign (v4 -> v5).
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "triage",
            &finding_id,
            "--status",
            "confirmed",
            "--expected-version",
            "2",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "remediate",
            &finding_id,
            "--status",
            "being-fixed",
            "--expected-version",
            "3",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "comment",
            &finding_id,
            "--body",
            "checked with ghp_secret123456",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "assign",
            &finding_id,
            "--principal",
            &operator_id,
            "--expected-version",
            "4",
        ])
        .status
        .code(),
        Some(0)
    );

    // Remediated (v5 -> v6), reopened (v6 -> v7, reopen_count = 1).
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "triage",
            &finding_id,
            "--status",
            "remediated",
            "--expected-version",
            "5",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "triage",
            &finding_id,
            "--status",
            "reopened",
            "--expected-version",
            "6",
        ])
        .status
        .code(),
        Some(0)
    );

    // Re-test not-reproduced (v7 -> v8, distinct from accepted-not-a-problem) then reproduced (v8 -> v9).
    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "retest",
            &finding_id,
            "--outcome",
            "not-reproduced",
            "--expected-version",
            "7",
        ])
        .status
        .code(),
        Some(0)
    );
    let mid = run_corro(&["--config", cfg_s, "findings", "show", &finding_id, "--json"]);
    let vm: Value = serde_json::from_slice(&mid.stdout).unwrap();
    assert_eq!(vm["status"], "not-reproduced");
    assert_eq!(vm["reopen_count"], 1);
    assert_eq!(vm["remediation_status"], "being-fixed");
    assert!(
        !stdout(&mid).contains("ghp_secret123456"),
        "secret leaked in comment: {}",
        stdout(&mid)
    );

    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "findings",
            "retest",
            &finding_id,
            "--outcome",
            "reproduced",
            "--expected-version",
            "8",
        ])
        .status
        .code(),
        Some(0)
    );

    // Stale expected_version must fail cleanly without mutating state.
    let stale = run_corro(&[
        "--config",
        cfg_s,
        "findings",
        "triage",
        &finding_id,
        "--status",
        "remediated",
        "--expected-version",
        "1",
    ]);
    assert_ne!(stale.status.code(), Some(0));

    let final_show = run_corro(&["--config", cfg_s, "findings", "show", &finding_id, "--json"]);
    assert_eq!(final_show.status.code(), Some(0), "{}", stderr(&final_show));
    let vf: Value = serde_json::from_slice(&final_show.stdout).unwrap();
    assert_eq!(vf["status"], "confirmed");
    assert_eq!(vf["version"], 9);
    assert_eq!(vf["reopen_count"], 1);
    assert_eq!(vf["assignee"], operator_id);
    assert_eq!(vf["comments"].as_array().unwrap().len(), 1);
    assert_eq!(vf["retests"].as_array().unwrap().len(), 2);
    assert_eq!(vf["history"].as_array().unwrap().len(), 8);

    // Audit chain stays intact.
    let audit = run_corro(&["--config", cfg_s, "audit", "verify"]);
    assert_eq!(audit.status.code(), Some(0), "{}", stderr(&audit));
}

#[test]
fn p2_cli_csaf_hits_openvex_campaign_outbox_and_publish_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let cfg = write_config(tmp.path(), "p2.toml", &data_dir, "");
    let cfg_s = cfg.to_str().unwrap();

    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "init",
            "--non-interactive",
            "--accept-aup",
            "1",
        ])
        .status
        .code(),
        Some(0)
    );
    let eng_out = run_corro(&["--config", cfg_s, "engagement", "new", "--local-quickstart"]);
    assert_eq!(eng_out.status.code(), Some(0), "{}", stderr(&eng_out));

    // Import CSAF document -> list advisory hits -> export OpenVEX.
    let csaf_path = tmp.path().join("adv.json");
    fs::write(
        &csaf_path,
        br#"{
            "document": {
                "category": "csaf_vex",
                "tracking": { "id": "VENDOR-2026-99", "status": "final", "version": "1" }
            },
            "product_tree": {
                "branches": [{
                    "product": {
                        "product_identification_helper": { "purl": "pkg:cargo/widget@1.2.3" }
                    }
                }]
            },
            "vulnerabilities": [{ "cve": "CVE-2026-4242" }]
        }"#,
    )
    .unwrap();
    let imp = run_corro(&[
        "--config",
        cfg_s,
        "vuln",
        "import-csaf",
        csaf_path.to_str().unwrap(),
        "--asset",
        "demo",
    ]);
    assert_eq!(imp.status.code(), Some(0), "{}", stderr(&imp));
    assert!(stdout(&imp).contains("recorded advisory hits: 1"));

    let hits = run_corro(&["--config", cfg_s, "vuln", "hits"]);
    assert_eq!(hits.status.code(), Some(0), "{}", stderr(&hits));
    assert!(stdout(&hits).contains("CVE-2026-4242"));
    assert!(stdout(&hits).contains("pkg:cargo/widget@1.2.3"));

    let vex = run_corro(&["--config", cfg_s, "vex", "export", "--format", "openvex"]);
    assert_eq!(vex.status.code(), Some(0), "{}", stderr(&vex));
    let vex_json: Value = serde_json::from_slice(&vex.stdout).unwrap();
    assert_eq!(vex_json["@context"], "https://openvex.dev/ns/v0.2.0");
    assert_eq!(vex_json["statements"][0]["status"], "under_investigation");

    // Create and list campaign.
    let cmp = run_corro(&["--config", cfg_s, "campaign", "new", "q2-check"]);
    assert_eq!(cmp.status.code(), Some(0), "{}", stderr(&cmp));
    let cmp_list = run_corro(&["--config", cfg_s, "campaign", "list"]);
    assert_eq!(cmp_list.status.code(), Some(0), "{}", stderr(&cmp_list));
    assert!(stdout(&cmp_list).contains("q2-check"));

    // Outbox status succeeds cleanly.
    let obx = run_corro(&["--config", cfg_s, "outbox", "status"]);
    assert_eq!(obx.status.code(), Some(0), "{}", stderr(&obx));
    assert!(stdout(&obx).contains("pending=0"));

    // Publish destination refuses non-HTTPS with exit 2 (INV-88).
    let bad_dst = run_corro(&[
        "--config",
        cfg_s,
        "publish",
        "destination-add",
        "insecure",
        "--url",
        "http://hooks.example.org/corro",
    ]);
    assert_eq!(bad_dst.status.code(), Some(2), "{}", stderr(&bad_dst));

    // Valid HTTPS destination -> queue idempotent remote write -> list.
    let dst = run_corro(&[
        "--config",
        cfg_s,
        "publish",
        "destination-add",
        "tickets",
        "--kind",
        "ticketing",
        "--url",
        "https://hooks.example.org/corro",
    ]);
    assert_eq!(dst.status.code(), Some(0), "{}", stderr(&dst));
    let dst_id = stdout(&dst).split('\t').next().unwrap().trim().to_owned();
    let queued = run_corro(&[
        "--config",
        cfg_s,
        "publish",
        "queue",
        "--destination",
        &dst_id,
        "--idempotency-key",
        "cli-rw-1",
        "--payload-json",
        r#"{"title":"verify"}"#,
    ]);
    assert_eq!(queued.status.code(), Some(0), "{}", stderr(&queued));
    let listed = run_corro(&["--config", cfg_s, "publish", "list"]);
    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    assert!(stdout(&listed).contains("cli-rw-1"));
    assert!(stdout(&listed).contains("queued"));
}

#[test]
fn p3_cli_defensive_governance_and_offline_simulation_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let cfg = write_config(tmp.path(), "p3.toml", &data_dir, "");
    let cfg_s = cfg.to_str().unwrap();

    assert_eq!(
        run_corro(&[
            "--config",
            cfg_s,
            "init",
            "--non-interactive",
            "--accept-aup",
            "1",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_corro(&["--config", cfg_s, "engagement", "new", "--local-quickstart",])
            .status
            .code(),
        Some(0)
    );

    // Register low-risk abstract policy.
    let pol = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "policy-add",
        "meta-check",
        "--description",
        "abstract defensive policy",
        "--read-only",
    ]);
    assert_eq!(pol.status.code(), Some(0), "{}", stderr(&pol));
    let pol_id = stdout(&pol).split('\t').next().unwrap().trim().to_owned();

    // Bare IP refused at proposal (INV-72).
    let bare = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "propose",
        "--policy",
        &pol_id,
        "--target",
        "192.0.2.1",
        "--window-start",
        "2020-01-01T00:00:00.000000Z",
        "--window-end",
        "2099-01-01T00:00:00.000000Z",
        "--roe-complete",
    ]);
    assert_eq!(bare.status.code(), Some(5), "{}", stderr(&bare));

    // Local mode refuses clearance level 2 with `production-requires-team-server` (exit 5).
    let prop = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "propose",
        "--policy",
        &pol_id,
        "--target",
        "owned-prod-sim",
        "--clearance",
        "owned-production",
        "--window-start",
        "2020-01-01T00:00:00.000000Z",
        "--window-end",
        "2099-01-01T00:00:00.000000Z",
        "--roe-complete",
    ]);
    assert_eq!(prop.status.code(), Some(0), "{}", stderr(&prop));
    let prop_id = stdout(&prop).split('\t').nth(1).unwrap().trim().to_owned();
    let eval = run_corro(&["--config", cfg_s, "governance", "evaluate", &prop_id]);
    assert_eq!(eval.status.code(), Some(5), "{}", stdout(&eval));
    assert!(stdout(&eval).contains("production-requires-team-server"));

    // Halt -> resume lifecycle.
    let halt = run_corro(&["--config", cfg_s, "governance", "halt", "--reason", "drill"]);
    assert_eq!(halt.status.code(), Some(0), "{}", stderr(&halt));
    let halt_id = stdout(&halt).split('\t').next().unwrap().trim().to_owned();
    let resume = run_corro(&[
        "--config",
        cfg_s,
        "governance",
        "resume",
        "--halt-id",
        &halt_id,
        "--reason",
        "done",
    ]);
    assert_eq!(resume.status.code(), Some(0), "{}", stderr(&resume));

    // Offline synthetic simulation prints SIMULATED banner; `--export-real` exits 5.
    let fixture = tmp.path().join("sim.json");
    fs::write(
        &fixture,
        br#"[
            {"event_id":"a","kind":"authorize","occurred_at":"2027-01-01T00:00:01.000000Z","target_label":"lab-x","approved":true},
            {"event_id":"a","kind":"authorize","occurred_at":"2027-01-01T00:00:02.000000Z","target_label":"lab-x","approved":true}
        ]"#,
    )
    .unwrap();
    let sim = run_corro(&[
        "--config",
        cfg_s,
        "simulate",
        "run",
        "--fixture",
        fixture.to_str().unwrap(),
    ]);
    assert_eq!(sim.status.code(), Some(0), "{}", stderr(&sim));
    assert!(stdout(&sim).contains("=== SIMULATED"));
    assert!(stdout(&sim).contains("replays_rejected=1"));

    let deny_export = run_corro(&[
        "--config",
        cfg_s,
        "simulate",
        "run",
        "--fixture",
        fixture.to_str().unwrap(),
        "--export-real",
    ]);
    assert_eq!(
        deny_export.status.code(),
        Some(5),
        "{}",
        stderr(&deny_export)
    );
}

#[test]
fn invalid_confidence_config_exits_with_code_2() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    for (name, extra) in [
        ("low-std.toml", "[confidence]\nstandard_bps = 7499\n"),
        ("high-std.toml", "[confidence]\nstandard_bps = 9901\n"),
        ("low-det.toml", "[confidence]\ndeterministic_bps = 9800\n"),
    ] {
        let cfg = write_config(tmp.path(), name, &data, extra);
        let out = run_corro(&["--config", cfg.to_str().unwrap(), "config", "check"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {name}, got {:?}: {}",
            out.status.code(),
            stderr(&out)
        );
    }
}
