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
    const V2: &[Migration] = &[
        MIGRATIONS[0],
        Migration {
            version: 2,
            name: "0002_future",
            sql: "SELECT 1;",
        },
    ];
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = SqliteStore::open_with(
            &data_dir.join("corro.db"),
            &SqliteSettings::default(),
            V2,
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
