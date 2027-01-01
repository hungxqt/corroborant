//! End-to-end tests of the single scan pipeline (M7 7.1).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use corro_advisory::catalogue::{ImportContext, import_epss, import_kev, import_osv};
use corro_export::{
    CoverageStatus as ExportCoverageStatus, Format, GateOutcome, GateResult, MatchStatus, Tool,
    export_findings, export_sbom,
};
use corro_kernel::evidence::{self, VerifyOptions};
use corro_kernel::identity::OperatorKey;
use corro_kernel::policy::EngagementPolicy;
use corro_kernel::scope::Target;
use corro_kernel::{
    Authorizer, Operation, Permit, RefusalReason, ResourceRef, SandboxProbe, ScaAnalyze, aup,
    authn, engagement,
};
use corro_model::{
    BoundaryId, Ecosystem, EngagementId, EvidenceLink, PrincipalId, RetentionClass, Severity,
    UtcTimestamp, sha256,
};
use corro_pipeline::acquire::{AcquireLimits, acquire};
use corro_pipeline::analyzer::InputFile;
use corro_pipeline::documents::{raw_output_bytes, stopped_output};
use corro_pipeline::{
    AnalysisOutput, Analyzer, AnalyzerError, LocalScheduler, Operator, PipelineSettings,
    ProducerInfo, SandboxLimits, ScanOutcome, ScanRequest, SchedulerError, coverage,
    latest_completed_run, load_report, next_ordinal, submit,
};
use corro_store::{CoverageStatus, JobState, MatchStatus as StoreMatchStatus, Store};
use corro_store_sqlite::SqliteStore;
use corro_testkit::analyzer::{FAKE_PRODUCER, FAKE_VERSION, FakeAnalyzer, FakeOutcome};
use corro_testkit::{at_seconds, fixture_path, write_tree};
use serde_json::Value;

struct FakePort {
    inner: FakeAnalyzer,
}

impl FakePort {
    fn new(inner: FakeAnalyzer) -> Self {
        Self { inner }
    }
}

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
        files: Vec<InputFile>,
    ) -> Result<AnalysisOutput, AnalyzerError> {
        assert_eq!(&target, permit.target());
        drop(permit);
        match self.inner.analyze(&files) {
            FakeOutcome::Completed(output) => {
                let raw =
                    raw_output_bytes(&output).map_err(|e| AnalyzerError::Failed(e.to_string()))?;
                Ok(AnalysisOutput {
                    output,
                    limit: None,
                    fuel_consumed: files.iter().map(|f| f.bytes.len() as u64).sum(),
                    raw,
                })
            }
            FakeOutcome::FuelExhausted => {
                stopped_output(&files, "fuel").map_err(|e| AnalyzerError::Failed(e.to_string()))
            }
        }
    }
}

struct OkProbe;
impl SandboxProbe for OkProbe {
    fn probe(&self) -> Result<(), RefusalReason> {
        Ok(())
    }
}

struct FailProbe(RefusalReason);
impl SandboxProbe for FailProbe {
    fn probe(&self) -> Result<(), RefusalReason> {
        Err(self.0)
    }
}

struct Env {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    boundary: BoundaryId,
    operator_id: PrincipalId,
    operator_key: OperatorKey,
    authorizer: Authorizer,
    now: UtcTimestamp,
}

async fn setup_env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let now = at_seconds(1_767_500_000); // 2026-01-04...
    let store = SqliteStore::open(&dir.path().join("corro.db"), now)
        .await
        .unwrap();
    let install_key = OperatorKey::from_secret(&[1; 32]);
    let operator_key = OperatorKey::from_secret(&[2; 32]);
    let init = authn::initialise(&store, &install_key, &operator_key, "Tester", now)
        .await
        .unwrap();
    let authorizer = Authorizer::built_in().unwrap();
    let who = authn::authenticate(&store, &init.boundary, &operator_key, now)
        .await
        .unwrap();
    let auth_aup = authorizer
        .decide_operation(
            &who,
            Operation::AupAccept,
            &ResourceRef {
                boundary: init.boundary.clone(),
            },
            now,
        )
        .unwrap();
    aup::record_acceptance(&store, &auth_aup, aup::current().version, now)
        .await
        .unwrap();
    Env {
        _dir: dir,
        store,
        boundary: init.boundary,
        operator_id: init.operator,
        operator_key,
        authorizer,
        now,
    }
}

async fn create_active_engagement(env: &Env, target_dir: &Path) -> EngagementId {
    let canonical = fs::canonicalize(target_dir).unwrap();
    let policy = EngagementPolicy::local_quickstart(canonical.to_str().unwrap(), env.now).unwrap();
    let who = authn::authenticate(&env.store, &env.boundary, &env.operator_key, env.now)
        .await
        .unwrap();
    let resource = ResourceRef {
        boundary: env.boundary.clone(),
    };
    let auth_create = env
        .authorizer
        .decide_operation(&who, Operation::EngagementCreate, &resource, env.now)
        .unwrap();
    let record = engagement::create(&env.store, &auth_create, &policy, env.now)
        .await
        .unwrap();
    let auth_activate = env
        .authorizer
        .decide_operation(&who, Operation::EngagementActivate, &resource, env.now)
        .unwrap();
    engagement::change_status(&env.store, &auth_activate, &record.id, env.now)
        .await
        .unwrap();
    record.id
}

async fn import_all_fixtures(env: &Env) {
    let ctx = ImportContext {
        store: &env.store,
        boundary: &env.boundary,
        actor: &env.operator_id,
        now: env.now,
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
    import_kev(&ctx, &fs::read(fixture_path("kev.json")).unwrap())
        .await
        .unwrap();
    import_epss(&ctx, &fs::read(fixture_path("epss.csv")).unwrap())
        .await
        .unwrap();
}

fn scheduler(
    env: &Env,
    analyzer: Arc<FakePort>,
    probe: Arc<dyn SandboxProbe + Send + Sync>,
) -> LocalScheduler<SqliteStore, FakePort> {
    let key = OperatorKey::from_secret(&[2; 32]);
    LocalScheduler::new(
        env.store.clone(),
        analyzer,
        probe,
        Operator::new(key),
        env.authorizer.clone(),
        PipelineSettings::default(),
    )
}

fn tool() -> Tool {
    Tool {
        name: "corro".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

#[tokio::test]
async fn end_to_end_demo_app_seals_evidence_ranks_and_exports_deterministically() {
    let env = setup_env().await;
    import_all_fixtures(&env).await;
    let demo = fixture_path("demo-app");
    let eng = create_active_engagement(&env, &demo).await;

    let ordinal = next_ordinal(&env.store, &env.boundary, &eng).await.unwrap();
    assert_eq!(ordinal, 1);
    let request = ScanRequest {
        engagement: eng.clone(),
        ordinal,
        target: demo.clone(),
    };
    let job_id = submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &request,
        env.now,
    )
    .await
    .unwrap();
    // Idempotent submission returns the exact same job id.
    let job_id_again = submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &request,
        env.now,
    )
    .await
    .unwrap();
    assert_eq!(job_id, job_id_again);

    let sched = scheduler(
        &env,
        Arc::new(FakePort::new(FakeAnalyzer::new())),
        Arc::new(OkProbe),
    );
    let reports = sched.run_until_idle(env.now).await.unwrap();
    assert_eq!(reports.len(), 1);
    let ScanOutcome::Completed(result) = &reports[0].outcome else {
        panic!("expected completed scan, got {:?}", reports[0].outcome);
    };
    assert_eq!(result.coverage_status, CoverageStatus::Complete);
    assert!(result.findings >= 1);
    assert_eq!(result.review_items, 0);

    // Verify all 5 evidence links exist in exact order, and raw-output is RawOutput class.
    let links = env
        .store
        .evidence_links(&env.boundary, &eng, 1, 20)
        .await
        .unwrap();
    assert_eq!(links.len(), 5);
    let suffixes = [
        "input-manifest",
        "raw-output",
        "sbom",
        "matches-ranking",
        "run-manifest",
    ];
    for (link, suffix) in links.iter().zip(suffixes) {
        assert!(
            link.idempotency_key.ends_with(&format!(":{suffix}")),
            "unexpected link key {}",
            link.idempotency_key
        );
    }
    assert_eq!(links[1].retention_class, RetentionClass::RawOutput);
    assert_eq!(links[4].retention_class, RetentionClass::FindingHistory);
    assert_eq!(result.evidence_head, links[4].head());

    // Evidence chain verifies intact, and scan.completed carries evidence_head.
    let check = evidence::verify(&env.store, &env.boundary, &eng, &VerifyOptions::default())
        .await
        .unwrap();
    assert!(check.intact());
    let audited = evidence::audited_heads(&env.store, &env.boundary, &eng)
        .await
        .unwrap();
    let mut expected_audited: Vec<_> = links.iter().map(EvidenceLink::head).collect();
    expected_audited.push(links[4].head());
    assert_eq!(audited, expected_audited);

    let findings = env.store.findings(&env.boundary, &eng).await.unwrap();
    assert_eq!(findings.len() as u64, result.findings);

    // Reloading from store reproduces the sealed CycloneDX 1.7 SBOM byte-for-byte.
    let latest = latest_completed_run(&env.store, &env.boundary, &eng)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.id, result.scan_run_id);
    let report = load_report(&env.store, &env.boundary, &result.scan_run_id, tool())
        .await
        .unwrap();
    assert_eq!(report.subject, "demo-app");
    let exported_sbom = export_sbom(Format::CycloneDx17, &report.sbom).unwrap();
    let sealed_sbom = env
        .store
        .get_blob(&env.boundary, &links[2].content_blake3)
        .await
        .unwrap()
        .unwrap()
        .content
        .unwrap();
    assert_eq!(exported_sbom, sealed_sbom);

    // Run manifest is free of output hashes (does not contain SBOM sha256 or raw-output sha256).
    let manifest_bytes = env
        .store
        .get_blob(&env.boundary, &links[4].content_blake3)
        .await
        .unwrap()
        .unwrap()
        .content
        .unwrap();
    let manifest_text = String::from_utf8(manifest_bytes).unwrap();
    assert!(!manifest_text.contains(&sha256(&sealed_sbom).to_string()));
    assert!(!manifest_text.contains(&links[1].content_sha256.to_string()));

    // Purging raw-output preserves evidence verification and report loading.
    let after_floor = env
        .now
        .checked_add_seconds(evidence::P0_FIXED_FLOOR_SECONDS)
        .unwrap();
    let guard = evidence::PurgeGuard {
        legal_hold: evidence::LegalHoldCheck::Clear,
        floor_check: Ok(()),
    };
    evidence::purge_content(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &links[1].content_blake3,
        &guard,
        after_floor,
    )
    .await
    .unwrap();
    let check_after_purge =
        evidence::verify(&env.store, &env.boundary, &eng, &VerifyOptions::default())
            .await
            .unwrap();
    assert!(check_after_purge.intact());
    assert_eq!(check_after_purge.purged, 1);
    let report_after_purge = load_report(&env.store, &env.boundary, &result.scan_run_id, tool())
        .await
        .unwrap();
    assert_eq!(
        report_after_purge.summary.components,
        report.summary.components
    );

    // Re-scanning as ordinal 2 updates existing findings' last_seen_run in place.
    let job2 = submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: 2,
            target: demo,
        },
        env.now,
    )
    .await
    .unwrap();
    assert_ne!(job_id, job2);
    let reports2 = sched.run_until_idle(env.now).await.unwrap();
    let ScanOutcome::Completed(result2) = &reports2[0].outcome else {
        panic!("expected completed rescan");
    };
    let findings_after = env.store.findings(&env.boundary, &eng).await.unwrap();
    assert_eq!(findings_after.len(), findings.len());
    assert!(
        findings_after
            .iter()
            .all(|f| f.first_seen_run == result.scan_run_id
                && f.last_seen_run == result2.scan_run_id)
    );
}

#[tokio::test]
async fn failing_probe_refuses_before_claiming_the_job() {
    let env = setup_env().await;
    let target = tempfile::tempdir().unwrap();
    let eng = create_active_engagement(&env, target.path()).await;
    let job_id = submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng,
            ordinal: 1,
            target: target.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();

    let sched = scheduler(
        &env,
        Arc::new(FakePort::new(FakeAnalyzer::new())),
        Arc::new(FailProbe(RefusalReason::SandboxUnavailable)),
    );
    let err = sched.run_until_idle(env.now).await.unwrap_err();
    match err {
        SchedulerError::Refused(refusal) => {
            assert_eq!(refusal.reason(), RefusalReason::SandboxUnavailable);
        }
        other => panic!("expected refused, got {other:?}"),
    }
    let job = env
        .store
        .job(&env.boundary, &job_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, JobState::Queued);
    assert_eq!(job.attempts, 0);
}

#[tokio::test]
async fn fuel_limit_and_unsupported_format_and_missing_catalogue_make_coverage_partial() {
    // 1. Exhausted fuel -> resource-limit gaps + raw-output sealed + partial.
    let env = setup_env().await;
    let target = tempfile::tempdir().unwrap();
    write_tree(
        target.path(),
        &[(
            "go.mod",
            "module example.com/app\nrequire example.com/m v1.0.0\n",
        )],
    );
    let eng = create_active_engagement(&env, target.path()).await;
    submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: 1,
            target: target.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();
    let sched = scheduler(
        &env,
        Arc::new(FakePort::new(FakeAnalyzer::with_fuel(5))),
        Arc::new(OkProbe),
    );
    let ScanOutcome::Completed(res) = &sched.run_until_idle(env.now).await.unwrap()[0].outcome
    else {
        panic!("expected completed partial run");
    };
    assert_eq!(res.coverage_status, CoverageStatus::Partial);
    let cov = env
        .store
        .coverage(&env.boundary, &res.scan_run_id)
        .await
        .unwrap();
    assert!(
        cov.iter()
            .any(|e| e.subject == "go.mod" && e.reason == coverage::reasons::RESOURCE_LIMIT)
    );
    let links = env
        .store
        .evidence_links(&env.boundary, &eng, 1, 10)
        .await
        .unwrap();
    assert_eq!(links.len(), 5);
    assert_eq!(links[1].retention_class, RetentionClass::RawOutput);

    // 2. Unsupported format (npm lockfileVersion 1) + missing catalogue.
    write_tree(
        target.path(),
        &[(
            "web/package-lock.json",
            r#"{"lockfileVersion":1,"dependencies":{}}"#,
        )],
    );
    submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: 2,
            target: target.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();
    let sched2 = scheduler(
        &env,
        Arc::new(FakePort::new(FakeAnalyzer::new())),
        Arc::new(OkProbe),
    );
    let ScanOutcome::Completed(res2) = &sched2.run_until_idle(env.now).await.unwrap()[0].outcome
    else {
        panic!("expected completed partial run");
    };
    assert_eq!(res2.coverage_status, CoverageStatus::Partial);
    let cov2 = env
        .store
        .coverage(&env.boundary, &res2.scan_run_id)
        .await
        .unwrap();
    assert!(cov2.iter().any(|e| {
        e.subject == "web/package-lock.json" && e.reason == coverage::reasons::UNSUPPORTED_FORMAT
    }));
    assert!(cov2.iter().any(|e| {
        e.subject == "golang" && e.reason == coverage::reasons::ADVISORY_COVERAGE_MISSING
    }));
}

#[test]
fn acquire_skips_npm_files_under_node_modules_and_non_requirements_includes() {
    let dir = tempfile::tempdir().unwrap();
    write_tree(
        dir.path(),
        &[
            ("package.json", "{}"),
            ("node_modules/pkg/package.json", "{}"),
            ("node_modules/pkg/package-lock.json", "{}"),
            ("requirements.txt", "-r other.txt\n"),
            ("other.txt", "flask==3.0.0\n"),
        ],
    );
    let acquired = acquire(dir.path(), &[], &AcquireLimits::default()).unwrap();
    let paths: Vec<&str> = acquired.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["package.json", "requirements.txt"]);
}

#[tokio::test]
async fn undecided_range_is_a_review_item_never_a_confirmed_finding() {
    let env = setup_env().await;
    import_all_fixtures(&env).await;
    let target = tempfile::tempdir().unwrap();
    write_tree(
        target.path(),
        &[
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/odd-pkg":{"version":"1.0.0"}}}"#,
            ),
            ("package.json", "{}"),
        ],
    );
    let eng = create_active_engagement(&env, target.path()).await;
    submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: 1,
            target: target.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();
    let sched = scheduler(
        &env,
        Arc::new(FakePort::new(FakeAnalyzer::new())),
        Arc::new(OkProbe),
    );
    let ScanOutcome::Completed(result) = &sched.run_until_idle(env.now).await.unwrap()[0].outcome
    else {
        panic!("expected completed scan");
    };
    assert_eq!(result.coverage_status, CoverageStatus::Partial);
    assert_eq!(result.findings, 0);
    assert_eq!(result.review_items, 1);

    let matches = env
        .store
        .matches(&env.boundary, &result.scan_run_id)
        .await
        .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].status, StoreMatchStatus::Undecided);
    assert!(
        env.store
            .findings(&env.boundary, &eng)
            .await
            .unwrap()
            .is_empty()
    );

    let report = load_report(&env.store, &env.boundary, &result.scan_run_id, tool())
        .await
        .unwrap();
    let sarif_bytes = export_findings(Format::Sarif210, &report.findings).unwrap();
    let sarif: Value = serde_json::from_slice(&sarif_bytes).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["kind"], "review");
    assert_eq!(results[0]["level"], "none");
    assert!(results[0]["properties"]["position"].is_null());

    let gate_strict = GateResult::evaluate(
        Severity::Critical,
        true,
        &report.findings.findings,
        ExportCoverageStatus::Complete,
    );
    assert_eq!(gate_strict.outcome, GateOutcome::IncompleteCoverage);
    assert_eq!(gate_strict.review_items, 1);
    let gate_lenient = GateResult::evaluate(
        Severity::Critical,
        false,
        &report.findings.findings,
        ExportCoverageStatus::Complete,
    );
    assert_eq!(gate_lenient.outcome, GateOutcome::Pass);
    assert_eq!(report.findings.findings[0].status, MatchStatus::Undecided);
}

struct LimitPort;
impl Analyzer for LimitPort {
    fn producer(&self) -> ProducerInfo {
        FakePort::new(FakeAnalyzer::new()).producer()
    }

    fn analyze(
        &self,
        permit: Permit<ScaAnalyze>,
        target: Target,
        files: Vec<InputFile>,
    ) -> Result<AnalysisOutput, AnalyzerError> {
        assert_eq!(&target, permit.target());
        drop(permit);
        assert!(files.is_empty());
        let output = corro_plugin_sdk::AnalyzeOutput::default();
        let raw = raw_output_bytes(&output).map_err(|e| AnalyzerError::Failed(e.to_string()))?;
        Ok(AnalysisOutput {
            output,
            limit: Some("memory".to_owned()),
            fuel_consumed: 0,
            raw,
        })
    }
}

#[tokio::test]
async fn limit_set_with_no_input_files_emits_dot_resource_limit_gap() {
    let env = setup_env().await;
    let target = tempfile::tempdir().unwrap();
    let eng = create_active_engagement(&env, target.path()).await;
    submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: 1,
            target: target.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();
    let key = OperatorKey::from_secret(&[2; 32]);
    let sched = LocalScheduler::new(
        env.store.clone(),
        Arc::new(LimitPort),
        Arc::new(OkProbe),
        Operator::new(key),
        env.authorizer.clone(),
        PipelineSettings::default(),
    );
    let ScanOutcome::Completed(result) = &sched.run_until_idle(env.now).await.unwrap()[0].outcome
    else {
        panic!("expected completed partial scan");
    };
    assert_eq!(result.coverage_status, CoverageStatus::Partial);
    let cov = env
        .store
        .coverage(&env.boundary, &result.scan_run_id)
        .await
        .unwrap();
    assert!(
        cov.iter()
            .any(|e| e.subject == "." && e.reason == coverage::reasons::RESOURCE_LIMIT)
    );
}

#[tokio::test]
async fn next_ordinal_advances_past_refused_scan_jobs() {
    let env = setup_env().await;
    let target = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let eng = create_active_engagement(&env, target.path()).await;
    let sched = scheduler(
        &env,
        Arc::new(FakePort::new(FakeAnalyzer::new())),
        Arc::new(OkProbe),
    );

    let first = next_ordinal(&env.store, &env.boundary, &eng).await.unwrap();
    assert_eq!(first, 1);
    submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: first,
            target: outside.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();
    let refused = sched.run_until_idle(env.now).await.unwrap();
    match &refused[0].outcome {
        ScanOutcome::Refused(refusal) => {
            assert_eq!(refusal.reason(), RefusalReason::ScopeNotAllowed);
        }
        other => panic!("expected refused scan, got {other:?}"),
    }

    let second = next_ordinal(&env.store, &env.boundary, &eng).await.unwrap();
    assert_eq!(second, 2);
    submit(
        &env.store,
        &env.boundary,
        &env.operator_id,
        &ScanRequest {
            engagement: eng.clone(),
            ordinal: second,
            target: target.path().to_path_buf(),
        },
        env.now,
    )
    .await
    .unwrap();
    let completed = sched.run_until_idle(env.now).await.unwrap();
    match &completed[0].outcome {
        ScanOutcome::Completed(res) => assert_eq!(res.ordinal, 2),
        other => panic!("expected completed scan, got {other:?}"),
    }
}
