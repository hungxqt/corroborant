//! Coverage-disclosure test suite (M7.6 & decision 0002 §7).
//!
//! Missing lockfile, oversized file, catalogue missing an ecosystem, exhausted
//! fuel, unsupported format, and undecided review items must never exit 0
//! under `--strict-coverage`. Missing KEV or EPSS catalogues must never exit 0
//! for a policy that depends on them, even without `--strict-coverage`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use corro::exit::Exit;
use corro::gate::{GateCondition, evaluate_gate, exit_for_outcome};
use corro_advisory::catalogue::{ImportContext, import_osv};
use corro_export::{CoverageStatus as ExportCoverageStatus, GateOutcome, Tool};
use corro_kernel::identity::OperatorKey;
use corro_kernel::policy::EngagementPolicy;
use corro_kernel::scope::Target;
use corro_kernel::{
    Authorizer, Operation, Permit, RefusalReason, ResourceRef, SandboxProbe, ScaAnalyze, aup,
    authn, engagement,
};
use corro_model::{BoundaryId, Ecosystem, PrincipalId, Severity, UtcTimestamp};
use corro_pipeline::acquire::AcquireLimits;
use corro_pipeline::documents::{raw_output_bytes, stopped_output};
use corro_pipeline::{
    AnalysisOutput, Analyzer, AnalyzerError, LocalScheduler, Operator, PipelineSettings,
    ProducerInfo, SandboxLimits, ScanOutcome, ScanRequest, load_report, submit,
};
use corro_store_sqlite::SqliteStore;
use corro_testkit::analyzer::{FAKE_PRODUCER, FAKE_VERSION, FakeAnalyzer, FakeOutcome};
use corro_testkit::{at_seconds, fixture_path, write_tree};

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

struct Harness {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    boundary: BoundaryId,
    actor: PrincipalId,
    now: UtcTimestamp,
}

async fn setup() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let now = at_seconds(1_767_500_000);
    let store = SqliteStore::open(&dir.path().join("corro.db"), now)
        .await
        .unwrap();
    let install = OperatorKey::from_secret(&[10; 32]);
    let operator = OperatorKey::from_secret(&[11; 32]);
    let init = authn::initialise(&store, &install, &operator, "Coverage", now)
        .await
        .unwrap();
    let who = authn::authenticate(&store, &init.boundary, &operator, now)
        .await
        .unwrap();
    let authz = Authorizer::built_in().unwrap();
    let auth = authz
        .decide_operation(
            &who,
            Operation::AupAccept,
            &ResourceRef {
                boundary: init.boundary.clone(),
            },
            now,
        )
        .unwrap();
    aup::record_acceptance(&store, &auth, aup::current().version, now)
        .await
        .unwrap();
    Harness {
        _dir: dir,
        store,
        boundary: init.boundary,
        actor: init.operator,
        now,
    }
}

async fn run_case(
    target: &Path,
    analyzer: FakeAnalyzer,
    acquire_limits: AcquireLimits,
    import_npm_osv: bool,
) -> corro_pipeline::RunReport {
    let h = setup().await;
    if import_npm_osv {
        let ctx = ImportContext {
            store: &h.store,
            boundary: &h.boundary,
            actor: &h.actor,
            now: h.now,
        };
        import_osv(&ctx, Some(Ecosystem::Npm), &fixture_path("osv/npm"))
            .await
            .unwrap();
    }
    let canonical = fs::canonicalize(target).unwrap();
    let policy = EngagementPolicy::local_quickstart(canonical.to_str().unwrap(), h.now).unwrap();
    let op_key = OperatorKey::from_secret(&[11; 32]);
    let who = authn::authenticate(&h.store, &h.boundary, &op_key, h.now)
        .await
        .unwrap();
    let authz = Authorizer::built_in().unwrap();
    let resource = ResourceRef {
        boundary: h.boundary.clone(),
    };
    let auth_create = authz
        .decide_operation(&who, Operation::EngagementCreate, &resource, h.now)
        .unwrap();
    let eng = engagement::create(&h.store, &auth_create, &policy, h.now)
        .await
        .unwrap();
    let auth_activate = authz
        .decide_operation(&who, Operation::EngagementActivate, &resource, h.now)
        .unwrap();
    engagement::change_status(&h.store, &auth_activate, &eng.id, h.now)
        .await
        .unwrap();
    submit(
        &h.store,
        &h.boundary,
        &h.actor,
        &ScanRequest {
            engagement: eng.id.clone(),
            ordinal: 1,
            target: target.to_path_buf(),
        },
        h.now,
    )
    .await
    .unwrap();
    let settings = PipelineSettings {
        acquire_limits,
        ..PipelineSettings::default()
    };
    let sched = LocalScheduler::new(
        h.store.clone(),
        Arc::new(FakePort(analyzer)),
        Arc::new(OkProbe),
        Operator::new(op_key),
        authz,
        settings,
    );
    let ScanOutcome::Completed(result) = &sched.run_until_idle(h.now).await.unwrap()[0].outcome
    else {
        panic!("expected completed run");
    };
    load_report(
        &h.store,
        &h.boundary,
        &result.scan_run_id,
        Tool {
            name: "corro".to_owned(),
            version: "0.0.0".to_owned(),
        },
    )
    .await
    .unwrap()
}

fn assert_never_exit_0_under_strict(name: &str, report: &corro_pipeline::RunReport) {
    let gate = evaluate_gate(
        &GateCondition {
            fail_at: Severity::Critical,
            strict_coverage: true,
            requires_kev: false,
            requires_epss: false,
        },
        report,
    );
    assert_eq!(
        gate.outcome,
        GateOutcome::IncompleteCoverage,
        "{name}: expected incomplete-coverage, got {gate:?}"
    );
    assert_eq!(exit_for_outcome(gate.outcome), Exit::IncompleteCoverage);
    assert_ne!(gate.outcome.exit_code(), 0, "{name}: must never exit 0");
}

#[test]
fn every_incomplete_condition_blocks_exit_0_under_strict_coverage() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // 1. Missing lockfile.
        let d1 = tempfile::tempdir().unwrap();
        write_tree(d1.path(), &[("Cargo.toml", "[package]\nname = \"x\"\n")]);
        let r1 = run_case(
            d1.path(),
            FakeAnalyzer::new(),
            AcquireLimits::default(),
            false,
        )
        .await;
        assert_never_exit_0_under_strict("missing-lockfile", &r1);

        // 2. Oversized file.
        let d2 = tempfile::tempdir().unwrap();
        write_tree(
            d2.path(),
            &[("go.mod", "module example.com/app\nrequire example.com/m v1.0.0\n")],
        );
        let r2 = run_case(
            d2.path(),
            FakeAnalyzer::new(),
            AcquireLimits {
                file_bytes: 10,
                ..AcquireLimits::default()
            },
            false,
        )
        .await;
        assert_never_exit_0_under_strict("oversized-file", &r2);

        // 3. Catalogue missing an ecosystem.
        let d3 = tempfile::tempdir().unwrap();
        write_tree(
            d3.path(),
            &[("go.mod", "module example.com/app\nrequire example.com/m v1.0.0\n")],
        );
        let r3 = run_case(
            d3.path(),
            FakeAnalyzer::new(),
            AcquireLimits::default(),
            false,
        )
        .await;
        assert_never_exit_0_under_strict("advisory-coverage-missing", &r3);

        // 4. Exhausted fuel.
        let d4 = tempfile::tempdir().unwrap();
        write_tree(
            d4.path(),
            &[("go.mod", "module example.com/app\nrequire example.com/m v1.0.0\n")],
        );
        let r4 = run_case(
            d4.path(),
            FakeAnalyzer::with_fuel(5),
            AcquireLimits::default(),
            false,
        )
        .await;
        assert_never_exit_0_under_strict("exhausted-fuel", &r4);

        // 5. Unsupported format.
        let d5 = tempfile::tempdir().unwrap();
        write_tree(
            d5.path(),
            &[(
                "package-lock.json",
                r#"{"lockfileVersion":1,"dependencies":{}}"#,
            )],
        );
        let r5 = run_case(
            d5.path(),
            FakeAnalyzer::new(),
            AcquireLimits::default(),
            true,
        )
        .await;
        assert_never_exit_0_under_strict("unsupported-format", &r5);

        // 6. Undecided review item (CALVER range in osv/npm/OSV-2026-6.json).
        let d6 = tempfile::tempdir().unwrap();
        write_tree(
            d6.path(),
            &[
                (
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/odd-pkg":{"version":"1.0.0"}}}"#,
                ),
                ("package.json", "{}"),
            ],
        );
        let r6 = run_case(
            d6.path(),
            FakeAnalyzer::new(),
            AcquireLimits::default(),
            true,
        )
        .await;
        assert_never_exit_0_under_strict("undecided-review-item", &r6);
        assert_eq!(r6.summary.findings, 0);
    });
}

#[test]
fn decision_0002_missing_kev_or_epss_blocks_dependent_policies_without_strict() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        write_tree(
            dir.path(),
            &[
                (
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/clean-pkg":{"version":"1.0.0"}}}"#,
                ),
                ("package.json", "{}"),
            ],
        );
        let report = run_case(
            dir.path(),
            FakeAnalyzer::new(),
            AcquireLimits::default(),
            true,
        )
        .await;
        assert_eq!(
            report.summary.coverage.status,
            ExportCoverageStatus::Complete
        );
        assert_eq!(report.summary.findings, 0);

        for (requires_kev, requires_epss, label) in [
            (true, false, "kev-not-imported"),
            (false, true, "epss-not-imported"),
            (true, true, "both-not-imported"),
        ] {
            let gate = evaluate_gate(
                &GateCondition {
                    fail_at: Severity::High,
                    strict_coverage: false,
                    requires_kev,
                    requires_epss,
                },
                &report,
            );
            assert_eq!(
                gate.outcome,
                GateOutcome::IncompleteCoverage,
                "{label}: must exit 3 even without --strict-coverage"
            );
            assert_eq!(exit_for_outcome(gate.outcome), Exit::IncompleteCoverage);
        }
    });
}
