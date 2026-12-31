//! Leak tests (M9 9.1, INV-104): credential-bearing URLs in lockfiles and secret
//! environment variables must never appear in the SQLite store (including WAL/blobs),
//! logs, SBOM exports (CycloneDX/SPDX), or findings/SARIF outputs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use corro_advisory::catalogue::{ImportContext, import_epss, import_kev, import_osv};
use corro_kernel::identity::OperatorKey;
use corro_kernel::scope::Target;
use corro_kernel::{Authorizer, Permit, RefusalReason, SandboxProbe, ScaAnalyze};
use corro_model::{Clock, Ecosystem, EngagementId, SystemClock};
use corro_pipeline::analyzer::InputFile;
use corro_pipeline::documents::raw_output_bytes;
use corro_pipeline::{
    AnalysisOutput, Analyzer, AnalyzerError, LocalScheduler, Operator, PipelineSettings,
    ProducerInfo, SandboxLimits, ScanOutcome, ScanRequest, next_ordinal, submit,
};
use corro_store::Store;
use corro_store_sqlite::SqliteStore;
use corro_testkit::analyzer::{FAKE_PRODUCER, FAKE_VERSION, FakeAnalyzer, FakeOutcome};
use corro_testkit::fixture_path;
use serde_json::Value;

const SENTINELS: &[&str] = &[
    "LEAK_SENTINEL_NPM_PASS_9911",
    "LEAK_SENTINEL_QUERY_TOKEN_8822",
    "LEAK_SENTINEL_CARGO_PASS_3377",
    "LEAK_SENTINEL_CARGO_QS_2288",
    "LEAK_SENTINEL_PYPI_PASS_7733",
    "LEAK_SENTINEL_AWS_SECRET_6644",
    "LEAK_SENTINEL_GH_TOKEN_5555",
    "LEAK_SENTINEL_ENV_PWD_4466",
];

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_corro")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_bytes_clean(label: &str, bytes: &[u8]) {
    for sentinel in SENTINELS {
        assert!(
            !contains_bytes(bytes, sentinel.as_bytes()),
            "secret sentinel {sentinel} leaked into {label}"
        );
    }
}

fn run_corro(args: &[&str]) -> Output {
    let output = Command::new(bin())
        .args(args)
        .env("AWS_SECRET_ACCESS_KEY", "LEAK_SENTINEL_AWS_SECRET_6644")
        .env("GITHUB_TOKEN", "LEAK_SENTINEL_GH_TOKEN_5555")
        .env("CORRO_TEST_PASSWORD", "LEAK_SENTINEL_ENV_PWD_4466")
        .output()
        .unwrap();
    assert_bytes_clean(&format!("stdout of {args:?}"), &output.stdout);
    assert_bytes_clean(&format!("stderr of {args:?}"), &output.stderr);
    output
}

fn assert_dir_clean(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            // Skip operator private key directory (contains key material, not evidence/logs).
            if path.file_name().and_then(|n| n.to_str()) == Some("keys") {
                continue;
            }
            assert_dir_clean(&path);
        } else {
            let bytes = fs::read(&path).unwrap();
            assert_bytes_clean(&path.display().to_string(), &bytes);
        }
    }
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
        files: Vec<InputFile>,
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

fn write_config(dir: &Path, data_dir: &Path, plugins: Option<(&Path, &Path)>) -> PathBuf {
    let cfg = dir.join("corro.toml");
    let data = data_dir.to_str().unwrap().replace('\\', "/");
    let mut text = format!("data_dir = \"{data}\"\n");
    if let Some((plugins_dir, trusted_keys)) = plugins {
        let p = plugins_dir.to_str().unwrap().replace('\\', "/");
        let k = trusted_keys.to_str().unwrap().replace('\\', "/");
        text.push_str(&format!(
            "\n[plugins]\ndir = \"{p}\"\ntrusted_keys = \"{k}\"\n"
        ));
    }
    fs::write(&cfg, text).unwrap();
    cfg
}

fn write_fixture_project(project: &Path) {
    fs::create_dir_all(project).unwrap();
    fs::write(
        project.join("package.json"),
        r#"{
  "name": "leak-demo",
  "version": "1.0.0",
  "dependencies": { "left-widget": "1.2.0" }
}"#,
    )
    .unwrap();
    fs::write(
        project.join("package-lock.json"),
        r#"{
  "name": "leak-demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "leak-demo", "version": "1.0.0" },
    "node_modules/left-widget": {
      "version": "1.2.0",
      "resolved": "https://alice:LEAK_SENTINEL_NPM_PASS_9911@registry.example/pkg/-/left-widget-1.2.0.tgz?token=LEAK_SENTINEL_QUERY_TOKEN_8822"
    }
  }
}"#,
    )
    .unwrap();
    fs::write(
        project.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "acme-parser"
version = "1.1.0"
source = "registry+https://carol:LEAK_SENTINEL_CARGO_PASS_3377@crates.example/index?sig=LEAK_SENTINEL_CARGO_QS_2288"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
"#,
    )
    .unwrap();
    fs::write(
        project.join("requirements.txt"),
        "--index-url https://bob:LEAK_SENTINEL_PYPI_PASS_7733@pypi.example/simple\nrequests==2.31.0\n",
    )
    .unwrap();
}

#[test]
fn credentials_and_env_secrets_never_leak_into_store_logs_sbom_or_sarif() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let project = tmp.path().join("project");
    let exports = tmp.path().join("exports");
    write_fixture_project(&project);
    fs::create_dir_all(&exports).unwrap();

    let cfg = write_config(tmp.path(), &data_dir, None);
    let init = run_corro(&[
        "--config",
        cfg.to_str().unwrap(),
        "init",
        "--non-interactive",
        "--accept-aup",
        "1",
    ]);
    assert_eq!(
        init.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    let eng = run_corro(&[
        "--config",
        cfg.to_str().unwrap(),
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        project.to_str().unwrap(),
    ]);
    assert_eq!(
        eng.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&eng.stderr)
    );

    let eng_id = EngagementId::parse(
        fs::read_to_string(data_dir.join("current_engagement"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let run_id = rt.block_on(async {
        let now = SystemClock.now().unwrap();
        let store = SqliteStore::open(&data_dir.join("corro.db"), now)
            .await
            .unwrap();
        let key = OperatorKey::load(&data_dir.join("keys").join("operator.key")).unwrap();
        let boundary = store.list_boundaries().await.unwrap()[0].id.clone();
        let who = corro_kernel::authn::authenticate(&store, &boundary, &key, now)
            .await
            .unwrap();
        let actor = who.principal_id().clone();
        let ctx = ImportContext {
            store: &store,
            boundary: &boundary,
            actor: &actor,
            now,
        };
        import_osv(&ctx, Some(Ecosystem::Npm), &fixture_path("osv/npm"))
            .await
            .unwrap();
        import_osv(&ctx, Some(Ecosystem::Cargo), &fixture_path("osv/cargo"))
            .await
            .unwrap();
        import_kev(&ctx, &fs::read(fixture_path("kev.json")).unwrap())
            .await
            .unwrap();
        import_epss(&ctx, &fs::read(fixture_path("epss.csv")).unwrap())
            .await
            .unwrap();

        let ordinal = next_ordinal(&store, &boundary, &eng_id).await.unwrap();
        let req = ScanRequest {
            engagement: eng_id.clone(),
            ordinal,
            target: project.clone(),
        };
        submit(&store, &boundary, &actor, &req, now).await.unwrap();
        let scheduler = LocalScheduler::new(
            store,
            Arc::new(FakePort(FakeAnalyzer::new())),
            Arc::new(OkProbe),
            Operator::new(key),
            Authorizer::built_in().unwrap(),
            PipelineSettings::default(),
        );
        let outcomes = scheduler.run_until_idle(now).await.unwrap();
        let run_id = match &outcomes[0].outcome {
            ScanOutcome::Completed(res) => res.scan_run_id.clone(),
            other => panic!("expected completed scan, got {other:?}"),
        };
        drop(scheduler);
        run_id
    });

    // Export CycloneDX 1.7, CycloneDX 1.6, SPDX 2.3, JSON findings, SARIF, and verify custody + audit.
    let cdx17 = exports.join("sbom.cdx.json");
    let cdx16 = exports.join("sbom.cdx16.json");
    let spdx = exports.join("sbom.spdx.json");
    let findings_json = exports.join("findings.json");
    let findings_sarif = exports.join("findings.sarif");
    for (args, out_file) in [
        (
            vec![
                "--config",
                cfg.to_str().unwrap(),
                "sbom",
                "export",
                "--run",
                run_id.as_str(),
                "--format",
                "cyclonedx",
                "--out",
            ],
            &cdx17,
        ),
        (
            vec![
                "--config",
                cfg.to_str().unwrap(),
                "sbom",
                "export",
                "--run",
                run_id.as_str(),
                "--format",
                "cyclonedx-1.6",
                "--out",
            ],
            &cdx16,
        ),
        (
            vec![
                "--config",
                cfg.to_str().unwrap(),
                "sbom",
                "export",
                "--run",
                run_id.as_str(),
                "--format",
                "spdx",
                "--out",
            ],
            &spdx,
        ),
        (
            vec![
                "--config",
                cfg.to_str().unwrap(),
                "findings",
                "list",
                "--run",
                run_id.as_str(),
                "--format",
                "json",
                "--out",
            ],
            &findings_json,
        ),
        (
            vec![
                "--config",
                cfg.to_str().unwrap(),
                "findings",
                "list",
                "--run",
                run_id.as_str(),
                "--format",
                "sarif",
                "--out",
            ],
            &findings_sarif,
        ),
    ] {
        let mut full_args = args;
        full_args.push(out_file.to_str().unwrap());
        let out = run_corro(&full_args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let sbom_text = fs::read_to_string(&cdx17).unwrap();
    assert!(
        sbom_text.contains("left-widget"),
        "SBOM missing left-widget"
    );
    assert!(
        sbom_text.contains("acme-parser"),
        "SBOM missing acme-parser"
    );
    let sarif: Value = serde_json::from_slice(&fs::read(&findings_sarif).unwrap()).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        !results.is_empty(),
        "expected SARIF results to be non-empty"
    );

    for sub in [["evidence", "verify"], ["audit", "verify"]] {
        let out = run_corro(&["--config", cfg.to_str().unwrap(), sub[0], sub[1]]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert_dir_clean(&data_dir);
    assert_dir_clean(&exports);
}

#[test]
#[ignore = "needs `cargo xtask build-plugins --dev-key` first"]
fn real_wasm_scan_never_leaks_credentials_or_env_secrets() {
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let plugins_dir = target_dir.join("plugins");
    let trusted_keys = target_dir.join("dev-keys/trusted-keys.json");

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let project = tmp.path().join("project");
    let exports = tmp.path().join("exports");
    write_fixture_project(&project);
    fs::create_dir_all(&exports).unwrap();

    let cfg = write_config(tmp.path(), &data_dir, Some((&plugins_dir, &trusted_keys)));
    let cfg_s = cfg.to_str().unwrap();

    let init = run_corro(&[
        "--config",
        cfg_s,
        "init",
        "--non-interactive",
        "--accept-aup",
        "1",
    ]);
    assert_eq!(
        init.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let eng = run_corro(&[
        "--config",
        cfg_s,
        "engagement",
        "new",
        "--local-quickstart",
        "--target",
        project.to_str().unwrap(),
    ]);
    assert_eq!(
        eng.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&eng.stderr)
    );

    for (source, path) in [
        ("osv", fixture_path("osv/npm")),
        ("osv", fixture_path("osv/cargo")),
        ("kev", fixture_path("kev.json")),
        ("epss", fixture_path("epss.csv")),
    ] {
        let out = run_corro(&[
            "--config",
            cfg_s,
            "vuln",
            "import",
            "--source",
            source,
            path.to_str().unwrap(),
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let scan = run_corro(&["--config", cfg_s, "scan", project.to_str().unwrap()]);
    assert_eq!(
        scan.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let cdx = exports.join("sbom.cdx.json");
    let spdx = exports.join("sbom.spdx.json");
    let findings_json = exports.join("findings.json");
    let findings_sarif = exports.join("findings.sarif");

    for args in [
        vec![
            "--config",
            cfg_s,
            "sbom",
            "export",
            "--format",
            "cyclonedx",
            "--out",
            cdx.to_str().unwrap(),
        ],
        vec![
            "--config",
            cfg_s,
            "sbom",
            "export",
            "--format",
            "spdx",
            "--out",
            spdx.to_str().unwrap(),
        ],
        vec![
            "--config",
            cfg_s,
            "findings",
            "list",
            "--format",
            "json",
            "--out",
            findings_json.to_str().unwrap(),
        ],
    ] {
        let out = run_corro(&args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let gate = run_corro(&[
        "--config",
        cfg_s,
        "gate",
        "ci",
        project.to_str().unwrap(),
        "--fail-at",
        "high",
        "--format",
        "sarif",
        "--out",
        findings_sarif.to_str().unwrap(),
    ]);
    assert!(
        matches!(gate.status.code(), Some(0 | 4)),
        "unexpected gate exit {:?}: {}",
        gate.status.code(),
        String::from_utf8_lossy(&gate.stderr)
    );

    for sub in [["evidence", "verify"], ["audit", "verify"]] {
        let out = run_corro(&["--config", cfg_s, sub[0], sub[1]]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let sbom_text = fs::read_to_string(&cdx).unwrap();
    assert!(
        sbom_text.contains("left-widget"),
        "SBOM missing left-widget"
    );
    assert!(
        sbom_text.contains("acme-parser"),
        "SBOM missing acme-parser"
    );

    assert_dir_clean(&data_dir);
    assert_dir_clean(&exports);
}
