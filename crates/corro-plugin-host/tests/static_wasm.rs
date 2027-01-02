//! Loads and runs the built `corro-engine-static` WebAssembly component inside
//! the sandbox through the real `ExecutionGate` (`--ignored`, requires
//! `cargo xtask build-plugins --dev-key`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use corro_kernel::authz::{Authorizer, Operation, ResourceRef};
use corro_kernel::gate::{ExecutionGate, SandboxReady, TargetBinding};
use corro_kernel::identity::{self, OperatorKey};
use corro_kernel::policy::EngagementPolicy;
use corro_kernel::scope::Target;
use corro_kernel::window::SkewTolerance;
use corro_kernel::{StaticAnalyze, aup, authn, engagement};
use corro_model::{AuditOutcome, UtcTimestamp};
use corro_plugin_host::registry::PluginRegistry;
use corro_plugin_host::trust::TrustedKeys;
use corro_plugin_host::{AcquiredInput, ResourceLimits, Sandbox, WasmSandboxProbe};
use corro_plugin_sdk::{InputFile, StaticCategory};
use corro_store::Store;

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("target")
        })
}

#[test]
#[ignore = "requires cargo xtask build-plugins --dev-key"]
fn runs_signed_static_wasm_component_and_redacts_secrets() {
    let target_root = target_dir();
    let trusted_bytes = std::fs::read(target_root.join("dev-keys/trusted-keys.json")).unwrap();
    let trusted = TrustedKeys::from_chain(&trusted_bytes, None).unwrap();
    let registry = PluginRegistry::load(&target_root.join("plugins"), &trusted).unwrap();
    let plugin = registry.get("corro-engine-static").expect("static bundle");
    assert_eq!(plugin.tool_family, "static");

    let sandbox = Sandbox::new(ResourceLimits::default()).unwrap();
    let analyzer = sandbox.load_static(plugin).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let target = Target::parse(corro_kernel::scope::TargetKind::Repository, "/work/app").unwrap();
    let fake_secret = "AKIAIOSFODNN7EXAMPLE";
    let input = AcquiredInput {
        target: target.clone(),
        files: vec![
            InputFile {
                path: "src/app.py".to_owned(),
                bytes: format!("token = \"{fake_secret}\"\nsubprocess.run(c, shell=True)\n")
                    .into_bytes(),
            },
            InputFile {
                path: "Dockerfile".to_owned(),
                bytes: b"FROM alpine:latest\n".to_vec(),
            },
        ],
    };

    let now = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
    let out = rt.block_on(async move {
        let store = corro_store_sqlite::SqliteStore::open(&temp.path().join("store.sqlite"), now)
            .await
            .unwrap();
        let install_key = OperatorKey::from_secret(&[0x11; 32]);
        let operator_key = OperatorKey::from_secret(&[0x22; 32]);
        let plan = identity::init_plan(&install_key, &operator_key, "static-test", now).unwrap();
        let boundary = plan.boundary.clone();
        let audit = corro_kernel::audit::AuditBuilder::new(
            &plan.deployment_operator,
            "boundary.init",
            boundary.as_str(),
            AuditOutcome::Allowed,
            now,
        )
        .build();
        store.commit(&boundary, plan.work, audit).await.unwrap();

        let who = authn::authenticate(&store, &boundary, &operator_key, now)
            .await
            .unwrap();
        let authorizer = Authorizer::built_in().unwrap();
        let resource = ResourceRef {
            boundary: boundary.clone(),
        };
        let aup_authz = authorizer
            .decide_operation(&who, Operation::AupAccept, &resource, now)
            .unwrap();
        aup::record_acceptance(&store, &aup_authz, aup::current().version, now)
            .await
            .unwrap();

        let policy_toml = format!(
            r#"
schema = "corro.engagement/v1"
slug = "static-wasm-test"
name = "Static WASM Test"
[window]
start = {now}
end = "open"
[scope]
allow = [{{ repository = "/work/app" }}]
deny = []
[roe]
tool_families = ["sca", "static"]
blackouts = []
"#
        );
        let policy = EngagementPolicy::from_toml(&policy_toml).unwrap();
        let create_authz = authorizer
            .decide_operation(&who, Operation::EngagementCreate, &resource, now)
            .unwrap();
        let eng = engagement::create(&store, &create_authz, &policy, now)
            .await
            .unwrap();
        let activate_authz = authorizer
            .decide_operation(&who, Operation::EngagementActivate, &resource, now)
            .unwrap();
        let _eng = engagement::change_status(&store, &activate_authz, &eng.id, now)
            .await
            .unwrap();

        let static_authz = authorizer
            .decide::<StaticAnalyze>(&who, &resource, now)
            .unwrap();
        let static_authz = aup::accept_for(&store, static_authz, now).await.unwrap();
        let probe = WasmSandboxProbe::new(ResourceLimits::default());
        let sandbox_ready = SandboxReady::probe(&probe);
        let gate = ExecutionGate::new(SkewTolerance::new(0).unwrap());
        let permit = gate
            .admit::<StaticAnalyze, _>(
                &store,
                static_authz,
                &eng.id,
                &TargetBinding::Live(target),
                now,
                sandbox_ready,
            )
            .await
            .unwrap();
        analyzer.run_static(permit, input).unwrap()
    });
    assert!(out.limit.is_none());
    assert_eq!(out.output.files_scanned, 2);
    assert!(
        out.output
            .findings
            .iter()
            .any(|f| f.category == StaticCategory::Secret)
    );
    assert!(
        out.output
            .findings
            .iter()
            .any(|f| f.rule_id == "sast.python-subprocess-shell")
    );
    assert!(
        out.output
            .findings
            .iter()
            .any(|f| f.rule_id == "iac.docker-latest-tag")
    );
    let raw_text = String::from_utf8(out.raw).unwrap();
    assert!(
        !raw_text.contains(fake_secret),
        "secret leaked in raw output"
    );
}
