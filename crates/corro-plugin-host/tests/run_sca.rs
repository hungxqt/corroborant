//! End-to-end `run_sca` integration tests through the real `ExecutionGate` (M5 5.4).
//!
//! Every admitted run goes through `authn::authenticate`, `Authorizer::decide_audited`,
//! `aup::accept_for`, `SandboxReady::probe(&WasmSandboxProbe::new(..))`, and
//! `ExecutionGate::admit` backed by a real `SqliteStore`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_kernel::authn::{authenticate, initialise};
use corro_kernel::authz::{Authorizer, Operation, ResourceRef};
use corro_kernel::identity::OperatorKey;
use corro_kernel::scope::{Target, TargetKind};
use corro_kernel::window::SkewTolerance;
use corro_kernel::{
    EngagementPolicy, ExecutionGate, KernelError, Permit, RefusalReason, SandboxReady, ScaAnalyze,
    TargetBinding, aup, engagement,
};
use corro_model::canon;
use corro_model::hash::{domains, framed_sha256, sha256, to_hex};
use corro_model::{AuditOutcome, BoundaryId, EngagementId, UtcTimestamp};
use corro_plugin_host::registry::{
    MANIFEST_SCHEMA, PluginRegistry, SIGNATURES_SCHEMA, verify_bundle_bytes,
};
use corro_plugin_host::trust::TrustedKeys;
use corro_plugin_host::{
    AcquiredInput, Analyzer, LimitKind, ResourceLimits, RunError, Sandbox, WasmSandboxProbe,
};
use corro_plugin_sdk::{GapReason, InputFile};
use corro_store::Store;
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

const ANALYZER_WAT: &str = include_str!("components/analyzer.wat");

fn ts(seconds: i64) -> UtcTimestamp {
    at_seconds(seconds)
}

fn repo(path: &str) -> Target {
    Target::parse(TargetKind::Repository, path).unwrap()
}

struct World {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    boundary: BoundaryId,
    operator_key: OperatorKey,
    authorizer: Authorizer,
    engagement: EngagementId,
}

async fn setup(accept_aup: bool) -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("store.sqlite"), ts(0))
        .await
        .unwrap();
    let install = OperatorKey::from_secret(&[1; 32]);
    let operator_key = OperatorKey::from_secret(&[2; 32]);
    let init = initialise(&store, &install, &operator_key, "Alice", ts(1))
        .await
        .unwrap();
    let authorizer = Authorizer::built_in().unwrap();
    let resource = ResourceRef {
        boundary: init.boundary.clone(),
    };
    let who = authenticate(&store, &init.boundary, &operator_key, ts(2))
        .await
        .unwrap();

    if accept_aup {
        let auth = authorizer
            .decide_operation_audited(&store, &who, Operation::AupAccept, &resource, ts(2))
            .await
            .unwrap();
        aup::record_acceptance(&store, &auth, aup::current().version, ts(2))
            .await
            .unwrap();
    }

    let policy = EngagementPolicy::from_toml(&format!(
        r#"
schema = "corro.engagement/v1"
slug = "sca-host"
[window]
start = "{}"
end = "{}"
[scope]
allow = [{{ repository = "/work/app" }}]
deny = []
[roe]
tool_families = ["sca"]
blackouts = []
"#,
        ts(100),
        ts(200),
    ))
    .unwrap();
    let create_auth = authorizer
        .decide_operation_audited(&store, &who, Operation::EngagementCreate, &resource, ts(3))
        .await
        .unwrap();
    let created = engagement::create(&store, &create_auth, &policy, ts(3))
        .await
        .unwrap();
    let activate_auth = authorizer
        .decide_operation_audited(
            &store,
            &who,
            Operation::EngagementActivate,
            &resource,
            ts(4),
        )
        .await
        .unwrap();
    if accept_aup {
        engagement::change_status(&store, &activate_auth, &created.id, ts(4))
            .await
            .unwrap();
    }

    World {
        _dir: dir,
        store,
        boundary: init.boundary,
        operator_key,
        authorizer,
        engagement: created.id,
    }
}

async fn admit_sca(
    w: &World,
    target: &Target,
    limits: ResourceLimits,
    now: UtcTimestamp,
) -> Result<Permit<ScaAnalyze>, RefusalReason> {
    let who = authenticate(&w.store, &w.boundary, &w.operator_key, now)
        .await
        .unwrap();
    let resource = ResourceRef {
        boundary: w.boundary.clone(),
    };
    let auth = w
        .authorizer
        .decide_audited::<ScaAnalyze, _>(&w.store, &who, &resource, now)
        .await
        .map_err(|refusal| refusal.reason())?;
    let auth = match aup::accept_for(&w.store, auth, now).await {
        Ok(auth) => auth,
        Err(KernelError::Refused(refusal)) => return Err(refusal.reason()),
        Err(other) => panic!("unexpected aup error: {other}"),
    };
    let probe = WasmSandboxProbe::new(limits);
    let ready = SandboxReady::probe(&probe);
    ExecutionGate::new(SkewTolerance::default())
        .admit::<ScaAnalyze, _>(
            &w.store,
            auth,
            &w.engagement,
            &TargetBinding::Live(target.clone()),
            now,
            ready,
        )
        .await
        .map_err(|refusal| refusal.reason())
}

fn manifest_bytes(name: &str, component: &[u8]) -> Vec<u8> {
    let manifest = json!({
        "component_sha256": sha256(component).to_string(),
        "contract": "corroborant:sca@0.1.0",
        "name": name,
        "schema": MANIFEST_SCHEMA,
        "tool_family": "sca",
        "version": "0.1.0",
    });
    canon::to_canonical_value_bytes(&manifest).unwrap()
}

fn signatures_bytes(manifest: &[u8], key: &SigningKey) -> Vec<u8> {
    let digest = framed_sha256(domains::PLUGIN_MANIFEST, manifest);
    let entries: Vec<Value> = vec![json!({
        "public_key": to_hex(&key.verifying_key().to_bytes()),
        "signature": to_hex(&key.sign(digest.as_bytes()).to_bytes()),
    })];
    serde_json::to_vec(&json!({ "schema": SIGNATURES_SCHEMA, "signatures": entries })).unwrap()
}

fn load_signed_test_analyzer(
    signing_key: &SigningKey,
    trusted_key: &SigningKey,
    limits: ResourceLimits,
) -> Result<Analyzer, &'static str> {
    let component = wat::parse_str(ANALYZER_WAT).unwrap();
    let manifest = manifest_bytes("corro-engine-sca", &component);
    let signatures = signatures_bytes(&manifest, signing_key);
    let trusted = TrustedKeys::from_keys(&[trusted_key.verifying_key().to_bytes()]).unwrap();
    let verified = verify_bundle_bytes(
        "corro-engine-sca",
        &manifest,
        &signatures,
        component,
        &trusted,
    )
    .map_err(|err| err.code())?;
    let sandbox = Sandbox::new(limits).map_err(|reason| reason.code())?;
    sandbox.load(&verified).map_err(|err| err.code())
}

fn input(target: Target, paths: &[&str]) -> AcquiredInput {
    AcquiredInput {
        target,
        files: paths
            .iter()
            .map(|path| InputFile {
                path: (*path).to_owned(),
                bytes: b"[[package]]\n".to_vec(),
            })
            .collect(),
    }
}

#[tokio::test]
async fn run_sca_completes_through_the_real_execution_gate() {
    let w = setup(true).await;
    let target = repo("/work/app");
    let limits = ResourceLimits::default();
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let analyzer = load_signed_test_analyzer(&key, &key, limits).unwrap();

    let permit = admit_sca(&w, &target, limits, ts(120)).await.unwrap();
    let audit_seq = permit.audit_seq();
    assert_eq!(permit.action_name(), "sca.analyze");
    assert_eq!(permit.target(), &target);

    let output = analyzer
        .run_sca(permit, input(target, &["Cargo.lock"]))
        .unwrap();
    assert!(output.completed());
    assert!(output.limit.is_none());
    assert!(output.fuel_consumed > 0);
    assert_eq!(
        String::from_utf8(output.raw).unwrap(),
        r#"{"components":[],"edges":[],"gaps":[],"schema":"corro.sca-output/v1"}"#
    );

    let links = w
        .store
        .audit_links(&w.boundary, audit_seq, 1)
        .await
        .unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].seq, audit_seq);
    assert_eq!(links[0].action, "gate.admit");
    assert_eq!(links[0].outcome, AuditOutcome::Allowed);
}

#[tokio::test]
async fn run_sca_reports_resource_limit_gaps_through_the_real_gate() {
    let w = setup(true).await;
    let target = repo("/work/app");
    let key = SigningKey::from_bytes(&[9u8; 32]);

    let fuel_limits = ResourceLimits {
        fuel: 1_000_000,
        ..ResourceLimits::default()
    };
    let analyzer = load_signed_test_analyzer(&key, &key, fuel_limits).unwrap();
    let permit = admit_sca(&w, &target, fuel_limits, ts(120)).await.unwrap();
    let out = analyzer
        .run_sca(
            permit,
            input(target.clone(), &["spin/Cargo.lock", "spin/go.sum"]),
        )
        .unwrap();
    assert!(!out.completed());
    assert_eq!(out.limit, Some(LimitKind::Fuel));
    assert!(out.output.components.is_empty());
    assert_eq!(out.output.gaps.len(), 2);
    assert!(
        out.output
            .gaps
            .iter()
            .all(|gap| gap.reason == GapReason::ResourceLimit)
    );
    assert!(
        String::from_utf8(out.raw)
            .unwrap()
            .contains("resource-limit")
    );

    let mem_limits = ResourceLimits {
        memory_bytes: 8 << 20,
        ..ResourceLimits::default()
    };
    let mem_analyzer = load_signed_test_analyzer(&key, &key, mem_limits).unwrap();
    let mem_permit = admit_sca(&w, &target, mem_limits, ts(121)).await.unwrap();
    let mem_out = mem_analyzer
        .run_sca(mem_permit, input(target, &["hog/package-lock.json"]))
        .unwrap();
    assert!(!mem_out.completed());
    assert_eq!(mem_out.limit, Some(LimitKind::Memory));
    assert_eq!(mem_out.output.gaps[0].reason, GapReason::ResourceLimit);
}

#[tokio::test]
async fn run_sca_refuses_target_mismatch_and_untrusted_plugin_and_gate_refusals() {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let other_key = SigningKey::from_bytes(&[10u8; 32]);

    // Untrusted signing key is refused before any Analyzer can be loaded.
    let err = load_signed_test_analyzer(&other_key, &key, ResourceLimits::default()).unwrap_err();
    assert_eq!(err, "plugin-signature-invalid");

    // Target mismatch after admission is refused by run_sca.
    let w = setup(true).await;
    let target = repo("/work/app");
    let analyzer = load_signed_test_analyzer(&key, &key, ResourceLimits::default()).unwrap();
    let permit = admit_sca(&w, &target, ResourceLimits::default(), ts(120))
        .await
        .unwrap();
    let mismatch = analyzer
        .run_sca(permit, input(repo("/work/other"), &["Cargo.lock"]))
        .unwrap_err();
    assert_eq!(mismatch, RunError::TargetMismatch);

    // Out-of-scope target is refused by the gate and audited.
    let outside = admit_sca(&w, &repo("/elsewhere"), ResourceLimits::default(), ts(121))
        .await
        .unwrap_err();
    assert_eq!(outside, RefusalReason::ScopeNotAllowed);

    // Zero sandbox limit is refused by the gate via WasmSandboxProbe and audited.
    let zero_limits = ResourceLimits {
        fuel: 0,
        ..ResourceLimits::default()
    };
    let refused = admit_sca(&w, &target, zero_limits, ts(122))
        .await
        .unwrap_err();
    assert_eq!(refused, RefusalReason::ResourceLimitsUnavailable);
    let head = w.store.audit_head(&w.boundary).await.unwrap().unwrap();
    let last = w.store.audit_links(&w.boundary, head.seq, 1).await.unwrap();
    assert_eq!(last[0].outcome, AuditOutcome::Refused);
    assert_eq!(
        last[0].reason.as_deref(),
        Some("resource-limits-unavailable")
    );

    // Without AUP acceptance, `aup::accept_for` refuses before `admit` is even reached.
    let w_no_aup = setup(false).await;
    let no_aup = admit_sca(&w_no_aup, &target, ResourceLimits::default(), ts(120))
        .await
        .unwrap_err();
    assert_eq!(no_aup, RefusalReason::AcceptableUseNotAccepted);
}

fn files_under(root: &std::path::Path, dir: &std::path::Path, files: &mut Vec<InputFile>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(root, &path, files);
        } else {
            let relative: Vec<String> = path
                .strip_prefix(root)
                .unwrap()
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            files.push(InputFile {
                path: relative.join("/"),
                bytes: std::fs::read(&path).unwrap(),
            });
        }
    }
}

#[tokio::test]
#[ignore = "needs `cargo xtask build-plugins --dev-key` first"]
async fn run_sca_real_engine_completes_through_the_real_gate() {
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let trusted_doc = std::fs::read(target_dir.join("dev-keys/trusted-keys.json"))
        .expect("run `cargo xtask build-plugins --dev-key` first");
    let trusted = TrustedKeys::from_chain(&trusted_doc, None).unwrap();
    let registry = PluginRegistry::load(&target_dir.join("plugins"), &trusted).unwrap();
    let plugin = registry.get("corro-engine-sca").unwrap();
    let limits = ResourceLimits::default();
    let analyzer = Sandbox::new(limits).unwrap().load(plugin).unwrap();

    let w = setup(true).await;
    let target = repo("/work/app");
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../corro-engine-sca/tests/fixtures");
    let mut files = Vec::new();
    files_under(&fixtures, &fixtures, &mut files);
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let permit_a = admit_sca(&w, &target, limits, ts(120)).await.unwrap();
    let first = analyzer
        .run_sca(
            permit_a,
            AcquiredInput {
                target: target.clone(),
                files: files.clone(),
            },
        )
        .unwrap();
    let permit_b = admit_sca(&w, &target, limits, ts(121)).await.unwrap();
    let second = analyzer
        .run_sca(permit_b, AcquiredInput { target, files })
        .unwrap();
    assert!(first.completed());
    assert!(!first.output.components.is_empty());
    assert_eq!(first.raw, second.raw);
    assert_eq!(first.fuel_consumed, second.fuel_consumed);
}
