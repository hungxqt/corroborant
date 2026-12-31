//! The ordered gate on the store (M3 3.3): step order, INV-5, INV-10, boundary
//! binding, time-of-check guard and fault injection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;

use common::hooked::Hooked;
use common::{World, ts, world};
use corro_kernel::authn::{authenticate, initialise};
use corro_kernel::identity::OperatorKey;
use corro_kernel::scope::{Target, TargetKind};
use corro_kernel::window::SkewTolerance;
use corro_kernel::{
    Authorization, EngagementPolicy, ExecutionGate, KernelError, Operation, Permit, RefusalReason,
    ResourceRef, SandboxProbe, SandboxReady, ScaAnalyze, TargetBinding, aup, engagement,
};
use corro_model::{AuditDraft, AuditOutcome, EngagementId, EngagementStatus};
use corro_store::{
    CredentialKind, CredentialRecord, EngagementRecord, PrincipalKind, PrincipalRecord, Role,
    RoleBinding, Store, UnitOfWork, Write,
};

struct Sandbox(Result<(), RefusalReason>);

impl SandboxProbe for Sandbox {
    fn probe(&self) -> Result<(), RefusalReason> {
        self.0
    }
}

fn repo(path: &str) -> Target {
    Target::parse(TargetKind::Repository, path).unwrap()
}

/// Window 100..200 s, blackout 150..160 s, `/work/app` allowed except `secret`.
fn policy(slug: &str, family: &str) -> EngagementPolicy {
    EngagementPolicy::from_toml(&format!(
        r#"
schema = "corro.engagement/v1"
slug = "{slug}"
[window]
start = "{}"
end = "{}"
[scope]
allow = [{{ repository = "/work/app" }}]
deny = [{{ repository = "/work/app/secret" }}]
[roe]
tool_families = ["{family}"]
blackouts = [{{ start = "{}", end = "{}" }}]
"#,
        ts(100),
        ts(200),
        ts(150),
        ts(160)
    ))
    .unwrap()
}

/// Creates an engagement of `w`'s boundary and moves it to `status`.
async fn stored(w: &World, slug: &str, family: &str, status: EngagementStatus) -> EngagementId {
    let created = engagement::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy(slug, family),
        ts(3),
    )
    .await
    .unwrap();
    let path: &[Operation] = match status {
        EngagementStatus::Draft => &[],
        EngagementStatus::Active => &[Operation::EngagementActivate],
        EngagementStatus::Completed => {
            &[Operation::EngagementActivate, Operation::EngagementComplete]
        }
        EngagementStatus::Archived => &[Operation::EngagementArchive],
    };
    for operation in path {
        engagement::change_status(
            &w.store,
            &w.authorized(*operation).await,
            &created.id,
            ts(4),
        )
        .await
        .unwrap();
    }
    created.id
}

async fn admit_on<S: Store>(
    store: &S,
    authorization: Authorization<ScaAnalyze>,
    engagement: &EngagementId,
    binding: &TargetBinding,
    now: i64,
    sandbox: Result<(), RefusalReason>,
) -> Result<Permit<ScaAnalyze>, RefusalReason> {
    ExecutionGate::new(SkewTolerance::default())
        .admit::<ScaAnalyze, _>(
            store,
            authorization,
            engagement,
            binding,
            ts(now),
            SandboxReady::probe(&Sandbox(sandbox)),
        )
        .await
        .map_err(|refusal| refusal.reason())
}

async fn admit(
    w: &World,
    engagement: &EngagementId,
    binding: &TargetBinding,
    now: i64,
    sandbox: Result<(), RefusalReason>,
) -> Result<Permit<ScaAnalyze>, RefusalReason> {
    let authorization = w.sca_authorization_at(ts(now)).await;
    admit_on(&w.store, authorization, engagement, binding, now, sandbox).await
}

#[tokio::test]
async fn the_first_failing_step_in_order_decides_the_reason() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    let draft = stored(&w, "draft", "sca", EngagementStatus::Draft).await;
    let completed = stored(&w, "completed", "sca", EngagementStatus::Completed).await;
    let archived = stored(&w, "archived", "sca", EngagementStatus::Archived).await;
    let recon = stored(&w, "recon", "recon", EngagementStatus::Active).await;
    let live = TargetBinding::Live(repo("/work/app"));
    let outside = TargetBinding::Live(repo("/elsewhere"));
    let denied = TargetBinding::Live(repo("/work/app/secret/x"));
    let down = Err(RefusalReason::SandboxUnavailable);
    let cases = [
        (
            &archived,
            &outside,
            500,
            down,
            RefusalReason::EngagementNotExecutable,
        ),
        (
            &completed,
            &live,
            120,
            Ok(()),
            RefusalReason::EngagementNotExecutable,
        ),
        (&active, &outside, 500, down, RefusalReason::WindowEnded),
        (&active, &outside, 50, down, RefusalReason::WindowNotStarted),
        (&active, &denied, 155, down, RefusalReason::ScopeDenied),
        (&active, &outside, 155, down, RefusalReason::ScopeNotAllowed),
        // Scope (3) comes before the tool family (4a) when both fail.
        (&recon, &outside, 120, down, RefusalReason::ScopeNotAllowed),
        (
            &recon,
            &live,
            155,
            down,
            RefusalReason::ToolFamilyNotPermitted,
        ),
        (&draft, &live, 155, down, RefusalReason::BlackoutActive),
        (&active, &live, 120, down, RefusalReason::SandboxUnavailable),
        (
            &active,
            &live,
            120,
            Err(RefusalReason::ResourceLimitsUnavailable),
            RefusalReason::ResourceLimitsUnavailable,
        ),
    ];
    let before = w.audit_seq().await;
    for &(engagement, binding, now, sandbox, expected) in &cases {
        let result = admit(&w, engagement, binding, now, sandbox).await;
        assert_eq!(result.err(), Some(expected), "{engagement} at {now}");
    }
    let links = w
        .store
        .audit_links(&w.boundary, before + 1, 100)
        .await
        .unwrap();
    let refusals: Vec<&str> = links
        .iter()
        .filter(|link| link.action == "gate.admit")
        .map(|link| link.reason.as_deref().unwrap())
        .collect();
    let expected: Vec<&str> = cases.iter().map(|case| case.4.code()).collect();
    assert_eq!(refusals, expected);
    assert!(
        links
            .iter()
            .all(|link| link.outcome == AuditOutcome::Refused)
    );
}

#[tokio::test]
async fn a_draft_retest_with_an_open_window_never_runs() {
    let w = world().await;
    w.accept_aup().await;
    let retest = r#"
schema = "corro.engagement/v1"
slug = "retest"
retest = true
[window]
start = "1970-01-01T00:00:00Z"
end = "open"
[scope]
allow = [{ repository = "/work/app" }]
[roe]
tool_families = ["sca"]
"#;
    let policy = EngagementPolicy::from_toml(retest).unwrap();
    // The lifecycle service refuses to create it (INV-5) ...
    let refused = engagement::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy,
        ts(3),
    )
    .await;
    assert!(
        matches!(refused, Err(KernelError::Refused(r)) if r.code() == "retest-authorisation-incomplete")
    );
    // ... and a draft written by other means (an older build, a direct store write) is
    // refused at the gate.
    let id = engagement::engagement_id(&w.boundary, "retest").unwrap();
    let record = EngagementRecord {
        id: id.clone(),
        slug: "retest".into(),
        status: EngagementStatus::Draft,
        version: 1,
        policy_jcs: policy.canonical_text(),
        policy_sha256: policy.sha256(),
        created_at: ts(3),
        archived_at: None,
    };
    let audit = AuditDraft::new(
        w.operator.clone(),
        "engagement.create",
        id.as_str(),
        AuditOutcome::Allowed,
        ts(3),
    );
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutEngagement {
                record,
                expected_version: None,
            }),
            audit,
        )
        .await
        .unwrap();
    let result = admit(
        &w,
        &id,
        &TargetBinding::Live(repo("/work/app")),
        120,
        Ok(()),
    )
    .await;
    assert_eq!(
        result.err(),
        Some(RefusalReason::RetestAuthorisationIncomplete)
    );
    let head = w
        .store
        .audit_links(&w.boundary, w.audit_seq().await, 1)
        .await;
    assert_eq!(
        head.unwrap()[0].reason.as_deref(),
        Some("retest-authorisation-incomplete")
    );
}

#[tokio::test]
async fn an_admitted_action_carries_its_audit_sequence() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    let live = TargetBinding::Live(repo("/work/app/src"));
    let permit = admit(&w, &active, &live, 120, Ok(())).await.unwrap();
    assert_eq!(permit.audit_seq(), w.audit_seq().await);
    assert_eq!(permit.action_name(), "sca.analyze");
    assert_eq!(permit.target(), &repo("/work/app/src"));
    let link = &w
        .store
        .audit_links(&w.boundary, permit.audit_seq(), 1)
        .await
        .unwrap()[0];
    assert_eq!(link.action, "gate.admit");
    assert_eq!(link.outcome, AuditOutcome::Allowed);
    assert_eq!(link.actor, w.operator);
    assert_eq!(link.details["target"], "repository:/work/app/src");
    assert_eq!(
        link.details["authz_policy_sha256"],
        w.authorizer.policy_sha256().to_string()
    );
}

#[tokio::test]
async fn an_allow_that_cannot_be_audited_is_refused() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    let authorization = w.sca_authorization_at(ts(120)).await;
    let hooked = Hooked::new(w.store.clone());
    hooked.fail_allow.store(true, Ordering::SeqCst);
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit_on(&hooked, authorization, &active, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::AuditUnavailable));
}

#[tokio::test]
async fn a_refusal_is_returned_even_when_its_audit_fails() {
    let w = world().await;
    w.accept_aup().await;
    let completed = stored(&w, "completed", "sca", EngagementStatus::Completed).await;
    let authorization = w.sca_authorization_at(ts(120)).await;
    let hooked = Hooked::new(w.store.clone());
    hooked.fail_refusal.store(true, Ordering::SeqCst);
    let before = w.audit_seq().await;
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit_on(&hooked, authorization, &completed, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::EngagementNotExecutable));
    assert_eq!(w.audit_seq().await, before, "the refusal audit failed");
}

#[tokio::test]
async fn a_lifecycle_change_after_the_checks_is_never_admitted() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    let record = w
        .store
        .get_engagement(&w.boundary, &active)
        .await
        .unwrap()
        .unwrap();
    let authorization = w.sca_authorization_at(ts(120)).await;
    let hooked = Hooked::new(w.store.clone());
    let completion = UnitOfWork::new().with(Write::SetEngagementStatus {
        engagement: active.clone(),
        expected_version: record.version,
        status: EngagementStatus::Completed,
        at: ts(120),
    });
    let audit = AuditDraft::new(
        w.operator.clone(),
        "engagement.complete",
        active.as_str(),
        AuditOutcome::Allowed,
        ts(120),
    );
    *hooked.race.lock().unwrap() = Some((completion, audit));
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit_on(&hooked, authorization, &active, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::EngagementNotExecutable));
}

#[tokio::test]
async fn only_content_addressed_artifacts_skip_the_scope_step() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    let uploaded_dir = TargetBinding::Artifact(repo("/uploads/build"));
    assert_eq!(
        admit(&w, &active, &uploaded_dir, 120, Ok(())).await.err(),
        Some(RefusalReason::ScopeNotAllowed)
    );
    let digest = format!("registry.example/app@sha256:{}", "a".repeat(64));
    let image = TargetBinding::Artifact(Target::parse(TargetKind::Image, &digest).unwrap());
    assert!(image.skips_scope());
    assert!(admit(&w, &active, &image, 120, Ok(())).await.is_ok());
    assert_eq!(
        admit(&w, &active, &image, 155, Ok(())).await.err(),
        Some(RefusalReason::BlackoutActive)
    );
    let tagged = Target::parse(TargetKind::Image, "registry.example/app:1").unwrap();
    assert!(!TargetBinding::Artifact(tagged).skips_scope());
}

#[tokio::test]
async fn the_gate_refuses_without_the_acceptable_use_check() {
    let w = world().await;
    let active = stored(&w, "draft", "sca", EngagementStatus::Draft).await;
    let unchecked = w
        .authorizer
        .decide::<ScaAnalyze>(&w.who_at(ts(120)).await, &w.resource(), ts(120))
        .unwrap();
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit_on(&w.store, unchecked, &active, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::AcceptableUseNotAccepted));
    let unaccepted = w
        .authorizer
        .decide::<ScaAnalyze>(&w.who_at(ts(120)).await, &w.resource(), ts(120))
        .unwrap();
    let before = w.audit_seq().await;
    let refused = aup::accept_for(&w.store, unaccepted, ts(120)).await;
    assert!(
        matches!(refused, Err(KernelError::Refused(r)) if r.code() == "acceptable-use-not-accepted")
    );
    assert_eq!(w.audit_seq().await, before + 1, "the refusal is audited");
}

#[tokio::test]
async fn stale_authorisations_and_revoked_credentials_are_refused() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    let live = TargetBinding::Live(repo("/work/app"));
    let stale = w.sca_authorization_at(ts(100)).await;
    let late = 100 + corro_kernel::gate::AUTHORIZATION_TTL_SECONDS + 1;
    let result = admit_on(&w.store, stale, &active, &live, late, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::Unauthenticated));

    let fresh = w.sca_authorization_at(ts(120)).await;
    let revoke = AuditDraft::new(
        w.operator.clone(),
        "credential.revoke",
        w.operator.as_str(),
        AuditOutcome::Allowed,
        ts(119),
    );
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::RevokeCredential {
                key_sha256: w.operator_key.fingerprint(),
                at: ts(119),
            }),
            revoke,
        )
        .await
        .unwrap();
    let result = admit_on(&w.store, fresh, &active, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::Unauthenticated));
    let again = authenticate(&w.store, &w.boundary, &w.operator_key, ts(121)).await;
    assert!(matches!(again, Err(KernelError::Refused(r)) if r.code() == "unauthenticated"));
}

#[tokio::test]
async fn identity_comes_from_the_store_not_from_the_caller() {
    let w = world().await;
    let stranger = OperatorKey::from_secret(&[9; 32]);
    let unknown = authenticate(&w.store, &w.boundary, &stranger, ts(5)).await;
    assert!(matches!(unknown, Err(KernelError::Refused(r)) if r.code() == "unauthenticated"));
    // A machine principal enrolled with the analyst role: its kind is read from the record,
    // so it never runs a gated action itself.
    let id = corro_kernel::identity::principal_id(&w.boundary, PrincipalKind::Machine, &stranger)
        .unwrap();
    let audit = AuditDraft::new(
        w.operator.clone(),
        "principal.enrol",
        id.as_str(),
        AuditOutcome::Allowed,
        ts(5),
    );
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(PrincipalRecord {
                    id: id.clone(),
                    kind: PrincipalKind::Machine,
                    display_name: "ci".into(),
                    created_at: ts(5),
                }))
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: stranger.fingerprint(),
                    principal: id.clone(),
                    kind: CredentialKind::LocalKey,
                    created_at: ts(5),
                    revoked_at: None,
                }))
                .with(Write::PutRoleBinding(RoleBinding {
                    principal: id.clone(),
                    role: Role::Analyst,
                })),
            audit,
        )
        .await
        .unwrap();
    let machine = authenticate(&w.store, &w.boundary, &stranger, ts(6))
        .await
        .unwrap();
    assert_eq!(machine.principal_kind(), PrincipalKind::Machine);
    assert_eq!(machine.roles(), [Role::Analyst]);
    let refused = w
        .authorizer
        .decide_audited::<ScaAnalyze, _>(&w.store, &machine, &w.resource(), ts(6))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), "permission-denied");
    let link = &w
        .store
        .audit_links(&w.boundary, w.audit_seq().await, 1)
        .await
        .unwrap()[0];
    assert_eq!(link.action, "sca.analyze");
    assert_eq!(link.reason.as_deref(), Some("permission-denied"));
    assert_eq!(link.details["authz_trace"].as_array().unwrap().len(), 7);
}

/// A second boundary in the same store, with the same operator key.
async fn second_boundary(w: &World) -> (corro_model::BoundaryId, corro_model::PrincipalId) {
    let install = OperatorKey::from_secret(&[3; 32]);
    let other = initialise(&w.store, &install, &w.operator_key, "Alice", ts(1))
        .await
        .unwrap();
    (other.boundary, other.operator)
}

#[tokio::test]
async fn acceptances_of_another_boundary_never_count() {
    let w = world().await;
    let (other, operator_b) = second_boundary(&w).await;
    let who_b = authenticate(&w.store, &other, &w.operator_key, ts(5))
        .await
        .unwrap();
    let resource_b = ResourceRef {
        boundary: other.clone(),
    };
    let accept_b = w
        .authorizer
        .decide_operation(&who_b, Operation::AupAccept, &resource_b, ts(5))
        .unwrap();
    aup::record_acceptance(&w.store, &accept_b, "1", ts(5))
        .await
        .unwrap();
    assert_eq!(accept_b.principal(), &operator_b);
    // Accepted in B only: an authorisation for A is refused.
    let in_a = w
        .authorizer
        .decide::<ScaAnalyze>(&w.who_at(ts(6)).await, &w.resource(), ts(6))
        .unwrap();
    assert!(aup::accept_for(&w.store, in_a, ts(6)).await.is_err());
    let in_b = w
        .authorizer
        .decide::<ScaAnalyze>(&who_b, &resource_b, ts(6))
        .unwrap();
    assert!(aup::accept_for(&w.store, in_b, ts(6)).await.is_ok());
    let wrong = aup::record_acceptance(&w.store, &accept_b, "2", ts(7)).await;
    assert!(matches!(wrong, Err(KernelError::AupVersion { .. })));
}

#[tokio::test]
async fn an_authorisation_never_admits_an_engagement_of_another_boundary() {
    let w = world().await;
    w.accept_aup().await;
    let (other, _) = second_boundary(&w).await;
    let who_b = authenticate(&w.store, &other, &w.operator_key, ts(5))
        .await
        .unwrap();
    let resource_b = ResourceRef {
        boundary: other.clone(),
    };
    let create_b = w
        .authorizer
        .decide_operation(&who_b, Operation::EngagementCreate, &resource_b, ts(5))
        .unwrap();
    let in_b = engagement::create(&w.store, &create_b, &policy("app", "sca"), ts(5))
        .await
        .unwrap();
    // Authorised and accepted in A, asking for B's engagement.
    let before_a = w.audit_seq().await;
    let before_b = w.store.audit_head(&other).await.unwrap().unwrap().seq;
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit(&w, &in_b.id, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::EngagementNotExecutable));
    let links = w
        .store
        .audit_links(&w.boundary, before_a + 1, 10)
        .await
        .unwrap();
    assert_eq!(links.len(), 1, "audited in the authorisation's boundary");
    assert_eq!(links[0].action, "gate.admit");
    assert_eq!(
        w.store.audit_head(&other).await.unwrap().unwrap().seq,
        before_b,
        "nothing is written to the other boundary"
    );
    // A principal of B is not a member of A.
    let refused = w
        .authorizer
        .decide::<ScaAnalyze>(&who_b, &w.resource(), ts(6));
    assert_eq!(refused.err().map(|r| r.code()), Some("membership-required"));
}

#[tokio::test]
async fn admission_times_are_checked_against_the_decision() {
    let w = world().await;
    w.accept_aup().await;
    let active = stored(&w, "active", "sca", EngagementStatus::Active).await;
    // Decided in the future of the gate's clock (beyond the skew).
    let future = w.sca_authorization_at(ts(130)).await;
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit_on(&w.store, future, &active, &live, 120, Ok(())).await;
    assert_eq!(result.err(), Some(RefusalReason::Unauthenticated));
}
