//! Engagement lifecycle service, identity and acceptable use on the store (M3 3.1, 3.5, 3.6).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{ts, world};
use corro_kernel::authz::Principal;
use corro_kernel::identity::{OperatorKey, presented_credential};
use corro_kernel::{EngagementPolicy, KernelError, Operation, engagement};
use corro_model::{AuditOutcome, EngagementStatus};
use corro_store::{PrincipalKind, Store, UnitOfWork, Write};

const RETEST: &str = r#"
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

#[tokio::test]
async fn init_creates_a_boundary_with_two_principals() {
    let w = world().await;
    let principals = w.store.principals(&w.boundary).await.unwrap();
    assert_eq!(principals.len(), 2);
    assert!(
        principals
            .iter()
            .any(|p| p.kind == PrincipalKind::DeploymentOperator)
    );
    assert!(principals.iter().any(|p| p.kind == PrincipalKind::Human));
    assert_eq!(w.store.list_boundaries().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_revoked_credential_is_unauthenticated() {
    let w = world().await;
    let audit = corro_model::AuditDraft::new(
        w.operator.clone(),
        "credential.revoke",
        w.operator.as_str(),
        AuditOutcome::Allowed,
        ts(3),
    );
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::RevokeCredential {
                key_sha256: w.operator_key.fingerprint(),
                at: ts(3),
            }),
            audit,
        )
        .await
        .unwrap();
    let refused = w
        .authorizer
        .decide_operation(
            &w.principal().await,
            &w.credential().await,
            Operation::FindingsRead,
            &w.resource(),
        )
        .unwrap_err();
    assert_eq!(refused.code(), "unauthenticated");
    let stranger = OperatorKey::from_secret(&[9; 32]);
    let unknown = presented_credential(&stranger, None);
    assert_eq!(
        w.authorizer
            .decide_operation(
                &w.principal().await,
                &unknown,
                Operation::FindingsRead,
                &w.resource()
            )
            .unwrap_err()
            .code(),
        "unauthenticated"
    );
}

#[tokio::test]
async fn activation_needs_the_current_acceptance_of_this_operator() {
    let w = world().await;
    let policy = EngagementPolicy::local_quickstart("/work/app", ts(10)).unwrap();
    let created = engagement::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy,
        ts(10),
    )
    .await
    .unwrap();
    assert_eq!(created.status, EngagementStatus::Draft);
    let again = engagement::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy,
        ts(11),
    )
    .await
    .unwrap();
    assert_eq!(again, created, "re-creating the same policy is a no-op");

    let activate = w.authorized(Operation::EngagementActivate).await;
    let before = w.audit_seq().await;
    let refused = engagement::change_status(&w.store, &activate, &created.id, ts(12)).await;
    assert!(
        matches!(refused, Err(KernelError::Refused(r)) if r.code() == "acceptable-use-not-accepted")
    );
    let links = w
        .store
        .audit_links(&w.boundary, before + 1, 10)
        .await
        .unwrap();
    assert_eq!(links.len(), 1, "the refusal is audited");
    assert_eq!(links[0].outcome, AuditOutcome::Refused);

    w.accept_aup().await;
    let active = engagement::change_status(&w.store, &activate, &created.id, ts(13))
        .await
        .unwrap();
    assert_eq!(active.status, EngagementStatus::Active);
    assert_eq!(active.version, 2);
    let unchanged = engagement::change_status(&w.store, &activate, &created.id, ts(14))
        .await
        .unwrap();
    assert_eq!(unchanged.version, 2);
}

#[tokio::test]
async fn the_lifecycle_refuses_invalid_moves_and_incomplete_retests() {
    let w = world().await;
    w.accept_aup().await;
    let create = w.authorized(Operation::EngagementCreate).await;
    let retest = EngagementPolicy::from_toml(RETEST).unwrap();
    let record = engagement::create(&w.store, &create, &retest, ts(10))
        .await
        .unwrap();
    let activate = w.authorized(Operation::EngagementActivate).await;
    let refused = engagement::change_status(&w.store, &activate, &record.id, ts(11)).await;
    assert!(
        matches!(refused, Err(KernelError::Refused(r)) if r.code() == "retest-authorisation-incomplete")
    );

    let archive = w.authorized(Operation::EngagementArchive).await;
    let archived = engagement::change_status(&w.store, &archive, &record.id, ts(12))
        .await
        .unwrap();
    assert_eq!(archived.status, EngagementStatus::Archived);
    assert_eq!(archived.archived_at, Some(ts(12)));
    let reopen = engagement::change_status(&w.store, &activate, &record.id, ts(13)).await;
    assert!(
        matches!(reopen, Err(KernelError::Refused(r)) if r.code() == "engagement-transition-invalid")
    );

    let read = w.authorized(Operation::EngagementRead).await;
    let wrong_operation = engagement::change_status(&w.store, &read, &record.id, ts(14)).await;
    assert!(matches!(wrong_operation, Err(KernelError::Refused(_))));
}

#[tokio::test]
async fn another_operator_needs_their_own_acceptance() {
    let w = world().await;
    w.accept_aup().await;
    // A second human operator, enrolled as an analyst, has not accepted.
    let key = OperatorKey::from_secret(&[5; 32]);
    let id = corro_kernel::identity::principal_id(&w.boundary, PrincipalKind::Human, &key).unwrap();
    let audit = corro_model::AuditDraft::new(
        w.operator.clone(),
        "principal.enrol",
        id.as_str(),
        AuditOutcome::Allowed,
        ts(3),
    );
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(corro_store::PrincipalRecord {
                    id: id.clone(),
                    kind: PrincipalKind::Human,
                    display_name: "Bob".into(),
                    created_at: ts(3),
                }))
                .with(Write::PutCredential(corro_store::CredentialRecord {
                    key_sha256: key.fingerprint(),
                    principal: id.clone(),
                    kind: corro_store::CredentialKind::LocalKey,
                    created_at: ts(3),
                    revoked_at: None,
                }))
                .with(Write::PutRoleBinding(corro_store::RoleBinding {
                    principal: id.clone(),
                    role: corro_store::Role::Analyst,
                })),
            audit,
        )
        .await
        .unwrap();
    let bob = Principal {
        id: id.clone(),
        kind: PrincipalKind::Human,
        roles: vec![corro_store::Role::Analyst],
        member: true,
    };
    let enrolled = w
        .store
        .credential(&w.boundary, &key.fingerprint())
        .await
        .unwrap();
    let credential = presented_credential(&key, enrolled);
    let policy = EngagementPolicy::local_quickstart("/work/app", ts(10)).unwrap();
    let create = w.authorized(Operation::EngagementCreate).await;
    let record = engagement::create(&w.store, &create, &policy, ts(10))
        .await
        .unwrap();
    let bob_activates = w
        .authorizer
        .decide_operation(
            &bob,
            &credential,
            Operation::EngagementActivate,
            &w.resource(),
        )
        .unwrap();
    let refused = engagement::change_status(&w.store, &bob_activates, &record.id, ts(11)).await;
    assert!(
        matches!(refused, Err(KernelError::Refused(r)) if r.code() == "acceptable-use-not-accepted")
    );
    let links = w.store.audit_links(&w.boundary, 1, 100).await.unwrap();
    assert_eq!(
        links.last().unwrap().actor,
        id,
        "the refusal is attributed to Bob"
    );
}
