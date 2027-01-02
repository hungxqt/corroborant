//! Finding lifecycle integration tests (INV-1, INV-31, INV-37..INV-40, INV-43, INV-52, INV-64, R-3..R-5).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{World, ts, world};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::finding::{self, ConfirmationGate, FindingError, PROOF_CONFIDENCE_BAR_BPS};
use corro_kernel::identity::OperatorKey;
use corro_kernel::{EngagementPolicy, Operation, ResourceRef, authn, engagement as eng_service};
use corro_model::{
    AuditOutcome, EngagementId, FindingClass, FindingId, PrincipalId, RemediationStatus,
    RetestOutcome, ScanRunId, TriageStatus, sha256,
};
use corro_store::{
    CoverageStatus, CredentialKind, CredentialRecord, FindingUpsert, PrincipalKind,
    PrincipalRecord, Role, RoleBinding, ScanRunRecord, ScanStatus, Store, StoreError, UnitOfWork,
    Write,
};
use serde_json::json;

async fn setup_with_finding(
    kind: &str,
    proposed_by: Option<PrincipalId>,
    proposed_by_machine: bool,
) -> (World, EngagementId, FindingId) {
    let w = world().await;
    let toml = "schema = \"corro.engagement/v1\"\nslug = \"triage\"\n\
        [window]\nstart = \"1970-01-01T00:00:00Z\"\nend = \"open\"\n\
        [scope]\nallow = [{ repository = \"/work/app\" }]\n\
        [roe]\ntool_families = [\"sca\"]\n";
    let policy = EngagementPolicy::from_toml(toml).unwrap();
    let eng = eng_service::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy,
        ts(5),
    )
    .await
    .unwrap();
    let run = ScanRunId::derive(&json!({"engagement": eng.id, "ordinal": 1})).unwrap();
    let fnd = FindingId::derive(&json!({"engagement": eng.id, "dedup_key": "k:1"})).unwrap();
    let audit = AuditBuilder::new(
        &w.operator,
        "scan.completed",
        eng.id.as_str(),
        AuditOutcome::Recorded,
        ts(6),
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutScanRun(ScanRunRecord {
                    id: run.clone(),
                    engagement: eng.id.clone(),
                    ordinal: 1,
                    target: "/work/app".to_owned(),
                    status: ScanStatus::Completed,
                    admitted_at: ts(6),
                    finished_at: Some(ts(7)),
                    run_manifest_sha256: Some(sha256(b"manifest")),
                    coverage_status: Some(CoverageStatus::Complete),
                }))
                .with(Write::UpsertFindings {
                    engagement: eng.id.clone(),
                    scan_run: run,
                    findings: vec![FindingUpsert {
                        id: fnd.clone(),
                        dedup_key: "k:1".to_owned(),
                        kind: kind.to_owned(),
                        class: FindingClass::ActionableThirdParty,
                        proposed_by,
                        proposed_by_machine,
                        priority_score: 70,
                    }],
                }),
            audit,
        )
        .await
        .unwrap();
    (w, eng.id, fnd)
}

async fn enroll_role(
    w: &World,
    seed: u8,
    role: Role,
    kind: PrincipalKind,
) -> (PrincipalId, OperatorKey) {
    let key = OperatorKey::from_secret(&[seed; 32]);
    let principal = corro_kernel::identity::principal_id(&w.boundary, kind, &key).unwrap();
    let audit = AuditBuilder::new(
        &w.operator,
        "principal.enroll",
        principal.as_str(),
        AuditOutcome::Recorded,
        ts(8),
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(PrincipalRecord {
                    id: principal.clone(),
                    kind,
                    display_name: format!("user-{seed}"),
                    created_at: ts(8),
                }))
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: key.fingerprint(),
                    principal: principal.clone(),
                    kind: CredentialKind::LocalKey,
                    created_at: ts(8),
                    revoked_at: None,
                }))
                .with(Write::PutRoleBinding(RoleBinding {
                    principal: principal.clone(),
                    role,
                })),
            audit,
        )
        .await
        .unwrap();
    (principal, key)
}

async fn auth_for(w: &World, key: &OperatorKey, op: Operation) -> corro_kernel::Authorized {
    let who = authn::authenticate(&w.store, &w.boundary, key, ts(20))
        .await
        .unwrap();
    w.authorizer
        .decide_operation_audited(
            &w.store,
            &who,
            op,
            &ResourceRef {
                boundary: w.boundary.clone(),
            },
            ts(20),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn triage_graph_reopen_remediation_redaction_and_occ() {
    let (w, _, fnd) = setup_with_finding("dependency", None, false).await;

    // Invalid shortcut new -> reopened is refused (R-3).
    let bad = finding::transition_triage(
        &w.store,
        &w.authorized(Operation::FindingsTriage).await,
        &fnd,
        1,
        TriageStatus::Reopened,
        None,
        None,
        ts(10),
    )
    .await;
    assert!(matches!(bad, Err(FindingError::InvalidTransition { .. })));

    // Valid path: new -> triaging -> confirmed -> remediated -> reopened (reopen_count = 1).
    let f = finding::transition_triage(
        &w.store,
        &w.authorized(Operation::FindingsTriage).await,
        &fnd,
        1,
        TriageStatus::Triaging,
        None,
        Some("investigating"),
        ts(10),
    )
    .await
    .unwrap();
    assert_eq!(f.version, 2);
    assert_eq!(f.status, "triaging");

    // Stale expected_version returns Conflict without partial history/audit (INV-37, INV-52).
    let stale = finding::transition_triage(
        &w.store,
        &w.authorized(Operation::FindingsTriage).await,
        &fnd,
        1,
        TriageStatus::NotReproduced,
        None,
        None,
        ts(11),
    )
    .await;
    assert!(matches!(
        stale,
        Err(FindingError::Store(StoreError::Conflict { .. }))
    ));
    assert_eq!(
        w.store
            .finding_history(&w.boundary, &fnd)
            .await
            .unwrap()
            .len(),
        1
    );

    let f = finding::transition_triage(
        &w.store,
        &w.authorized(Operation::FindingsConfirm).await,
        &fnd,
        2,
        TriageStatus::Confirmed,
        None,
        None,
        ts(12),
    )
    .await
    .unwrap();
    assert_eq!(f.version, 3);
    assert!(ConfirmationGate::is_publishable(&f));

    // Remediation lifecycle is independent of triage (INV-64).
    let f = finding::set_remediation(
        &w.store,
        &w.authorized(Operation::FindingsRemediate).await,
        &fnd,
        3,
        RemediationStatus::BeingFixed,
        Some("patch PR open"),
        ts(13),
    )
    .await
    .unwrap();
    assert_eq!(f.status, "confirmed");
    assert_eq!(f.remediation_status, RemediationStatus::BeingFixed);
    assert_eq!(f.version, 4);

    // Secrets in comments are redacted before storage (INV-31).
    let comment = finding::add_comment(
        &w.store,
        &w.authorized(Operation::FindingsComment).await,
        &fnd,
        "tested using ghp_secret987654 and api_key=topsecret",
        ts(14),
    )
    .await
    .unwrap();
    assert!(!comment.body.contains("ghp_secret987654"));
    assert!(!comment.body.contains("topsecret"));
    assert!(comment.body.contains("[redacted]"));

    let f = finding::transition_triage(
        &w.store,
        &w.authorized(Operation::FindingsTriage).await,
        &fnd,
        4,
        TriageStatus::Remediated,
        None,
        None,
        ts(15),
    )
    .await
    .unwrap();
    assert_eq!(f.version, 5);

    let f = finding::transition_triage(
        &w.store,
        &w.authorized(Operation::FindingsTriage).await,
        &fnd,
        5,
        TriageStatus::Reopened,
        None,
        None,
        ts(16),
    )
    .await
    .unwrap();
    assert_eq!(f.reopen_count, 1);
    assert_eq!(f.version, 6);

    // NotReproduced stays distinct from AcceptedNotAProblem (R-5).
    let (_, f) = finding::record_retest(
        &w.store,
        &w.authorized(Operation::FindingsRetest).await,
        &fnd,
        6,
        RetestOutcome::NotReproduced,
        None,
        None,
        Some("unable to reproduce in clean container"),
        ts(17),
    )
    .await
    .unwrap();
    assert_eq!(f.status, "not-reproduced");
    assert_ne!(f.status, "accepted-not-a-problem");
}

#[tokio::test]
async fn retest_reproduced_uses_exact_same_confirmation_gate_and_authz() {
    let (w, _, fnd) = setup_with_finding("exploitation", None, true).await;
    let (_analyst, analyst_key) = enroll_role(&w, 21, Role::Analyst, PrincipalKind::Human).await;
    let (_reviewer, reviewer_key) = enroll_role(&w, 22, Role::Reviewer, PrincipalKind::Human).await;

    // Analyst holds FindingsRetest but MUST NOT bypass FindingsConfirm via RetestOutcome::Reproduced (INV-40, R-4).
    let analyst_retest_auth = auth_for(&w, &analyst_key, Operation::FindingsRetest).await;
    let err = finding::record_retest(
        &w.store,
        &analyst_retest_auth,
        &fnd,
        1,
        RetestOutcome::Reproduced,
        Some(PROOF_CONFIDENCE_BAR_BPS),
        None,
        None,
        ts(20),
    )
    .await;
    assert!(matches!(err, Err(FindingError::WrongOperation { .. })));

    // Reviewer with FindingsConfirm below proof bar is refused (INV-39, INV-40).
    let reviewer_confirm_auth = auth_for(&w, &reviewer_key, Operation::FindingsConfirm).await;
    let low = finding::record_retest(
        &w.store,
        &reviewer_confirm_auth,
        &fnd,
        1,
        RetestOutcome::Reproduced,
        Some(PROOF_CONFIDENCE_BAR_BPS - 1),
        None,
        None,
        ts(20),
    )
    .await;
    assert!(matches!(
        low,
        Err(FindingError::ConfirmationRefused(
            "confidence-below-proof-bar"
        ))
    ));

    // Reviewer at proof bar succeeds and transitions to Confirmed.
    let (_, f) = finding::record_retest(
        &w.store,
        &reviewer_confirm_auth,
        &fnd,
        1,
        RetestOutcome::Reproduced,
        Some(PROOF_CONFIDENCE_BAR_BPS),
        Some(1),
        Some("reproduced cleanly"),
        ts(21),
    )
    .await
    .unwrap();
    assert_eq!(f.status, "confirmed");
    assert_eq!(f.confirmed_confidence_bps, Some(PROOF_CONFIDENCE_BAR_BPS));

    // Re-running Reproduced while already Confirmed records the retest without self-transition error.
    let (r2, f2) = finding::record_retest(
        &w.store,
        &reviewer_confirm_auth,
        &fnd,
        f.version,
        RetestOutcome::Reproduced,
        Some(9900),
        Some(2),
        None,
        ts(22),
    )
    .await
    .unwrap();
    assert_eq!(r2.outcome, RetestOutcome::Reproduced);
    assert_eq!(f2.status, "confirmed");
    assert_eq!(f2.confirmed_confidence_bps, Some(9900));
    assert_eq!(
        w.store
            .finding_retests(&w.boundary, &fnd)
            .await
            .unwrap()
            .len(),
        2
    );

    // Display-only and unknown kinds are refused by BOTH initial confirm and retest reproduced.
    for kind in ["imported-display-only", "unregistered-kind"] {
        let (w2, _, fnd2) = setup_with_finding(kind, None, false).await;
        let (_rev2, rev2_key) = enroll_role(&w2, 33, Role::Reviewer, PrincipalKind::Human).await;
        let auth2 = auth_for(&w2, &rev2_key, Operation::FindingsConfirm).await;
        let e1 = finding::transition_triage(
            &w2.store,
            &auth2,
            &fnd2,
            1,
            TriageStatus::Confirmed,
            Some(9900),
            None,
            ts(25),
        )
        .await;
        let e2 = finding::record_retest(
            &w2.store,
            &auth2,
            &fnd2,
            1,
            RetestOutcome::Reproduced,
            Some(9900),
            None,
            None,
            ts(25),
        )
        .await;
        assert!(
            matches!(e1, Err(FindingError::ConfirmationRefused(_))),
            "{kind}: {e1:?}"
        );
        assert!(
            matches!(e2, Err(FindingError::ConfirmationRefused(_))),
            "{kind}: {e2:?}"
        );
    }
}
