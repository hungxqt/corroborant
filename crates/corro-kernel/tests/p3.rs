//! Phase P3 defensive governance workflow & offline synthetic simulation tests
//! (`P3.1`–`P3.3`, `INV-6`, `INV-8`, `INV-65..73`, `INV-83`, `INV-92`, `INV-93`, `INV-103`, `INV-104`, `R-7`, `R-18`).
//!
//! Strictly defensive: zero offensive execution, zero network I/O, zero targets.
//! Active offensive `C16b` capabilities are explicitly EXCLUDED.
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{World, ts, world};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::governance::{
    self as kg, ClearanceInput, GovernanceError, GovernanceMode, PolicyEntryInput, ProposalInput,
};
use corro_kernel::identity::OperatorKey;
use corro_kernel::{EngagementPolicy, Operation, ResourceRef, authn, engagement as eng_service};
use corro_model::{
    AuditOutcome, ClearanceLevel, DisruptionLevel, EngagementId, GovernanceRiskClass,
    ProposalStatus, sha256,
};
use corro_store::{
    AupAcceptance, CredentialKind, CredentialRecord, LegalHoldRecord, PrincipalKind,
    PrincipalRecord, Role, RoleBinding, SimulationRunRecord, Store, UnitOfWork, Write,
};

async fn setup_eng(w: &World, slug: &str) -> EngagementId {
    let toml = format!(
        "schema = \"corro.engagement/v1\"\nslug = \"{slug}\"\n\
         [window]\nstart = \"1970-01-01T00:00:00Z\"\nend = \"open\"\n\
         [scope]\nallow = [{{ repository = \"/lab/{slug}\" }}]\n\
         [roe]\ntool_families = [\"sca\"]\n"
    );
    let policy = EngagementPolicy::from_toml(&toml).unwrap();
    eng_service::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy,
        ts(5),
    )
    .await
    .unwrap()
    .id
}

async fn enroll_human(w: &World, seed: u8, role: Role) -> OperatorKey {
    let key = OperatorKey::from_secret(&[seed; 32]);
    let pid =
        corro_kernel::identity::principal_id(&w.boundary, PrincipalKind::Human, &key).unwrap();
    let cur = corro_kernel::aup::current();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(PrincipalRecord {
                    id: pid.clone(),
                    kind: PrincipalKind::Human,
                    display_name: format!("rev-{seed}"),
                    created_at: ts(6),
                }))
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: key.fingerprint(),
                    principal: pid.clone(),
                    kind: CredentialKind::LocalKey,
                    created_at: ts(6),
                    revoked_at: None,
                }))
                .with(Write::PutRoleBinding(RoleBinding {
                    principal: pid.clone(),
                    role,
                }))
                .with(Write::PutAupAcceptance(AupAcceptance {
                    principal: pid.clone(),
                    aup_version: cur.version.to_owned(),
                    aup_sha256: cur.sha256,
                    accepted_at: ts(6),
                })),
            AuditBuilder::new(
                &w.operator,
                "enroll",
                pid.as_str(),
                AuditOutcome::Recorded,
                ts(6),
            )
            .build(),
        )
        .await
        .unwrap();
    key
}

#[tokio::test]
async fn p3_ordered_gate_bare_ip_prohibited_local_refusal_and_dual_human_approvals() {
    let w = world().await;
    let eng = setup_eng(&w, "gov-lab").await;
    let auth_admin = w.authorized(Operation::CredentialsManage).await;
    let auth_create = w.authorized(Operation::EngagementCreate).await;
    let auth_confirm = w.authorized(Operation::FindingsConfirm).await;
    let auth_read = w.authorized(Operation::EngagementRead).await;
    let res = ResourceRef {
        boundary: w.boundary.clone(),
    };

    let rev1_key = enroll_human(&w, 21, Role::Reviewer).await;
    let rev2_key = enroll_human(&w, 22, Role::Reviewer).await;
    let rev1 = authn::authenticate(&w.store, &w.boundary, &rev1_key, ts(10))
        .await
        .unwrap();
    let rev2 = authn::authenticate(&w.store, &w.boundary, &rev2_key, ts(10))
        .await
        .unwrap();
    let rev1_auth = w
        .authorizer
        .decide_operation_audited(&w.store, &rev1, Operation::FindingsConfirm, &res, ts(10))
        .await
        .unwrap();
    let rev2_auth = w
        .authorizer
        .decide_operation_audited(&w.store, &rev2, Operation::FindingsConfirm, &res, ts(10))
        .await
        .unwrap();

    // Register prohibited & high-risk abstract entries (INV-65, INV-66).
    let prohibited = kg::register_policy_entry(
        &w.store,
        &auth_admin,
        PolicyEntryInput {
            code: "prohibited-op",
            description: "unapprovable class",
            read_only: true,
            disruption: DisruptionLevel::None,
            reversible: true,
            prohibited: true,
        },
        ts(10),
    )
    .await
    .unwrap();
    let high = kg::register_policy_entry(
        &w.store,
        &auth_admin,
        PolicyEntryInput {
            code: "high-drill",
            description: "reversible high-risk simulation metadata",
            read_only: false,
            disruption: DisruptionLevel::High,
            reversible: true,
            prohibited: false,
        },
        ts(10),
    )
    .await
    .unwrap();
    assert_eq!(high.risk_class, GovernanceRiskClass::High);

    // Bare IP rejected at proposal (INV-72).
    let bare_ip = kg::submit_proposal(
        &w.store,
        &auth_create,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &high.id,
            target_ref: "10.20.30.40",
            clearance_level: ClearanceLevel::Lab,
            window_start: ts(0),
            window_end: ts(100),
            roe_complete: true,
        },
        ts(10),
    )
    .await;
    assert!(matches!(
        bare_ip,
        Err(GovernanceError::Refused("bare-ip-target-refused"))
    ));

    // Prohibited class refused by ordered gate (INV-66, INV-73).
    let prop_proh = kg::submit_proposal(
        &w.store,
        &auth_create,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &prohibited.id,
            target_ref: "synthetic-a",
            clearance_level: ClearanceLevel::Lab,
            window_start: ts(0),
            window_end: ts(100),
            roe_complete: true,
        },
        ts(10),
    )
    .await
    .unwrap();
    // Read-only EngagementRead MUST be refused by evaluate_proposal (P5-F11).
    assert!(matches!(
        kg::evaluate_proposal(
            &w.store,
            &auth_read,
            &prop_proh.id,
            GovernanceMode::TeamServer,
            ts(15),
        )
        .await,
        Err(GovernanceError::WrongOperation { .. })
    ));
    let eval_proh = kg::evaluate_proposal(
        &w.store,
        &auth_confirm,
        &prop_proh.id,
        GovernanceMode::TeamServer,
        ts(15),
    )
    .await
    .unwrap();
    assert_eq!(eval_proh.status, ProposalStatus::Refused);
    assert_eq!(eval_proh.refusal_code.as_deref(), Some("prohibited-class"));

    // Local mode stops clearance level 2/3 at refused `production-requires-team-server` (INV-93, INV-103).
    let prop_prod = kg::submit_proposal(
        &w.store,
        &auth_create,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &high.id,
            target_ref: "owned-prod-sim",
            clearance_level: ClearanceLevel::OwnedProduction,
            window_start: ts(0),
            window_end: ts(100),
            roe_complete: true,
        },
        ts(10),
    )
    .await
    .unwrap();
    let eval_local = kg::evaluate_proposal(
        &w.store,
        &auth_confirm,
        &prop_prod.id,
        GovernanceMode::Local,
        ts(15),
    )
    .await
    .unwrap();
    assert_eq!(
        eval_local.refusal_code.as_deref(),
        Some("production-requires-team-server")
    );

    // Unreviewed legal template fails closed (INV-71).
    let unrev_tpl = kg::register_legal_template(
        &w.store,
        &auth_admin,
        "v1-draft",
        "terms",
        false,
        None,
        ts(10),
    )
    .await
    .unwrap();
    let bad_signoff =
        kg::record_legal_signoff(&w.store, &auth_admin, &unrev_tpl.id, &eng, ts(200), ts(10)).await;
    assert!(matches!(
        bad_signoff,
        Err(GovernanceError::Refused("template-lacks-counsel-review"))
    ));

    // Lab clearance with narrow risk cap Medium refuses High proposal (`risk-cap-exceeded`, INV-69).
    let prop_hi = kg::submit_proposal(
        &w.store,
        &auth_create,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &high.id,
            target_ref: "synthetic-hi",
            clearance_level: ClearanceLevel::Lab,
            window_start: ts(0),
            window_end: ts(100),
            roe_complete: true,
        },
        ts(10),
    )
    .await
    .unwrap();
    let _clr_med = kg::grant_clearance(
        &w.store,
        &auth_admin,
        ClearanceInput {
            engagement_id: &eng,
            level: ClearanceLevel::Lab,
            risk_cap: GovernanceRiskClass::Medium,
            legal_signoff_id: None,
            expires_at: ts(200),
        },
        ts(11),
    )
    .await
    .unwrap();
    let eval_cap = kg::evaluate_proposal(
        &w.store,
        &auth_confirm,
        &prop_hi.id,
        GovernanceMode::TeamServer,
        ts(15),
    )
    .await
    .unwrap();
    assert_eq!(eval_cap.refusal_code.as_deref(), Some("risk-cap-exceeded"));

    // Cross-engagement legal sign-off reuse MUST be refused (P5-F19).
    let other_eng = setup_eng(&w, "gov-other").await;
    let rev_tpl = kg::register_legal_template(
        &w.store,
        &auth_admin,
        "v1-reviewed",
        "reviewed terms",
        true,
        Some("counsel-ref-1"),
        ts(10),
    )
    .await
    .unwrap();
    let other_signoff = kg::record_legal_signoff(
        &w.store,
        &auth_admin,
        &rev_tpl.id,
        &other_eng,
        ts(200),
        ts(10),
    )
    .await
    .unwrap();
    assert!(matches!(
        kg::grant_clearance(
            &w.store,
            &auth_admin,
            ClearanceInput {
                engagement_id: &eng,
                level: ClearanceLevel::OwnedProduction,
                risk_cap: GovernanceRiskClass::High,
                legal_signoff_id: Some(&other_signoff.id),
                expires_at: ts(200),
            },
            ts(11),
        )
        .await,
        Err(GovernanceError::Refused(
            "legal-signoff-engagement-mismatch"
        ))
    ));

    // Invalid window_start >= window_end MUST be refused at submission (P5-F19).
    assert!(matches!(
        kg::submit_proposal(
            &w.store,
            &auth_create,
            ProposalInput {
                engagement_id: &eng,
                policy_entry_id: &high.id,
                target_ref: "synthetic-bad-window",
                clearance_level: ClearanceLevel::Lab,
                window_start: ts(100),
                window_end: ts(100),
                roe_complete: true,
            },
            ts(10),
        )
        .await,
        Err(GovernanceError::Refused("invalid-window"))
    ));

    // Fresh proposal because `prop_hi` is now terminal (`Refused`) and cannot be re-evaluated (P5-F19).
    assert!(matches!(
        kg::evaluate_proposal(
            &w.store,
            &auth_confirm,
            &prop_hi.id,
            GovernanceMode::TeamServer,
            ts(15),
        )
        .await,
        Err(GovernanceError::Refused("proposal-already-evaluated"))
    ));
    let prop_hi = kg::submit_proposal(
        &w.store,
        &auth_create,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &high.id,
            target_ref: "synthetic-hi-2",
            clearance_level: ClearanceLevel::Lab,
            window_start: ts(0),
            window_end: ts(100),
            roe_complete: true,
        },
        ts(12),
    )
    .await
    .unwrap();

    // Grant High clearance -> 1 approval insufficient -> self-approval refused -> duplicate refused -> 2 distinct approvals succeed & seal evidence (INV-67, INV-70).
    let _clr_hi = kg::grant_clearance(
        &w.store,
        &auth_admin,
        ClearanceInput {
            engagement_id: &eng,
            level: ClearanceLevel::Lab,
            risk_cap: GovernanceRiskClass::High,
            legal_signoff_id: None,
            expires_at: ts(200),
        },
        ts(12),
    )
    .await
    .unwrap();
    let self_auth = w.authorized(Operation::FindingsConfirm).await;
    assert!(matches!(
        kg::approve_proposal(&w.store, &self_auth, &prop_hi.id, ts(100), ts(15)).await,
        Err(GovernanceError::Refused("self-approval-forbidden"))
    ));
    let _a1 = kg::approve_proposal(&w.store, &rev1_auth, &prop_hi.id, ts(100), ts(15))
        .await
        .unwrap();
    assert!(matches!(
        kg::approve_proposal(&w.store, &rev1_auth, &prop_hi.id, ts(100), ts(15)).await,
        Err(GovernanceError::Refused("duplicate-approver"))
    ));
    let eval_one = kg::evaluate_proposal(
        &w.store,
        &auth_confirm,
        &prop_hi.id,
        GovernanceMode::TeamServer,
        ts(16),
    )
    .await
    .unwrap();
    assert_eq!(
        eval_one.refusal_code.as_deref(),
        Some("insufficient-human-approvals")
    );
    // Submit final fresh proposal with both distinct approvals and verify full evidence chain (P5-F03).
    let prop_ok = kg::submit_proposal(
        &w.store,
        &auth_create,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &high.id,
            target_ref: "synthetic-hi-ok",
            clearance_level: ClearanceLevel::Lab,
            window_start: ts(0),
            window_end: ts(100),
            roe_complete: true,
        },
        ts(16),
    )
    .await
    .unwrap();
    let _a1_ok = kg::approve_proposal(&w.store, &rev1_auth, &prop_ok.id, ts(100), ts(17))
        .await
        .unwrap();
    let _a2_ok = kg::approve_proposal(&w.store, &rev2_auth, &prop_ok.id, ts(100), ts(17))
        .await
        .unwrap();
    let eval_ok = kg::evaluate_proposal(
        &w.store,
        &auth_confirm,
        &prop_ok.id,
        GovernanceMode::TeamServer,
        ts(18),
    )
    .await
    .unwrap();
    assert_eq!(eval_ok.status, ProposalStatus::Approved);
    assert!(eval_ok.approval_evidence_seq.is_some());
    // Full evidence verification MUST succeed — canonical backing blob sealed atomically (P5-F03).
    let ev_check = corro_kernel::evidence::verify(
        &w.store,
        &w.boundary,
        &eng,
        &corro_kernel::evidence::VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await
    .unwrap();
    assert!(ev_check.broken.is_none(), "evidence broken: {ev_check:?}");
    // Re-evaluating an already approved proposal MUST be refused (`INV-67`, `P5-F19`).
    assert!(matches!(
        kg::evaluate_proposal(
            &w.store,
            &auth_confirm,
            &prop_ok.id,
            GovernanceMode::TeamServer,
            ts(19),
        )
        .await,
        Err(GovernanceError::Refused("proposal-already-evaluated"))
    ));
}

#[tokio::test]
async fn p3_halt_resume_fence_and_90d_synthetic_purge_with_legal_hold() {
    let w = world().await;
    let eng = setup_eng(&w, "gov-halt").await;
    let auth_admin = w.authorized(Operation::CredentialsManage).await;

    // Kill-switch halt -> stale epoch refused -> valid human resume clears halt (R-7, INV-83).
    assert!(!kg::is_boundary_halted(&w.store, &w.boundary).await.unwrap());
    let h1 = kg::trigger_halt(&w.store, &auth_admin, "drill halt", ts(10))
        .await
        .unwrap();
    let h2 = kg::trigger_halt(&w.store, &auth_admin, "drill halt 2", ts(11))
        .await
        .unwrap();
    assert!(kg::is_boundary_halted(&w.store, &w.boundary).await.unwrap());
    assert!(matches!(
        kg::authorize_resume(&w.store, &auth_admin, &h1.id, "stale", ts(12)).await,
        Err(GovernanceError::Refused("stale-halt-epoch"))
    ));
    let _r = kg::authorize_resume(&w.store, &auth_admin, &h2.id, "all clear", ts(13))
        .await
        .unwrap();
    assert!(!kg::is_boundary_halted(&w.store, &w.boundary).await.unwrap());

    // 90-day synthetic capture retention purge keeping hashes & honoring legal hold (INV-92, INV-104).
    let sim_id = kg::derive_simulation_run_id(&w.boundary, &eng, 7, ts(0)).unwrap();
    let cap = "synthetic-capture-payload";
    let cap_hash = sha256(cap.as_bytes());
    let hold = LegalHoldRecord {
        id: "hold-p3".to_owned(),
        subject_kind: "engagement".to_owned(),
        subject_id: eng.as_str().to_owned(),
        reason: "litigation hold".to_owned(),
        placed_by: w.operator.clone(),
        placed_at: ts(1),
        released_at: None,
    };
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutSimulationRun(SimulationRunRecord {
                    id: sim_id.clone(),
                    engagement_id: eng.clone(),
                    seed: 7,
                    is_simulated: true,
                    event_count: 1,
                    halted: false,
                    completed_at: Some(ts(0)),
                    capture_content: Some(cap.to_owned()),
                    capture_sha256: Some(cap_hash),
                    capture_purged_at: None,
                    summary_jcs: r#"{"is_simulated":true}"#.to_owned(),
                    created_at: ts(0),
                }))
                .with(Write::PutLegalHold(hold.clone())),
            AuditBuilder::new(
                &w.operator,
                "seed.sim",
                sim_id.as_str(),
                AuditOutcome::Recorded,
                ts(1),
            )
            .build(),
        )
        .await
        .unwrap();

    // Legal hold blocks purge even after 100 days.
    let after_100d = ts(100 * 86_400);
    assert!(matches!(
        kg::purge_expired_synthetic_captures(&w.store, &auth_admin, after_100d).await,
        Err(GovernanceError::Refused("legal-hold-blocks-purge"))
    ));

    // Release hold -> < 90 days does not purge -> >= 90 days purges content & keeps hash.
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutLegalHold(LegalHoldRecord {
                released_at: Some(ts(2)),
                ..hold
            })),
            AuditBuilder::new(
                &w.operator,
                "hold.release",
                "hold-p3",
                AuditOutcome::Allowed,
                ts(2),
            )
            .build(),
        )
        .await
        .unwrap();
    let after_89d = ts(89 * 86_400);
    assert_eq!(
        kg::purge_expired_synthetic_captures(&w.store, &auth_admin, after_89d)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        kg::purge_expired_synthetic_captures(&w.store, &auth_admin, after_100d)
            .await
            .unwrap(),
        1
    );
    let stored = w.store.simulation_runs(&w.boundary).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].is_simulated);
    assert!(stored[0].capture_content.is_none());
    assert_eq!(stored[0].capture_sha256, Some(cap_hash));
}
