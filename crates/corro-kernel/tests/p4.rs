//! Phase P4 kernel integration tests (`P4.1`–`P4.5`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{World, ts, world};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::identity::OperatorKey;
use corro_kernel::p4::IngestDetectionInput;
use corro_kernel::p4::{
    self, CloudPostureInput, EnrollAgentInput, IncidentTransition, ProposeResponseInput,
    ResponseVerificationOutcome, TelemetryEnvelope, UpdateManifestRef,
};
use corro_kernel::{EngagementPolicy, Operation, ResourceRef, authn, engagement as eng_service};
use corro_model::hash::to_hex;
use corro_model::{
    AuditDraft, AuditOutcome, ChainKind, CloudCheckStatus, CloudCoverageStatus, EngagementId,
    ErasureState, IncidentState, ResponseActionKind, ResponseBlastRadius, ResponseReversibility,
    ResponseState, RolloutState, SEVEN_YEARS_SECONDS, SignalSeverity, UtcTimestamp, sha256,
};
use corro_store::{
    AupAcceptance, CredentialKind, CredentialRecord, FindingUpsert, PrincipalKind, PrincipalRecord,
    Role, RoleBinding, ScanRunRecord, ScanStatus, Store, UnitOfWork, UpdateManifestRecord, Write,
};
use serde_json::json;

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

async fn auth_key(
    w: &World,
    key: &OperatorKey,
    op: Operation,
    now: UtcTimestamp,
) -> corro_kernel::Authorized {
    let authed = authn::authenticate(&w.store, &w.boundary, key, now)
        .await
        .unwrap();
    w.authorizer
        .decide_operation_audited(
            &w.store,
            &authed,
            op,
            &ResourceRef {
                boundary: w.boundary.clone(),
            },
            now,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn p4_1_fleet_enrollment_revocation_signed_telemetry_and_canary_rollout() {
    let w = world().await;
    let creds = w.authorized(Operation::CredentialsManage).await;
    let (_tok, raw_secret) = p4::issue_enrollment_token(&w.store, &creds, "canary", 600, ts(1))
        .await
        .unwrap();
    let agent_key = OperatorKey::generate().unwrap();
    let pub_hex = to_hex(&agent_key.public_key());
    let cert_fp = sha256(b"agent-cert-1");
    let agent = p4::enroll_agent(
        &w.store,
        &w.boundary,
        &w.operator,
        EnrollAgentInput {
            raw_token: &raw_secret,
            version: "1.0.0",
            version_floor: Some("1.0.0"),
            cert_serial: "aa01",
            cert_fingerprint: cert_fp,
            public_key_hex: &pub_hex,
        },
        ts(2),
    )
    .await
    .unwrap();

    // Replay of one-time enrollment token MUST fail.
    let replay = p4::enroll_agent(
        &w.store,
        &w.boundary,
        &w.operator,
        EnrollAgentInput {
            raw_token: &raw_secret,
            version: "1.0.0",
            version_floor: None,
            cert_serial: "aa02",
            cert_fingerprint: sha256(b"agent-cert-2"),
            public_key_hex: &pub_hex,
        },
        ts(3),
    )
    .await;
    assert!(matches!(
        replay,
        Err(p4::P4Error::Refused("enrollment-token-already-used"))
    ));

    // Signed telemetry accepted; replay seq & tampered signature rejected.
    let payload = r#"{"cpu":12}"#;
    let digest = p4::telemetry_digest(&agent.id, 1, ts(4), payload).unwrap();
    let sig_hex = to_hex(&agent_key.sign_raw(digest.as_bytes()));
    p4::verify_and_record_telemetry(
        &w.store,
        &w.boundary,
        &w.operator,
        TelemetryEnvelope {
            agent_id: &agent.id,
            peer_cert_fp: &cert_fp,
            seq: 1,
            payload_jcs: payload,
            signature_hex: &sig_hex,
            occurred_at: ts(4),
        },
        ts(4),
    )
    .await
    .unwrap();
    assert!(matches!(
        p4::verify_and_record_telemetry(
            &w.store,
            &w.boundary,
            &w.operator,
            TelemetryEnvelope {
                agent_id: &agent.id,
                peer_cert_fp: &cert_fp,
                seq: 1,
                payload_jcs: payload,
                signature_hex: &sig_hex,
                occurred_at: ts(4),
            },
            ts(5)
        )
        .await,
        Err(p4::P4Error::Refused("telemetry-replay-seq"))
    ));
    let bad_sig = "00".repeat(64);
    assert!(matches!(
        p4::verify_and_record_telemetry(
            &w.store,
            &w.boundary,
            &w.operator,
            TelemetryEnvelope {
                agent_id: &agent.id,
                peer_cert_fp: &cert_fp,
                seq: 2,
                payload_jcs: payload,
                signature_hex: &bad_sig,
                occurred_at: ts(5),
            },
            ts(5)
        )
        .await,
        Err(p4::P4Error::Refused("invalid-telemetry-signature"))
    ));

    // Signed update manifest verifies, supports chained key rotation, and blocks untrusted key bypass (P5-F06).
    let signer = OperatorKey::generate().unwrap();
    let rotated = OperatorKey::generate().unwrap();
    let mut trusted = BTreeMap::new();
    trusted.insert("k1".to_owned(), to_hex(&signer.public_key()));
    let up_dig = p4::update_manifest_digest("1.1.0", "k1", None, &sha256(b"bin")).unwrap();
    let up_manifest = UpdateManifestRecord {
        id: corro_model::UpdateManifestId::derive(&json!({"v": "1.1.0"})).unwrap(),
        version: "1.1.0".to_owned(),
        key_id: "k1".to_owned(),
        previous_key_id: None,
        artifact_sha256: sha256(b"bin"),
        payload_jcs: "{}".to_owned(),
        signature_hex: to_hex(&signer.sign_raw(up_dig.as_bytes())),
        signer_pubkey_hex: to_hex(&signer.public_key()),
        created_at: ts(5),
    };
    assert!(p4::verify_update_manifest("1.0.0", &trusted, &up_manifest).is_ok());
    assert!(matches!(
        p4::verify_update_manifest("1.2.0", &trusted, &up_manifest),
        Err(p4::P4Error::Refused("update-downgrade-rejected"))
    ));
    let k2_pub = to_hex(&rotated.public_key());
    let rot_dig = p4::update_manifest_rotation_digest(
        "1.2.0",
        "k1",
        None,
        &sha256(b"bin2"),
        Some("k2"),
        Some(&k2_pub),
    )
    .unwrap();
    let rot_manifest = UpdateManifestRecord {
        id: corro_model::UpdateManifestId::derive(&json!({"v": "1.2.0"})).unwrap(),
        version: "1.2.0".to_owned(),
        key_id: "k1".to_owned(),
        previous_key_id: None,
        artifact_sha256: sha256(b"bin2"),
        payload_jcs: json!({"next_key_id": "k2", "next_pubkey_hex": k2_pub}).to_string(),
        signature_hex: to_hex(&signer.sign_raw(rot_dig.as_bytes())),
        signer_pubkey_hex: to_hex(&signer.public_key()),
        created_at: ts(6),
    };
    let next_dig = p4::update_manifest_digest("1.3.0", "k2", Some("k1"), &sha256(b"bin3")).unwrap();
    let next_manifest = UpdateManifestRecord {
        id: corro_model::UpdateManifestId::derive(&json!({"v": "1.3.0"})).unwrap(),
        version: "1.3.0".to_owned(),
        key_id: "k2".to_owned(),
        previous_key_id: Some("k1".to_owned()),
        artifact_sha256: sha256(b"bin3"),
        payload_jcs: "{}".to_owned(),
        signature_hex: to_hex(&rotated.sign_raw(next_dig.as_bytes())),
        signer_pubkey_hex: k2_pub.clone(),
        created_at: ts(7),
    };
    // Untrusted k2 cannot bypass trust root merely by naming previous_key_id = k1.
    assert!(matches!(
        p4::verify_update_manifest("1.2.0", &trusted, &next_manifest),
        Err(p4::P4Error::Refused("untrusted-update-signer"))
    ));
    let chain_keys = p4::verify_update_manifest_chain(
        "1.0.0",
        &trusted,
        &[up_manifest, rot_manifest, next_manifest],
    )
    .unwrap();
    assert_eq!(chain_keys.get("k2"), Some(&k2_pub));
    let _ = UpdateManifestRef {
        current_version: "1.0.0",
        target_version: "1.1.0",
        key_id: "k1",
        previous_key_id: None,
        next_key_id: None,
        next_pubkey_hex: None,
        artifact_sha256: &sha256(b"bin"),
        signer_pubkey_hex: &to_hex(&signer.public_key()),
        signature_hex: "",
    };

    // Canary rollout refuses empty canary group & downgrade, supports pause/resume, and auto-halts on unhealthy canary (P5-F17).
    assert!(matches!(
        p4::create_rollout_plan(&w.store, &creds, "1.0.0", "1.1.0", "1.0.0", &[], ts(6)).await,
        Err(p4::P4Error::Refused("canary-group-required"))
    ));
    let plan = p4::create_rollout_plan(
        &w.store,
        &creds,
        "1.0.0",
        "1.1.0",
        "1.0.0",
        &["canary".to_owned()],
        ts(6),
    )
    .await
    .unwrap();
    let paused = p4::pause_rollout(&w.store, &creds, &plan.id, "operator check", ts(6))
        .await
        .unwrap();
    assert_eq!(paused.state, RolloutState::Paused);
    assert!(matches!(
        p4::promote_rollout(&w.store, &creds, &plan.id, ts(6)).await,
        Err(p4::P4Error::Refused("rollout-paused"))
    ));
    let resumed = p4::resume_paused_rollout(&w.store, &creds, &plan.id, "ok to continue", ts(7))
        .await
        .unwrap();
    assert_eq!(resumed.state, RolloutState::Canary);
    let mut unhealthy = agent.clone();
    unhealthy.healthy = false;
    unhealthy.health_reason = Some("crash-loop".to_owned());
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::UpsertAgent(unhealthy)),
            AuditDraft::new(
                w.operator.clone(),
                "test.unhealthy",
                agent.id.as_str(),
                AuditOutcome::Recorded,
                ts(7),
            ),
        )
        .await
        .unwrap();
    let halted = p4::evaluate_rollout_health(&w.store, &w.boundary, &w.operator, &plan.id, ts(8))
        .await
        .unwrap();
    assert_eq!(halted.state, RolloutState::Halted);
    assert!(matches!(
        p4::promote_rollout(&w.store, &creds, &plan.id, ts(9)).await,
        Err(p4::P4Error::Refused("rollout-halted"))
    ));

    // Certificate revocation blocks both telemetry AND re-enrollment permanently (P5-F17).
    p4::revoke_agent_certificate(&w.store, &creds, &agent.id, "compromise", ts(10))
        .await
        .unwrap();
    assert!(matches!(
        p4::verify_and_record_telemetry(
            &w.store,
            &w.boundary,
            &w.operator,
            TelemetryEnvelope {
                agent_id: &agent.id,
                peer_cert_fp: &cert_fp,
                seq: 2,
                payload_jcs: payload,
                signature_hex: &sig_hex,
                occurred_at: ts(11),
            },
            ts(11)
        )
        .await,
        Err(p4::P4Error::Refused("agent-cert-revoked"))
    ));
    let (_tok2, raw_secret2) = p4::issue_enrollment_token(&w.store, &creds, "canary", 600, ts(11))
        .await
        .unwrap();
    assert!(matches!(
        p4::enroll_agent(
            &w.store,
            &w.boundary,
            &w.operator,
            EnrollAgentInput {
                raw_token: &raw_secret2,
                version: "1.0.0",
                version_floor: Some("1.0.0"),
                cert_serial: "aa01",
                cert_fingerprint: cert_fp,
                public_key_hex: &pub_hex,
            },
            ts(12),
        )
        .await,
        Err(p4::P4Error::Refused("agent-cert-revoked"))
    ));
}

#[tokio::test]
async fn p4_2_detection_custody_deterministic_correlation_poison_pill_and_incidents() {
    let w = world().await;
    let eng = setup_eng(&w, "p4-det").await;
    p4::ingest_detection(
        &w.store,
        &w.boundary,
        &w.operator,
        IngestDetectionInput {
            engagement_id: &eng,
            agent_id: None,
            source_event_id: "src-1",
            event_kind: "process.anomaly",
            severity: SignalSeverity::Medium,
            payload: json!({"correlation_key": "host-a", "token": "super-secret-value"}),
            occurred_at: ts(10),
        },
        ts(10),
    )
    .await
    .unwrap();
    p4::ingest_detection(
        &w.store,
        &w.boundary,
        &w.operator,
        IngestDetectionInput {
            engagement_id: &eng,
            agent_id: None,
            source_event_id: "src-poison",
            event_kind: "poison.malformed",
            severity: SignalSeverity::Low,
            payload: json!({"bad": true}),
            occurred_at: ts(11),
        },
        ts(11),
    )
    .await
    .unwrap();
    p4::ingest_detection(
        &w.store,
        &w.boundary,
        &w.operator,
        IngestDetectionInput {
            engagement_id: &eng,
            agent_id: None,
            source_event_id: "src-2",
            event_kind: "file.integrity",
            severity: SignalSeverity::High,
            payload: json!({"correlation_key": "host-a"}),
            occurred_at: ts(12),
        },
        ts(12),
    )
    .await
    .unwrap();

    let dets = w.store.detections(&w.boundary, &eng).await.unwrap();
    assert_eq!(dets.len(), 3);
    assert!(!dets[0].payload_jcs.contains("super-secret-value"));
    assert_eq!(
        w.store
            .evidence_links(&w.boundary, &eng, 1, 10)
            .await
            .unwrap()
            .len(),
        3
    );

    let pass1 = p4::correlate_detections(&w.store, &w.boundary, &eng, &w.operator, 2, ts(13))
        .await
        .unwrap();
    assert_eq!(pass1.processed, 1);
    assert_eq!(pass1.dead_lettered, 1);
    assert_eq!(pass1.deferred_storm, 1);

    let pass2 = p4::correlate_detections(&w.store, &w.boundary, &eng, &w.operator, 10, ts(14))
        .await
        .unwrap();
    assert_eq!(pass2.processed, 1);
    assert_eq!(pass2.dead_lettered, 0);
    assert_eq!(pass2.deferred_storm, 0);

    let incidents = w.store.incidents(&w.boundary, &eng).await.unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].detection_count, 2);
    assert_eq!(incidents[0].risk, SignalSeverity::High);

    let triage_auth = w.authorized(Operation::FindingsTriage).await;
    assert!(matches!(
        p4::transition_incident(
            &w.store,
            &triage_auth,
            IncidentTransition {
                engagement_id: &eng,
                incident_id: &incidents[0].id,
                next_state: IncidentState::Closed,
                disposition: None,
                note: "skip invalid",
            },
            ts(15),
        )
        .await,
        Err(p4::P4Error::Refused("invalid-incident-transition"))
    ));
    assert!(matches!(
        p4::transition_incident(
            &w.store,
            &triage_auth,
            IncidentTransition {
                engagement_id: &eng,
                incident_id: &incidents[0].id,
                next_state: IncidentState::Acknowledged,
                disposition: None,
                note: "backdated",
            },
            ts(5),
        )
        .await,
        Err(p4::P4Error::Refused("backdated-incident-event"))
    ));
    let acked = p4::transition_incident(
        &w.store,
        &triage_auth,
        IncidentTransition {
            engagement_id: &eng,
            incident_id: &incidents[0].id,
            next_state: IncidentState::Acknowledged,
            disposition: Some("investigating"),
            note: "triaged",
        },
        ts(15),
    )
    .await
    .unwrap();
    assert_eq!(acked.state, IncidentState::Acknowledged);
    // Close incident and correlate a new detection -> must reopen to UnderInvestigation (P5-F22).
    let inv = p4::transition_incident(
        &w.store,
        &triage_auth,
        IncidentTransition {
            engagement_id: &eng,
            incident_id: &incidents[0].id,
            next_state: IncidentState::UnderInvestigation,
            disposition: None,
            note: "investigate",
        },
        ts(16),
    )
    .await
    .unwrap();
    let closed = p4::transition_incident(
        &w.store,
        &triage_auth,
        IncidentTransition {
            engagement_id: &eng,
            incident_id: &inv.id,
            next_state: IncidentState::Closed,
            disposition: Some("resolved"),
            note: "closed",
        },
        ts(17),
    )
    .await
    .unwrap();
    assert_eq!(closed.state, IncidentState::Closed);
    p4::ingest_detection(
        &w.store,
        &w.boundary,
        &w.operator,
        IngestDetectionInput {
            engagement_id: &eng,
            agent_id: None,
            source_event_id: "src-reopen",
            event_kind: "process.anomaly",
            severity: SignalSeverity::Critical,
            payload: json!({"correlation_key": "host-a"}),
            occurred_at: ts(18),
        },
        ts(18),
    )
    .await
    .unwrap();
    p4::correlate_detections(&w.store, &w.boundary, &eng, &w.operator, 10, ts(19))
        .await
        .unwrap();
    let reopened = w.store.incidents(&w.boundary, &eng).await.unwrap();
    assert_eq!(reopened[0].state, IncidentState::UnderInvestigation);
    assert_eq!(reopened[0].reopen_count, 1);

    // Deterministic replay check (INV-79): identical stream in two fresh stores
    // (including a late-arriving detection) yields identical incident IDs, counts, and timelines.
    let mut replay_ids = Vec::new();
    let mut replay_timelines = Vec::new();
    for _ in 0..2 {
        let rw = world().await;
        let reng = setup_eng(&rw, "replay-eng").await;
        for (src, kind, sev, occ, recv) in [
            (
                "r-1",
                "process.anomaly",
                SignalSeverity::Medium,
                ts(20),
                ts(21),
            ),
            (
                "r-late",
                "file.integrity",
                SignalSeverity::Critical,
                ts(18),
                ts(22),
            ),
        ] {
            p4::ingest_detection(
                &rw.store,
                &rw.boundary,
                &rw.operator,
                IngestDetectionInput {
                    engagement_id: &reng,
                    agent_id: None,
                    source_event_id: src,
                    event_kind: kind,
                    severity: sev,
                    payload: json!({"correlation_key": "svc-x"}),
                    occurred_at: occ,
                },
                recv,
            )
            .await
            .unwrap();
        }
        p4::correlate_detections(&rw.store, &rw.boundary, &reng, &rw.operator, 50, ts(25))
            .await
            .unwrap();
        let incs = rw.store.incidents(&rw.boundary, &reng).await.unwrap();
        assert_eq!(incs.len(), 1);
        let evs = rw
            .store
            .incident_events(&rw.boundary, &incs[0].id)
            .await
            .unwrap();
        replay_ids.push(incs[0].id.clone());
        replay_timelines.push((
            incs[0].state,
            incs[0].risk,
            incs[0].detection_count,
            evs.into_iter()
                .map(|e| (e.seq, e.event_kind, e.to_state, e.occurred_at))
                .collect::<Vec<_>>(),
        ));
    }
    assert_eq!(replay_ids[0], replay_ids[1]);
    assert_eq!(replay_timelines[0], replay_timelines[1]);
}

#[tokio::test]
async fn p4_3_4_5_response_applied_ne_verified_halt_fence_cloud_and_erasure_tombstone() {
    let w = world().await;
    let eng = setup_eng(&w, "p4-resp").await;
    let rev_key = enroll_human(&w, 91, Role::Reviewer).await;
    let create_auth = w.authorized(Operation::EngagementCreate).await;
    let confirm_rev = auth_key(&w, &rev_key, Operation::FindingsConfirm, ts(10)).await;
    let creds_auth = w.authorized(Operation::CredentialsManage).await;
    let confirm_admin = w.authorized(Operation::FindingsConfirm).await;

    let op = p4::propose_response(
        &w.store,
        &create_auth,
        ProposeResponseInput {
            engagement_id: &eng,
            incident_id: None,
            action_kind: ResponseActionKind::IsolateNetworkFixture,
            target_ref: "fixture-host-1",
            reversal_params: json!({"restore": true}),
            blast_radius: ResponseBlastRadius::SingleFixture,
            reversibility: ResponseReversibility::Reversible,
            idempotency_key: "resp-1",
        },
        ts(2),
    )
    .await
    .unwrap();
    assert!(matches!(
        p4::approve_response(&w.store, &confirm_admin, &op.id, ts(3)).await,
        Err(p4::P4Error::Refused("self-approval-forbidden"))
    ));
    let approved = p4::approve_response(&w.store, &confirm_rev, &op.id, ts(3))
        .await
        .unwrap();
    assert_eq!(approved.state, ResponseState::Approved);
    let applied = p4::apply_response_fixture(&w.store, &creds_auth, &op.id, ts(4))
        .await
        .unwrap();
    assert_eq!(applied.state, ResponseState::Applied);
    assert!(applied.verified_at.is_none());
    let manual = p4::verify_response_outcome(
        &w.store,
        &confirm_rev,
        &op.id,
        ResponseVerificationOutcome::Ambiguous {
            auto_rollback: false,
        },
        "inconclusive probe",
        ts(5),
    )
    .await
    .unwrap();
    assert_eq!(manual.state, ResponseState::ManualInterventionRequired);
    let rolled = p4::rollback_response(&w.store, &creds_auth, &op.id, "safe revert", ts(6))
        .await
        .unwrap();
    assert_eq!(rolled.state, ResponseState::RolledBack);

    let op2 = p4::propose_response(
        &w.store,
        &create_auth,
        ProposeResponseInput {
            engagement_id: &eng,
            incident_id: None,
            action_kind: ResponseActionKind::StopProcessFixture,
            target_ref: "fixture-proc-2",
            reversal_params: json!({"restart": true}),
            blast_radius: ResponseBlastRadius::SingleFixture,
            reversibility: ResponseReversibility::Reversible,
            idempotency_key: "resp-2",
        },
        ts(7),
    )
    .await
    .unwrap();
    p4::approve_response(&w.store, &confirm_rev, &op2.id, ts(8))
        .await
        .unwrap();
    p4::advance_response_halt_fence(&w.store, &creds_auth, true, "emergency", ts(9))
        .await
        .unwrap();
    assert!(matches!(
        p4::apply_response_fixture(&w.store, &creds_auth, &op2.id, ts(10)).await,
        Err(p4::P4Error::Refused("response-halted"))
    ));
    p4::advance_response_halt_fence(&w.store, &creds_auth, false, "all-clear", ts(11))
        .await
        .unwrap();
    assert!(matches!(
        p4::apply_response_fixture(&w.store, &creds_auth, &op2.id, ts(12)).await,
        Err(p4::P4Error::Refused("stale-halt-fence-epoch"))
    ));

    assert!(matches!(
        p4::evaluate_cloud_posture_snapshot(
            &w.store,
            &create_auth,
            CloudPostureInput {
                engagement_id: &eng,
                provider: "aws-fixture",
                operation_name: "delete_bucket",
                snapshot: &json!({}),
                captured_at: ts(12),
            },
            ts(12)
        )
        .await,
        Err(p4::P4Error::Refused("cloud-operation-not-allowlisted"))
    ));
    assert!(matches!(
        p4::evaluate_cloud_posture_snapshot(
            &w.store,
            &create_auth,
            CloudPostureInput {
                engagement_id: &eng,
                provider: "aws-fixture",
                operation_name: "read_iam_policies",
                snapshot: &json!({"secret_access_key": "AKIA-NOPE"}),
                captured_at: ts(12),
            },
            ts(12),
        )
        .await,
        Err(p4::P4Error::Refused("cloud-credential-in-snapshot"))
    ));
    // Claimed `complete` coverage containing an Unknown check downgrades to `partial` (INV-100, P5-F22).
    let (snap, res) = p4::evaluate_cloud_posture_snapshot(
        &w.store,
        &create_auth,
        CloudPostureInput {
            engagement_id: &eng,
            provider: "aws-fixture",
            operation_name: "read_iam_policies",
            snapshot: &json!({
                "coverage": "complete",
                "resources": [
                    {"id": "user/a", "mfa_enabled": false},
                    {"id": "user/b"}
                ]
            }),
            captured_at: ts(12),
        },
        ts(12),
    )
    .await
    .unwrap();
    assert_eq!(snap.coverage_status, CloudCoverageStatus::Partial);
    assert_eq!(res[0].status, CloudCheckStatus::Fail);
    assert_eq!(res[1].status, CloudCheckStatus::Unknown);

    let run_id = corro_model::ScanRunId::derive(&json!({"engagement": eng, "ordinal": 1})).unwrap();
    let fnd_id =
        corro_model::FindingId::derive(&json!({"engagement": eng, "dedup_key": "dep:x"})).unwrap();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutScanRun(ScanRunRecord {
                    id: run_id.clone(),
                    engagement: eng.clone(),
                    ordinal: 1,
                    target: "/src".to_owned(),
                    status: ScanStatus::Running,
                    admitted_at: ts(1),
                    finished_at: None,
                    run_manifest_sha256: None,
                    coverage_status: None,
                }))
                .with(Write::UpsertFindings {
                    engagement: eng.clone(),
                    scan_run: run_id,
                    findings: vec![FindingUpsert::dependency(fnd_id, "dep:x".to_owned())],
                }),
            AuditDraft::new(
                w.operator.clone(),
                "seed.fnd",
                "dep:x",
                AuditOutcome::Recorded,
                ts(13),
            ),
        )
        .await
        .unwrap();

    assert!(matches!(
        p4::execute_projection_erasure(
            &w.store,
            &creds_auth,
            "engagement",
            eng.as_str(),
            |_, _, _| Err("hold db offline".to_owned()),
            ts(14),
        )
        .await,
        Err(p4::P4Error::Refused("legal-hold-check-failed"))
    ));
    let hold = p4::place_legal_hold(
        &w.store,
        &creds_auth,
        "engagement",
        eng.as_str(),
        "litigation",
        ts(15),
    )
    .await
    .unwrap();
    assert!(matches!(
        p4::execute_projection_erasure(
            &w.store,
            &creds_auth,
            "engagement",
            eng.as_str(),
            p4::active_hold_matches,
            ts(16),
        )
        .await,
        Err(p4::P4Error::Refused("legal-hold-active"))
    ));
    p4::release_legal_hold(&w.store, &creds_auth, &hold.id, ts(17))
        .await
        .unwrap();
    let erased = p4::execute_projection_erasure(
        &w.store,
        &creds_auth,
        "engagement",
        eng.as_str(),
        p4::active_hold_matches,
        ts(18),
    )
    .await
    .unwrap();
    assert_eq!(erased.state, ErasureState::Completed);
    assert_eq!(
        w.store
            .evidence_links(&w.boundary, &eng, 1, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let retry = p4::execute_projection_erasure(
        &w.store,
        &creds_auth,
        "engagement",
        eng.as_str(),
        p4::active_hold_matches,
        ts(19),
    )
    .await
    .unwrap();
    assert_eq!(retry.id, erased.id);
    assert_eq!(retry.attempts, erased.attempts);

    // Interrupted erasure retry (INV-92): seed a Failed erasure record (attempts=1),
    // re-run execute_projection_erasure on a fresh engagement -> transitions to Completed (attempts=2)
    // while evidence_link and audit_link remain intact.
    let eng2 = setup_eng(&w, "p4-retry").await;
    let failed_id = corro_model::ErasureId::derive(&json!({
        "boundary": w.boundary,
        "subject_kind": "engagement",
        "subject_id": eng2.as_str(),
    }))
    .unwrap();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::UpsertErasureRecord(corro_store::ErasureRecord {
                id: failed_id.clone(),
                subject_kind: "engagement".to_owned(),
                subject_id: eng2.as_str().to_owned(),
                scope: "derived-projections".to_owned(),
                state: ErasureState::Failed,
                rows_erased: 0,
                attempts: 1,
                last_error: Some("simulated crash mid-purge".to_owned()),
                requested_by: w.operator.clone(),
                requested_at: ts(18),
                completed_at: None,
            })),
            AuditDraft::new(
                w.operator.clone(),
                "seed.failed_erasure",
                failed_id.as_str(),
                AuditOutcome::Recorded,
                ts(18),
            ),
        )
        .await
        .unwrap();
    let audit_before = w.store.audit_head(&w.boundary).await.unwrap().unwrap();
    let resumed = p4::execute_projection_erasure(
        &w.store,
        &creds_auth,
        "engagement",
        eng2.as_str(),
        p4::active_hold_matches,
        ts(19),
    )
    .await
    .unwrap();
    assert_eq!(resumed.id, failed_id);
    assert_eq!(resumed.state, ErasureState::Completed);
    assert_eq!(resumed.attempts, 2);
    let audit_after = w.store.audit_head(&w.boundary).await.unwrap().unwrap();
    assert_eq!(audit_after.seq, audit_before.seq + 1);

    let foreign_signer = OperatorKey::generate().unwrap();
    let too_recent = ts(20);
    assert!(matches!(
        p4::expire_chain_after_seven_years(
            &w.store,
            &creds_auth,
            &w.operator_key,
            ChainKind::Evidence,
            Some(&eng),
            too_recent,
            ts(20),
        )
        .await,
        Err(p4::P4Error::Refused("chain-retention-floor-seven-years"))
    ));
    let later = UtcTimestamp::from_unix_micros(
        ts(20).unix_micros() + (SEVEN_YEARS_SECONDS + 10) * 1_000_000,
    )
    .unwrap();
    let creds_later = auth_key(&w, &w.operator_key, Operation::CredentialsManage, later).await;
    // Unowned signer MUST be refused (P5-F05).
    assert!(matches!(
        p4::expire_chain_after_seven_years(
            &w.store,
            &creds_later,
            &foreign_signer,
            ChainKind::Evidence,
            Some(&eng),
            ts(20),
            later,
        )
        .await,
        Err(p4::P4Error::Refused("untrusted-expiry-signer"))
    ));
    // Chain containing a link newer than cutoff_at MUST be refused (P5-F05).
    assert!(matches!(
        p4::expire_chain_after_seven_years(
            &w.store,
            &creds_later,
            &w.operator_key,
            ChainKind::Evidence,
            Some(&eng),
            ts(11),
            later,
        )
        .await,
        Err(p4::P4Error::Refused("chain-contains-unexpired-links"))
    ));
    // Engagement legal hold blocks Evidence chain expiry (P5-F05).
    let ev_hold = p4::place_legal_hold(
        &w.store,
        &creds_later,
        "engagement",
        eng.as_str(),
        "audit hold",
        later,
    )
    .await
    .unwrap();
    assert!(matches!(
        p4::expire_chain_after_seven_years(
            &w.store,
            &creds_later,
            &w.operator_key,
            ChainKind::Evidence,
            Some(&eng),
            ts(20),
            later,
        )
        .await,
        Err(p4::P4Error::Refused("legal-hold-active"))
    ));
    p4::release_legal_hold(&w.store, &creds_later, &ev_hold.id, later)
        .await
        .unwrap();
    let (tb, cp) = p4::expire_chain_after_seven_years(
        &w.store,
        &creds_later,
        &w.operator_key,
        ChainKind::Evidence,
        Some(&eng),
        ts(20),
        later,
    )
    .await
    .unwrap();
    let mut keys = BTreeSet::new();
    keys.insert(to_hex(&w.operator_key.public_key()));
    assert!(p4::verify_tombstone_and_checkpoint(&tb, &cp, &keys));
    keys.clear();
    assert!(!p4::verify_tombstone_and_checkpoint(&tb, &cp, &keys));
}
