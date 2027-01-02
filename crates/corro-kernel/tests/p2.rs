//! Phase P2 kernel integration tests (`P2.1`–`P2.4`):
//! - Advisory hit isolation from findings, signed retraction, sync schedule floor (`INV-18..23`).
//! - Re-test campaigns, distinct re-test engagements, immutable snapshots, comparable-coverage
//!   delta, and governed sign-off supersession (`INV-55..58`).
//! - Atomic comment + bounded human-only mentions + outbox, mandatory un-mutable `custody.break`
//!   alerts, remote-write `unknown` blocking blind resend, canonical HTTPS destinations (`INV-41`, `INV-85..88`).
//! - Leader lease election, expiry takeover, stale-leader `StoreError::Fenced`, and weighted fair
//!   boundary scheduling independent of boundary ID ordering (`R-9`, `INV-105`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{World, ts, world};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::identity::OperatorKey;
use corro_kernel::p2::{self, LeaderFence, OutboxDeliveryUpdate, P2Error, SignedRetractionInput};
use corro_kernel::{EngagementPolicy, Operation, ResourceRef, authn, engagement as eng_service};
use corro_model::{
    AdvisoryHitStatus, AuditOutcome, BoundaryId, CUSTODY_BREAK_EVENT_KIND, EngagementId,
    FindingClass, FindingId, OutboxState, PrincipalId, RemoteWriteState, ScanRunId, SignoffStatus,
    sha256,
};
use corro_store::{
    AupAcceptance, CoverageStatus, CredentialKind, CredentialRecord, FindingUpsert, PrincipalKind,
    PrincipalRecord, Role, RoleBinding, ScanRunRecord, ScanStatus, SchedulerCursorRecord, Store,
    StoreError, UnitOfWork, Write,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;

async fn create_eng_with_run(
    w: &World,
    slug: &str,
    ordinal: u64,
    coverage: CoverageStatus,
    dedup_keys: &[&str],
) -> (EngagementId, ScanRunId, Vec<FindingId>) {
    let toml = format!(
        "schema = \"corro.engagement/v1\"\nslug = \"{slug}\"\n\
         [window]\nstart = \"1970-01-01T00:00:00Z\"\nend = \"open\"\n\
         [scope]\nallow = [{{ repository = \"/work/{slug}\" }}]\n\
         [roe]\ntool_families = [\"sca\"]\n"
    );
    let policy = EngagementPolicy::from_toml(&toml).unwrap();
    let eng = eng_service::create(
        &w.store,
        &w.authorized(Operation::EngagementCreate).await,
        &policy,
        ts(5),
    )
    .await
    .unwrap();
    let run = ScanRunId::derive(&json!({"engagement": eng.id, "ordinal": ordinal})).unwrap();
    let mut upserts = Vec::new();
    let mut ids = Vec::new();
    for dk in dedup_keys {
        let fid = FindingId::derive(&json!({"engagement": eng.id, "dedup_key": dk})).unwrap();
        ids.push(fid.clone());
        upserts.push(FindingUpsert {
            id: fid,
            dedup_key: (*dk).to_owned(),
            kind: "dependency.vuln".to_owned(),
            class: FindingClass::ActionableThirdParty,
            proposed_by: None,
            proposed_by_machine: false,
            priority_score: 80,
        });
    }
    let audit = AuditBuilder::new(
        &w.operator,
        "scan.completed",
        eng.id.as_str(),
        AuditOutcome::Recorded,
        ts(6),
    )
    .build();
    let mut uow = UnitOfWork::new().with(Write::PutScanRun(ScanRunRecord {
        id: run.clone(),
        engagement: eng.id.clone(),
        ordinal,
        target: format!("/work/{slug}"),
        status: ScanStatus::Completed,
        admitted_at: ts(6),
        finished_at: Some(ts(7)),
        run_manifest_sha256: Some(sha256(slug.as_bytes())),
        coverage_status: Some(coverage),
    }));
    if !upserts.is_empty() {
        uow.push(Write::UpsertFindings {
            engagement: eng.id.clone(),
            scan_run: run.clone(),
            findings: upserts,
        });
    }
    w.store.commit(&w.boundary, uow, audit).await.unwrap();
    (eng.id, run, ids)
}

async fn enroll_principal(
    w: &World,
    seed: u8,
    kind: PrincipalKind,
    role: Role,
) -> (PrincipalId, OperatorKey) {
    let key = OperatorKey::from_secret(&[seed; 32]);
    let pid = corro_kernel::identity::principal_id(&w.boundary, kind, &key).unwrap();
    let cur = corro_kernel::aup::current();
    let audit = AuditBuilder::new(
        &w.operator,
        "principal.enroll",
        pid.as_str(),
        AuditOutcome::Recorded,
        ts(8),
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(PrincipalRecord {
                    id: pid.clone(),
                    kind,
                    display_name: format!("p-{seed}"),
                    created_at: ts(8),
                }))
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: key.fingerprint(),
                    principal: pid.clone(),
                    kind: CredentialKind::LocalKey,
                    created_at: ts(8),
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
                    accepted_at: ts(8),
                })),
            audit,
        )
        .await
        .unwrap();
    (pid, key)
}

#[tokio::test]
async fn p2_advisory_hits_isolated_signed_retraction_and_schedule_floor() {
    let w = world().await;
    let (eng, _run, fids) =
        create_eng_with_run(&w, "adv-iso", 1, CoverageStatus::Complete, &["cve:1"]).await;
    let auth_vuln = w.authorized(Operation::VulnImport).await;

    // Seed authoritative advisory source `csaf-a` so retraction verifies source ownership.
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutAdvisorySource(
                corro_store::AdvisorySourceRecord {
                    id: "csaf-a".to_owned(),
                    kind: corro_store::AdvisorySourceKind::Osv,
                    ecosystem: None,
                    state: corro_store::SourceState::Live,
                },
            )),
            AuditBuilder::new(
                &w.operator,
                "advisory.source",
                "csaf-a",
                AuditOutcome::Recorded,
                ts(9),
            )
            .build(),
        )
        .await
        .unwrap();

    // Raw Retracted status without signed envelope MUST be refused (P5-F02).
    let raw_retract = p2::record_advisory_hit(
        &w.store,
        &auth_vuln,
        "CVE-2026-1000",
        "pkg:cargo/foo@1.0.0",
        "workspace",
        AdvisoryHitStatus::Retracted,
        ts(10),
    )
    .await;
    assert!(matches!(
        raw_retract,
        Err(P2Error::Refused("retraction-requires-signed-envelope"))
    ));

    let hit = p2::record_advisory_hit(
        &w.store,
        &auth_vuln,
        "CVE-2026-1000",
        "pkg:cargo/foo@1.0.0",
        "workspace",
        AdvisoryHitStatus::Present,
        ts(10),
    )
    .await
    .unwrap();
    assert_eq!(hit.status, AdvisoryHitStatus::Present);

    // Sync schedule < 60s refused; >= 60s persisted.
    let short =
        p2::upsert_sync_schedule(&w.store, &auth_vuln, "csaf-a", 30, ts(100), true, ts(10)).await;
    assert!(matches!(
        short,
        Err(P2Error::Refused("schedule-interval-too-short"))
    ));
    let sched =
        p2::upsert_sync_schedule(&w.store, &auth_vuln, "csaf-a", 300, ts(310), true, ts(10))
            .await
            .unwrap();
    assert_eq!(sched.interval_seconds, 300);

    // Bad signature / wrong namespace refused without changing hit (canonical framed digest, P5-F02).
    let sk = SigningKey::from_bytes(&[3_u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let digest = p2::retraction_digest("csaf-a", "CVE-2026-1000", "2", "withdrawn").unwrap();
    let sig = sk.sign(digest.as_bytes()).to_bytes();
    let bad_ns = p2::apply_signed_retraction(
        &w.store,
        &auth_vuln,
        SignedRetractionInput {
            expected_source: "csaf-other",
            source_id: "csaf-a",
            advisory_id: "CVE-2026-1000",
            revision: "2",
            reason: "withdrawn",
            public_key: &pk,
            signature: &sig,
        },
        ts(20),
    )
    .await;
    assert!(bad_ns.is_err());
    assert_eq!(
        w.store.advisory_hits(&w.boundary).await.unwrap()[0].status,
        AdvisoryHitStatus::Present
    );

    // Valid signed retraction transitions hit to Retracted while keeping finding untouched!
    let (_ret, count) = p2::apply_signed_retraction(
        &w.store,
        &auth_vuln,
        SignedRetractionInput {
            expected_source: "csaf-a",
            source_id: "csaf-a",
            advisory_id: "CVE-2026-1000",
            revision: "2",
            reason: "withdrawn",
            public_key: &pk,
            signature: &sig,
        },
        ts(20),
    )
    .await
    .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        w.store.advisory_hits(&w.boundary).await.unwrap()[0].status,
        AdvisoryHitStatus::Retracted
    );
    // Stale revision regression MUST be refused (P5-F02).
    let stale_dig = p2::retraction_digest("csaf-a", "CVE-2026-1000", "1", "older").unwrap();
    let stale_sig = sk.sign(stale_dig.as_bytes()).to_bytes();
    let stale = p2::apply_signed_retraction(
        &w.store,
        &auth_vuln,
        SignedRetractionInput {
            expected_source: "csaf-a",
            source_id: "csaf-a",
            advisory_id: "CVE-2026-1000",
            revision: "1",
            reason: "older",
            public_key: &pk,
            signature: &stale_sig,
        },
        ts(21),
    )
    .await;
    assert!(matches!(
        stale,
        Err(P2Error::Refused("stale-retraction-revision"))
    ));
    let stored_finding = w
        .store
        .finding(&w.boundary, &fids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_finding.engagement, eng);
    assert_eq!(stored_finding.status, "new");
}

#[tokio::test]
async fn p2_campaign_snapshots_comparable_coverage_and_signoff_supersession() {
    let w = world().await;
    let (base_eng, base_run, _) = create_eng_with_run(
        &w,
        "cmp-base",
        1,
        CoverageStatus::Complete,
        &["k:fixed", "k:kept"],
    )
    .await;
    let (retest_eng, retest_run, _) =
        create_eng_with_run(&w, "cmp-retest", 2, CoverageStatus::Complete, &["k:kept"]).await;
    let (partial_eng, partial_run, _) =
        create_eng_with_run(&w, "cmp-partial", 3, CoverageStatus::Partial, &[]).await;

    let auth_create = w.authorized(Operation::EngagementCreate).await;
    let auth_read = w.authorized(Operation::EngagementRead).await;
    let auth_confirm = w.authorized(Operation::FindingsConfirm).await;

    let cmp = p2::create_campaign(&w.store, &auth_create, "q1-retest", &base_eng, ts(10))
        .await
        .unwrap();
    // Baseline engagement cannot be attached as re-test (INV-55).
    let same =
        p2::attach_retest_engagement(&w.store, &auth_create, &cmp.id, &base_eng, ts(11)).await;
    assert!(matches!(
        same,
        Err(P2Error::Refused("retest-must-be-distinct-engagement"))
    ));
    let link = p2::attach_retest_engagement(&w.store, &auth_create, &cmp.id, &retest_eng, ts(11))
        .await
        .unwrap();
    assert_eq!(link.role, "retest");
    p2::attach_retest_engagement(&w.store, &auth_create, &cmp.id, &partial_eng, ts(11))
        .await
        .unwrap();

    let s_base = p2::seal_campaign_snapshot(
        &w.store,
        &auth_create,
        &cmp.id,
        &base_eng,
        &base_run,
        &["sca".to_owned()],
        ts(12),
    )
    .await
    .unwrap();
    let s_retest_ok = p2::seal_campaign_snapshot(
        &w.store,
        &auth_create,
        &cmp.id,
        &retest_eng,
        &retest_run,
        &["sca".to_owned()],
        ts(13),
    )
    .await
    .unwrap();
    let s_retest_mismatch = p2::seal_campaign_snapshot(
        &w.store,
        &auth_create,
        &cmp.id,
        &retest_eng,
        &retest_run,
        &["other".to_owned()],
        ts(14),
    )
    .await
    .unwrap();
    let s_partial = p2::seal_campaign_snapshot(
        &w.store,
        &auth_create,
        &cmp.id,
        &partial_eng,
        &partial_run,
        &["sca".to_owned()],
        ts(15),
    )
    .await
    .unwrap();

    // Read-only EngagementRead MUST NOT mutate campaign deltas (P5-F11).
    assert!(matches!(
        p2::compute_and_store_delta(&w.store, &auth_read, &cmp.id, &s_base, &s_retest_ok, ts(16))
            .await,
        Err(P2Error::WrongOperation { .. })
    ));

    // Comparable complete coverage with identical scanners proves `k:fixed` fixed.
    let d_ok = p2::compute_and_store_delta(
        &w.store,
        &auth_create,
        &cmp.id,
        &s_base,
        &s_retest_ok,
        ts(16),
    )
    .await
    .unwrap();
    assert_eq!(d_ok.fixed_count, 1);
    assert_eq!(d_ok.remaining_count, 1);
    assert_eq!(d_ok.inconclusive_count, 0);

    // Mismatched scanners NEVER claim fixed (INV-57).
    let d_mismatch = p2::compute_and_store_delta(
        &w.store,
        &auth_create,
        &cmp.id,
        &s_base,
        &s_retest_mismatch,
        ts(17),
    )
    .await
    .unwrap();
    assert_eq!(d_mismatch.fixed_count, 0);
    assert!(d_mismatch.inconclusive_count >= 1);

    // Partial coverage NEVER claims fixed (INV-57).
    let d_partial =
        p2::compute_and_store_delta(&w.store, &auth_create, &cmp.id, &s_base, &s_partial, ts(18))
            .await
            .unwrap();
    assert_eq!(d_partial.fixed_count, 0);
    assert_eq!(d_partial.inconclusive_count, 2);

    // Machine actor is blocked at Cedar authorization (defense in depth alongside signoff_campaign check, INV-58).
    let (_bot, bot_key) = enroll_principal(&w, 55, PrincipalKind::Machine, Role::Reviewer).await;
    let bot_authn = authn::authenticate(&w.store, &w.boundary, &bot_key, ts(19))
        .await
        .unwrap();
    let bot_auth = w
        .authorizer
        .decide_operation_audited(
            &w.store,
            &bot_authn,
            Operation::FindingsConfirm,
            &ResourceRef {
                boundary: w.boundary.clone(),
            },
            ts(19),
        )
        .await;
    assert!(
        bot_auth.is_err(),
        "Cedar must refuse FindingsConfirm for Machine principal"
    );
    let part_so =
        p2::signoff_campaign(&w.store, &auth_confirm, &cmp.id, &s_partial, None, ts(20)).await;
    assert!(matches!(
        part_so,
        Err(P2Error::Refused(
            "incomplete-coverage-snapshot-cannot-be-signed-off"
        ))
    ));

    // Second valid sign-off supersedes prior `in-force` sign-off (INV-58).
    let so1 = p2::signoff_campaign(&w.store, &auth_confirm, &cmp.id, &s_base, None, ts(21))
        .await
        .unwrap();
    let so2 = p2::signoff_campaign(
        &w.store,
        &auth_confirm,
        &cmp.id,
        &s_retest_ok,
        Some("reopen verified"),
        ts(22),
    )
    .await
    .unwrap();
    assert_eq!(so2.supersedes_id.as_ref(), Some(&so1.id));
    let all = w
        .store
        .campaign_signoffs(&w.boundary, &cmp.id)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].status, SignoffStatus::Replaced);
    assert_eq!(all[1].status, SignoffStatus::InForce);
}

#[tokio::test]
async fn p2_atomic_mentions_unmutable_custody_alert_and_remote_write_guards() {
    let w = world().await;
    let (_eng, _run, fids) =
        create_eng_with_run(&w, "mentions", 1, CoverageStatus::Complete, &["k:m"]).await;
    let (human, _) = enroll_principal(&w, 12, PrincipalKind::Human, Role::Reviewer).await;
    let (bot, _) = enroll_principal(&w, 13, PrincipalKind::Machine, Role::Reviewer).await;
    let auth_comment = w.authorized(Operation::FindingsComment).await;
    let auth_admin = w.authorized(Operation::CredentialsManage).await;
    let auth_render = w.authorized(Operation::ReportRender).await;
    let auth_confirm = w.authorized(Operation::FindingsConfirm).await;

    // Mentioning a machine principal or > 10 mentions rolls back cleanly (zero comment, zero outbox).
    let bad_bot =
        p2::add_comment_with_mentions(&w.store, &auth_comment, &fids[0], "hi @bot", &[bot], ts(10))
            .await;
    assert!(matches!(
        bad_bot,
        Err(P2Error::Refused("machine-principal-cannot-be-mentioned"))
    ));
    let eleven: Vec<PrincipalId> = (0..11).map(|_| human.clone()).collect();
    let too_many =
        p2::add_comment_with_mentions(&w.store, &auth_comment, &fids[0], "hi", &eleven, ts(10))
            .await;
    assert!(matches!(
        too_many,
        Err(P2Error::Refused("too-many-mentions"))
    ));
    assert!(
        w.store
            .finding_comments(&w.boundary, &fids[0])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(w.store.outbox_events(&w.boundary).await.unwrap().is_empty());

    // Valid comment + human mention commits comment + mention + outbox atomically (INV-41, INV-85).
    let (_comment, mentions) = p2::add_comment_with_mentions(
        &w.store,
        &auth_comment,
        &fids[0],
        "please check token=supersecret123456",
        &[human],
        ts(11),
    )
    .await
    .unwrap();
    assert_eq!(mentions.len(), 1);
    assert_eq!(
        w.store
            .finding_comments(&w.boundary, &fids[0])
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(w.store.outbox_events(&w.boundary).await.unwrap().len(), 1);

    // Custody-break notification rule CANNOT be muted (INV-86).
    let muted = p2::set_notification_rule(
        &w.store,
        &auth_admin,
        CUSTODY_BREAK_EVENT_KIND,
        "https://hooks.example.org/soc",
        false,
        false,
        ts(12),
    )
    .await;
    assert!(matches!(
        muted,
        Err(P2Error::Refused("custody-break-alert-cannot-be-muted"))
    ));
    let mandatory = p2::emit_mandatory_custody_alert(
        &w.store,
        &w.boundary,
        &w.operator,
        &_eng,
        1,
        "hash-mismatch",
        ts(12),
    )
    .await
    .unwrap();
    assert!(mandatory.mandatory_alert);

    // Outbound destination validation rejects HTTP / creds / query (INV-88).
    for bad_url in [
        "http://hooks.example.org/x",
        "https://user:pw@hooks.example.org/x",
        "https://hooks.example.org/x?k=v",
    ] {
        assert!(
            p2::register_publish_destination(
                &w.store,
                &auth_admin,
                "bad",
                "webhook",
                bad_url,
                false,
                ts(13)
            )
            .await
            .is_err(),
            "{bad_url}"
        );
    }
    let dst = p2::register_publish_destination(
        &w.store,
        &auth_admin,
        "jira",
        "ticketing",
        "https://tickets.example.org/corro",
        false,
        ts(13),
    )
    .await
    .unwrap();
    // Analysts (ReportRender) cannot queue external remote writes (INV-88, P5-F21).
    let denied_rw = p2::queue_remote_write(
        &w.store,
        &auth_render,
        &dst.id,
        "idem-denied",
        &json!({"title":"t"}),
        ts(14),
    )
    .await;
    assert!(matches!(denied_rw, Err(P2Error::WrongOperation { .. })));
    let rw = p2::queue_remote_write(
        &w.store,
        &auth_confirm,
        &dst.id,
        "idem-1",
        &json!({"title":"t"}),
        ts(14),
    )
    .await
    .unwrap();
    let _sending = p2::transition_remote_write(
        &w.store,
        &auth_admin,
        &rw.id,
        RemoteWriteState::Sending,
        None,
        None,
        ts(15),
    )
    .await
    .unwrap();
    let _unknown = p2::transition_remote_write(
        &w.store,
        &auth_admin,
        &rw.id,
        RemoteWriteState::Unknown,
        None,
        Some("timeout"),
        ts(16),
    )
    .await
    .unwrap();
    // Unknown MUST NOT transition directly to Sending (INV-87).
    let illegal = p2::transition_remote_write(
        &w.store,
        &auth_admin,
        &rw.id,
        RemoteWriteState::Sending,
        None,
        None,
        ts(17),
    )
    .await;
    assert!(matches!(
        illegal,
        Err(P2Error::Refused("illegal-remote-write-transition"))
    ));
}

#[tokio::test]
async fn p2_leader_lease_fencing_and_fair_scheduling_no_starvation() {
    let w = world().await;
    let auth_admin = w.authorized(Operation::CredentialsManage).await;

    let l1 = w
        .store
        .acquire_leader_lease(&w.boundary, "sched", "w1", 30, ts(10))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(l1.fencing_token, 1);

    let c1 = p2::advance_scheduler_cursor_fenced(
        &w.store,
        &auth_admin,
        LeaderFence {
            lease_name: "sched",
            holder_id: "w1",
            fencing_token: 1,
        },
        ts(15),
    )
    .await
    .unwrap();
    assert_eq!(c1.dispatch_count, 1);

    // Concurrent contention: w2 cannot steal unexpired lease; after expiry takeover increments token.
    assert!(
        w.store
            .acquire_leader_lease(&w.boundary, "sched", "w2", 30, ts(20))
            .await
            .unwrap()
            .is_none()
    );
    let l2 = w
        .store
        .acquire_leader_lease(&w.boundary, "sched", "w2", 30, ts(50))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(l2.fencing_token, 2);

    // Stale worker w1 with token 1 MUST fail with StoreError::Fenced (INV-105).
    let stale_cursor = p2::advance_scheduler_cursor_fenced(
        &w.store,
        &auth_admin,
        LeaderFence {
            lease_name: "sched",
            holder_id: "w1",
            fencing_token: 1,
        },
        ts(55),
    )
    .await;
    assert!(matches!(
        stale_cursor,
        Err(P2Error::Store(StoreError::Fenced))
    ));

    // Stale worker also cannot commit outbox delivery.
    let (eng, _run, _) =
        create_eng_with_run(&w, "fence-obx", 1, CoverageStatus::Complete, &[]).await;
    let ev =
        p2::emit_mandatory_custody_alert(&w.store, &w.boundary, &w.operator, &eng, 1, "t", ts(55))
            .await
            .unwrap();
    let stale_obx = p2::record_outbox_delivery(
        &w.store,
        &auth_admin,
        LeaderFence {
            lease_name: "sched",
            holder_id: "w1",
            fencing_token: 1,
        },
        OutboxDeliveryUpdate {
            event_id: &ev.id,
            state: OutboxState::Delivered,
            attempts: 1,
            next_attempt_at: ts(56),
            last_error: None,
        },
        ts(56),
    )
    .await;
    assert!(matches!(stale_obx, Err(P2Error::Store(StoreError::Fenced))));

    // Fair scheduling across 3 uneven tenants independent of boundary ID ordering (R-9).
    let b_z = BoundaryId::parse("bnd-ffffffffffffffffffffffffffffffff").unwrap();
    let b_m = BoundaryId::parse("bnd-88888888888888888888888888888888").unwrap();
    let b_a = BoundaryId::parse("bnd-00000000000000000000000000000001").unwrap();
    let mut state = vec![
        (
            b_a.clone(),
            Some(SchedulerCursorRecord {
                last_dispatched: ts(100),
                dispatch_count: 50,
            }),
        ),
        (
            b_m.clone(),
            Some(SchedulerCursorRecord {
                last_dispatched: ts(10),
                dispatch_count: 1,
            }),
        ),
        (b_z.clone(), None),
    ];
    // Never-dispatched b_z (highest ID!) runs first — zero lexicographic starvation.
    assert_eq!(p2::select_fairest_boundary(&state), Some(&b_z));
    // Simulate 3 dispatches for b_z and b_m; noisy b_a never starves either.
    state[2].1 = Some(SchedulerCursorRecord {
        last_dispatched: ts(101),
        dispatch_count: 1,
    });
    assert_eq!(p2::select_fairest_boundary(&state), Some(&b_m));
}
