//! Evidence custody on SQLite (M4 4.1–4.4 and review findings B1, M1–M7, m1–m10):
//! sealing, verification across checkpoint positions, tampering, tamper
//! recording, checkpoints, anchors, verified blob reads and guarded purge.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{World, ts, world};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::evidence::{
    self, CustodyError, EvidenceBreak, EvidenceStore, LegalHoldCheck, P0_FIXED_FLOOR_SECONDS,
    PurgeError, PurgeGuard, SealError, SealRequest, VerifyError, VerifyOptions, VerifyStart,
};
use corro_kernel::identity::OperatorKey;
use corro_kernel::{EngagementPolicy, Operation, engagement as eng_service};
use corro_model::hash::domains;
use corro_model::{
    AuditDraft, AuditLink, AuditOutcome, BoundaryId, ChainHead, EngagementId, EvidenceLink,
    RetentionClass,
};
use corro_store::{
    CommitReceipt, CredentialKind, CredentialRecord, LegalHoldRecord, PrincipalKind,
    PrincipalRecord, Store, StoreError, StoreResult, UnitOfWork, Write,
};
use sqlx::sqlite::SqlitePool;

const FLOOR_AFTER_20: i64 = 20 + P0_FIXED_FLOOR_SECONDS;

fn engagement(w: &World) -> EngagementId {
    eng_service::engagement_id(&w.boundary, "custody").unwrap()
}

fn clear_guard() -> PurgeGuard {
    PurgeGuard {
        legal_hold: LegalHoldCheck::Clear,
        floor_check: Ok(()),
    }
}

async fn ensure_engagement(w: &World, slug: &str) -> EngagementId {
    let id = eng_service::engagement_id(&w.boundary, slug).unwrap();
    if w.store
        .get_engagement(&w.boundary, &id)
        .await
        .unwrap()
        .is_none()
    {
        let toml = format!(
            "schema = \"corro.engagement/v1\"\nslug = \"{slug}\"\n\
             [window]\nstart = \"1970-01-01T00:00:00Z\"\nend = \"open\"\n\
             [scope]\nallow = [{{ repository = \"/work/{slug}\" }}]\n\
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
        .unwrap();
    }
    id
}

async fn custody_world() -> World {
    let w = world().await;
    ensure_engagement(&w, "custody").await;
    w
}

async fn enroll_second_operator(w: &World, secret: u8) -> (corro_model::PrincipalId, OperatorKey) {
    let key = OperatorKey::from_secret(&[secret; 32]);
    let principal =
        corro_kernel::identity::principal_id(&w.boundary, PrincipalKind::Human, &key).unwrap();
    let audit = AuditBuilder::new(
        &w.operator,
        "principal.enroll",
        principal.as_str(),
        AuditOutcome::Recorded,
        ts(6),
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(PrincipalRecord {
                    id: principal.clone(),
                    kind: PrincipalKind::Human,
                    display_name: "Bob".into(),
                    created_at: ts(6),
                }))
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: key.fingerprint(),
                    principal: principal.clone(),
                    kind: CredentialKind::LocalKey,
                    created_at: ts(6),
                    revoked_at: None,
                })),
            audit,
        )
        .await
        .unwrap();
    (principal, key)
}

fn request(w: &World, key: &str, content: &str) -> SealRequest {
    SealRequest {
        engagement: engagement(w),
        content: content.as_bytes().to_vec(),
        content_type: "application/json".into(),
        producer: "test/1".into(),
        retention_class: RetentionClass::RawOutput,
        idempotency_key: key.into(),
    }
}

async fn seal_n(w: &World, n: usize) -> Vec<EvidenceLink> {
    let mut links = Vec::new();
    for i in 0..n {
        let link = evidence::seal(
            &w.store,
            &w.boundary,
            &w.operator,
            &request(w, &format!("k{i}"), &format!("{{\"i\":{i}}}")),
            ts(20),
        )
        .await
        .unwrap();
        links.push(link);
    }
    links
}

async fn seal_n_more(w: &World, n: usize) {
    for i in 0..n {
        evidence::seal(
            &w.store,
            &w.boundary,
            &w.operator,
            &request(w, &format!("more{i}"), &format!("{{\"m\":{i}}}")),
            ts(25),
        )
        .await
        .unwrap();
    }
}

async fn verify(w: &World, options: &VerifyOptions) -> evidence::EvidenceCheck {
    evidence::verify(&w.store, &w.boundary, &engagement(w), options)
        .await
        .unwrap()
}

async fn raw(w: &World) -> SqlitePool {
    let path = w._dir.path().join("store.sqlite");
    SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn tamper(w: &World, sql: &str) {
    let pool = raw(w).await;
    let done = sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        done.rows_affected() > 0,
        "tamper statement changed nothing: {sql}"
    );
    pool.close().await;
}

#[tokio::test]
async fn sealing_is_idempotent_by_key_and_rejects_unknown_engagements() {
    let w = custody_world().await;
    let missing_eng = eng_service::engagement_id(&w.boundary, "does-not-exist").unwrap();
    let unknown = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &SealRequest {
            engagement: missing_eng.clone(),
            ..request(&w, "k", "{}")
        },
        ts(20),
    )
    .await;
    assert_eq!(unknown, Err(SealError::UnknownEngagement(missing_eng)));

    let first = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &request(&w, "manifest", "{}"),
        ts(20),
    )
    .await
    .unwrap();
    assert_eq!(first.seq, 1);
    let again = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &request(&w, "manifest", "{}"),
        ts(30),
    )
    .await
    .unwrap();
    assert_eq!(again, first);
    let conflict = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &request(&w, "manifest", "{\"x\":1}"),
        ts(30),
    )
    .await;
    assert_eq!(
        conflict,
        Err(SealError::IdempotencyConflict("manifest".into()))
    );
    let head = w
        .store
        .evidence_head(&w.boundary, &engagement(&w))
        .await
        .unwrap();
    assert_eq!(head, Some(first.head()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_same_key_redelivery_returns_one_link() {
    let w = custody_world().await;
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let store = w.store.clone();
        let boundary = w.boundary.clone();
        let actor = w.operator.clone();
        let req = request(&w, "redelivered", "{\"same\":true}");
        tasks.push(tokio::spawn(async move {
            evidence::seal(&store, &boundary, &actor, &req, ts(20)).await
        }));
    }
    let mut links = Vec::new();
    for task in tasks {
        links.push(task.await.unwrap().unwrap());
    }
    for link in &links[1..] {
        assert_eq!(link, &links[0]);
    }
    assert_eq!(links[0].seq, 1);
    assert_eq!(verify(&w, &VerifyOptions::default()).await.checked, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_contention_never_forks_the_chain() {
    let w = custody_world().await;
    let mut tasks = Vec::new();
    for i in 0..16 {
        let store = w.store.clone();
        let boundary = w.boundary.clone();
        let actor = w.operator.clone();
        let req = request(&w, &format!("contender-{i}"), &format!("{{\"c\":{i}}}"));
        tasks.push(tokio::spawn(async move {
            evidence::seal(&store, &boundary, &actor, &req, ts(20)).await
        }));
    }
    let mut sealed = 0_u64;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => sealed += 1,
            Err(SealError::Contention { .. }) => {}
            Err(other) => panic!("unexpected seal error {other}"),
        }
    }
    assert!(sealed >= 8, "only {sealed} seals succeeded");
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(check.intact(), "{check:?}");
    assert_eq!(check.checked, sealed);
    assert_eq!(check.head.unwrap().seq, sealed);
}

struct AlwaysConflict {
    entity: &'static str,
    commits: Arc<AtomicUsize>,
}

impl EvidenceStore for AlwaysConflict {
    async fn engagement_exists(&self, _: &BoundaryId, _: &EngagementId) -> StoreResult<bool> {
        Ok(true)
    }

    async fn head(&self, _: &BoundaryId, _: &EngagementId) -> StoreResult<Option<ChainHead>> {
        Ok(None)
    }

    async fn by_key(
        &self,
        _: &BoundaryId,
        _: &EngagementId,
        _: &str,
    ) -> StoreResult<Option<EvidenceLink>> {
        Ok(None)
    }

    async fn commit_seal(
        &self,
        _: &BoundaryId,
        _: UnitOfWork,
        _: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        let attempt = self.commits.fetch_add(1, Ordering::SeqCst) + 1;
        Err(StoreError::Conflict {
            entity: self.entity.to_owned(),
            expected: "empty".to_owned(),
            found: format!("moved-{attempt}"),
        })
    }
}

#[tokio::test]
async fn seal_retries_only_head_conflicts_and_stops_at_max_attempts() {
    let w = custody_world().await;
    let commits = Arc::new(AtomicUsize::new(0));
    let head_conflict = AlwaysConflict {
        entity: "evidence chain of eng-x",
        commits: Arc::clone(&commits),
    };
    let err = evidence::seal(
        &head_conflict,
        &w.boundary,
        &w.operator,
        &request(&w, "k", "{}"),
        ts(20),
    )
    .await
    .unwrap_err();
    assert_eq!(commits.load(Ordering::SeqCst), evidence::MAX_SEAL_ATTEMPTS);
    assert!(
        matches!(&err, SealError::Contention { expected, found } if expected == "empty" && found == "moved-8"),
        "{err:?}"
    );

    let other_commits = Arc::new(AtomicUsize::new(0));
    let other_conflict = AlwaysConflict {
        entity: "engagement eng-x",
        commits: Arc::clone(&other_commits),
    };
    let err = evidence::seal(
        &other_conflict,
        &w.boundary,
        &w.operator,
        &request(&w, "k", "{}"),
        ts(20),
    )
    .await
    .unwrap_err();
    assert_eq!(other_commits.load(Ordering::SeqCst), 1);
    assert!(matches!(err, SealError::Store(StoreError::Conflict { .. })));
}

struct HeadUnavailable<'a>(&'a corro_store_sqlite::SqliteStore);

impl EvidenceStore for HeadUnavailable<'_> {
    async fn engagement_exists(&self, b: &BoundaryId, e: &EngagementId) -> StoreResult<bool> {
        Ok(self.0.get_engagement(b, e).await?.is_some())
    }

    async fn head(&self, _: &BoundaryId, _: &EngagementId) -> StoreResult<Option<ChainHead>> {
        Err(StoreError::Unavailable("injected".into()))
    }

    async fn by_key(
        &self,
        b: &BoundaryId,
        e: &EngagementId,
        key: &str,
    ) -> StoreResult<Option<EvidenceLink>> {
        self.0.evidence_link_by_key(b, e, key).await
    }

    async fn commit_seal(
        &self,
        b: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        self.0.commit(b, work, audit).await
    }
}

#[tokio::test]
async fn a_failed_head_read_fails_the_seal() {
    let w = custody_world().await;
    let failing = HeadUnavailable(&w.store);
    let result = evidence::seal(
        &failing,
        &w.boundary,
        &w.operator,
        &request(&w, "k", "{}"),
        ts(20),
    )
    .await;
    assert!(matches!(
        result,
        Err(SealError::Store(StoreError::Unavailable(_)))
    ));
    assert_eq!(
        w.store
            .evidence_head(&w.boundary, &engagement(&w))
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn tamper_matrix_covers_every_checkpoint_position_and_verified_blob_read() {
    let cases: [(&str, &str, EvidenceBreak); 3] = [
        (
            "content",
            "UPDATE blob SET content = X'00' WHERE blake3 = (SELECT content_blake3 FROM evidence_link WHERE seq = 2)",
            EvidenceBreak::ContentMismatch,
        ),
        (
            "link",
            "UPDATE evidence_link SET producer = 'forged' WHERE seq = 2",
            EvidenceBreak::LinkHashMismatch,
        ),
        (
            "middle",
            "DELETE FROM evidence_link WHERE seq = 2",
            EvidenceBreak::Gap,
        ),
    ];
    let positions: [Option<usize>; 4] = [None, Some(1), Some(2), Some(4)];
    for (name, sql, expected) in cases {
        for cp_pos in positions {
            let w = custody_world().await;
            if let Some(pos) = cp_pos {
                seal_n(&w, pos).await;
                evidence::checkpoint(
                    &w.store,
                    &w.boundary,
                    &w.operator,
                    &engagement(&w),
                    &w.operator_key,
                    ts(30),
                )
                .await
                .unwrap();
                for i in pos..6 {
                    evidence::seal(
                        &w.store,
                        &w.boundary,
                        &w.operator,
                        &request(&w, &format!("k{i}"), &format!("{{\"i\":{i}}}")),
                        ts(35),
                    )
                    .await
                    .unwrap();
                }
            } else {
                seal_n(&w, 6).await;
            }
            assert!(verify(&w, &VerifyOptions::default()).await.intact());
            tamper(&w, sql).await;

            let inc = verify(&w, &VerifyOptions::default()).await;
            match (cp_pos, name) {
                (None, _) | (Some(1), _) => {
                    assert_eq!(inc.broken, Some((2, expected)), "{name} cp={cp_pos:?}");
                }
                (Some(2), "content") => {
                    // Incremental verify intentionally stops at the checkpoint;
                    // full verify and read_verified_blob must both catch it.
                    assert!(inc.intact(), "{name} cp=2");
                }
                (Some(2), _) => {
                    assert_eq!(
                        inc.broken,
                        Some((2, EvidenceBreak::CheckpointMismatch)),
                        "{name} cp=2"
                    );
                }
                (Some(4), _) => {
                    assert!(inc.intact(), "{name} cp=4");
                }
                _ => unreachable!(),
            }

            let full = verify(
                &w,
                &VerifyOptions {
                    full: true,
                    anchor: None,
                },
            )
            .await;
            assert_eq!(
                full.broken,
                Some((2, expected)),
                "{name} cp={cp_pos:?} (full)"
            );

            // read_verified_blob catches tampering at seq 2 even behind a checkpoint.
            let before = w.audit_seq().await;
            let read = evidence::read_verified_blob(
                &w.store,
                &w.boundary,
                &w.operator,
                &engagement(&w),
                2,
                &VerifyOptions::default(),
                ts(40),
            )
            .await;
            assert!(
                matches!(read, Err(VerifyError::NotIntact { .. })),
                "{name} cp={cp_pos:?} read={read:?}"
            );
            let audits = w
                .store
                .audit_links(&w.boundary, before + 1, 5)
                .await
                .unwrap();
            assert!(
                audits.iter().any(|a| a.action == evidence::TAMPER_DETECTED),
                "{name} cp={cp_pos:?} did not record tamper_detected"
            );
        }
    }
}

#[tokio::test]
async fn predecessor_mismatch_is_detected() {
    let w = custody_world().await;
    let links = seal_n(&w, 3).await;
    let mut forged = links[1].clone();
    forged.prev = links[2].link_hash;
    forged.link_hash = forged.compute_hash().unwrap();
    let sql = format!(
        "UPDATE evidence_link SET prev = '{}', link_hash = '{}' WHERE seq = 2",
        forged.prev, forged.link_hash
    );
    tamper(&w, &sql).await;
    let check = verify(&w, &VerifyOptions::default()).await;
    assert_eq!(check.broken, Some((2, EvidenceBreak::PredecessorMismatch)));
}

#[tokio::test]
async fn a_truncated_tail_is_detected_by_anchor_and_audit() {
    let w = custody_world().await;
    let links = seal_n(&w, 3).await;
    let anchor = evidence::anchor(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    assert!(anchor.signature_valid());
    assert_eq!(anchor.head(), links[2].head());
    let file = anchor.to_canonical_json().unwrap();
    let decoded: evidence::Anchor = corro_model::from_slice_strict(&file).unwrap();
    assert_eq!(decoded, anchor);

    let scan = AuditBuilder::new(
        &w.operator,
        evidence::SCAN_COMPLETED,
        engagement(&w).as_str(),
        AuditOutcome::Recorded,
        ts(31),
    )
    .detail(
        "evidence_head",
        evidence::head_detail(Some(&links[2].head())),
    )
    .build();
    w.store.append_audit(&w.boundary, scan).await.unwrap();
    assert!(
        verify(
            &w,
            &VerifyOptions {
                full: false,
                anchor: Some(anchor.clone())
            }
        )
        .await
        .intact()
    );

    tamper(&w, "DELETE FROM evidence_link WHERE seq = 3").await;
    let with_anchor = verify(
        &w,
        &VerifyOptions {
            full: false,
            anchor: Some(anchor),
        },
    )
    .await;
    assert_eq!(with_anchor.broken, Some((3, EvidenceBreak::AnchorMissing)));
    let audit_only = verify(&w, &VerifyOptions::default()).await;
    assert_eq!(
        audit_only.broken,
        Some((3, EvidenceBreak::AuditHeadMissing))
    );

    let before = w.audit_seq().await;
    let checked = evidence::verify_and_record(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &VerifyOptions::default(),
        ts(40),
    )
    .await
    .unwrap();
    assert_eq!(checked.broken, Some((3, EvidenceBreak::AuditHeadMissing)));
    let recorded = w
        .store
        .audit_links(&w.boundary, before + 1, 1)
        .await
        .unwrap();
    assert_eq!(recorded[0].action, evidence::TAMPER_DETECTED);
    assert_eq!(recorded[0].details["kind"], "audit-head-missing");
}

#[tokio::test]
async fn signing_rejects_tampering_before_checkpoint_and_records_tamper() {
    let w = custody_world().await;
    seal_n(&w, 4).await;
    evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    seal_n_more(&w, 2).await;
    tamper(
        &w,
        "UPDATE evidence_link SET producer = 'forged' WHERE seq = 2",
    )
    .await;
    let before = w.audit_seq().await;
    let cp = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(40),
    )
    .await;
    assert!(matches!(cp, Err(CustodyError::NotIntact { seq: 2, .. })));
    let anch = evidence::anchor(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(41),
    )
    .await;
    assert!(matches!(anch, Err(CustodyError::NotIntact { seq: 2, .. })));
    let audits = w
        .store
        .audit_links(&w.boundary, before + 1, 10)
        .await
        .unwrap();
    assert!(
        audits
            .iter()
            .filter(|a| a.action == evidence::TAMPER_DETECTED)
            .count()
            >= 2
    );
}

#[tokio::test]
async fn truncation_and_rewrite_below_trusted_checkpoint_are_reported() {
    let w = custody_world().await;
    seal_n(&w, 6).await;
    evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    tamper(&w, "DELETE FROM evidence_link WHERE seq >= 5").await;
    let inc = verify(&w, &VerifyOptions::default()).await;
    assert_eq!(inc.broken, Some((6, EvidenceBreak::CheckpointMismatch)));
    let full = verify(
        &w,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await;
    assert_eq!(full.broken, Some((6, EvidenceBreak::CheckpointMismatch)));

    // Consistent rewrite of links 3..=6 still contradicts the trusted checkpoint.
    let w2 = custody_world().await;
    let orig = seal_n(&w2, 6).await;
    evidence::checkpoint(
        &w2.store,
        &w2.boundary,
        &w2.operator,
        &engagement(&w2),
        &w2.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    let mut prev_head = orig[1].head();
    for seq in 3..=6 {
        let mut draft = orig[seq - 1].draft();
        draft.producer = "rewritten/1".into();
        let rebuilt =
            EvidenceLink::build(&w2.boundary, &engagement(&w2), Some(&prev_head), draft).unwrap();
        let sql = format!(
            "UPDATE evidence_link SET producer = 'rewritten/1', prev = '{}', link_hash = '{}' WHERE seq = {seq}",
            rebuilt.prev, rebuilt.link_hash
        );
        tamper(&w2, &sql).await;
        prev_head = rebuilt.head();
    }
    let inc2 = verify(&w2, &VerifyOptions::default()).await;
    assert_eq!(inc2.broken, Some((6, EvidenceBreak::CheckpointMismatch)));
    let full2 = verify(
        &w2,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await;
    assert_eq!(full2.broken, Some((6, EvidenceBreak::CheckpointMismatch)));
}

#[tokio::test]
async fn anchor_authentication_domain_separation_and_hex_checks() {
    let w = custody_world().await;
    let links = seal_n(&w, 6).await;
    let other_eng = ensure_engagement(&w, "other").await;
    let anchor = evidence::anchor(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();

    // Edited seq/link_hash.
    let mut edited = anchor.clone();
    edited.seq = 4;
    edited.link_hash = links[3].link_hash;
    assert!(matches!(
        evidence::verify(
            &w.store,
            &w.boundary,
            &engagement(&w),
            &VerifyOptions {
                full: false,
                anchor: Some(edited)
            }
        )
        .await,
        Err(VerifyError::AnchorInvalid(_))
    ));

    // Edited signed_at (now covered by the signature).
    let mut retimed = anchor.clone();
    retimed.signed_at = ts(31);
    assert!(!retimed.signature_valid());

    // Edited schema.
    let mut bad_schema = anchor.clone();
    bad_schema.schema = "corro.evidence-anchor/v2".into();
    assert!(!bad_schema.signature_valid());

    // Non-lowercase / malformed signature hex.
    let mut upper = anchor.clone();
    upper.signature = upper.signature.to_ascii_uppercase();
    assert!(!upper.signature_valid());
    let mut plus = anchor.clone();
    plus.signature.replace_range(0..1, "+");
    assert!(!plus.signature_valid());

    // Replayed checkpoint signature as an anchor signature fails due to domain separation.
    let cp = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    let mut replayed = anchor.clone();
    replayed.signature = corro_model::hash::to_hex(&cp.signature);
    assert!(!replayed.signature_valid());

    // Wrong engagement reports AnchorWrongEngagement, not AnchorMissing.
    assert!(matches!(
        evidence::verify(
            &w.store,
            &w.boundary,
            &other_eng,
            &VerifyOptions {
                full: false,
                anchor: Some(anchor.clone())
            }
        )
        .await,
        Err(VerifyError::AnchorWrongEngagement { .. })
    ));

    // Anchor signed by a revoked credential is rejected as untrusted.
    let (bob, bob_key) = enroll_second_operator(&w, 77).await;
    let bob_anchor = evidence::anchor(
        &w.store,
        &w.boundary,
        &bob,
        &engagement(&w),
        &bob_key,
        ts(32),
    )
    .await
    .unwrap();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::RevokeCredential {
                key_sha256: bob_key.fingerprint(),
                at: ts(33),
            }),
            AuditBuilder::new(
                &w.operator,
                "credential.revoke",
                bob.as_str(),
                AuditOutcome::Recorded,
                ts(33),
            )
            .build(),
        )
        .await
        .unwrap();
    assert!(matches!(
        evidence::verify(
            &w.store,
            &w.boundary,
            &engagement(&w),
            &VerifyOptions {
                full: false,
                anchor: Some(bob_anchor)
            }
        )
        .await,
        Err(VerifyError::AnchorUntrustedSigner(_))
    ));
}

#[tokio::test]
async fn undecodable_row_reports_break_and_records_tamper() {
    let w = custody_world().await;
    seal_n(&w, 3).await;
    tamper(
        &w,
        "UPDATE evidence_link SET retention_class = 'forever' WHERE seq = 2",
    )
    .await;
    let before = w.audit_seq().await;
    let check = evidence::verify_and_record(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &VerifyOptions::default(),
        ts(40),
    )
    .await
    .unwrap();
    assert_eq!(check.broken, Some((2, EvidenceBreak::Undecodable)));
    let audits = w
        .store
        .audit_links(&w.boundary, before + 1, 5)
        .await
        .unwrap();
    assert_eq!(audits[0].action, evidence::TAMPER_DETECTED);
    assert_eq!(audits[0].details["kind"], "undecodable");
}

#[tokio::test]
async fn checkpoint_selection_signers_revocation_and_conflict() {
    let w = custody_world().await;
    let links = seal_n(&w, 4).await;
    let cp = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    assert_eq!(cp.seq, 4);
    let last_audit = w
        .store
        .audit_links(&w.boundary, w.audit_seq().await, 1)
        .await
        .unwrap();
    assert_eq!(
        last_audit[0].details["signer"],
        format!(
            "ed25519:{}",
            corro_model::hash::to_hex(&w.operator_key.public_key())
        )
    );

    // Stranger key and mismatched actor key are refused before signing.
    let stranger = OperatorKey::from_secret(&[42; 32]);
    assert!(matches!(
        evidence::checkpoint(
            &w.store,
            &w.boundary,
            &w.operator,
            &engagement(&w),
            &stranger,
            ts(31)
        )
        .await,
        Err(CustodyError::UntrustedSigner(_))
    ));
    let (bob, bob_key) = enroll_second_operator(&w, 43).await;
    assert!(matches!(
        evidence::checkpoint(
            &w.store,
            &w.boundary,
            &w.operator,
            &engagement(&w),
            &bob_key,
            ts(31)
        )
        .await,
        Err(CustodyError::UntrustedSigner(_))
    ));

    // A second checkpoint at the same seq by another signer fails with Conflict.
    let conflict = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &bob,
        &engagement(&w),
        &bob_key,
        ts(32),
    )
    .await;
    assert!(matches!(
        conflict,
        Err(CustodyError::Store(StoreError::Conflict { .. }))
    ));

    // Seal 2 more; insert an untrusted higher checkpoint directly and a corrupted one.
    seal_n_more(&w, 2).await;
    let pool = raw(&w).await;
    let head6 = w
        .store
        .evidence_head(&w.boundary, &engagement(&w))
        .await
        .unwrap()
        .unwrap();
    sqlx::query(
        "INSERT INTO evidence_checkpoint (boundary_id, engagement_id, seq, link_hash, signer_fp, signature, created_at) \
         VALUES (?, ?, 6, ?, ?, ?, ?)",
    )
    .bind(w.boundary.as_str())
    .bind(engagement(&w).as_str())
    .bind(head6.link_hash.to_string())
    .bind(format!("ed25519:{}", corro_model::hash::to_hex(&stranger.public_key())))
    .bind(stranger.sign(domains::EVIDENCE_CHECKPOINT, b"x").to_vec())
    .bind(ts(33).to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(check.intact());
    assert_eq!(check.start, VerifyStart::Checkpoint(4));
    assert_eq!(check.checked, 2);
    assert_eq!(check.rejected_checkpoints.len(), 1);

    // Corrupted signature at seq 5 is also skipped.
    let payload5 = corro_model::to_canonical_bytes(&serde_json::json!({
        "engagement": engagement(&w),
        "seq": 5,
        "link_hash": w.store.evidence_links(&w.boundary, &engagement(&w), 5, 1).await.unwrap()[0].link_hash,
    }))
    .unwrap();
    let mut bad_sig = w.operator_key.sign(domains::EVIDENCE_CHECKPOINT, &payload5);
    bad_sig[0] ^= 0xff;
    let pool = raw(&w).await;
    sqlx::query(
        "INSERT INTO evidence_checkpoint (boundary_id, engagement_id, seq, link_hash, signer_fp, signature, created_at) \
         VALUES (?, ?, 5, ?, ?, ?, ?)",
    )
    .bind(w.boundary.as_str())
    .bind(engagement(&w).as_str())
    .bind(w.store.evidence_links(&w.boundary, &engagement(&w), 5, 1).await.unwrap()[0].link_hash.to_string())
    .bind(format!("ed25519:{}", corro_model::hash::to_hex(&w.operator_key.public_key())))
    .bind(bad_sig.to_vec())
    .bind(ts(34).to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(check.intact());
    assert_eq!(check.start, VerifyStart::Checkpoint(4));
    assert_eq!(check.rejected_checkpoints.len(), 2);

    // Revoking the checkpoint signer causes it to be skipped cleanly (falls back to Full).
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::RevokeCredential {
                key_sha256: w.operator_key.fingerprint(),
                at: ts(35),
            }),
            AuditBuilder::new(
                &bob,
                "credential.revoke",
                w.operator.as_str(),
                AuditOutcome::Recorded,
                ts(35),
            )
            .build(),
        )
        .await
        .unwrap();
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(check.intact());
    assert_eq!(check.start, VerifyStart::Full);
    assert_eq!(check.checked, 6);
    assert_eq!(links.len(), 4);
}

#[tokio::test]
async fn audit_head_validation_catches_malformed_and_tampered_audit_entries() {
    let w = custody_world().await;
    seal_n(&w, 2).await;
    let bad = AuditBuilder::new(
        &w.operator,
        evidence::SCAN_COMPLETED,
        engagement(&w).as_str(),
        AuditOutcome::Recorded,
        ts(30),
    )
    .detail("evidence_head", serde_json::json!({"seq": "not-a-number"}))
    .build();
    w.store.append_audit(&w.boundary, bad).await.unwrap();
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(matches!(
        check.broken,
        Some((_, EvidenceBreak::AuditHeadInvalid))
    ));

    let w2 = custody_world().await;
    seal_n(&w2, 2).await;
    tamper(
        &w2,
        "UPDATE audit_link SET action = 'tampered' WHERE seq = (SELECT MAX(seq) FROM audit_link)",
    )
    .await;
    let check2 = verify(&w2, &VerifyOptions::default()).await;
    assert!(matches!(
        check2.broken,
        Some((_, EvidenceBreak::AuditChainBroken))
    ));
}

#[tokio::test]
async fn heads_are_signed_only_when_intact_and_non_empty() {
    let w = custody_world().await;
    let empty = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await;
    assert!(matches!(empty, Err(CustodyError::Empty)));
    seal_n(&w, 2).await;
    tamper(
        &w,
        "UPDATE evidence_link SET content_type = 'x' WHERE seq = 1",
    )
    .await;
    let broken = evidence::anchor(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await;
    assert!(matches!(
        broken,
        Err(CustodyError::NotIntact { seq: 1, .. })
    ));
}

#[tokio::test]
async fn purged_content_guards_floor_forged_purge_reseal_and_disk_wipe() {
    let w = custody_world().await;
    let sentinel = "CORRO-PURGE-SENTINEL-9f3a7b2c1d";
    let raw_link = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &request(&w, "secret-raw", sentinel),
        ts(20),
    )
    .await
    .unwrap();
    let custody_link = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &SealRequest {
            retention_class: RetentionClass::Custody,
            ..request(&w, "custody-item", "{\"keep\":true}")
        },
        ts(20),
    )
    .await
    .unwrap();

    // Caller hold errors / active hold / floor check errors fail closed.
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &raw_link.content_blake3,
            &PurgeGuard {
                legal_hold: LegalHoldCheck::Held {
                    hold_id: "h1".into(),
                    subject: "eng".into()
                },
                floor_check: Ok(()),
            },
            ts(FLOOR_AFTER_20),
        )
        .await,
        Err(PurgeError::LegalHoldActive { .. })
    ));
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &raw_link.content_blake3,
            &PurgeGuard {
                legal_hold: LegalHoldCheck::Error("checker down".into()),
                floor_check: Ok(()),
            },
            ts(FLOOR_AFTER_20),
        )
        .await,
        Err(PurgeError::LegalHoldCheckFailed { .. })
    ));
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &raw_link.content_blake3,
            &PurgeGuard {
                legal_hold: LegalHoldCheck::Clear,
                floor_check: Err("not expired".into()),
            },
            ts(FLOOR_AFTER_20),
        )
        .await,
        Err(PurgeError::FloorCheckRefused(_))
    ));

    // Before floor and custody blobs are refused.
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &raw_link.content_blake3,
            &clear_guard(),
            ts(FLOOR_AFTER_20 - 1),
        )
        .await,
        Err(PurgeError::BeforeFloor { .. })
    ));
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &custody_link.content_blake3,
            &clear_guard(),
            ts(FLOOR_AFTER_20),
        )
        .await,
        Err(PurgeError::NotPurgeable(_, RetentionClass::Custody))
    ));

    // Active store legal hold on referencing engagement blocks purge even with LegalHoldCheck::Clear.
    let hold = LegalHoldRecord {
        id: "hold-1".into(),
        subject_kind: "engagement".into(),
        subject_id: engagement(&w).to_string(),
        placed_by: w.operator.clone(),
        reason: "investigation".into(),
        placed_at: ts(25),
        released_at: None,
    };
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutLegalHold(hold.clone())),
            AuditBuilder::new(
                &w.operator,
                "legal_hold.place",
                "hold-1",
                AuditOutcome::Recorded,
                ts(25),
            )
            .build(),
        )
        .await
        .unwrap();
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &raw_link.content_blake3,
            &clear_guard(),
            ts(FLOOR_AFTER_20),
        )
        .await,
        Err(PurgeError::LegalHoldActive { .. })
    ));

    // Release hold and purge cleanly.
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutLegalHold(LegalHoldRecord {
                released_at: Some(ts(26)),
                ..hold
            })),
            AuditBuilder::new(
                &w.operator,
                "legal_hold.release",
                "hold-1",
                AuditOutcome::Recorded,
                ts(26),
            )
            .build(),
        )
        .await
        .unwrap();
    evidence::purge_content(
        &w.store,
        &w.boundary,
        &w.operator,
        &raw_link.content_blake3,
        &clear_guard(),
        ts(FLOOR_AFTER_20),
    )
    .await
    .unwrap();
    let purge_audit = w
        .store
        .audit_links_by_action(&w.boundary, evidence::RETENTION_PURGE)
        .await
        .unwrap();
    assert_eq!(purge_audit.len(), 1);
    assert_eq!(purge_audit[0].details["retention_class"], "raw-output");
    assert_eq!(purge_audit[0].details["affected_links"][0]["seq"], 1);

    // Purged sentinel bytes are wiped from DB and WAL (m9).
    let db = std::fs::read(w._dir.path().join("store.sqlite")).unwrap();
    assert!(!db.windows(sentinel.len()).any(|w| w == sentinel.as_bytes()));
    let wal_path = w._dir.path().join("store.sqlite-wal");
    if wal_path.exists() {
        let wal = std::fs::read(wal_path).unwrap();
        assert!(
            !wal.windows(sentinel.len())
                .any(|w| w == sentinel.as_bytes())
        );
    }

    let check = verify(
        &w,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await;
    assert!(check.intact(), "{check:?}");
    assert_eq!(check.purged, 1);

    // Re-sealing identical bytes after purge restores content (m7 / F6).
    let resealed = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &request(&w, "secret-raw-again", sentinel),
        ts(FLOOR_AFTER_20 + 10),
    )
    .await
    .unwrap();
    assert_eq!(resealed.content_blake3, raw_link.content_blake3);
    let blob = w
        .store
        .get_blob(&w.boundary, &raw_link.content_blake3)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blob.content.as_deref(), Some(sentinel.as_bytes()));
    assert!(blob.purged_at.is_none());

    // Forged purge on the custody blob (and raw blob without matching audit) fails verification (M4).
    tamper(
        &w,
        &format!(
            "UPDATE blob SET content = NULL, purged_at = '{}' WHERE blake3 = '{}'",
            ts(FLOOR_AFTER_20 + 100),
            custody_link.content_blake3
        ),
    )
    .await;
    let forged = verify(
        &w,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await;
    assert_eq!(forged.broken, Some((2, EvidenceBreak::PurgeUnauthorised)));

    // Forged purge on a raw-output blob without a matching audit entry also fails.
    let w2 = custody_world().await;
    let l1 = evidence::seal(
        &w2.store,
        &w2.boundary,
        &w2.operator,
        &request(&w2, "r1", "{\"a\":1}"),
        ts(20),
    )
    .await
    .unwrap();
    tamper(
        &w2,
        &format!(
            "UPDATE blob SET content = NULL, purged_at = '{}' WHERE blake3 = '{}'",
            ts(FLOOR_AFTER_20),
            l1.content_blake3
        ),
    )
    .await;
    let forged2 = verify(&w2, &VerifyOptions::default()).await;
    assert_eq!(forged2.broken, Some((1, EvidenceBreak::PurgeUnauthorised)));
}

/// Performance target of M4 4.2 (and M4 review M5): incremental verification of
/// a 100 000-link chain WITH 100 000 matching audit rows after a checkpoint
/// takes under a second. Run in release mode:
/// `cargo test -p corro-kernel --release --test evidence -- --ignored`.
#[tokio::test]
#[ignore = "performance check; run in release mode"]
async fn incremental_verification_of_a_long_chain_is_fast() {
    const LINKS: u64 = 100_000;
    let w = custody_world().await;
    let e = engagement(&w);
    let blob = request(&w, "shared", "{\"shared\":true}");
    let first = evidence::seal(&w.store, &w.boundary, &w.operator, &blob, ts(20))
        .await
        .unwrap();
    let mut audit_head = w.store.audit_head(&w.boundary).await.unwrap();
    let pool = raw(&w).await;
    let mut tx = pool.begin().await.unwrap();
    let mut head = first.head();
    for seq in 2..=LINKS {
        let mut draft = first.draft();
        draft.idempotency_key = format!("bulk-{seq}");
        let link = EvidenceLink::build(&w.boundary, &e, Some(&head), draft).unwrap();
        sqlx::query(
            "INSERT INTO evidence_link (boundary_id, engagement_id, seq, prev, content_sha256, \
             content_blake3, content_type, size, captured_at, producer, retention_class, \
             idempotency_key, link_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(w.boundary.as_str())
        .bind(e.as_str())
        .bind(link.seq as i64)
        .bind(link.prev.to_string())
        .bind(link.content_sha256.to_string())
        .bind(link.content_blake3.to_string())
        .bind(link.content_type.as_str())
        .bind(link.size as i64)
        .bind(link.captured_at.to_string())
        .bind(link.producer.as_str())
        .bind(link.retention_class.as_str())
        .bind(link.idempotency_key.as_str())
        .bind(link.link_hash.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
        let audit_draft = AuditBuilder::new(
            &w.operator,
            evidence::EVIDENCE_SEAL,
            e.as_str(),
            AuditOutcome::Recorded,
            ts(20),
        )
        .detail("seq", link.seq)
        .detail("link_hash", link.link_hash.to_string())
        .build();
        let audit_link = AuditLink::build(&w.boundary, audit_head.as_ref(), audit_draft).unwrap();
        let details_jcs =
            String::from_utf8(corro_model::to_canonical_value_bytes(&audit_link.details).unwrap())
                .unwrap();
        sqlx::query(
            "INSERT INTO audit_link (boundary_id, seq, prev, at, actor, action, subject, outcome, \
             reason, details_jcs, link_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(audit_link.boundary.as_str())
        .bind(audit_link.seq as i64)
        .bind(audit_link.prev.to_string())
        .bind(audit_link.at.to_string())
        .bind(audit_link.actor.as_str())
        .bind(audit_link.action.as_str())
        .bind(audit_link.subject.as_str())
        .bind(audit_link.outcome.as_str())
        .bind(audit_link.reason.as_deref())
        .bind(details_jcs)
        .bind(audit_link.link_hash.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
        audit_head = Some(audit_link.head());
        head = link.head();
    }
    tx.commit().await.unwrap();
    pool.close().await;
    evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &e,
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    seal_n_more(&w, 10).await;
    let started = std::time::Instant::now();
    let check = verify(&w, &VerifyOptions::default()).await;
    let elapsed = started.elapsed();
    assert!(check.intact(), "{check:?}");
    assert_eq!(check.start, VerifyStart::Checkpoint(LINKS));
    assert_eq!(check.checked, 10);
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "incremental verification took {elapsed:?}"
    );
}

#[tokio::test]
async fn signed_admin_retention_policy_allows_and_verifies_shortened_purge() {
    use corro_model::CanonDuration;
    use corro_store::RetentionPolicyRecord;
    use serde_json::json;

    let w = custody_world().await;
    let e = engagement(&w);
    let ten_days = 10 * 86_400_i64;
    let created = ts(20);
    let purge_at = ts(20 + ten_days);
    let link = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &request(&w, "short-ret", "{\"payload\":1}"),
        created,
    )
    .await
    .unwrap();

    // Without a policy, purging at 10 days is refused (default 30-day floor).
    let before = evidence::purge_content(
        &w.store,
        &w.boundary,
        &w.operator,
        &link.content_blake3,
        &clear_guard(),
        purge_at,
    )
    .await;
    assert!(matches!(before, Err(PurgeError::BeforeFloor { .. })));

    // Helper to sign and store a retention policy.
    let sign_policy = |key: &OperatorKey,
                       class: &str,
                       duration: CanonDuration,
                       expires_at: Option<corro_model::UtcTimestamp>| {
        let signer = format!("ed25519:{}", corro_model::hash::to_hex(&key.public_key()));
        let rules =
            json!([{"class": class, "duration": duration.to_string(), "reason": "short test"}]);
        let payload = corro_model::to_canonical_value_bytes(&json!({
            "schema": "corro.retention-policy/v1",
            "boundary": w.boundary,
            "rules": rules,
            "issued_at": created,
            "expires_at": expires_at,
            "signer": signer,
        }))
        .unwrap();
        let sig = key.sign(domains::RETENTION_POLICY, &payload);
        let full = json!({
            "schema": "corro.retention-policy/v1",
            "boundary": w.boundary,
            "rules": rules,
            "issued_at": created,
            "expires_at": expires_at,
            "signer": signer,
            "signature": corro_model::hash::to_hex(&sig),
        });
        let jcs_bytes = corro_model::to_canonical_value_bytes(&full).unwrap();
        let sha = corro_model::sha256(&jcs_bytes);
        (String::from_utf8(jcs_bytes).unwrap(), sha, sig.to_vec())
    };

    // Non-administrator policy is ignored (refused with BeforeFloor).
    let (bob, bob_key) = enroll_second_operator(&w, 99).await;
    let (bob_jcs, bob_sha, bob_sig) =
        sign_policy(&bob_key, "raw-output", CanonDuration::from_days(7), None);
    let bob_audit = AuditBuilder::new(
        &w.operator,
        "retention.policy_load",
        "rtp-bob",
        AuditOutcome::Recorded,
        created,
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutRetentionPolicy(RetentionPolicyRecord {
                id: "rtp-bob".into(),
                policy_jcs: bob_jcs,
                sha256: bob_sha,
                signature: bob_sig,
                approved_by: bob,
                loaded_at: created,
            })),
            bob_audit,
        )
        .await
        .unwrap();
    let non_admin = evidence::purge_content(
        &w.store,
        &w.boundary,
        &w.operator,
        &link.content_blake3,
        &clear_guard(),
        purge_at,
    )
    .await;
    assert!(matches!(non_admin, Err(PurgeError::BeforeFloor { .. })));

    // Expired Administrator policy is ignored.
    let (exp_jcs, exp_sha, exp_sig) = sign_policy(
        &w.operator_key,
        "raw-output",
        CanonDuration::from_days(7),
        Some(ts(20 + 86_400)),
    );
    let exp_audit = AuditBuilder::new(
        &w.operator,
        "retention.policy_load",
        "rtp-exp",
        AuditOutcome::Recorded,
        created,
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutRetentionPolicy(RetentionPolicyRecord {
                id: "rtp-exp".into(),
                policy_jcs: exp_jcs,
                sha256: exp_sha,
                signature: exp_sig,
                approved_by: w.operator.clone(),
                loaded_at: created,
            })),
            exp_audit,
        )
        .await
        .unwrap();
    let expired = evidence::purge_content(
        &w.store,
        &w.boundary,
        &w.operator,
        &link.content_blake3,
        &clear_guard(),
        purge_at,
    )
    .await;
    assert!(matches!(expired, Err(PurgeError::BeforeFloor { .. })));

    // Valid Administrator P7D policy enables purge and keeps chain intact.
    let (ok_jcs, ok_sha, ok_sig) = sign_policy(
        &w.operator_key,
        "raw-output",
        CanonDuration::from_days(7),
        None,
    );
    let ok_audit = AuditBuilder::new(
        &w.operator,
        "retention.policy_load",
        "rtp-ok",
        AuditOutcome::Recorded,
        created,
    )
    .build();
    w.store
        .commit(
            &w.boundary,
            UnitOfWork::new().with(Write::PutRetentionPolicy(RetentionPolicyRecord {
                id: "rtp-ok".into(),
                policy_jcs: ok_jcs,
                sha256: ok_sha,
                signature: ok_sig,
                approved_by: w.operator.clone(),
                loaded_at: created,
            })),
            ok_audit,
        )
        .await
        .unwrap();

    // Custody blobs remain non-purgeable even if a policy somehow mentions custody.
    let custody_link = evidence::seal(
        &w.store,
        &w.boundary,
        &w.operator,
        &SealRequest {
            engagement: e.clone(),
            content: b"custody-bytes".to_vec(),
            content_type: "application/octet-stream".into(),
            producer: "test/1".into(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "custody-blob".into(),
        },
        created,
    )
    .await
    .unwrap();
    assert!(matches!(
        evidence::purge_content(
            &w.store,
            &w.boundary,
            &w.operator,
            &custody_link.content_blake3,
            &clear_guard(),
            purge_at,
        )
        .await,
        Err(PurgeError::NotPurgeable(_, RetentionClass::Custody))
    ));

    evidence::purge_content(
        &w.store,
        &w.boundary,
        &w.operator,
        &link.content_blake3,
        &clear_guard(),
        purge_at,
    )
    .await
    .unwrap();
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(check.intact(), "{check:?}");
    assert_eq!(check.purged, 1);

    // Deleting the authorizing retention policy causes verification to fail closed.
    tamper(&w, "DELETE FROM retention_policy WHERE id = 'rtp-ok'").await;
    let broken = verify(&w, &VerifyOptions::default()).await;
    assert_eq!(broken.broken, Some((1, EvidenceBreak::PurgeUnauthorised)));
}
