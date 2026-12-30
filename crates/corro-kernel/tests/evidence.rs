//! Evidence custody on SQLite (M4 4.1–4.4): sealing, verification, tampering,
//! checkpoints, anchors and purge.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{World, ts, world};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::evidence::{
    self, EvidenceBreak, EvidenceStore, SealError, SealRequest, VerifyOptions, VerifyStart,
};
use corro_kernel::identity::OperatorKey;
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, ChainHead, EngagementId, EvidenceLink, RetentionClass,
};
use corro_store::{CommitReceipt, Store, StoreError, StoreResult, UnitOfWork};
use sqlx::sqlite::SqlitePool;

fn engagement(w: &World) -> EngagementId {
    corro_kernel::engagement::engagement_id(&w.boundary, "custody").unwrap()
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

async fn tamper(w: &World, sql: &'static str) {
    let pool = raw(w).await;
    let done = sqlx::query(sql).execute(&pool).await.unwrap();
    assert!(
        done.rows_affected() > 0,
        "tamper statement changed nothing: {sql}"
    );
    pool.close().await;
}

#[tokio::test]
async fn sealing_is_idempotent_by_key() {
    let w = world().await;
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
async fn head_contention_never_forks_the_chain() {
    let w = world().await;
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
            Err(SealError::Contention) => {}
            Err(other) => panic!("unexpected seal error {other}"),
        }
    }
    assert!(sealed >= 8, "only {sealed} seals succeeded");
    let check = verify(&w, &VerifyOptions::default()).await;
    assert!(check.intact(), "{check:?}");
    assert_eq!(check.checked, sealed);
    assert_eq!(check.head.unwrap().seq, sealed);
}

/// A store whose head read always fails.
struct HeadUnavailable<'a>(&'a corro_store_sqlite::SqliteStore);

impl EvidenceStore for HeadUnavailable<'_> {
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
    let w = world().await;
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
async fn every_kind_of_tampering_is_detected() {
    let cases: [(&str, &'static str, EvidenceBreak); 3] = [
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
    for (name, sql, expected) in cases {
        let w = world().await;
        seal_n(&w, 3).await;
        assert!(verify(&w, &VerifyOptions::default()).await.intact());
        tamper(&w, sql).await;
        let check = verify(&w, &VerifyOptions::default()).await;
        assert_eq!(check.broken, Some((2, expected)), "{name}");
        let full = verify(
            &w,
            &VerifyOptions {
                full: true,
                anchor: None,
            },
        )
        .await;
        assert_eq!(full.broken, Some((2, expected)), "{name} (full)");
    }
}

#[tokio::test]
async fn a_truncated_tail_is_detected_by_anchor_and_audit() {
    let w = world().await;
    let links = seal_n(&w, 3).await;
    let key = &w.operator_key;
    let anchor = evidence::anchor(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        key,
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
    evidence::record_tamper(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &audit_only,
        ts(40),
    )
    .await
    .unwrap();
    let recorded = w
        .store
        .audit_links(&w.boundary, before + 1, 1)
        .await
        .unwrap();
    assert_eq!(recorded[0].action, evidence::TAMPER_DETECTED);
    assert_eq!(recorded[0].details["kind"], "audit-head-missing");
}

#[tokio::test]
async fn verification_resumes_from_a_valid_checkpoint_only() {
    let w = world().await;
    seal_n(&w, 4).await;
    let checkpoint = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await
    .unwrap();
    assert_eq!(checkpoint.seq, 4);
    seal_n_more(&w, 2).await;
    let check = verify(&w, &VerifyOptions::default()).await;
    assert_eq!(check.start, VerifyStart::Checkpoint(4));
    assert_eq!(check.checked, 2);
    assert!(check.intact());
    let full = verify(
        &w,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await;
    assert_eq!((full.start, full.checked), (VerifyStart::Full, 6));

    // A checkpoint signed by a key that is not enrolled is ignored.
    let stranger = OperatorKey::from_secret(&[42; 32]);
    evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &stranger,
        ts(31),
    )
    .await
    .unwrap();
    assert_eq!(
        verify(&w, &VerifyOptions::default()).await.start,
        VerifyStart::Full
    );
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

#[tokio::test]
async fn heads_are_signed_only_when_intact_and_non_empty() {
    let w = world().await;
    let empty = evidence::checkpoint(
        &w.store,
        &w.boundary,
        &w.operator,
        &engagement(&w),
        &w.operator_key,
        ts(30),
    )
    .await;
    assert!(matches!(empty, Err(evidence::CustodyError::Empty)));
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
        Err(evidence::CustodyError::NotIntact { seq: 1, .. })
    ));
}

#[tokio::test]
async fn purged_content_keeps_the_chain_intact() {
    let w = world().await;
    let links = seal_n(&w, 2).await;
    evidence::purge_content(
        &w.store,
        &w.boundary,
        &w.operator,
        &links[0].content_blake3,
        ts(50),
    )
    .await
    .unwrap();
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
    tamper(&w, "DELETE FROM blob WHERE purged_at IS NULL").await;
    let missing = verify(
        &w,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await;
    assert_eq!(missing.broken, Some((2, EvidenceBreak::ContentMissing)));
}

/// Performance target of M4 4.2: incremental verification of a 100 000-link
/// chain after a checkpoint takes under a second. Run in release mode:
/// `cargo test -p corro-kernel --release --test evidence -- --ignored`.
#[tokio::test]
#[ignore = "performance check; run in release mode"]
async fn incremental_verification_of_a_long_chain_is_fast() {
    const LINKS: u64 = 100_000;
    let w = world().await;
    let e = engagement(&w);
    let blob = request(&w, "shared", "{\"shared\":true}");
    let first = evidence::seal(&w.store, &w.boundary, &w.operator, &blob, ts(20))
        .await
        .unwrap();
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
    assert!(check.intact());
    assert_eq!(check.start, VerifyStart::Checkpoint(LINKS));
    assert_eq!(check.checked, 10);
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "incremental verification took {elapsed:?}"
    );
}
