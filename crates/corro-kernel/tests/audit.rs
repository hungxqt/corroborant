//! Audit service on the store (M3 3.7): per-boundary chains, attribution, verification.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{ts, world};
use corro_kernel::audit::{AuditBuilder, BreakKind, PAGE, verify_chain};
use corro_kernel::identity::{OperatorKey, init_plan};
use corro_model::{AuditDraft, AuditOutcome, BoundaryId, ChainHead, Digest32, PrincipalId};
use corro_store::{Store, UnitOfWork};
use corro_store_sqlite::SqliteStore;

async fn write_many(store: &SqliteStore, boundary: &BoundaryId, actor: &PrincipalId, n: u64) {
    for i in 0..n {
        let draft = AuditBuilder::new(
            actor,
            "test.event",
            "subject",
            AuditOutcome::Recorded,
            ts(10),
        )
        .detail("i", i)
        .build();
        store
            .commit(boundary, UnitOfWork::new(), draft)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_boundaries_write_in_parallel_without_interfering() {
    let w = world().await;
    let install = OperatorKey::from_secret(&[3; 32]);
    let operator = OperatorKey::from_secret(&[4; 32]);
    let other = init_plan(&install, &operator, "Carol", ts(1)).unwrap();
    let draft = AuditDraft::new(
        other.deployment_operator.clone(),
        "boundary.init",
        other.boundary.as_str(),
        AuditOutcome::Allowed,
        ts(1),
    );
    w.store
        .commit(&other.boundary, other.work, draft)
        .await
        .unwrap();

    let first = write_many(&w.store, &w.boundary, &w.operator, 40);
    let second = write_many(&w.store, &other.boundary, &other.operator, 40);
    tokio::join!(first, second);

    for (boundary, actor) in [
        (&w.boundary, &w.operator),
        (&other.boundary, &other.operator),
    ] {
        let check = verify_chain(&w.store, boundary, None).await.unwrap();
        assert!(check.intact(), "{check:?}");
        assert_eq!(check.checked, 41);
        let links = w.store.audit_links(boundary, 2, 100).await.unwrap();
        assert!(
            links.iter().all(|link| &link.actor == actor),
            "every entry is attributed"
        );
        assert!(links.iter().all(|link| &link.boundary == boundary));
    }
}

#[tokio::test]
async fn verification_pages_and_resumes_from_a_trusted_head() {
    let w = world().await;
    write_many(&w.store, &w.boundary, &w.operator, u64::from(PAGE) + 5).await;
    let full = verify_chain(&w.store, &w.boundary, None).await.unwrap();
    assert!(full.intact());
    assert_eq!(full.checked, u64::from(PAGE) + 6);
    let head = full.head.unwrap();

    let trusted = w.store.audit_links(&w.boundary, 500, 1).await.unwrap()[0].head();
    let resumed = verify_chain(&w.store, &w.boundary, Some(trusted))
        .await
        .unwrap();
    assert!(resumed.intact());
    assert_eq!(resumed.checked, head.seq - 500);
    assert_eq!(resumed.head, Some(head));

    let forged = ChainHead {
        seq: 500,
        link_hash: Digest32::from_bytes([0; 32]),
    };
    let check = verify_chain(&w.store, &w.boundary, Some(forged))
        .await
        .unwrap();
    assert_eq!(check.broken, Some((500, BreakKind::StartMissing)));
    let beyond = ChainHead {
        seq: head.seq + 10,
        link_hash: head.link_hash,
    };
    let check = verify_chain(&w.store, &w.boundary, Some(beyond))
        .await
        .unwrap();
    assert_eq!(check.broken, Some((head.seq + 10, BreakKind::StartMissing)));
}
