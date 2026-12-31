//! Behavioural contract shared by every `corro_store::Store` backend (R-13).
//!
//! Each case runs against a fresh, empty store: a backend's test opens a new
//! store and calls [`run_case`] for every name in [`CASES`]. The case names
//! are the contract; P1 runs the same cases on PostgreSQL.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use corro_model::{
    AuditDraft, AuditOutcome, Blake3Digest, BoundaryId, ChainHead, Ecosystem, EngagementId,
    EngagementStatus, EpssPcm, EvidenceDraft, EvidenceLink, FindingId, JobId, PrincipalId, Purl,
    RetentionClass, ScanRunId, SyncRunId, UtcTimestamp, sha256,
};
use corro_store::{
    AdvisoryAffected, AdvisoryRevisionRecord, AdvisorySourceKind, AdvisorySourceRecord,
    BoundaryRecord, ComponentRecord, CoverageEntry, CoverageStatus, EngagementRecord, EpssRecord,
    FindingUpsert, JobKind, JobOutcome, JobSpec, JobState, KevRecord, MatchStatus, PrincipalKind,
    PrincipalRecord, ScanRunRecord, ScanStatus, SourceState, Store, StoreError, SyncRunRecord,
    SyncStatus, UnitOfWork, VulnMatch, WorkQueue, WorkerId, Write,
};
use serde_json::json;

/// Conformance cases, in execution order.
pub const CASES: &[&str] = &[
    "audit-is-last",
    "failed-write-rolls-back-audit",
    "audit-failure-rolls-back-writes",
    "non-canonical-jcs-rejected",
    "optimistic-conflict",
    "evidence-single-successor",
    "evidence-fork-rejected",
    "seal-idempotent",
    "terminal-runs-not-rewritten",
    "stale-advisory-rejected",
    "kev-replace-records-removals",
    "newest-revisions-per-source",
    "job-claim-lease-fencing",
    "concurrent-job-claim",
    "stale-fencing-token-rejected",
    "boundary-isolation",
    "deterministic-read-order",
];

/// Number of concurrent appenders in `evidence-single-successor`.
pub const CONTENDERS: usize = 16;

/// Result of one case: the first broken expectation, if any.
pub type CaseResult = Result<(), String>;

/// Runs one case by name against a fresh store.
pub async fn run_case<S: Store + WorkQueue>(store: &S, case: &str) -> CaseResult {
    match case {
        "audit-is-last" => audit_is_last(store).await,
        "failed-write-rolls-back-audit" => failed_write_rolls_back_audit(store).await,
        "audit-failure-rolls-back-writes" => audit_failure_rolls_back_writes(store).await,
        "non-canonical-jcs-rejected" => non_canonical_jcs_rejected(store).await,
        "optimistic-conflict" => optimistic_conflict(store).await,
        "evidence-single-successor" => evidence_single_successor(store).await,
        "evidence-fork-rejected" => evidence_fork_rejected(store).await,
        "seal-idempotent" => seal_idempotent(store).await,
        "terminal-runs-not-rewritten" => terminal_runs_not_rewritten(store).await,
        "stale-advisory-rejected" => stale_advisory_rejected(store).await,
        "kev-replace-records-removals" => kev_replace_records_removals(store).await,
        "newest-revisions-per-source" => newest_revisions_per_source(store).await,
        "job-claim-lease-fencing" => job_claim_lease_fencing(store).await,
        "concurrent-job-claim" => concurrent_job_claim(store).await,
        "stale-fencing-token-rejected" => stale_fencing_token_rejected(store).await,
        "boundary-isolation" => boundary_isolation(store).await,
        "deterministic-read-order" => deterministic_read_order(store).await,
        other => Err(format!("unknown conformance case {other:?}")),
    }
}

macro_rules! ensure {
    ($condition:expr, $($message:tt)+) => {
        if !$condition {
            return Err(format!($($message)+));
        }
    };
}

fn show<T: std::fmt::Debug>(value: T) -> String {
    format!("{value:?}")
}

fn at(seconds: i64) -> UtcTimestamp {
    // 2027-01-01T00:00:00Z plus `seconds`; always in range for the small offsets used here.
    UtcTimestamp::from_unix_micros((1_798_761_600 + seconds) * 1_000_000)
        .unwrap_or(UtcTimestamp::EPOCH)
}

fn boundary(name: &str) -> Result<BoundaryId, String> {
    BoundaryId::derive(&json!({ "install_key": name })).map_err(show)
}

fn actor(boundary: &BoundaryId) -> Result<PrincipalId, String> {
    PrincipalId::derive(&json!({"boundary": boundary, "kind": "human", "key_fp": "test"}))
        .map_err(show)
}

fn engagement_id(boundary: &BoundaryId, slug: &str) -> Result<EngagementId, String> {
    EngagementId::derive(&json!({"boundary": boundary, "slug": slug})).map_err(show)
}

fn audit(boundary: &BoundaryId, action: &str, seconds: i64) -> Result<AuditDraft, String> {
    Ok(AuditDraft::new(
        actor(boundary)?,
        action,
        boundary.as_str(),
        AuditOutcome::Recorded,
        at(seconds),
    ))
}

fn engagement(boundary: &BoundaryId, slug: &str) -> Result<EngagementRecord, String> {
    Ok(EngagementRecord {
        id: engagement_id(boundary, slug)?,
        slug: slug.to_owned(),
        status: EngagementStatus::Draft,
        version: 0,
        policy_jcs: "{}".to_owned(),
        policy_sha256: sha256(b"{}"),
        created_at: at(0),
        archived_at: None,
    })
}

/// Creates a boundary and its actor principal (audit seq 1).
async fn setup<S: Store>(store: &S, name: &str) -> Result<BoundaryId, String> {
    let id = boundary(name)?;
    let work = UnitOfWork::new()
        .with(Write::PutBoundary(BoundaryRecord {
            id: id.clone(),
            kind: "local".to_owned(),
            install_key_fp: format!("fp-{name}"),
            created_at: at(0),
        }))
        .with(Write::PutPrincipal(PrincipalRecord {
            id: actor(&id)?,
            kind: PrincipalKind::Human,
            display_name: "Tester".to_owned(),
            created_at: at(0),
        }));
    let receipt = store
        .commit(&id, work, audit(&id, "boundary.init", 0)?)
        .await
        .map_err(show)?;
    ensure!(
        receipt.audit_seq == 1,
        "first audit seq is {}",
        receipt.audit_seq
    );
    Ok(id)
}

async fn create_engagement<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    slug: &str,
) -> Result<EngagementId, String> {
    let record = engagement(boundary, slug)?;
    let id = record.id.clone();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutEngagement {
                record,
                expected_version: None,
            }),
            audit(boundary, "engagement.create", 1)?,
        )
        .await
        .map_err(show)?;
    Ok(id)
}

fn evidence_draft(key: &str) -> EvidenceDraft {
    EvidenceDraft {
        content_sha256: sha256(key.as_bytes()),
        content_blake3: Blake3Digest::from_bytes([7; 32]),
        content_type: "application/json".to_owned(),
        size: key.len() as u64,
        captured_at: at(5),
        producer: "conformance/1".to_owned(),
        retention_class: RetentionClass::RawOutput,
        idempotency_key: key.to_owned(),
    }
}

fn evidence_write(
    boundary: &BoundaryId,
    engagement: &EngagementId,
    head: Option<ChainHead>,
    key: &str,
) -> Result<Write, String> {
    let link = EvidenceLink::build(boundary, engagement, head.as_ref(), evidence_draft(key))
        .map_err(show)?;
    Ok(Write::AppendEvidence {
        expected_head: head,
        link,
    })
}

/// Polls every future concurrently on the current task (no runtime dependency).
async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut pending: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = std::iter::repeat_with(|| None)
        .take(pending.len())
        .collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for (slot, future) in outputs.iter_mut().zip(pending.iter_mut()) {
            if slot.is_none() {
                match future.as_mut().poll(cx) {
                    Poll::Ready(output) => *slot = Some(output),
                    Poll::Pending => done = false,
                }
            }
        }
        if done { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

async fn audit_is_last<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "audit-is-last").await?;
    let record = engagement(&b, "alpha")?;
    let id = record.id.clone();
    let receipt = store
        .commit(
            &b,
            UnitOfWork::new().with(Write::PutEngagement {
                record,
                expected_version: None,
            }),
            audit(&b, "engagement.create", 1)?,
        )
        .await
        .map_err(show)?;
    ensure!(receipt.audit_seq == 2, "audit seq {}", receipt.audit_seq);
    let head = store.audit_head(&b).await.map_err(show)?;
    ensure!(
        head == Some(ChainHead {
            seq: 2,
            link_hash: receipt.audit_hash
        }),
        "audit head {head:?} does not match the receipt"
    );
    let links = store.audit_links(&b, 1, 10).await.map_err(show)?;
    ensure!(links.len() == 2, "{} audit links", links.len());
    ensure!(
        links[1].action == "engagement.create",
        "last action {}",
        links[1].action
    );
    ensure!(
        links[1].prev == links[0].link_hash,
        "audit chain is not linked"
    );
    for link in &links {
        ensure!(
            link.compute_hash().map_err(show)? == link.link_hash,
            "audit link {} hash does not verify",
            link.seq
        );
    }
    let stored = store.get_engagement(&b, &id).await.map_err(show)?;
    ensure!(
        stored.is_some_and(|e| e.version == 1),
        "engagement not committed at version 1"
    );
    Ok(())
}

async fn failed_write_rolls_back_audit<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "failed-write").await?;
    let record = engagement(&b, "alpha")?;
    let id = record.id.clone();
    let missing = engagement_id(&b, "missing")?;
    let result = store
        .commit(
            &b,
            UnitOfWork::new()
                .with(Write::PutEngagement {
                    record,
                    expected_version: None,
                })
                .with(Write::SetEngagementStatus {
                    engagement: missing,
                    expected_version: 1,
                    status: EngagementStatus::Active,
                    at: at(2),
                }),
            audit(&b, "engagement.create", 1)?,
        )
        .await;
    ensure!(
        matches!(result, Err(StoreError::NotFound(_))),
        "commit result {result:?}"
    );
    let head = store.audit_head(&b).await.map_err(show)?;
    ensure!(head.map(|h| h.seq) == Some(1), "audit head moved: {head:?}");
    let stored = store.get_engagement(&b, &id).await.map_err(show)?;
    ensure!(stored.is_none(), "first write of a failed unit was kept");
    Ok(())
}

async fn audit_failure_rolls_back_writes<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "audit-failure").await?;
    let record = engagement(&b, "alpha")?;
    let id = record.id.clone();
    // A non-integer number cannot be canonicalised, so the audit append fails.
    let broken = audit(&b, "engagement.create", 1)?.with_details(json!({ "ratio": 0.5 }));
    let result = store
        .commit(
            &b,
            UnitOfWork::new().with(Write::PutEngagement {
                record,
                expected_version: None,
            }),
            broken,
        )
        .await;
    ensure!(result.is_err(), "commit with a failing audit succeeded");
    let stored = store.get_engagement(&b, &id).await.map_err(show)?;
    ensure!(stored.is_none(), "write survived a failed audit append");
    let head = store.audit_head(&b).await.map_err(show)?;
    ensure!(head.map(|h| h.seq) == Some(1), "audit head moved: {head:?}");
    Ok(())
}

async fn non_canonical_jcs_rejected<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "non-canonical-jcs").await?;
    let spaced = engagement(&b, "spaced")?;
    let spaced = EngagementRecord {
        policy_jcs: "{\"a\": 1}".to_owned(),
        policy_sha256: sha256(b"{\"a\": 1}"),
        ..spaced
    };
    let unsorted = EngagementRecord {
        policy_jcs: "{\"b\":1,\"a\":2}".to_owned(),
        policy_sha256: sha256(b"{\"b\":1,\"a\":2}"),
        ..engagement(&b, "unsorted")?
    };
    let wrong_hash = EngagementRecord {
        policy_jcs: "{\"a\":1}".to_owned(),
        policy_sha256: sha256(b"{}"),
        ..engagement(&b, "wrong-hash")?
    };
    for record in [spaced, unsorted, wrong_hash] {
        let slug = record.slug.clone();
        let id = record.id.clone();
        let result = store
            .commit(
                &b,
                UnitOfWork::new().with(Write::PutEngagement {
                    record,
                    expected_version: None,
                }),
                audit(&b, "engagement.create", 1)?,
            )
            .await;
        ensure!(
            matches!(result, Err(StoreError::Integrity(_))),
            "engagement {slug} gave {result:?}"
        );
        let stored = store.get_engagement(&b, &id).await.map_err(show)?;
        ensure!(stored.is_none(), "engagement {slug} was stored");
    }
    let mut job = job_spec(&b, "run-1", at(10))?;
    job.payload_jcs = "{\"x\":1.5}".to_owned();
    let result = store
        .commit(
            &b,
            UnitOfWork::new().with(Write::EnqueueJob(job.clone())),
            audit(&b, "job.enqueue", 2)?,
        )
        .await;
    ensure!(
        matches!(result, Err(StoreError::Integrity(_))),
        "a non-canonical job payload gave {result:?}"
    );
    ensure!(
        store.job(&b, &job.id).await.map_err(show)?.is_none(),
        "the job was stored"
    );
    let head = store.audit_head(&b).await.map_err(show)?;
    ensure!(
        head.map(|h| h.seq) == Some(1),
        "rejected commits wrote audit: {head:?}"
    );
    Ok(())
}

async fn optimistic_conflict<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "optimistic").await?;
    let id = create_engagement(store, &b, "alpha").await?;
    let transition = |expected_version| Write::SetEngagementStatus {
        engagement: id.clone(),
        expected_version,
        status: EngagementStatus::Active,
        at: at(3),
    };
    store
        .commit(
            &b,
            UnitOfWork::new().with(transition(1)),
            audit(&b, "engagement.activate", 3)?,
        )
        .await
        .map_err(show)?;
    let stale = store
        .commit(
            &b,
            UnitOfWork::new().with(transition(1)),
            audit(&b, "engagement.activate", 4)?,
        )
        .await;
    ensure!(
        matches!(stale, Err(StoreError::Conflict { .. })),
        "stale version gave {stale:?}"
    );
    let duplicate = store
        .commit(
            &b,
            UnitOfWork::new().with(Write::PutEngagement {
                record: engagement(&b, "alpha")?,
                expected_version: None,
            }),
            audit(&b, "engagement.create", 5)?,
        )
        .await;
    ensure!(
        matches!(duplicate, Err(StoreError::Conflict { .. })),
        "second create gave {duplicate:?}"
    );
    let stored = store
        .get_engagement(&b, &id)
        .await
        .map_err(show)?
        .ok_or("engagement missing")?;
    ensure!(
        stored.version == 2 && stored.status == EngagementStatus::Active,
        "engagement at version {} status {:?}",
        stored.version,
        stored.status
    );
    let head = store.audit_head(&b).await.map_err(show)?;
    ensure!(
        head.map(|h| h.seq) == Some(3),
        "rejected commits wrote audit: {head:?}"
    );
    Ok(())
}

async fn evidence_single_successor<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "single-successor").await?;
    let e = create_engagement(store, &b, "alpha").await?;
    // Round 1: every contender appends on the empty chain; exactly one wins.
    let mut attempts = Vec::with_capacity(CONTENDERS);
    for index in 0..CONTENDERS {
        let write = evidence_write(&b, &e, None, &format!("first-{index}"))?;
        let draft = audit(&b, "evidence.seal", 6)?;
        let b = b.clone();
        attempts.push(async move { store.commit(&b, UnitOfWork::new().with(write), draft).await });
    }
    let results = join_all(attempts).await;
    let winners = results.iter().filter(|r| r.is_ok()).count();
    let conflicts = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Conflict { .. })))
        .count();
    ensure!(
        winners == 1 && conflicts == CONTENDERS - 1,
        "{winners} winners and {conflicts} conflicts on an empty chain"
    );
    // Round 2: contenders re-read the head and re-chain until they succeed.
    let mut sealers = Vec::with_capacity(CONTENDERS);
    for index in 0..CONTENDERS {
        let b = b.clone();
        let e = e.clone();
        sealers.push(async move {
            for _ in 0..(CONTENDERS * 2) {
                let head = store.evidence_head(&b, &e).await.map_err(show)?;
                let write = evidence_write(&b, &e, head, &format!("second-{index}"))?;
                let draft = audit(&b, "evidence.seal", 7)?;
                match store.commit(&b, UnitOfWork::new().with(write), draft).await {
                    Ok(_) => return Ok(()),
                    Err(StoreError::Conflict { .. }) => continue,
                    Err(other) => return Err(show(other)),
                }
            }
            Err(format!("contender {index} never sealed"))
        });
    }
    for result in join_all(sealers).await {
        result?;
    }
    let links = store.evidence_links(&b, &e, 1, 1_000).await.map_err(show)?;
    ensure!(
        links.len() == CONTENDERS + 1,
        "{} links after {} seals",
        links.len(),
        CONTENDERS + 1
    );
    let genesis = corro_model::chain::evidence_genesis(&b, &e).map_err(show)?;
    let mut previous = genesis;
    for (expected_seq, link) in (1_u64..).zip(&links) {
        ensure!(link.seq == expected_seq, "gap at seq {}", link.seq);
        ensure!(link.prev == previous, "fork at seq {}", link.seq);
        previous = link.link_hash;
    }
    Ok(())
}

/// Links that would fork the chain or start it again are refused, and the
/// head does not move (INV-46): a backend that only enforced a unique
/// sequence number would accept every one of them.
async fn evidence_fork_rejected<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "fork-rejected").await?;
    let e = create_engagement(store, &b, "alpha").await?;
    store
        .commit(
            &b,
            UnitOfWork::new().with(evidence_write(&b, &e, None, "first")?),
            audit(&b, "evidence.seal", 6)?,
        )
        .await
        .map_err(show)?;
    let head = store
        .evidence_head(&b, &e)
        .await
        .map_err(show)?
        .ok_or("no head after the first seal")?;
    let genesis = corro_model::chain::evidence_genesis(&b, &e).map_err(show)?;
    let honest =
        |key: &str| EvidenceLink::build(&b, &e, Some(&head), evidence_draft(key)).map_err(show);
    let rehash = |mut link: EvidenceLink| -> Result<EvidenceLink, String> {
        link.link_hash = link.compute_hash().map_err(show)?;
        Ok(link)
    };
    let mut from_genesis = honest("from-genesis")?;
    from_genesis.prev = genesis;
    let mut zero_prev = honest("zero-prev")?;
    zero_prev.prev = corro_model::Digest32::from_bytes([0; 32]);
    let mut skipped = honest("skipped")?;
    skipped.seq = head.seq + 2;
    let mut tampered = honest("tampered")?;
    tampered.link_hash = sha256(b"not the link");
    let foreign = EvidenceLink::build(
        &boundary("someone-else")?,
        &e,
        Some(&head),
        evidence_draft("foreign"),
    )
    .map_err(show)?;
    type Check = fn(&Result<corro_store::CommitReceipt, StoreError>) -> bool;
    let conflict: Check = |r| matches!(r, Err(StoreError::Conflict { .. }));
    let integrity: Check = |r| matches!(r, Err(StoreError::Integrity(_)));
    let rejected: Check = |r| matches!(r, Err(StoreError::Rejected(_)));
    let attempts: Vec<(&str, Option<ChainHead>, EvidenceLink, Check)> = vec![
        (
            "stale empty head",
            None,
            rehash(from_genesis.clone())?,
            conflict,
        ),
        (
            "genesis predecessor",
            Some(head),
            rehash(from_genesis)?,
            integrity,
        ),
        (
            "zero predecessor",
            Some(head),
            rehash(zero_prev)?,
            integrity,
        ),
        ("skipped sequence", Some(head), rehash(skipped)?, integrity),
        ("tampered link hash", Some(head), tampered, integrity),
        ("foreign boundary", Some(head), foreign, rejected),
    ];
    for (name, expected_head, link, check) in attempts {
        let result = store
            .commit(
                &b,
                UnitOfWork::new().with(Write::AppendEvidence {
                    expected_head,
                    link,
                }),
                audit(&b, "evidence.seal", 7)?,
            )
            .await;
        ensure!(check(&result), "{name} gave {result:?}");
        let now = store.evidence_head(&b, &e).await.map_err(show)?;
        ensure!(now == Some(head), "{name} moved the head to {now:?}");
    }
    let audit_head = store.audit_head(&b).await.map_err(show)?;
    ensure!(
        audit_head.map(|h| h.seq) == Some(3),
        "refused appends wrote audit: {audit_head:?}"
    );
    // The honest successor is still accepted.
    store
        .commit(
            &b,
            UnitOfWork::new().with(evidence_write(&b, &e, Some(head), "second")?),
            audit(&b, "evidence.seal", 8)?,
        )
        .await
        .map_err(show)?;
    Ok(())
}

async fn seal_idempotent<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "seal-idempotent").await?;
    let e = create_engagement(store, &b, "alpha").await?;
    let first = evidence_write(&b, &e, None, "manifest")?;
    let Write::AppendEvidence { link: sealed, .. } = &first else {
        return Err("fixture is not an evidence append".into());
    };
    let sealed = sealed.clone();
    store
        .commit(
            &b,
            UnitOfWork::new().with(first),
            audit(&b, "evidence.seal", 6)?,
        )
        .await
        .map_err(show)?;
    // A redelivered seal, built on the current head or on the stale empty
    // head it read before the first delivery, is recognised by its key.
    for (name, expected_head) in [("current head", Some(sealed.head())), ("stale head", None)] {
        let again = evidence_write(&b, &e, expected_head, "manifest")?;
        let result = store
            .commit(
                &b,
                UnitOfWork::new().with(again),
                audit(&b, "evidence.seal", 7)?,
            )
            .await;
        ensure!(
            matches!(&result, Err(StoreError::AlreadySealed(link)) if **link == sealed),
            "re-sealing the same content on the {name} gave {result:?}"
        );
    }
    // The same key with other content is an idempotency conflict.
    let mut other = evidence_draft("manifest");
    other.content_sha256 = sha256(b"other content");
    let link = EvidenceLink::build(&b, &e, Some(&sealed.head()), other).map_err(show)?;
    let result = store
        .commit(
            &b,
            UnitOfWork::new().with(Write::AppendEvidence {
                expected_head: Some(sealed.head()),
                link,
            }),
            audit(&b, "evidence.seal", 8)?,
        )
        .await;
    ensure!(
        matches!(&result, Err(StoreError::IdempotencyConflict { key }) if key == "manifest"),
        "re-using the key for other content gave {result:?}"
    );
    let found = store
        .evidence_link_by_key(&b, &e, "manifest")
        .await
        .map_err(show)?;
    ensure!(
        found.as_ref() == Some(&sealed),
        "lookup by key gave {found:?}"
    );
    let head = store.evidence_head(&b, &e).await.map_err(show)?;
    ensure!(head == Some(sealed.head()), "chain grew: {head:?}");
    let audit_head = store.audit_head(&b).await.map_err(show)?;
    ensure!(
        audit_head.map(|h| h.seq) == Some(3),
        "refused seals wrote audit: {audit_head:?}"
    );
    Ok(())
}

/// A scan run of `engagement` with ordinal `ordinal`, running.
fn running_scan(engagement: &EngagementId, ordinal: u64) -> Result<ScanRunRecord, String> {
    Ok(ScanRunRecord {
        id: ScanRunId::derive(&json!({"engagement": engagement, "ordinal": ordinal}))
            .map_err(show)?,
        engagement: engagement.clone(),
        ordinal,
        target: "/src".to_owned(),
        status: ScanStatus::Running,
        admitted_at: at(10),
        finished_at: None,
        run_manifest_sha256: None,
        coverage_status: None,
    })
}

/// An open sync run of `source`.
fn open_sync_run(
    boundary: &BoundaryId,
    source: &str,
    input: &str,
) -> Result<SyncRunRecord, String> {
    let input_sha256 = sha256(input.as_bytes());
    Ok(SyncRunRecord {
        id: SyncRunId::derive(&json!({
            "boundary": boundary,
            "source": source,
            "input_sha256": input_sha256.to_string(),
        }))
        .map_err(show)?,
        source_id: source.to_owned(),
        input_sha256,
        status: SyncStatus::Complete,
        processed: 0,
        skipped: 0,
        quarantined: 0,
        unattached: 0,
        started_at: at(20),
        finished_at: None,
    })
}

async fn commit_one<S: Store>(
    store: &S,
    b: &BoundaryId,
    write: Write,
    seconds: i64,
) -> Result<corro_store::CommitReceipt, StoreError> {
    let draft = audit(b, "test.write", seconds).map_err(StoreError::Integrity)?;
    store.commit(b, UnitOfWork::new().with(write), draft).await
}

/// A completed scan run or a finished sync run is never rewritten (INV-15,
/// INV-100, INV-22): neither a second create nor a second finish changes it.
async fn terminal_runs_not_rewritten<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "terminal-runs").await?;
    let e = create_engagement(store, &b, "alpha").await?;
    let running = running_scan(&e, 1)?;
    commit_one(store, &b, Write::PutScanRun(running.clone()), 10)
        .await
        .map_err(show)?;
    let partial = ScanRunRecord {
        status: ScanStatus::Completed,
        finished_at: Some(at(11)),
        run_manifest_sha256: Some(sha256(b"manifest")),
        coverage_status: Some(CoverageStatus::Partial),
        ..running.clone()
    };
    commit_one(store, &b, Write::FinishScanRun(partial.clone()), 11)
        .await
        .map_err(show)?;
    let clean = ScanRunRecord {
        run_manifest_sha256: Some(sha256(b"another manifest")),
        coverage_status: Some(CoverageStatus::Complete),
        ..partial.clone()
    };
    let recreate = commit_one(store, &b, Write::PutScanRun(clean.clone()), 12).await;
    ensure!(
        matches!(recreate, Err(StoreError::Conflict { .. })),
        "re-creating a completed run gave {recreate:?}"
    );
    let refinish = commit_one(store, &b, Write::FinishScanRun(clean), 13).await;
    ensure!(
        matches!(refinish, Err(StoreError::Conflict { .. })),
        "finishing a completed run again gave {refinish:?}"
    );
    let stored = store.scan_run(&b, &running.id).await.map_err(show)?;
    ensure!(
        stored.as_ref() == Some(&partial),
        "the completed run changed: {stored:?}"
    );
    // A finish may not move the run to another engagement, ordinal or target,
    // and must end it.
    let second = running_scan(&e, 2)?;
    commit_one(store, &b, Write::PutScanRun(second.clone()), 14)
        .await
        .map_err(show)?;
    let moved = ScanRunRecord {
        target: "/elsewhere".to_owned(),
        status: ScanStatus::Failed,
        finished_at: Some(at(15)),
        ..second.clone()
    };
    let result = commit_one(store, &b, Write::FinishScanRun(moved), 15).await;
    ensure!(
        matches!(result, Err(StoreError::Integrity(_))),
        "changing the target on finish gave {result:?}"
    );
    let still_running = commit_one(store, &b, Write::FinishScanRun(second.clone()), 16).await;
    ensure!(
        matches!(still_running, Err(StoreError::Rejected(_))),
        "finishing as running gave {still_running:?}"
    );

    commit_one(
        store,
        &b,
        Write::PutAdvisorySource(AdvisorySourceRecord {
            id: "osv-npm".to_owned(),
            kind: AdvisorySourceKind::Osv,
            ecosystem: Some("npm".to_owned()),
            state: SourceState::Live,
        }),
        20,
    )
    .await
    .map_err(show)?;
    let open = SyncRunRecord {
        status: SyncStatus::Partial,
        ..open_sync_run(&b, "osv-npm", "input-1")?
    };
    commit_one(store, &b, Write::PutSyncRun(open.clone()), 20)
        .await
        .map_err(show)?;
    let advanced = SyncRunRecord {
        processed: 5,
        quarantined: 1,
        ..open.clone()
    };
    commit_one(store, &b, Write::AdvanceSyncRun(advanced.clone()), 21)
        .await
        .map_err(show)?;
    let stored = store.sync_run(&b, &open.id).await.map_err(show)?;
    ensure!(
        stored.as_ref() == Some(&advanced),
        "advancing an open sync run gave {stored:?}"
    );
    let regress = SyncRunRecord {
        processed: 4,
        ..advanced.clone()
    };
    let regressed = commit_one(store, &b, Write::AdvanceSyncRun(regress), 21).await;
    ensure!(
        matches!(regressed, Err(StoreError::Rejected(_))),
        "decreasing sync run counts gave {regressed:?}"
    );
    let with_end = SyncRunRecord {
        finished_at: Some(at(21)),
        ..advanced.clone()
    };
    let ended_advance = commit_one(store, &b, Write::AdvanceSyncRun(with_end), 21).await;
    ensure!(
        matches!(ended_advance, Err(StoreError::Rejected(_))),
        "advancing with finished_at gave {ended_advance:?}"
    );
    let wrong_status = SyncRunRecord {
        status: SyncStatus::Complete,
        ..advanced.clone()
    };
    let bad_status = commit_one(store, &b, Write::AdvanceSyncRun(wrong_status), 21).await;
    ensure!(
        matches!(bad_status, Err(StoreError::Rejected(_))),
        "advancing with complete status gave {bad_status:?}"
    );
    let finished = SyncRunRecord {
        status: SyncStatus::Partial,
        processed: 10,
        quarantined: 2,
        finished_at: Some(at(22)),
        ..open.clone()
    };
    commit_one(store, &b, Write::FinishSyncRun(finished.clone()), 22)
        .await
        .map_err(show)?;
    let advance_after_finish = commit_one(
        store,
        &b,
        Write::AdvanceSyncRun(SyncRunRecord {
            processed: 11,
            finished_at: None,
            ..finished.clone()
        }),
        23,
    )
    .await;
    ensure!(
        matches!(advance_after_finish, Err(StoreError::Conflict { .. })),
        "advancing a finished sync run gave {advance_after_finish:?}"
    );
    let honest_looking = SyncRunRecord {
        status: SyncStatus::Complete,
        quarantined: 0,
        ..finished.clone()
    };
    let refinish = commit_one(store, &b, Write::FinishSyncRun(honest_looking.clone()), 23).await;
    ensure!(
        matches!(refinish, Err(StoreError::Conflict { .. })),
        "finishing a sync run again gave {refinish:?}"
    );
    let recreate = commit_one(store, &b, Write::PutSyncRun(honest_looking), 24).await;
    ensure!(
        matches!(recreate, Err(StoreError::Conflict { .. })),
        "re-creating a sync run gave {recreate:?}"
    );
    let stored = store.sync_run(&b, &open.id).await.map_err(show)?;
    ensure!(
        stored.as_ref() == Some(&finished),
        "the finished sync run changed: {stored:?}"
    );
    Ok(())
}

fn revision(
    source: &str,
    run: &SyncRunId,
    advisory: &str,
    seconds: i64,
) -> Result<AdvisoryRevisionRecord, String> {
    let doc = format!("{{\"id\":\"{advisory}\",\"modified\":{seconds}}}");
    Ok(AdvisoryRevisionRecord {
        advisory_id: advisory.to_owned(),
        modified: at(seconds),
        source_id: source.to_owned(),
        doc_sha256: sha256(doc.as_bytes()),
        doc_jcs: doc,
        sync_run: run.clone(),
        affected: vec![AdvisoryAffected {
            ecosystem: "npm".to_owned(),
            package: "left-pad".to_owned(),
            ranges_jcs: "[]".to_owned(),
            versions_jcs: "[\"1.0.0\"]".to_owned(),
        }],
        aliases: vec![],
    })
}

/// INV-23 holds inside the write: an older revision is refused even when the
/// importer planned it before a newer one was committed, and concurrent
/// imports only ever move an advisory forward. KEV and EPSS never regress.
/// INV-21: a revision needs an open sync run of its own source.
async fn stale_advisory_rejected<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "stale-advisory").await?;
    for (id, kind) in [
        ("osv-npm", AdvisorySourceKind::Osv),
        ("osv-pypi", AdvisorySourceKind::Osv),
        ("kev", AdvisorySourceKind::Kev),
        ("epss", AdvisorySourceKind::Epss),
    ] {
        let record = AdvisorySourceRecord {
            id: id.to_owned(),
            kind,
            ecosystem: None,
            state: SourceState::Live,
        };
        commit_one(store, &b, Write::PutAdvisorySource(record), 1)
            .await
            .map_err(show)?;
    }
    let open = open_sync_run(&b, "osv-npm", "input-1")?;
    commit_one(store, &b, Write::PutSyncRun(open.clone()), 2)
        .await
        .map_err(show)?;
    let put = |seconds| revision("osv-npm", &open.id, "GHSA-0001", seconds);
    commit_one(store, &b, Write::PutAdvisoryRevision(put(100)?), 3)
        .await
        .map_err(show)?;
    let older = commit_one(store, &b, Write::PutAdvisoryRevision(put(50)?), 4).await;
    ensure!(
        matches!(older, Err(StoreError::Rejected(_))),
        "an older revision gave {older:?}"
    );
    // Concurrent imports of newer revisions, in shuffled order.
    let offsets = [3_i64, 0, 7, 1, 6, 2, 5, 4];
    let mut attempts = Vec::new();
    for offset in offsets {
        let write = Write::PutAdvisoryRevision(put(200 + offset)?);
        let draft = audit(&b, "advisory.import", 5)?;
        let b = b.clone();
        attempts.push(async move {
            (
                offset,
                store.commit(&b, UnitOfWork::new().with(write), draft).await,
            )
        });
    }
    let mut accepted = Vec::new();
    for (offset, result) in join_all(attempts).await {
        match result {
            Ok(receipt) => accepted.push((receipt.audit_seq, offset)),
            Err(StoreError::Rejected(_)) => {}
            Err(other) => return Err(format!("revision +{offset} gave {other:?}")),
        }
    }
    accepted.sort_unstable();
    ensure!(
        accepted.windows(2).all(|pair| pair[0].1 < pair[1].1),
        "accepted revisions went backwards: {accepted:?}"
    );
    ensure!(
        accepted.last().map(|(_, offset)| *offset) == Some(7),
        "the newest revision was not stored: {accepted:?}"
    );
    let stored: Vec<UtcTimestamp> = store
        .advisory_revisions(&b, "GHSA-0001")
        .await
        .map_err(show)?
        .iter()
        .map(|r| r.modified)
        .collect();
    ensure!(
        !stored.contains(&at(50)) && stored.last() == Some(&at(207)),
        "stored revisions {stored:?}"
    );

    // INV-21: another source's run, or a run that ended in an earlier unit.
    let other = open_sync_run(&b, "osv-pypi", "input-2")?;
    commit_one(store, &b, Write::PutSyncRun(other.clone()), 6)
        .await
        .map_err(show)?;
    let foreign = revision("osv-npm", &other.id, "GHSA-0002", 10)?;
    let result = commit_one(store, &b, Write::PutAdvisoryRevision(foreign), 7).await;
    ensure!(
        matches!(result, Err(StoreError::Rejected(_))),
        "a revision under another source's run gave {result:?}"
    );
    let finished = SyncRunRecord {
        finished_at: Some(at(30)),
        ..open.clone()
    };
    commit_one(store, &b, Write::FinishSyncRun(finished), 8)
        .await
        .map_err(show)?;
    let late = revision("osv-npm", &open.id, "GHSA-0003", 10)?;
    let result = commit_one(store, &b, Write::PutAdvisoryRevision(late), 9).await;
    ensure!(
        matches!(result, Err(StoreError::Rejected(_))),
        "a revision under an ended run gave {result:?}"
    );
    // A run created finished in the same unit as its revisions is accepted.
    let whole = SyncRunRecord {
        finished_at: Some(at(40)),
        ..open_sync_run(&b, "osv-npm", "input-3")?
    };
    let work = UnitOfWork::new()
        .with(Write::PutSyncRun(whole.clone()))
        .with(Write::PutAdvisoryRevision(revision(
            "osv-npm",
            &whole.id,
            "GHSA-0004",
            10,
        )?));
    store
        .commit(&b, work, audit(&b, "advisory.import", 10)?)
        .await
        .map_err(show)?;

    // KEV and EPSS never regress to an older catalogue.
    let kev = |version: &str| Write::PutKev {
        source_id: "kev".to_owned(),
        entries: vec![KevRecord {
            cve_id: "CVE-2026-0001".to_owned(),
            date_added: "2026-11-03".to_owned(),
            catalog_version: version.to_owned(),
        }],
    };
    let epss = |date: &str| -> Result<Write, String> {
        Ok(Write::PutEpss {
            source_id: "epss".to_owned(),
            scores: vec![EpssRecord {
                cve_id: "CVE-2026-0001".to_owned(),
                score: EpssPcm::from_pcm(500).map_err(show)?,
                percentile: EpssPcm::from_pcm(500).map_err(show)?,
                score_date: date.to_owned(),
                model_version: "v1".to_owned(),
            }],
        })
    };
    for write in [
        kev("2026.12.29"),
        kev("2026.12.01"),
        epss("2026-12-29")?,
        epss("2026-12-01")?,
    ] {
        commit_one(store, &b, write, 11).await.map_err(show)?;
    }
    let listed = store.kev(&b, "CVE-2026-0001").await.map_err(show)?;
    ensure!(
        listed.is_some_and(|k| k.catalog_version == "2026.12.29"),
        "KEV regressed"
    );
    let scored = store.epss(&b, "CVE-2026-0001").await.map_err(show)?;
    ensure!(
        scored.is_some_and(|s| s.score_date == "2026-12-29"),
        "EPSS regressed"
    );
    Ok(())
}

/// `ReplaceKev` needs a newer catalogue, removes the CVEs it no longer lists
/// from ranking reads, keeps their rows for history and records the removal
/// in the commit's audit entry. `catalogue_versions` names the catalogue's
/// own versions.
async fn kev_replace_records_removals<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "kev-replace").await?;
    for (id, kind) in [
        ("kev", AdvisorySourceKind::Kev),
        ("epss", AdvisorySourceKind::Epss),
    ] {
        let record = AdvisorySourceRecord {
            id: id.to_owned(),
            kind,
            ecosystem: None,
            state: SourceState::Live,
        };
        commit_one(store, &b, Write::PutAdvisorySource(record), 1)
            .await
            .map_err(show)?;
    }
    let versions = store.catalogue_versions(&b).await.map_err(show)?;
    ensure!(
        versions == corro_store::CatalogueVersions::default(),
        "versions before any import: {versions:?}"
    );
    let entry = |cve: &str, version: &str| KevRecord {
        cve_id: cve.to_owned(),
        date_added: "2026-11-03".to_owned(),
        catalog_version: version.to_owned(),
    };
    let replace = |version: &str, cves: &[&str]| Write::ReplaceKev {
        source_id: "kev".to_owned(),
        catalog_version: version.to_owned(),
        entries: cves.iter().map(|cve| entry(cve, version)).collect(),
    };
    commit_one(store, &b, replace("2026.12.01", &["CVE-A", "CVE-B"]), 2)
        .await
        .map_err(show)?;
    let receipt = commit_one(store, &b, replace("2026.12.29", &["CVE-A"]), 3)
        .await
        .map_err(show)?;
    ensure!(
        store.kev(&b, "CVE-B").await.map_err(show)?.is_none(),
        "a removed CVE is still listed"
    );
    let listed = store.kev(&b, "CVE-A").await.map_err(show)?;
    ensure!(
        listed.is_some_and(|k| k.catalog_version == "2026.12.29"),
        "the listed CVE was not refreshed"
    );
    let history = store.kev_entries(&b).await.map_err(show)?;
    let expected = vec![
        corro_store::KevEntry {
            record: entry("CVE-A", "2026.12.29"),
            removed_in: None,
        },
        corro_store::KevEntry {
            record: entry("CVE-B", "2026.12.01"),
            removed_in: Some("2026.12.29".to_owned()),
        },
    ];
    ensure!(history == expected, "KEV history {history:?}");
    let links = store
        .audit_links(&b, receipt.audit_seq, 1)
        .await
        .map_err(show)?;
    ensure!(
        links.first().map(|l| &l.details["kev_removed"]) == Some(&json!(["CVE-B"])),
        "the removal is not in the audit entry: {links:?}"
    );
    for stale in ["2026.12.29", "2026.12.15"] {
        let result = commit_one(store, &b, replace(stale, &[]), 4).await;
        ensure!(
            matches!(result, Err(StoreError::Rejected(_))),
            "replacing with catalogue {stale} gave {result:?}"
        );
    }
    ensure!(
        store.kev(&b, "CVE-A").await.map_err(show)?.is_some(),
        "a refused replace removed entries"
    );
    let mixed = Write::ReplaceKev {
        source_id: "kev".to_owned(),
        catalog_version: "2027.01.05".to_owned(),
        entries: vec![entry("CVE-C", "2027.01.04")],
    };
    let result = commit_one(store, &b, mixed, 5).await;
    ensure!(
        matches!(result, Err(StoreError::Integrity(_))),
        "an entry of another catalogue gave {result:?}"
    );
    commit_one(
        store,
        &b,
        Write::PutEpss {
            source_id: "epss".to_owned(),
            scores: vec![EpssRecord {
                cve_id: "CVE-A".to_owned(),
                score: EpssPcm::from_pcm(10).map_err(show)?,
                percentile: EpssPcm::from_pcm(10).map_err(show)?,
                score_date: "2026-12-30".to_owned(),
                model_version: "v1".to_owned(),
            }],
        },
        6,
    )
    .await
    .map_err(show)?;
    // An empty catalogue still advances the version.
    commit_one(store, &b, replace("2027.01.10", &[]), 7)
        .await
        .map_err(show)?;
    let versions = store.catalogue_versions(&b).await.map_err(show)?;
    ensure!(
        versions.kev_catalog_version.as_deref() == Some("2027.01.10")
            && versions.epss_score_date.as_deref() == Some("2026-12-30"),
        "catalogue versions {versions:?}"
    );
    ensure!(
        store.kev(&b, "CVE-A").await.map_err(show)?.is_none(),
        "an empty catalogue left CVE-A listed"
    );
    Ok(())
}

/// `newest_revisions` returns, per advisory of a source, the newest revision
/// without its document.
async fn newest_revisions_per_source<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "newest-revisions").await?;
    for id in ["osv-npm", "osv-pypi"] {
        let record = AdvisorySourceRecord {
            id: id.to_owned(),
            kind: AdvisorySourceKind::Osv,
            ecosystem: None,
            state: SourceState::Live,
        };
        commit_one(store, &b, Write::PutAdvisorySource(record), 1)
            .await
            .map_err(show)?;
    }
    let npm = open_sync_run(&b, "osv-npm", "npm")?;
    let pypi = open_sync_run(&b, "osv-pypi", "pypi")?;
    let mut work = UnitOfWork::new()
        .with(Write::PutSyncRun(npm.clone()))
        .with(Write::PutSyncRun(pypi.clone()));
    for (source, run, advisory, seconds) in [
        ("osv-npm", &npm, "GHSA-B", 10),
        ("osv-npm", &npm, "GHSA-B", 30),
        ("osv-npm", &npm, "GHSA-A", 20),
        ("osv-pypi", &pypi, "PYSEC-1", 40),
    ] {
        work.push(Write::PutAdvisoryRevision(revision(
            source, &run.id, advisory, seconds,
        )?));
    }
    store
        .commit(&b, work, audit(&b, "advisory.import", 2)?)
        .await
        .map_err(show)?;
    let heads = store.newest_revisions(&b, "osv-npm").await.map_err(show)?;
    let expected: Vec<(String, UtcTimestamp, corro_model::Digest32)> =
        [("GHSA-A", 20), ("GHSA-B", 30)]
            .into_iter()
            .map(|(id, seconds)| {
                let doc = format!("{{\"id\":\"{id}\",\"modified\":{seconds}}}");
                (id.to_owned(), at(seconds), sha256(doc.as_bytes()))
            })
            .collect();
    let found: Vec<(String, UtcTimestamp, corro_model::Digest32)> = heads
        .into_iter()
        .map(|h| (h.advisory_id, h.modified, h.doc_sha256))
        .collect();
    ensure!(found == expected, "newest revisions {found:?}");
    let none = store.newest_revisions(&b, "osv-go").await.map_err(show)?;
    ensure!(none.is_empty(), "an unknown source has revisions: {none:?}");
    Ok(())
}

fn job_spec(boundary: &BoundaryId, key: &str, not_before: UtcTimestamp) -> Result<JobSpec, String> {
    let key_value = json!({"key": key});
    let idempotency_key = format!("{{\"key\":\"{key}\"}}");
    Ok(JobSpec {
        id: JobId::derive(&json!({
            "boundary": boundary,
            "kind": "scan",
            "idempotency_key": key_value,
        }))
        .map_err(show)?,
        kind: JobKind::Scan,
        idempotency_key,
        payload_jcs: "{}".to_owned(),
        not_before,
    })
}

async fn enqueue<S: Store>(store: &S, b: &BoundaryId, spec: &JobSpec) -> CaseResult {
    store
        .commit(
            b,
            UnitOfWork::new().with(Write::EnqueueJob(spec.clone())),
            audit(b, "job.enqueue", 8)?,
        )
        .await
        .map(|_| ())
        .map_err(show)
}

async fn job_claim_lease_fencing<S: Store + WorkQueue>(store: &S) -> CaseResult {
    let b = setup(store, "job-claim").await?;
    let worker = WorkerId("worker-a".to_owned());
    let spec = job_spec(&b, "run-1", at(10))?;
    let later = job_spec(&b, "run-2", at(1_000))?;
    enqueue(store, &b, &spec).await?;
    enqueue(store, &b, &spec).await?;
    enqueue(store, &b, &later).await?;
    let early = store
        .claim(&worker, &[JobKind::Scan], 60, at(9))
        .await
        .map_err(show)?;
    ensure!(
        early.is_none(),
        "claimed a job before not_before: {early:?}"
    );
    let first = store
        .claim(&worker, &[JobKind::Scan], 60, at(10))
        .await
        .map_err(show)?
        .ok_or("no job to claim")?;
    ensure!(
        first.id == spec.id && first.fencing_token == 1 && first.attempts == 1,
        "first claim {first:?}"
    );
    let busy = store
        .claim(&worker, &[JobKind::Scan], 60, at(11))
        .await
        .map_err(show)?;
    ensure!(busy.is_none(), "claimed a leased job: {busy:?}");
    let wrong_kind = store
        .claim(&worker, &[JobKind::Purge], 60, at(100))
        .await
        .map_err(show)?;
    ensure!(wrong_kind.is_none(), "claimed a job of another kind");
    let reclaimed = store
        .claim(&worker, &[JobKind::Scan], 60, at(70))
        .await
        .map_err(show)?
        .ok_or("expired lease not reclaimed")?;
    ensure!(
        reclaimed.id == spec.id && reclaimed.fencing_token == 2 && reclaimed.attempts == 2,
        "reclaim {reclaimed:?}"
    );
    store
        .complete(
            &b,
            &spec.id,
            2,
            JobOutcome::Succeeded {
                result_jcs: "{\"ok\":true}".to_owned(),
            },
            UnitOfWork::new(),
            audit(&b, "job.complete", 71)?,
        )
        .await
        .map_err(show)?;
    let record = store
        .job(&b, &spec.id)
        .await
        .map_err(show)?
        .ok_or("job missing")?;
    ensure!(
        record.state == JobState::Succeeded && record.lease_owner.is_none(),
        "job after completion {record:?}"
    );
    let none = store
        .claim(&worker, &[JobKind::Scan], 60, at(200))
        .await
        .map_err(show)?;
    ensure!(none.is_none(), "claimed a finished job: {none:?}");
    Ok(())
}

async fn stale_fencing_token_rejected<S: Store + WorkQueue>(store: &S) -> CaseResult {
    let b = setup(store, "stale-token").await?;
    let spec = job_spec(&b, "run-1", at(10))?;
    enqueue(store, &b, &spec).await?;
    let slow = WorkerId("slow".to_owned());
    let fast = WorkerId("fast".to_owned());
    let first = store
        .claim(&slow, &[JobKind::Scan], 30, at(10))
        .await
        .map_err(show)?
        .ok_or("no job")?;
    let second = store
        .claim(&fast, &[JobKind::Scan], 30, at(50))
        .await
        .map_err(show)?
        .ok_or("expired lease not reclaimed")?;
    ensure!(
        second.fencing_token > first.fencing_token,
        "tokens {} then {}",
        first.fencing_token,
        second.fencing_token
    );
    let record = engagement(&b, "from-stale-worker")?;
    let stale = store
        .complete(
            &b,
            &spec.id,
            first.fencing_token,
            JobOutcome::Succeeded {
                result_jcs: "{}".to_owned(),
            },
            UnitOfWork::new().with(Write::PutEngagement {
                record: record.clone(),
                expected_version: None,
            }),
            audit(&b, "job.complete", 51)?,
        )
        .await;
    ensure!(
        matches!(stale, Err(StoreError::Fenced)),
        "stale token gave {stale:?}"
    );
    let leaked = store.get_engagement(&b, &record.id).await.map_err(show)?;
    ensure!(leaked.is_none(), "a fenced completion applied its writes");
    store
        .complete(
            &b,
            &spec.id,
            second.fencing_token,
            JobOutcome::Failed {
                result_jcs: "{\"error\":\"x\"}".to_owned(),
            },
            UnitOfWork::new(),
            audit(&b, "job.complete", 52)?,
        )
        .await
        .map_err(show)?;
    let again = store
        .complete(
            &b,
            &spec.id,
            second.fencing_token,
            JobOutcome::Succeeded {
                result_jcs: "{}".to_owned(),
            },
            UnitOfWork::new(),
            audit(&b, "job.complete", 53)?,
        )
        .await;
    ensure!(
        matches!(again, Err(StoreError::Fenced)),
        "completing a finished job gave {again:?}"
    );
    Ok(())
}

/// F11: 16 workers race to claim a single queued job; exactly one succeeds with token 1.
async fn concurrent_job_claim<S: Store + WorkQueue>(store: &S) -> CaseResult {
    let b = setup(store, "concurrent-claim").await?;
    let spec = job_spec(&b, "race-1", at(10))?;
    enqueue(store, &b, &spec).await?;
    let mut racers = Vec::with_capacity(CONTENDERS);
    for index in 0..CONTENDERS {
        let worker = WorkerId(format!("worker-{index}"));
        racers.push(async move { store.claim(&worker, &[JobKind::Scan], 60, at(10)).await });
    }
    let results = join_all(racers).await;
    let mut winners = Vec::new();
    for result in results {
        match result {
            Ok(Some(job)) => winners.push(job),
            Ok(None) => {}
            Err(other) => return Err(show(other)),
        }
    }
    ensure!(
        winners.len() == 1 && winners[0].fencing_token == 1 && winners[0].id == spec.id,
        "concurrent claim produced winners: {winners:?}"
    );
    Ok(())
}

async fn boundary_isolation<S: Store>(store: &S) -> CaseResult {
    let a = setup(store, "isolation-a").await?;
    let b = setup(store, "isolation-b").await?;
    let in_a = create_engagement(store, &a, "shared-slug").await?;
    let seal = evidence_write(&a, &in_a, None, "only-in-a")?;
    store
        .commit(
            &a,
            UnitOfWork::new().with(seal),
            audit(&a, "evidence.seal", 6)?,
        )
        .await
        .map_err(show)?;
    ensure!(
        store
            .get_engagement(&b, &in_a)
            .await
            .map_err(show)?
            .is_none(),
        "boundary B sees A's engagement"
    );
    ensure!(
        store.list_engagements(&b).await.map_err(show)?.is_empty(),
        "boundary B lists A's engagements"
    );
    ensure!(
        store
            .evidence_head(&b, &in_a)
            .await
            .map_err(show)?
            .is_none(),
        "boundary B sees A's evidence"
    );
    // The same slug in B is a different engagement with its own chain.
    let in_b = create_engagement(store, &b, "shared-slug").await?;
    ensure!(in_a != in_b, "engagement ids collide across boundaries");
    let heads = (
        store.audit_head(&a).await.map_err(show)?.map(|h| h.seq),
        store.audit_head(&b).await.map_err(show)?.map(|h| h.seq),
    );
    ensure!(heads == (Some(3), Some(2)), "audit heads {heads:?}");
    let links_b = store.audit_links(&b, 1, 100).await.map_err(show)?;
    ensure!(
        links_b.iter().all(|link| link.boundary == b),
        "boundary B's audit chain holds foreign links"
    );
    // A write naming another boundary's records is not visible to it either.
    let foreign = store
        .commit(
            &b,
            UnitOfWork::new().with(Write::SetEngagementStatus {
                engagement: in_a.clone(),
                expected_version: 1,
                status: EngagementStatus::Active,
                at: at(9),
            }),
            audit(&b, "engagement.activate", 9)?,
        )
        .await;
    ensure!(
        matches!(foreign, Err(StoreError::NotFound(_))),
        "B changed A's engagement: {foreign:?}"
    );
    // F12: appending evidence in B for A's engagement is rejected by the composite FK.
    let cross_evidence = evidence_write(&b, &in_a, None, "cross-boundary")?;
    let cross = store
        .commit(
            &b,
            UnitOfWork::new().with(cross_evidence),
            audit(&b, "evidence.seal", 10)?,
        )
        .await;
    ensure!(
        matches!(
            cross,
            Err(StoreError::Rejected(_) | StoreError::NotFound(_))
        ),
        "B appended evidence to A's engagement: {cross:?}"
    );
    Ok(())
}

async fn deterministic_read_order<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "read-order").await?;
    for slug in ["zeta", "alpha", "mid"] {
        create_engagement(store, &b, slug).await?;
    }
    let slugs: Vec<String> = store
        .list_engagements(&b)
        .await
        .map_err(show)?
        .into_iter()
        .map(|e| e.slug)
        .collect();
    ensure!(
        slugs == ["alpha", "mid", "zeta"],
        "engagements in order {slugs:?}"
    );

    let e = engagement_id(&b, "alpha")?;
    let mut runs = Vec::new();
    for ordinal in [2_u64, 1] {
        let id = ScanRunId::derive(&json!({"engagement": e, "ordinal": ordinal})).map_err(show)?;
        runs.push(Write::PutScanRun(ScanRunRecord {
            id,
            engagement: e.clone(),
            ordinal,
            target: "/src".to_owned(),
            status: ScanStatus::Running,
            admitted_at: at(10),
            finished_at: None,
            run_manifest_sha256: None,
            coverage_status: None,
        }));
    }
    let run = ScanRunId::derive(&json!({"engagement": e, "ordinal": 1})).map_err(show)?;
    let purl = |name: &str| Purl::new(Ecosystem::Npm, name, Some("1.0.0")).map_err(show);
    let components = ["zed", "@scope/b", "alpha", "Beta"]
        .into_iter()
        .map(|name| {
            Ok(ComponentRecord {
                purl: purl(name)?,
                checksum: None,
                scope: None,
                source_paths: vec!["package-lock.json".to_owned()],
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let coverage = [
        ("sca", "b", "parse-error"),
        ("sca", "a", "unreadable"),
        ("sca", "a", "size-limit"),
    ]
    .into_iter()
    .map(|(dimension, subject, reason)| CoverageEntry {
        dimension: dimension.to_owned(),
        subject: subject.to_owned(),
        reason: reason.to_owned(),
        status: "gap".to_owned(),
    })
    .collect();
    let matches = ["dependency:Z", "dependency:A", "dependency:M"]
        .into_iter()
        .map(|key| {
            Ok(VulnMatch {
                dedup_key: key.to_owned(),
                winner_id: "CVE-1".to_owned(),
                withheld_aliases: vec![],
                purl: purl("alpha")?,
                status: MatchStatus::Affected,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let findings = ["dependency:Z", "dependency:A", "dependency:M"]
        .into_iter()
        .map(|key| {
            Ok(FindingUpsert {
                id: FindingId::derive(&json!({"engagement": e, "dedup_key": key})).map_err(show)?,
                dedup_key: key.to_owned(),
                kind: "dependency".to_owned(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut work = UnitOfWork::new();
    for write in runs {
        work.push(write);
    }
    work.push(Write::PutComponents {
        scan_run: run.clone(),
        components,
        edges: vec![],
    })
    .push(Write::PutCoverage {
        scan_run: run.clone(),
        entries: coverage,
    })
    .push(Write::PutMatches {
        scan_run: run.clone(),
        matches,
    })
    .push(Write::UpsertFindings {
        engagement: e.clone(),
        scan_run: run.clone(),
        findings,
    });
    store
        .commit(&b, work, audit(&b, "scan.completed", 11)?)
        .await
        .map_err(show)?;

    let ordinals: Vec<u64> = store
        .scan_runs(&b, &e)
        .await
        .map_err(show)?
        .iter()
        .map(|r| r.ordinal)
        .collect();
    ensure!(ordinals == [1, 2], "runs in order {ordinals:?}");
    let purls: Vec<String> = store
        .components(&b, &run)
        .await
        .map_err(show)?
        .iter()
        .map(|c| c.purl.to_string())
        .collect();
    let mut sorted = purls.clone();
    sorted.sort();
    ensure!(purls == sorted, "components not in purl order: {purls:?}");
    let gaps: Vec<(String, String)> = store
        .coverage(&b, &run)
        .await
        .map_err(show)?
        .into_iter()
        .map(|c| (c.subject, c.reason))
        .collect();
    ensure!(
        gaps == [
            ("a".to_owned(), "size-limit".to_owned()),
            ("a".to_owned(), "unreadable".to_owned()),
            ("b".to_owned(), "parse-error".to_owned())
        ],
        "coverage in order {gaps:?}"
    );
    let keys: Vec<String> = store
        .matches(&b, &run)
        .await
        .map_err(show)?
        .into_iter()
        .map(|m| m.dedup_key)
        .collect();
    ensure!(
        keys == ["dependency:A", "dependency:M", "dependency:Z"],
        "matches in order {keys:?}"
    );
    let finding_keys: Vec<String> = store
        .findings(&b, &e)
        .await
        .map_err(show)?
        .into_iter()
        .map(|f| f.dedup_key)
        .collect();
    ensure!(
        finding_keys == ["dependency:A", "dependency:M", "dependency:Z"],
        "findings in order {finding_keys:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_names_are_unique_kebab_case() {
        let mut names = CASES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CASES.len());
        assert!(
            CASES
                .iter()
                .all(|name| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
    }
}
