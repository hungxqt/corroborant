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
    EngagementStatus, EvidenceDraft, EvidenceLink, FindingId, JobId, PrincipalId, Purl,
    RetentionClass, ScanRunId, UtcTimestamp, sha256,
};
use corro_store::{
    BoundaryRecord, ComponentRecord, CoverageEntry, EngagementRecord, FindingUpsert, JobKind,
    JobOutcome, JobSpec, JobState, MatchStatus, PrincipalKind, PrincipalRecord, ScanRunRecord,
    ScanStatus, Store, StoreError, UnitOfWork, VulnMatch, WorkQueue, WorkerId, Write,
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
    "job-claim-lease-fencing",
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
        "job-claim-lease-fencing" => job_claim_lease_fencing(store).await,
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
    let again = evidence_write(&b, &e, Some(sealed.head()), "manifest")?;
    let result = store
        .commit(
            &b,
            UnitOfWork::new().with(again),
            audit(&b, "evidence.seal", 7)?,
        )
        .await;
    ensure!(
        matches!(result, Err(StoreError::Conflict { .. })),
        "re-using an idempotency key gave {result:?}"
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
    Ok(())
}

fn job_spec(boundary: &BoundaryId, key: &str, not_before: UtcTimestamp) -> Result<JobSpec, String> {
    let idempotency_key = format!("{{\"key\":\"{key}\"}}");
    Ok(JobSpec {
        id: JobId::derive(&json!({"boundary": boundary, "kind": "scan", "idempotency_key": key}))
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
