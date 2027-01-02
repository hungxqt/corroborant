//! Behavioural contract shared by every `corro_store::Store` backend (R-13).
//!
//! Each case runs against a fresh, empty store: a backend's test opens a new
//! store and calls [`run_case`] for every name in [`CASES`]. The case names
//! are the contract; P1 runs the same cases on PostgreSQL.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use corro_model::{
    AuditDraft, AuditOutcome, Blake3Digest, BoundaryId, ChainHead, ClaimClass, ClaimId,
    ClaimStatus, Ecosystem, EngagementId, EngagementStatus, EpssPcm, EvidenceDraft, EvidenceLink,
    FindingId, JobId, PrincipalId, ProjectId, ProjectSnapshotId, Purl, QualityRating,
    ReachabilityVerdictId, ReachabilityVerdictStatus, ReportId, RetentionClass, RiskAcceptanceId,
    ScanRunId, SlaTier, SuppressionId, SyncRunId, UndecidedReason, UtcTimestamp, sha256,
};
use corro_store::{
    AdvisoryAffected, AdvisoryRevisionRecord, AdvisorySourceKind, AdvisorySourceRecord, BlobWrite,
    BoundaryRecord, ClaimRecord, ClaimVerdictRecord, ComponentRecord, ConfidenceBarAuditRecord,
    CoverageEntry, CoverageStatus, EngagementRecord, EpssRecord, FindingSuppressionRecord,
    FindingUpsert, JobKind, JobOutcome, JobSpec, JobState, KevRecord, MatchStatus, PrincipalKind,
    PrincipalRecord, ProjectRecord, ProjectSnapshotRecord, QualityMeasureRecord,
    ReachabilityCacheRecord, ReachabilityVerdictRecord, RenderedReportRecord, RiskAcceptanceRecord,
    ScanRunRecord, ScanStatus, SecretFingerprintRecord, SlaStateRecord, SourceState, Store,
    StoreError, SyncRunRecord, SyncStatus, UnitOfWork, VulnMatch, WorkQueue, WorkerId, Write,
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
    "finding-triage-optimistic-concurrency",
    "projects-reachability-claims-sla",
    "advisory-campaign-outbox-leader-lease",
    "governance-halt-and-simulation-segregation",
    "fleet-detection-response-cloud-erasure",
    "evidence-requires-backing-blob",
    "concurrent-blob-and-terminal-run-idempotency",
    "fk-and-zero-row-update-parity",
    "put-blob-purge-restore-parity",
    "work-queue-complete-rollback",
    "findings-page-keyset",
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
        "finding-triage-optimistic-concurrency" => {
            finding_triage_optimistic_concurrency(store).await
        }
        "projects-reachability-claims-sla" => p1_projects_reachability_claims_sla(store).await,
        "advisory-campaign-outbox-leader-lease" => {
            advisory_campaign_outbox_leader_lease(store).await
        }
        "governance-halt-and-simulation-segregation" => {
            governance_halt_and_simulation_segregation(store).await
        }
        "fleet-detection-response-cloud-erasure" => {
            fleet_detection_response_cloud_erasure(store).await
        }
        "evidence-requires-backing-blob" => evidence_requires_backing_blob(store).await,
        "concurrent-blob-and-terminal-run-idempotency" => {
            concurrent_blob_and_terminal_run_idempotency(store).await
        }
        "fk-and-zero-row-update-parity" => fk_and_zero_row_update_parity(store).await,
        "put-blob-purge-restore-parity" => put_blob_purge_restore_parity(store).await,
        "work-queue-complete-rollback" => work_queue_complete_rollback(store).await,
        "findings-page-keyset" => findings_page_keyset(store).await,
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

fn blob_digest(bytes: &[u8]) -> Blake3Digest {
    Blake3Digest::from_bytes(*blake3::hash(bytes).as_bytes())
}

fn evidence_blob(key: &str) -> Write {
    let bytes = key.as_bytes().to_vec();
    Write::PutBlob(BlobWrite {
        blake3: blob_digest(&bytes),
        sha256: sha256(&bytes),
        bytes,
        retention_class: RetentionClass::RawOutput,
        created_at: at(5),
    })
}

fn evidence_draft(key: &str) -> EvidenceDraft {
    EvidenceDraft {
        content_sha256: sha256(key.as_bytes()),
        content_blake3: blob_digest(key.as_bytes()),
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

fn evidence_writes(
    boundary: &BoundaryId,
    engagement: &EngagementId,
    head: Option<ChainHead>,
    key: &str,
) -> Result<(Write, Write), String> {
    Ok((
        evidence_blob(key),
        evidence_write(boundary, engagement, head, key)?,
    ))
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
        let (blob, write) = evidence_writes(&b, &e, None, &format!("first-{index}"))?;
        let draft = audit(&b, "evidence.seal", 6)?;
        let b = b.clone();
        attempts.push(async move {
            store
                .commit(&b, UnitOfWork::new().with(blob).with(write), draft)
                .await
        });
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
                let (blob, write) = evidence_writes(&b, &e, head, &format!("second-{index}"))?;
                let draft = audit(&b, "evidence.seal", 7)?;
                match store
                    .commit(&b, UnitOfWork::new().with(blob).with(write), draft)
                    .await
                {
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
    let (first_blob, first_ev) = evidence_writes(&b, &e, None, "first")?;
    store
        .commit(
            &b,
            UnitOfWork::new().with(first_blob).with(first_ev),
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
    let (second_blob, second_ev) = evidence_writes(&b, &e, Some(head), "second")?;
    store
        .commit(
            &b,
            UnitOfWork::new().with(second_blob).with(second_ev),
            audit(&b, "evidence.seal", 8)?,
        )
        .await
        .map_err(show)?;
    Ok(())
}

async fn seal_idempotent<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "seal-idempotent").await?;
    let e = create_engagement(store, &b, "alpha").await?;
    let (first_blob, first) = evidence_writes(&b, &e, None, "manifest")?;
    let Write::AppendEvidence { link: sealed, .. } = &first else {
        return Err("fixture is not an evidence append".into());
    };
    let sealed = sealed.clone();
    store
        .commit(
            &b,
            UnitOfWork::new().with(first_blob).with(first),
            audit(&b, "evidence.seal", 6)?,
        )
        .await
        .map_err(show)?;
    // A redelivered seal, built on the current head or on the stale empty
    // head it read before the first delivery, is recognised by its key.
    for (name, expected_head) in [("current head", Some(sealed.head())), ("stale head", None)] {
        let (again_blob, again) = evidence_writes(&b, &e, expected_head, "manifest")?;
        let result = store
            .commit(
                &b,
                UnitOfWork::new().with(again_blob).with(again),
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
    let (seal_blob, seal) = evidence_writes(&a, &in_a, None, "only-in-a")?;
    store
        .commit(
            &a,
            UnitOfWork::new().with(seal_blob).with(seal),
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
    let (cross_blob, cross_evidence) = evidence_writes(&b, &in_a, None, "cross-boundary")?;
    let cross = store
        .commit(
            &b,
            UnitOfWork::new().with(cross_blob).with(cross_evidence),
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
            Ok(FindingUpsert::dependency(
                FindingId::derive(&json!({"engagement": e, "dedup_key": key})).map_err(show)?,
                key.to_owned(),
            ))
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

/// INV-37 / P1.1: rescanning preserves finding identity, triage status, and version;
/// concurrent triage transitions on the same version let exactly one commit succeed
/// with zero partial history or audit writes.
async fn finding_triage_optimistic_concurrency<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "finding-occ").await?;
    let e = create_engagement(store, &b, "eng-occ").await?;
    let a = actor(&b)?;
    let run1 = ScanRunId::derive(&json!({"engagement": e, "ordinal": 1})).map_err(show)?;
    let run2 = ScanRunId::derive(&json!({"engagement": e, "ordinal": 2})).map_err(show)?;
    let finding = FindingId::derive(&json!({"engagement": e, "dedup_key": "dependency:pkg@1"}))
        .map_err(show)?;

    let put_run1 = UnitOfWork::new()
        .with(Write::PutScanRun(ScanRunRecord {
            id: run1.clone(),
            engagement: e.clone(),
            ordinal: 1,
            target: "/src".to_owned(),
            status: ScanStatus::Completed,
            admitted_at: at(2),
            finished_at: Some(at(3)),
            run_manifest_sha256: Some(sha256(b"m1")),
            coverage_status: Some(CoverageStatus::Complete),
        }))
        .with(Write::UpsertFindings {
            engagement: e.clone(),
            scan_run: run1.clone(),
            findings: vec![FindingUpsert::dependency(
                finding.clone(),
                "dependency:pkg@1".to_owned(),
            )],
        });
    store
        .commit(&b, put_run1, audit(&b, "scan.completed", 3)?)
        .await
        .map_err(show)?;

    // Two concurrent triage transitions targeting expected_version = 1.
    let make_tx = |label: &str, secs: i64| {
        UnitOfWork::new().with(Write::TransitionFindingTriage {
            finding: finding.clone(),
            expected_version: 1,
            status: corro_model::TriageStatus::Triaging,
            reopen_count: 0,
            confirmed_by: None,
            confirmed_confidence_bps: None,
            actor: a.clone(),
            event_kind: "triage.transition".to_owned(),
            detail_jcs: format!("{{\"note\":\"{label}\"}}"),
            at: at(secs),
        })
    };
    let audit1 = audit(&b, "findings.triage", 4)?;
    let audit2 = audit(&b, "findings.triage", 5)?;
    let (r1, r2) = futures_join(
        store.commit(&b, make_tx("writer-a", 4), audit1),
        store.commit(&b, make_tx("writer-b", 5), audit2),
    )
    .await;
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let conflict_count = usize::from(matches!(r1, Err(StoreError::Conflict { .. })))
        + usize::from(matches!(r2, Err(StoreError::Conflict { .. })));
    ensure!(
        ok_count == 1 && conflict_count == 1,
        "expected exactly 1 ok and 1 conflict, got r1={r1:?} r2={r2:?}"
    );

    let history = store.finding_history(&b, &finding).await.map_err(show)?;
    ensure!(
        history.len() == 1,
        "expected 1 history row after conflict, got {}",
        history.len()
    );
    let current = store
        .finding(&b, &finding)
        .await
        .map_err(show)?
        .ok_or("missing")?;
    ensure!(
        current.version == 2,
        "expected version 2, got {}",
        current.version
    );
    ensure!(
        current.status == "triaging",
        "expected triaging, got {}",
        current.status
    );

    // Rescan must keep finding id, triage status, and version intact (INV-37).
    let put_run2 = UnitOfWork::new()
        .with(Write::PutScanRun(ScanRunRecord {
            id: run2.clone(),
            engagement: e.clone(),
            ordinal: 2,
            target: "/src".to_owned(),
            status: ScanStatus::Completed,
            admitted_at: at(6),
            finished_at: Some(at(7)),
            run_manifest_sha256: Some(sha256(b"m2")),
            coverage_status: Some(CoverageStatus::Complete),
        }))
        .with(Write::UpsertFindings {
            engagement: e,
            scan_run: run2.clone(),
            findings: vec![FindingUpsert::dependency(
                finding.clone(),
                "dependency:pkg@1".to_owned(),
            )],
        });
    store
        .commit(&b, put_run2, audit(&b, "scan.completed", 7)?)
        .await
        .map_err(show)?;
    let after_rescan = store
        .finding(&b, &finding)
        .await
        .map_err(show)?
        .ok_or("missing")?;
    ensure!(after_rescan.id == finding, "finding id changed");
    ensure!(
        after_rescan.first_seen_run == run1,
        "first_seen_run changed"
    );
    ensure!(
        after_rescan.last_seen_run == run2,
        "last_seen_run not updated"
    );
    ensure!(
        after_rescan.status == "triaging",
        "triage status lost on rescan"
    );
    ensure!(after_rescan.version == 2, "version drifted on rescan");
    Ok(())
}

async fn p1_projects_reachability_claims_sla<S: Store + WorkQueue>(store: &S) -> CaseResult {
    let b1 = boundary("p1-a")?;
    let b2 = boundary("p1-b")?;
    let p1 = PrincipalId::derive(&json!({"b": b1, "p": "human"})).map_err(show)?;
    let e1 = EngagementId::derive(&json!({"boundary": b1, "slug": "eng-1"})).map_err(show)?;
    let run1 = ScanRunId::derive(&json!({"engagement": e1, "ordinal": 1})).map_err(show)?;
    let f1 = FindingId::derive(&json!({"engagement": e1, "dedup_key": "k1"})).map_err(show)?;
    let prj = ProjectId::derive(&json!({"boundary": b1, "slug": "web-app"})).map_err(show)?;
    let snp = ProjectSnapshotId::derive(&json!({"project": prj, "ord": 1})).map_err(show)?;
    let sup = SuppressionId::derive(&json!({"finding": f1, "ord": 1})).map_err(show)?;
    let rch = ReachabilityVerdictId::derive(&json!({"finding": f1, "ord": 1})).map_err(show)?;
    let clm = ClaimId::derive(&json!({"engagement": e1, "ord": 1})).map_err(show)?;
    let rac = RiskAcceptanceId::derive(&json!({"finding": f1, "ord": 1})).map_err(show)?;
    let rpt = ReportId::derive(&json!({"engagement": e1, "ord": 1})).map_err(show)?;

    let seed_b1 = UnitOfWork::new()
        .with(Write::PutBoundary(BoundaryRecord {
            id: b1.clone(),
            kind: "local".to_owned(),
            install_key_fp: "a".repeat(64),
            created_at: at(0),
        }))
        .with(Write::PutPrincipal(PrincipalRecord {
            id: p1.clone(),
            kind: PrincipalKind::Human,
            display_name: "Alice".to_owned(),
            created_at: at(0),
        }))
        .with(Write::PutEngagement {
            record: EngagementRecord {
                id: e1.clone(),
                slug: "eng-1".to_owned(),
                status: EngagementStatus::Active,
                version: 1,
                policy_jcs: "{}".to_owned(),
                policy_sha256: sha256(b"{}"),
                created_at: at(0),
                archived_at: None,
            },
            expected_version: None,
        })
        .with(Write::PutScanRun(ScanRunRecord {
            id: run1.clone(),
            engagement: e1.clone(),
            ordinal: 1,
            target: ".".to_owned(),
            status: ScanStatus::Running,
            admitted_at: at(1),
            finished_at: None,
            run_manifest_sha256: None,
            coverage_status: None,
        }))
        .with(Write::UpsertFindings {
            engagement: e1.clone(),
            scan_run: run1,
            findings: vec![FindingUpsert::dependency(f1.clone(), "k1".to_owned())],
        })
        .with(Write::PutProject(ProjectRecord {
            id: prj.clone(),
            slug: "web-app".to_owned(),
            display_name: "Web App".to_owned(),
            repo_url: Some("https://github.com/org/web-app.git".to_owned()),
            default_branch: "main".to_owned(),
            created_at: at(2),
            archived_at: None,
        }))
        .with(Write::PutProjectSnapshot {
            snapshot: ProjectSnapshotRecord {
                id: snp.clone(),
                project: prj.clone(),
                branch: "main".to_owned(),
                commit_sha: "abc123".to_owned(),
                kind: "full-baseline".to_owned(),
                quality_profile: None,
                rating: QualityRating::B,
                sbom_quality_score: 75,
                coverage_status: CoverageStatus::Complete,
                summary_jcs: r#"{"ok":true}"#.to_owned(),
                created_at: at(3),
            },
            measures: vec![QualityMeasureRecord {
                snapshot: snp.clone(),
                metric_key: "sast.high".to_owned(),
                metric_value: 2,
                rating: Some("B".to_owned()),
            }],
        })
        .with(Write::PutSecretFingerprints(vec![
            SecretFingerprintRecord {
                id: "sfp-1".to_owned(),
                project: Some(prj.clone()),
                engagement: Some(e1.clone()),
                rule_id: "secret.aws-access-key-id".to_owned(),
                fingerprint_sha256: sha256(b"fp"),
                rel_path: "app.py".to_owned(),
                line_no: 1,
                redacted_preview: "AKIA...[redacted len=20]".to_owned(),
                detected_at: at(3),
            },
        ]))
        .with(Write::PutFindingSuppression(FindingSuppressionRecord {
            id: sup,
            finding: f1.clone(),
            reason: "mitigated".to_owned(),
            created_by: p1.clone(),
            created_at: at(4),
            expires_at: None,
            revoked_at: None,
        }))
        .with(Write::PutReachabilityVerdict(ReachabilityVerdictRecord {
            id: rch,
            finding: f1.clone(),
            purl: "pkg:cargo/foo@1.0.0".to_owned(),
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::IncompleteCoverage),
            evidence_sha256: None,
            cache_key_sha256: sha256(b"ck1"),
            supersedes_id: None,
            withdrawn_reason: None,
            recorded_by: p1.clone(),
            recorded_at: at(5),
        }))
        .with(Write::PutReachabilityCache(ReachabilityCacheRecord {
            cache_key_sha256: sha256(b"ck1"),
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::IncompleteCoverage),
            detail_jcs: "{}".to_owned(),
            engine_version: "0.1.0".to_owned(),
            computed_at: at(5),
        }))
        .with(Write::PutClaim(ClaimRecord {
            id: clm.clone(),
            engagement: e1.clone(),
            kind: "investigation-note".to_owned(),
            claim_class: ClaimClass::Standard,
            payload_jcs: "{}".to_owned(),
            proposer: p1.clone(),
            proposer_is_machine: true,
            status: ClaimStatus::Proposed,
            created_at: at(6),
        }))
        .with(Write::PutConfidenceBarAudit(ConfidenceBarAuditRecord {
            seq: 1,
            standard_bps: 8000,
            proof_bps: 9500,
            deterministic_bps: 9900,
            changed_by: p1.clone(),
            reason: "raise bar".to_owned(),
            changed_at: at(6),
        }))
        .with(Write::UpsertSlaState(SlaStateRecord {
            finding: f1.clone(),
            score: 85,
            tier: SlaTier::Critical,
            anchor_detected_at: at(0),
            deadline_at: at(604_800),
            overridden_by: None,
            override_reason: None,
            updated_at: at(6),
        }))
        .with(Write::PutRiskAcceptance(RiskAcceptanceRecord {
            id: rac,
            finding: f1.clone(),
            owner: p1.clone(),
            reason: "planned upgrade".to_owned(),
            compensating_control: "WAF rule".to_owned(),
            accepted_at: at(6),
            expires_at: at(86_400),
            expired_at: None,
        }))
        .with(Write::PutRenderedReport(RenderedReportRecord {
            id: rpt,
            engagement: e1.clone(),
            format: "html".to_owned(),
            locale: "en-US".to_owned(),
            tz_offset: "+00:00".to_owned(),
            content_sha256: sha256(b"<html></html>"),
            finding_count: 1,
            exhibit_count: 0,
            rendered_by: p1.clone(),
            rendered_at: at(7),
        }));
    store
        .commit(&b1, seed_b1, audit(&b1, "p1.seed", 1)?)
        .await
        .map_err(show)?;

    // Attempt to push SLA deadline LATER — backend must clamp to MIN/LEAST (INV-63).
    store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::UpsertSlaState(SlaStateRecord {
                finding: f1.clone(),
                score: 50,
                tier: SlaTier::Medium,
                anchor_detected_at: at(0),
                deadline_at: at(7_776_000),
                overridden_by: None,
                override_reason: None,
                updated_at: at(8),
            })),
            audit(&b1, "sla.update", 8)?,
        )
        .await
        .map_err(show)?;
    let sla = store
        .sla_state(&b1, &f1)
        .await
        .map_err(show)?
        .ok_or("missing sla")?;
    ensure!(
        sla.deadline_at == at(604_800),
        "SLA deadline moved later: {:?}",
        sla.deadline_at
    );

    // Record claim verdict & reject stale expected_status.
    let verifier = PrincipalId::derive(&json!({"b": b1, "p": "reviewer"})).map_err(show)?;
    store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::RecordClaimVerdict {
                verdict: ClaimVerdictRecord {
                    claim: clm.clone(),
                    seq: 1,
                    verifier: verifier.clone(),
                    decision: ClaimStatus::Verified,
                    confidence_bps: 8500,
                    applied_threshold_bps: 8000,
                    rationale: "checked".to_owned(),
                    decided_at: at(9),
                },
                expected_status: ClaimStatus::Proposed,
            }),
            audit(&b1, "claim.verify", 9)?,
        )
        .await
        .map_err(show)?;
    let stale = store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::RecordClaimVerdict {
                verdict: ClaimVerdictRecord {
                    claim: clm.clone(),
                    seq: 2,
                    verifier,
                    decision: ClaimStatus::Confirmed,
                    confidence_bps: 9000,
                    applied_threshold_bps: 8000,
                    rationale: "stale".to_owned(),
                    decided_at: at(10),
                },
                expected_status: ClaimStatus::Proposed,
            }),
            audit(&b1, "claim.stale", 10)?,
        )
        .await;
    ensure!(
        matches!(stale, Err(StoreError::Conflict { .. })),
        "stale claim verdict must conflict, got {stale:?}"
    );

    // Cross-boundary isolation (INV-95): b2 sees none of b1's P1 rows.
    store
        .commit(
            &b2,
            UnitOfWork::new().with(Write::PutBoundary(BoundaryRecord {
                id: b2.clone(),
                kind: "local".to_owned(),
                install_key_fp: "b".repeat(64),
                created_at: at(0),
            })),
            audit(&b2, "b2.init", 0)?,
        )
        .await
        .map_err(show)?;
    ensure!(
        store.projects(&b1).await.map_err(show)?.len() == 1,
        "b1 project missing"
    );
    ensure!(
        store.projects(&b2).await.map_err(show)?.is_empty(),
        "b2 saw b1 project"
    );
    ensure!(
        store
            .project_snapshots(&b1, &prj, None)
            .await
            .map_err(show)?
            .len()
            == 1,
        "snap missing"
    );
    ensure!(
        store.quality_measures(&b1, &snp).await.map_err(show)?.len() == 1,
        "measure missing"
    );
    ensure!(
        store
            .secret_fingerprints(&b2, None)
            .await
            .map_err(show)?
            .is_empty(),
        "b2 saw secret"
    );
    ensure!(
        store
            .active_suppressions(&b1, at(10))
            .await
            .map_err(show)?
            .len()
            == 1,
        "sup missing"
    );
    ensure!(
        store
            .reachability_verdicts(&b1, &f1)
            .await
            .map_err(show)?
            .len()
            == 1,
        "rch missing"
    );
    ensure!(
        store
            .reachability_cache(&b1, &sha256(b"ck1"))
            .await
            .map_err(show)?
            .is_some(),
        "cache missing"
    );
    ensure!(
        store.claims(&b1, &e1).await.map_err(show)?.len() == 1,
        "claim missing"
    );
    ensure!(
        store.claim_verdicts(&b1, &clm).await.map_err(show)?.len() == 1,
        "verdict missing"
    );
    ensure!(
        store.confidence_bar_audits(&b1).await.map_err(show)?.len() == 1,
        "audit missing"
    );
    ensure!(
        store
            .risk_acceptances(&b1, Some(&f1))
            .await
            .map_err(show)?
            .len()
            == 1,
        "ra missing"
    );
    ensure!(
        store
            .rendered_reports(&b1, Some(&e1))
            .await
            .map_err(show)?
            .len()
            == 1,
        "rpt missing"
    );
    Ok(())
}

/// Minimal dependency-free two-future join matching conformance crate rules.
async fn futures_join<A, B, FA, FB>(fa: FA, fb: FB) -> (A, B)
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
{
    let mut fa = std::pin::pin!(fa);
    let mut fb = std::pin::pin!(fb);
    let mut ra: Option<A> = None;
    let mut rb: Option<B> = None;
    std::future::poll_fn(|cx| {
        if ra.is_none()
            && let Poll::Ready(val) = fa.as_mut().poll(cx)
        {
            ra = Some(val);
        }
        if rb.is_none()
            && let Poll::Ready(val) = fb.as_mut().poll(cx)
        {
            rb = Some(val);
        }
        match (ra.take(), rb.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                ra = a;
                rb = b;
                Poll::Pending
            }
        }
    })
    .await
}

async fn advisory_campaign_outbox_leader_lease<S: Store + WorkQueue>(store: &S) -> CaseResult {
    use corro_model::{
        AdvisoryHitId, AdvisoryHitStatus, CampaignId, CampaignSignoffId, CampaignSnapshotId,
        CampaignStatus, OutboxEventId, OutboxState, PublishDestinationId, RemoteWriteId,
        RemoteWriteState, SignoffStatus, SnapshotState, sha256,
    };
    use corro_store::{
        AdvisoryHitRecord, CampaignEngagementRecord, CampaignRecord, CampaignSignoffRecord,
        CampaignSnapshotRecord, OutboxEventRecord, PublishDestinationRecord,
        RemoteWriteJournalRecord, SchedulerCursorRecord,
    };
    let b1 = setup(store, "p2-b1").await?;
    let b2 = setup(store, "p2-b2").await?;
    let eng = create_engagement(store, &b1, "p2-eng").await?;
    let scan_run = running_scan(&eng, 1)?;
    let run = scan_run.id.clone();
    let prn = actor(&b1)?;
    let hit_id =
        AdvisoryHitId::derive(&json!({"b": b1, "adv": "CVE-2026-1"})).map_err(|e| e.to_string())?;
    let cmp_id = CampaignId::derive(&json!({"b": b1, "slug": "q1"})).map_err(|e| e.to_string())?;
    let snap_id =
        CampaignSnapshotId::derive(&json!({"b": b1, "run": run})).map_err(|e| e.to_string())?;
    let so1 = CampaignSignoffId::derive(&json!({"b": b1, "seq": 1})).map_err(|e| e.to_string())?;
    let obx = OutboxEventId::derive(&json!({"b": b1, "k": "k1"})).map_err(|e| e.to_string())?;
    let dst =
        PublishDestinationId::derive(&json!({"b": b1, "n": "sink"})).map_err(|e| e.to_string())?;
    let rwj = RemoteWriteId::derive(&json!({"b": b1, "k": "rw1"})).map_err(|e| e.to_string())?;
    let t0 = at(10);
    let t1 = at(20);
    let t2 = at(90);

    store
        .commit(
            &b1,
            UnitOfWork::new()
                .with(Write::PutScanRun(scan_run))
                .with(Write::UpsertAdvisoryHit(AdvisoryHitRecord {
                    id: hit_id.clone(),
                    advisory_id: "CVE-2026-1".to_owned(),
                    purl: "pkg:cargo/foo@1.0.0".to_owned(),
                    asset_ref: "app".to_owned(),
                    status: AdvisoryHitStatus::Present,
                    first_seen_at: t0,
                    last_seen_at: t0,
                    retracted_at: None,
                }))
                .with(Write::PutCampaign(CampaignRecord {
                    id: cmp_id.clone(),
                    slug: "q1".to_owned(),
                    status: CampaignStatus::Open,
                    created_at: t0,
                    updated_at: t0,
                }))
                .with(Write::PutCampaignEngagement(CampaignEngagementRecord {
                    campaign: cmp_id.clone(),
                    engagement: eng.clone(),
                    role: "baseline".to_owned(),
                }))
                .with(Write::PutCampaignSnapshot(CampaignSnapshotRecord {
                    id: snap_id.clone(),
                    campaign: cmp_id.clone(),
                    engagement: eng,
                    scan_run: run,
                    state: SnapshotState::Final,
                    coverage_status: CoverageStatus::Complete,
                    content_jcs: "{}".to_owned(),
                    content_sha256: sha256(b"{}"),
                    sealed_at: t0,
                }))
                .with(Write::PutCampaignSignoff(CampaignSignoffRecord {
                    id: so1.clone(),
                    campaign: cmp_id.clone(),
                    snapshot: snap_id,
                    status: SignoffStatus::InForce,
                    signed_by: prn.clone(),
                    override_reason: None,
                    supersedes_id: None,
                    signed_at: t0,
                }))
                .with(Write::EnqueueOutboxEvent(OutboxEventRecord {
                    id: obx,
                    idempotency_key: "k1".to_owned(),
                    schema_version: 1,
                    event_kind: "custody.break".to_owned(),
                    payload_jcs: "{}".to_owned(),
                    mandatory_alert: true,
                    state: OutboxState::Pending,
                    attempts: 0,
                    next_attempt_at: t0,
                    last_error: None,
                    created_at: t0,
                    delivered_at: None,
                }))
                .with(Write::PutPublishDestination(PublishDestinationRecord {
                    id: dst.clone(),
                    name: "sink".to_owned(),
                    kind: "webhook".to_owned(),
                    endpoint_url: "https://hooks.example.org/corro".to_owned(),
                    enabled: true,
                    created_by: prn,
                    created_at: t0,
                }))
                .with(Write::PutRemoteWrite(RemoteWriteJournalRecord {
                    id: rwj.clone(),
                    destination: dst,
                    idempotency_key: "rw1".to_owned(),
                    payload_jcs: "{}".to_owned(),
                    payload_sha256: sha256(b"{}"),
                    state: RemoteWriteState::Queued,
                    remote_ref: None,
                    attempts: 0,
                    last_error: None,
                    updated_at: t0,
                }))
                .with(Write::UpsertSchedulerCursor(SchedulerCursorRecord {
                    last_dispatched: t0,
                    dispatch_count: 1,
                })),
            audit(&b1, "p2.seed", 10)?,
        )
        .await
        .map_err(|e| e.to_string())?;

    // Cross-boundary isolation check on P2 tables.
    ensure!(
        store
            .advisory_hits(&b2)
            .await
            .map_err(|e| e.to_string())?
            .is_empty(),
        "b2 must not see b1 advisory hits"
    );
    ensure!(
        store
            .campaigns(&b2)
            .await
            .map_err(|e| e.to_string())?
            .is_empty(),
        "b2 must not see b1 campaigns"
    );
    ensure!(
        store
            .outbox_events(&b2)
            .await
            .map_err(|e| e.to_string())?
            .is_empty(),
        "b2 must not see b1 outbox events"
    );
    ensure!(
        store
            .remote_writes(&b2)
            .await
            .map_err(|e| e.to_string())?
            .is_empty(),
        "b2 must not see b1 remote writes"
    );

    // Replace signoff + advance remote write to unknown.
    store
        .commit(
            &b1,
            UnitOfWork::new()
                .with(Write::MarkCampaignSignoffReplaced { id: so1 })
                .with(Write::UpdateRemoteWriteState {
                    id: rwj,
                    state: RemoteWriteState::Unknown,
                    remote_ref: None,
                    attempts: 1,
                    last_error: Some("timeout".to_owned()),
                    updated_at: t1,
                }),
            audit(&b1, "p2.transition", 20)?,
        )
        .await
        .map_err(|e| e.to_string())?;
    let signoffs = store
        .campaign_signoffs(&b1, &cmp_id)
        .await
        .map_err(|e| e.to_string())?;
    ensure!(
        signoffs.len() == 1 && signoffs[0].status == SignoffStatus::Replaced,
        "signoff must be replaced"
    );
    let rws = store.remote_writes(&b1).await.map_err(|e| e.to_string())?;
    ensure!(
        rws.len() == 1 && rws[0].state == RemoteWriteState::Unknown,
        "remote write must be unknown"
    );

    // Atomic leader lease election + monotonic fencing token + expiry takeover.
    let l1 = store
        .acquire_leader_lease(&b1, "sched", "w1", 30, t0)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("w1 should acquire lease")?;
    ensure!(l1.fencing_token == 1, "initial token must be 1");
    store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::RequireLeaderFence {
                lease_name: "sched".to_owned(),
                holder_id: "w1".to_owned(),
                fencing_token: 1,
                now: t1,
            }),
            audit(&b1, "p2.fence.ok", 20)?,
        )
        .await
        .map_err(|e| e.to_string())?;
    let blocked = store
        .acquire_leader_lease(&b1, "sched", "w2", 30, t1)
        .await
        .map_err(|e| e.to_string())?;
    ensure!(blocked.is_none(), "w2 must not steal unexpired lease");
    let l2 = store
        .acquire_leader_lease(&b1, "sched", "w1", 30, t1)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("w1 should renew lease")?;
    ensure!(l2.fencing_token == 2, "renewal increments fencing token");
    let l3 = store
        .acquire_leader_lease(&b1, "sched", "w2", 30, t2)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("w2 should take over expired lease")?;
    ensure!(l3.fencing_token == 3, "takeover increments fencing token");
    store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::RequireLeaderFence {
                lease_name: "sched".to_owned(),
                holder_id: "w2".to_owned(),
                fencing_token: 3,
                now: t2,
            }),
            audit(&b1, "p2.fence.takeover", 90)?,
        )
        .await
        .map_err(|e| e.to_string())?;
    let stale = store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::RequireLeaderFence {
                lease_name: "sched".to_owned(),
                holder_id: "w1".to_owned(),
                fencing_token: 1,
                now: t2,
            }),
            audit(&b1, "p2.fence.stale", 91)?,
        )
        .await;
    ensure!(
        matches!(stale, Err(StoreError::Fenced)),
        "stale fencing token must return StoreError::Fenced, got {stale:?}"
    );

    let cur = store
        .scheduler_cursor(&b1)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("scheduler cursor missing")?;
    ensure!(cur.dispatch_count == 1, "cursor dispatch_count mismatch");
    Ok(())
}

async fn governance_halt_and_simulation_segregation<S: Store>(store: &S) -> CaseResult {
    use corro_model::{
        ClearanceId, ClearanceLevel, DisruptionLevel, GovApprovalId, GovPolicyId, GovProposalId,
        GovernanceRiskClass, HaltEventId, ProposalStatus, ResumeAuthId, SimulationEventId,
        SimulationRunId,
    };
    use corro_store::{
        ClearanceRecord, GovApprovalRecord, GovPolicyEntryRecord, GovProposalRecord,
        HaltEventRecord, ResumeAuthRecord, SimulationEventRecord, SimulationRunRecord,
    };
    let b1 = setup(store, "p3-b1").await?;
    let b2 = setup(store, "p3-b2").await?;
    let eng = create_engagement(store, &b1, "p3-eng").await?;
    let prn = actor(&b1)?;
    let t0 = at(10);
    let t1 = at(100);
    let pol = GovPolicyId::derive(&json!({"b": b1, "c": "read-meta"})).map_err(show)?;
    let clr = ClearanceId::derive(&json!({"b": b1, "c": "lab"})).map_err(show)?;
    let prop = GovProposalId::derive(&json!({"b": b1, "p": "1"})).map_err(show)?;
    let appr = GovApprovalId::derive(&json!({"b": b1, "a": "1"})).map_err(show)?;
    let hlt = HaltEventId::derive(&json!({"b": b1, "e": 1})).map_err(show)?;
    let rsm = ResumeAuthId::derive(&json!({"b": b1, "e": 1})).map_err(show)?;
    let srun = SimulationRunId::derive(&json!({"b": b1, "s": 42})).map_err(show)?;
    let sev = SimulationEventId::derive(&json!({"r": srun, "q": 1})).map_err(show)?;

    // Reject any attempt to store non-simulated simulation_run (R-18).
    let rejected = store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::PutSimulationRun(SimulationRunRecord {
                id: srun.clone(),
                engagement_id: eng.clone(),
                seed: 42,
                is_simulated: false,
                event_count: 1,
                halted: false,
                completed_at: Some(t0),
                capture_content: Some("fake".to_owned()),
                capture_sha256: Some(sha256(b"fake")),
                capture_purged_at: None,
                summary_jcs: r#"{"is_simulated":false}"#.to_owned(),
                created_at: t0,
            })),
            audit(&b1, "p3.reject", 10)?,
        )
        .await;
    ensure!(
        rejected.is_err(),
        "non-simulated simulation_run must be rejected"
    );

    store
        .commit(
            &b1,
            UnitOfWork::new()
                .with(Write::PutGovPolicyEntry(GovPolicyEntryRecord {
                    id: pol.clone(),
                    code: "read-meta".to_owned(),
                    description: "abstract defensive check".to_owned(),
                    read_only: true,
                    disruption_level: DisruptionLevel::None,
                    reversible: true,
                    prohibited: false,
                    risk_class: GovernanceRiskClass::Low,
                    created_at: t0,
                }))
                .with(Write::PutClearanceRecord(ClearanceRecord {
                    id: clr,
                    engagement_id: eng.clone(),
                    level: ClearanceLevel::Lab,
                    risk_cap: GovernanceRiskClass::Medium,
                    legal_signoff_id: None,
                    granted_by: prn.clone(),
                    granted_at: t0,
                    expires_at: t1,
                }))
                .with(Write::PutGovProposal(GovProposalRecord {
                    id: prop.clone(),
                    engagement_id: eng.clone(),
                    policy_entry_id: pol.clone(),
                    target_ref: "lab-svc".to_owned(),
                    target_sha256: sha256(b"lab-svc"),
                    risk_class: GovernanceRiskClass::Low,
                    clearance_level: ClearanceLevel::Lab,
                    window_start: t0,
                    window_end: t1,
                    roe_complete: true,
                    status: ProposalStatus::Proposed,
                    refusal_code: None,
                    approval_evidence_seq: None,
                    is_simulated: true,
                    proposed_by: prn.clone(),
                    created_at: t0,
                }))
                .with(Write::PutGovApproval(GovApprovalRecord {
                    id: appr.clone(),
                    proposal_id: prop.clone(),
                    policy_entry_id: pol,
                    target_sha256: sha256(b"lab-svc"),
                    approver_id: prn.clone(),
                    approver_role: "reviewer".to_owned(),
                    consumed: false,
                    evidence_seq: None,
                    approved_at: t0,
                    expires_at: t1,
                }))
                .with(Write::PutHaltEvent(HaltEventRecord {
                    id: hlt.clone(),
                    epoch: 1,
                    reason: "drill".to_owned(),
                    halted_by: prn.clone(),
                    halted_at: t0,
                }))
                .with(Write::PutResumeAuth(ResumeAuthRecord {
                    id: rsm,
                    halt_event_id: hlt,
                    resume_epoch: 1,
                    reason: "cleared".to_owned(),
                    authorized_by: prn,
                    authorized_at: t1,
                }))
                .with(Write::PutSimulationRun(SimulationRunRecord {
                    id: srun.clone(),
                    engagement_id: eng,
                    seed: 42,
                    is_simulated: true,
                    event_count: 1,
                    halted: false,
                    completed_at: Some(t0),
                    capture_content: Some("synthetic-payload".to_owned()),
                    capture_sha256: Some(sha256(b"synthetic-payload")),
                    capture_purged_at: None,
                    summary_jcs: r#"{"is_simulated":true}"#.to_owned(),
                    created_at: t0,
                }))
                .with(Write::PutSimulationEvent(SimulationEventRecord {
                    id: sev,
                    simulation_run_id: srun.clone(),
                    seq: 1,
                    event_kind: "authorize".to_owned(),
                    outcome: "allowed".to_owned(),
                    refusal_code: None,
                    is_simulated: true,
                    payload_jcs: r#"{"is_simulated":true}"#.to_owned(),
                    occurred_at: t0,
                })),
            audit(&b1, "p3.seed", 10)?,
        )
        .await
        .map_err(show)?;

    // Cross-boundary isolation across P3 tables.
    ensure!(
        store.gov_proposals(&b2).await.map_err(show)?.is_empty(),
        "b2 must not see b1 proposals"
    );
    ensure!(
        store.simulation_runs(&b2).await.map_err(show)?.is_empty(),
        "b2 must not see b1 simulation runs"
    );
    ensure!(
        store.halt_events(&b2).await.map_err(show)?.is_empty(),
        "b2 must not see b1 halt events"
    );

    // Purge synthetic capture content keeps hash intact!
    store
        .commit(
            &b1,
            UnitOfWork::new()
                .with(Write::MarkGovApprovalConsumed { id: appr })
                .with(Write::PurgeSimulationCapture {
                    id: srun.clone(),
                    purged_at: t1,
                }),
            audit(&b1, "p3.purge", 100)?,
        )
        .await
        .map_err(show)?;
    let runs = store.simulation_runs(&b1).await.map_err(show)?;
    ensure!(runs.len() == 1, "expected 1 simulation run");
    ensure!(runs[0].is_simulated, "is_simulated must remain true");
    ensure!(
        runs[0].capture_content.is_none(),
        "capture_content must be purged"
    );
    ensure!(
        runs[0].capture_sha256 == Some(sha256(b"synthetic-payload")),
        "capture_sha256 must be preserved after purge"
    );
    let approvals = store.gov_approvals(&b1, &prop).await.map_err(show)?;
    ensure!(approvals[0].consumed, "approval must be marked consumed");
    Ok(())
}

async fn fleet_detection_response_cloud_erasure<S: Store>(store: &S) -> CaseResult {
    use corro_model::{
        AgentId, AgentStatus, CertRevocationId, ChainKind, ChainTombstoneId, CloudCheckStatus,
        CloudCoverageStatus, CloudPostureId, CloudSnapshotId, EnrollTokenId, ExpiryCheckpointId,
        ResponseActionKind, ResponseBlastRadius, ResponseHaltId, ResponseReversalKind,
        ResponseReversibility, SignalSeverity,
    };
    use corro_store::{
        AgentCertRevocationRecord, AgentEnrollmentTokenRecord, AgentRecord, ChainTombstoneRecord,
        CloudPostureResultRecord, CloudSnapshotRecord, ExpiryCheckpointRecord,
        ResponseHaltFenceRecord,
    };

    let b1 = setup(store, "pfour-alpha").await?;
    let b2 = setup(store, "pfour-beta").await?;
    let prn = actor(&b1)?;
    let eng = create_engagement(store, &b1, "pfour-eng").await?;
    let t0 = at(0);
    let t1 = at(600);

    // Seed evidence link so we prove EraseDerivedProjections NEVER touches evidence or audit chains.
    let (ev_blob, ev_write) = evidence_writes(&b1, &eng, None, "pfour-ev-1")?;
    let etk = EnrollTokenId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;
    let agt = AgentId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;
    let crv = CertRevocationId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;
    let rhf = ResponseHaltId::derive(&json!({"b": b1, "e": 1})).map_err(show)?;
    let csn = CloudSnapshotId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;
    let cpr = CloudPostureId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;
    let ctb = ChainTombstoneId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;
    let exc = ExpiryCheckpointId::derive(&json!({"b": b1, "n": 1})).map_err(show)?;

    store
        .commit(
            &b1,
            UnitOfWork::new()
                .with(ev_blob)
                .with(ev_write)
                .with(Write::PutAgentEnrollmentToken(AgentEnrollmentTokenRecord {
                    id: etk.clone(),
                    token_sha256: sha256(b"one-time-tok"),
                    agent_group: "canary".to_owned(),
                    expires_at: t1,
                    consumed_at: None,
                    consumed_by_agent: None,
                    created_by: prn.clone(),
                    created_at: t0,
                }))
                .with(Write::ConsumeAgentEnrollmentToken {
                    id: etk.clone(),
                    agent_id: agt.clone(),
                    at: t0,
                })
                .with(Write::UpsertAgent(AgentRecord {
                    id: agt.clone(),
                    agent_group: "canary".to_owned(),
                    version: "1.0.0".to_owned(),
                    cert_serial: "aa01".to_owned(),
                    cert_fingerprint: sha256(b"cert-1"),
                    public_key_hex: "00".repeat(32),
                    status: AgentStatus::Active,
                    last_heartbeat_at: t0,
                    healthy: true,
                    health_reason: None,
                    enrolled_at: t0,
                    revoked_at: None,
                }))
                .with(Write::PutResponseHaltFence(ResponseHaltFenceRecord {
                    id: rhf,
                    epoch: 1,
                    halted: false,
                    reason: "init".to_owned(),
                    advanced_by: prn.clone(),
                    advanced_at: t0,
                }))
                .with(Write::PutCloudSnapshot(CloudSnapshotRecord {
                    id: csn.clone(),
                    engagement_id: eng.clone(),
                    provider: "aws-fixture".to_owned(),
                    operation_name: "read_iam_policies".to_owned(),
                    snapshot_sha256: sha256(b"snap"),
                    coverage_status: CloudCoverageStatus::Complete,
                    captured_at: t0,
                    imported_by: prn.clone(),
                    created_at: t0,
                }))
                .with(Write::PutCloudPostureResult(CloudPostureResultRecord {
                    id: cpr,
                    snapshot_id: csn.clone(),
                    engagement_id: eng.clone(),
                    rule_id: "iam.mfa-required".to_owned(),
                    resource_ref: "user/alice".to_owned(),
                    status: CloudCheckStatus::Fail,
                    severity: SignalSeverity::High,
                    detail_jcs: r#"{"mfa":false}"#.to_owned(),
                    recorded_at: t0,
                }))
                .with(Write::PutChainTombstone(ChainTombstoneRecord {
                    id: ctb.clone(),
                    chain_kind: ChainKind::Evidence,
                    engagement_id: Some(eng.clone()),
                    expired_through_seq: 1,
                    tip_hash: sha256(b"tip"),
                    cutoff_at: t0,
                    signer_key_hex: "11".repeat(32),
                    signature_hex: "22".repeat(64),
                    created_at: t0,
                }))
                .with(Write::PutExpiryCheckpoint(ExpiryCheckpointRecord {
                    id: exc,
                    tombstone_id: ctb,
                    chain_kind: ChainKind::Evidence,
                    engagement_id: Some(eng.clone()),
                    checkpoint_seq: 1,
                    checkpoint_hash: sha256(b"tip"),
                    signer_key_hex: "11".repeat(32),
                    signature_hex: "22".repeat(64),
                    created_at: t0,
                })),
            audit(&b1, "p4.seed", 10)?,
        )
        .await
        .map_err(show)?;

    // Second consume of one-time token MUST conflict (INV-75).
    let replay = store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::ConsumeAgentEnrollmentToken {
                id: etk,
                agent_id: agt.clone(),
                at: t0,
            }),
            audit(&b1, "p4.replay", 11)?,
        )
        .await;
    ensure!(
        matches!(replay, Err(StoreError::Conflict { .. })),
        "enrollment token replay must conflict: {replay:?}"
    );

    // Revoke cert flips agent status to revoked.
    store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::RevokeAgentCert(AgentCertRevocationRecord {
                id: crv,
                agent_id: agt.clone(),
                cert_serial: "aa01".to_owned(),
                cert_fingerprint: sha256(b"cert-1"),
                reason: "rotation".to_owned(),
                revoked_by: prn,
                revoked_at: t0,
            })),
            audit(&b1, "p4.revoke", 12)?,
        )
        .await
        .map_err(show)?;
    let loaded_agent = store
        .agent(&b1, &agt)
        .await
        .map_err(show)?
        .ok_or("missing agent")?;
    ensure!(
        loaded_agent.status == AgentStatus::Revoked,
        "agent must be revoked"
    );

    // Cross-boundary isolation.
    ensure!(
        store.agents(&b2).await.map_err(show)?.is_empty(),
        "b2 sees b1 agent"
    );
    ensure!(
        store
            .response_halt_fences(&b2)
            .await
            .map_err(show)?
            .is_empty(),
        "b2 sees b1 halt fence"
    );
    ensure!(
        store.cloud_snapshots(&b2).await.map_err(show)?.is_empty(),
        "b2 sees b1 cloud snapshot"
    );
    ensure!(
        store.chain_tombstones(&b2).await.map_err(show)?.is_empty(),
        "b2 sees b1 tombstone"
    );

    // Reject erasing evidence or audit directly (INV-92).
    for bad in ["evidence", "audit", "unknown"] {
        let res = store
            .commit(
                &b1,
                UnitOfWork::new().with(Write::EraseDerivedProjections {
                    subject_kind: bad.to_owned(),
                    subject_id: eng.as_str().to_owned(),
                }),
                audit(&b1, "p4.bad_erase", 13)?,
            )
            .await;
        ensure!(
            matches!(res, Err(StoreError::Rejected(_))),
            "erasing {bad} must be rejected: {res:?}"
        );
    }

    // Permitted projection erasure deletes cloud_posture_result while preserving evidence & audit!
    let ev_before = store
        .evidence_links(&b1, &eng, 1, 100)
        .await
        .map_err(show)?;
    let aud_before = store.audit_head(&b1).await.map_err(show)?;
    store
        .commit(
            &b1,
            UnitOfWork::new().with(Write::EraseDerivedProjections {
                subject_kind: "engagement".to_owned(),
                subject_id: eng.as_str().to_owned(),
            }),
            audit(&b1, "p4.erase", 14)?,
        )
        .await
        .map_err(show)?;
    ensure!(
        store
            .cloud_posture_results(&b1, &csn)
            .await
            .map_err(show)?
            .is_empty(),
        "derived cloud_posture_result must be erased"
    );
    let ev_after = store
        .evidence_links(&b1, &eng, 1, 100)
        .await
        .map_err(show)?;
    let aud_after = store.audit_head(&b1).await.map_err(show)?;
    ensure!(
        ev_after == ev_before && ev_after.len() == 1,
        "evidence chain must be untouched"
    );
    ensure!(
        aud_after.map(|h| h.seq) == aud_before.map(|h| h.seq + 1),
        "audit chain must only append"
    );
    // Reference response enum sanity so clippy stays clean.
    let _ = (
        ResponseActionKind::IsolateNetworkFixture,
        ResponseReversalKind::RestoreNetworkFixture,
        ResponseBlastRadius::SingleFixture,
        ResponseReversibility::Reversible,
    );
    Ok(())
}

/// INV-47: `AppendEvidence` refuses missing or mismatched backing blobs,
/// and never allows one boundary's blob to satisfy another boundary's link.
async fn evidence_requires_backing_blob<S: Store>(store: &S) -> CaseResult {
    let a = setup(store, "blob-req-a").await?;
    let b = setup(store, "blob-req-b").await?;
    let e_a = create_engagement(store, &a, "eng-a").await?;
    let e_b = create_engagement(store, &b, "eng-b").await?;

    // 1. AppendEvidence without PutBlob must fail with Integrity and leave head & audit untouched.
    let audit_before = store.audit_head(&a).await.map_err(show)?;
    let orphan = evidence_write(&a, &e_a, None, "orphan-payload")?;
    let res = store
        .commit(
            &a,
            UnitOfWork::new().with(orphan),
            audit(&a, "evidence.seal", 5)?,
        )
        .await;
    ensure!(
        matches!(res, Err(StoreError::Integrity(_))),
        "evidence without blob must fail with Integrity, got {res:?}"
    );
    ensure!(
        store.evidence_head(&a, &e_a).await.map_err(show)?.is_none(),
        "failed evidence append moved head"
    );
    ensure!(
        store.audit_head(&a).await.map_err(show)? == audit_before,
        "failed evidence append moved audit head"
    );

    // 2. Mismatched sha256 against an existing blob's blake3 must fail with Integrity.
    let real_blob = evidence_blob("real-bytes");
    let mut bad_draft = evidence_draft("real-bytes");
    bad_draft.content_sha256 = sha256(b"different-bytes");
    let bad_link = EvidenceLink::build(&a, &e_a, None, bad_draft).map_err(show)?;
    let mismatch = store
        .commit(
            &a,
            UnitOfWork::new()
                .with(real_blob.clone())
                .with(Write::AppendEvidence {
                    expected_head: None,
                    link: bad_link,
                }),
            audit(&a, "evidence.seal", 6)?,
        )
        .await;
    ensure!(
        matches!(mismatch, Err(StoreError::Integrity(_))),
        "evidence with mismatched blob sha256 must fail with Integrity, got {mismatch:?}"
    );

    // 3. Atomic PutBlob + AppendEvidence in boundary A succeeds.
    let (good_blob, good_link) = evidence_writes(&a, &e_a, None, "real-bytes")?;
    store
        .commit(
            &a,
            UnitOfWork::new().with(good_blob).with(good_link),
            audit(&a, "evidence.seal", 7)?,
        )
        .await
        .map_err(show)?;
    let b3 = blob_digest(b"real-bytes");
    ensure!(
        store
            .get_blob(&a, &b3)
            .await
            .map_err(show)?
            .is_some_and(|bl| bl.content.as_deref() == Some(b"real-bytes".as_slice())),
        "blob missing in boundary A after atomic seal"
    );

    // 4. Boundary A's blob must not satisfy boundary B's AppendEvidence.
    let cross = evidence_write(&b, &e_b, None, "real-bytes")?;
    let cross_res = store
        .commit(
            &b,
            UnitOfWork::new().with(cross),
            audit(&b, "evidence.seal", 8)?,
        )
        .await;
    ensure!(
        matches!(cross_res, Err(StoreError::Integrity(_))),
        "boundary B reused boundary A's blob: {cross_res:?}"
    );
    Ok(())
}

/// Concurrent idempotent writes (`PutBlob`, `PutAupAcceptance`, `EnqueueJob`)
/// never raise unique-violation conflicts, and concurrent terminal run finishes
/// let exactly one writer win (INV-15, INV-22, INV-50, INV-100, INV-105).
async fn concurrent_blob_and_terminal_run_idempotency<S: Store>(store: &S) -> CaseResult {
    use corro_store::AupAcceptance;

    let b = setup(store, "concurrent-idem").await?;
    let e = create_engagement(store, &b, "eng-idem").await?;
    let a = actor(&b)?;

    // 1. 16 concurrent identical PutBlob writes all succeed.
    let mut blob_futs = Vec::with_capacity(CONTENDERS);
    for _ in 0..CONTENDERS {
        let b_clone = b.clone();
        let w = evidence_blob("shared-concurrent-blob");
        let d = audit(&b, "blob.put", 10)?;
        blob_futs.push(async move { store.commit(&b_clone, UnitOfWork::new().with(w), d).await });
    }
    let blob_results = join_all(blob_futs).await;
    ensure!(
        blob_results.iter().all(|r| r.is_ok()),
        "concurrent PutBlob failed: {blob_results:?}"
    );

    // 2. 16 concurrent identical PutAupAcceptance writes all succeed.
    let mut aup_futs = Vec::with_capacity(CONTENDERS);
    for _ in 0..CONTENDERS {
        let b_clone = b.clone();
        let w = Write::PutAupAcceptance(AupAcceptance {
            principal: a.clone(),
            aup_version: "1.0".to_owned(),
            aup_sha256: sha256(b"aup-text-v1"),
            accepted_at: at(10),
        });
        let d = audit(&b, "aup.accept", 10)?;
        aup_futs.push(async move { store.commit(&b_clone, UnitOfWork::new().with(w), d).await });
    }
    let aup_results = join_all(aup_futs).await;
    ensure!(
        aup_results.iter().all(|r| r.is_ok()),
        "concurrent PutAupAcceptance failed: {aup_results:?}"
    );

    // 3. 16 concurrent identical EnqueueJob writes all succeed.
    let spec = job_spec(&b, "shared-job", at(10))?;
    let mut job_futs = Vec::with_capacity(CONTENDERS);
    for _ in 0..CONTENDERS {
        let b_clone = b.clone();
        let w = Write::EnqueueJob(spec.clone());
        let d = audit(&b, "job.enqueue", 10)?;
        job_futs.push(async move { store.commit(&b_clone, UnitOfWork::new().with(w), d).await });
    }
    let job_results = join_all(job_futs).await;
    ensure!(
        job_results.iter().all(|r| r.is_ok()),
        "concurrent EnqueueJob failed: {job_results:?}"
    );

    // 4. Concurrent FinishScanRun: exactly 1 Ok, CONTENDERS - 1 Conflict.
    let scan = running_scan(&e, 1)?;
    commit_one(store, &b, Write::PutScanRun(scan.clone()), 11)
        .await
        .map_err(show)?;
    let mut scan_futs = Vec::with_capacity(CONTENDERS);
    for i in 0..CONTENDERS {
        let b_clone = b.clone();
        let finished = ScanRunRecord {
            status: ScanStatus::Completed,
            finished_at: Some(at(12)),
            run_manifest_sha256: Some(sha256(format!("m-{i}").as_bytes())),
            coverage_status: Some(CoverageStatus::Complete),
            ..scan.clone()
        };
        let d = audit(&b, "scan.finish", 12)?;
        scan_futs.push(async move {
            store
                .commit(
                    &b_clone,
                    UnitOfWork::new().with(Write::FinishScanRun(finished)),
                    d,
                )
                .await
        });
    }
    let scan_results = join_all(scan_futs).await;
    let scan_ok = scan_results.iter().filter(|r| r.is_ok()).count();
    let scan_conflict = scan_results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Conflict { .. })))
        .count();
    ensure!(
        scan_ok == 1 && scan_conflict == CONTENDERS - 1,
        "concurrent FinishScanRun expected 1 ok / {} conflict, got {scan_ok} / {scan_conflict}: {scan_results:?}",
        CONTENDERS - 1
    );

    // 5. Concurrent FinishSyncRun: exactly 1 Ok, CONTENDERS - 1 Conflict.
    commit_one(
        store,
        &b,
        Write::PutAdvisorySource(AdvisorySourceRecord {
            id: "osv-conc".to_owned(),
            kind: AdvisorySourceKind::Osv,
            ecosystem: None,
            state: SourceState::Live,
        }),
        13,
    )
    .await
    .map_err(show)?;
    let sync = SyncRunRecord {
        status: SyncStatus::Partial,
        ..open_sync_run(&b, "osv-conc", "conc-input")?
    };
    commit_one(store, &b, Write::PutSyncRun(sync.clone()), 13)
        .await
        .map_err(show)?;
    let mut sync_futs = Vec::with_capacity(CONTENDERS);
    for i in 0..CONTENDERS {
        let b_clone = b.clone();
        let finished = SyncRunRecord {
            status: SyncStatus::Complete,
            processed: (i + 1) as u64,
            finished_at: Some(at(14)),
            ..sync.clone()
        };
        let d = audit(&b, "sync.finish", 14)?;
        sync_futs.push(async move {
            store
                .commit(
                    &b_clone,
                    UnitOfWork::new().with(Write::FinishSyncRun(finished)),
                    d,
                )
                .await
        });
    }
    let sync_results = join_all(sync_futs).await;
    let sync_ok = sync_results.iter().filter(|r| r.is_ok()).count();
    let sync_conflict = sync_results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Conflict { .. })))
        .count();
    ensure!(
        sync_ok == 1 && sync_conflict == CONTENDERS - 1,
        "concurrent FinishSyncRun expected 1 ok / {} conflict, got {sync_ok} / {sync_conflict}: {sync_results:?}",
        CONTENDERS - 1
    );
    Ok(())
}

/// Foreign-key violations and zero-row UPDATEs fail loudly with parity across
/// SQLite and PostgreSQL (never silently ignored via `INSERT OR IGNORE`).
async fn fk_and_zero_row_update_parity<S: Store>(store: &S) -> CaseResult {
    use corro_model::{
        CampaignSignoffId, ClearanceLevel, DisruptionLevel, GovApprovalId, GovPolicyId,
        GovProposalId, GovernanceRiskClass, OutboxEventId, OutboxState, ProposalStatus,
        RemoteWriteId, RemoteWriteState, SimulationRunId,
    };
    use corro_store::{GovApprovalRecord, GovPolicyEntryRecord, GovProposalRecord};

    let b = setup(store, "fk-zero-row").await?;
    let e = create_engagement(store, &b, "eng-fk").await?;
    let a = actor(&b)?;
    let t0 = at(10);
    let t1 = at(100);

    // 1. FK violation on PutFindingSuppression must fail loudly (not swallowed by INSERT OR IGNORE).
    let missing_finding =
        FindingId::derive(&json!({"engagement": e, "dedup_key": "missing"})).map_err(show)?;
    let sup_id =
        SuppressionId::derive(&json!({"finding": missing_finding, "n": 1})).map_err(show)?;
    let fk_res = commit_one(
        store,
        &b,
        Write::PutFindingSuppression(FindingSuppressionRecord {
            id: sup_id,
            finding: missing_finding.clone(),
            reason: "bad fk".to_owned(),
            created_by: a.clone(),
            created_at: t0,
            expires_at: None,
            revoked_at: None,
        }),
        11,
    )
    .await;
    ensure!(
        fk_res.is_err(),
        "PutFindingSuppression with missing finding must fail, got {fk_res:?}"
    );

    // 2. Zero-row UPDATEs on nonexistent records must fail loudly.
    let missing_ra =
        RiskAcceptanceId::derive(&json!({"f": missing_finding, "n": 9})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::MarkRiskAcceptanceExpired {
            id: missing_ra,
            at: t1,
        },
        12,
    )
    .await;
    ensure!(
        matches!(
            r,
            Err(StoreError::NotFound(_) | StoreError::Conflict { .. })
        ),
        "MarkRiskAcceptanceExpired on missing id gave {r:?}"
    );

    let missing_so = CampaignSignoffId::derive(&json!({"b": b, "n": 99})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::MarkCampaignSignoffReplaced { id: missing_so },
        13,
    )
    .await;
    ensure!(
        matches!(
            r,
            Err(StoreError::NotFound(_) | StoreError::Conflict { .. })
        ),
        "MarkCampaignSignoffReplaced on missing id gave {r:?}"
    );

    let missing_obx = OutboxEventId::derive(&json!({"b": b, "n": 99})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::UpdateOutboxEventState {
            id: missing_obx,
            state: OutboxState::Delivered,
            attempts: 1,
            next_attempt_at: t1,
            last_error: None,
            delivered_at: Some(t1),
        },
        14,
    )
    .await;
    ensure!(
        matches!(
            r,
            Err(StoreError::NotFound(_) | StoreError::Conflict { .. })
        ),
        "UpdateOutboxEventState on missing id gave {r:?}"
    );

    let missing_rw = RemoteWriteId::derive(&json!({"b": b, "n": 99})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::UpdateRemoteWriteState {
            id: missing_rw,
            state: RemoteWriteState::Confirmed,
            remote_ref: Some("ref".to_owned()),
            attempts: 1,
            last_error: None,
            updated_at: t1,
        },
        15,
    )
    .await;
    ensure!(
        matches!(
            r,
            Err(StoreError::NotFound(_) | StoreError::Conflict { .. })
        ),
        "UpdateRemoteWriteState on missing id gave {r:?}"
    );

    let missing_prop = GovProposalId::derive(&json!({"b": b, "n": 99})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::UpdateGovProposalStatus {
            id: missing_prop,
            status: ProposalStatus::Approved,
            refusal_code: None,
            approval_evidence_seq: None,
        },
        16,
    )
    .await;
    ensure!(
        matches!(
            r,
            Err(StoreError::NotFound(_) | StoreError::Conflict { .. })
        ),
        "UpdateGovProposalStatus on missing id gave {r:?}"
    );

    let missing_srun = SimulationRunId::derive(&json!({"b": b, "n": 99})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::PurgeSimulationCapture {
            id: missing_srun,
            purged_at: t1,
        },
        17,
    )
    .await;
    ensure!(
        matches!(
            r,
            Err(StoreError::NotFound(_) | StoreError::Conflict { .. })
        ),
        "PurgeSimulationCapture on missing id gave {r:?}"
    );

    // 3. MarkGovApprovalConsumed: missing -> NotFound; already consumed -> Conflict.
    let missing_appr = GovApprovalId::derive(&json!({"b": b, "n": 99})).map_err(show)?;
    let r = commit_one(
        store,
        &b,
        Write::MarkGovApprovalConsumed { id: missing_appr },
        18,
    )
    .await;
    ensure!(
        matches!(r, Err(StoreError::NotFound(_))),
        "MarkGovApprovalConsumed on missing id must return NotFound, got {r:?}"
    );

    let pol = GovPolicyId::derive(&json!({"b": b, "c": "p"})).map_err(show)?;
    let prop = GovProposalId::derive(&json!({"b": b, "p": "1"})).map_err(show)?;
    let appr = GovApprovalId::derive(&json!({"b": b, "a": "1"})).map_err(show)?;
    store
        .commit(
            &b,
            UnitOfWork::new()
                .with(Write::PutGovPolicyEntry(GovPolicyEntryRecord {
                    id: pol.clone(),
                    code: "p".to_owned(),
                    description: "d".to_owned(),
                    read_only: true,
                    disruption_level: DisruptionLevel::None,
                    reversible: true,
                    prohibited: false,
                    risk_class: GovernanceRiskClass::Low,
                    created_at: t0,
                }))
                .with(Write::PutGovProposal(GovProposalRecord {
                    id: prop.clone(),
                    engagement_id: e,
                    policy_entry_id: pol.clone(),
                    target_ref: "lab".to_owned(),
                    target_sha256: sha256(b"lab"),
                    risk_class: GovernanceRiskClass::Low,
                    clearance_level: ClearanceLevel::Lab,
                    window_start: t0,
                    window_end: t1,
                    roe_complete: true,
                    status: ProposalStatus::Proposed,
                    refusal_code: None,
                    approval_evidence_seq: None,
                    is_simulated: true,
                    proposed_by: a.clone(),
                    created_at: t0,
                }))
                .with(Write::PutGovApproval(GovApprovalRecord {
                    id: appr.clone(),
                    proposal_id: prop,
                    policy_entry_id: pol,
                    target_sha256: sha256(b"lab"),
                    approver_id: a,
                    approver_role: "reviewer".to_owned(),
                    consumed: false,
                    evidence_seq: None,
                    approved_at: t0,
                    expires_at: t1,
                })),
            audit(&b, "p3.seed", 19)?,
        )
        .await
        .map_err(show)?;
    commit_one(
        store,
        &b,
        Write::MarkGovApprovalConsumed { id: appr.clone() },
        20,
    )
    .await
    .map_err(show)?;
    let double_consume =
        commit_one(store, &b, Write::MarkGovApprovalConsumed { id: appr }, 21).await;
    ensure!(
        matches!(double_consume, Err(StoreError::Conflict { .. })),
        "double-consuming approval must return Conflict, got {double_consume:?}"
    );
    Ok(())
}

/// Content-addressed blob purge keeps metadata + digest, re-writing the same
/// bytes restores content and promotes retention class to the longest-lived
/// class from the latest write (INV-97, INV-104).
async fn put_blob_purge_restore_parity<S: Store>(store: &S) -> CaseResult {
    let b = setup(store, "blob-purge-restore").await?;
    let payload = b"restore-me-bytes".to_vec();
    let b3 = blob_digest(&payload);
    let h256 = sha256(&payload);

    commit_one(
        store,
        &b,
        Write::PutBlob(BlobWrite {
            blake3: b3,
            sha256: h256,
            bytes: payload.clone(),
            retention_class: RetentionClass::RawOutput,
            created_at: at(10),
        }),
        10,
    )
    .await
    .map_err(show)?;
    commit_one(
        store,
        &b,
        Write::PurgeBlobContent {
            blake3: b3,
            at: at(50),
        },
        50,
    )
    .await
    .map_err(show)?;
    let purged = store
        .get_blob(&b, &b3)
        .await
        .map_err(show)?
        .ok_or("blob metadata missing after purge")?;
    ensure!(
        purged.content.is_none() && purged.purged_at == Some(at(50)) && purged.sha256 == h256,
        "unexpected purged blob state: {purged:?}"
    );

    // Re-write restores content, advances created_at, and upgrades retention class.
    commit_one(
        store,
        &b,
        Write::PutBlob(BlobWrite {
            blake3: b3,
            sha256: h256,
            bytes: payload.clone(),
            retention_class: RetentionClass::Custody,
            created_at: at(100),
        }),
        100,
    )
    .await
    .map_err(show)?;
    let restored = store
        .get_blob(&b, &b3)
        .await
        .map_err(show)?
        .ok_or("blob missing after restore")?;
    ensure!(
        restored.content.as_deref() == Some(payload.as_slice())
            && restored.purged_at.is_none()
            && restored.created_at == at(100)
            && restored.retention_class == RetentionClass::Custody,
        "unexpected restored blob state: {restored:?}"
    );
    Ok(())
}

/// Failing writes inside `WorkQueue::complete` roll back the entire unit,
/// leaving the job leased and audit untouched. Also checks P4 telemetry seq
/// monotonicity and revocation persistence on `UpsertAgent` (INV-75..76, INV-99).
async fn work_queue_complete_rollback<S: Store + WorkQueue>(store: &S) -> CaseResult {
    use corro_model::{AgentId, AgentStatus, AgentTelemetryId, CertRevocationId};
    use corro_store::{AgentCertRevocationRecord, AgentRecord, AgentTelemetryRecord};

    let b = setup(store, "wq-rollback").await?;
    let spec = job_spec(&b, "rb-1", at(10))?;
    enqueue(store, &b, &spec).await?;
    let worker = WorkerId("worker-rb".to_owned());
    let claimed = store
        .claim(&worker, &[JobKind::Scan], 60, at(10))
        .await
        .map_err(show)?
        .ok_or("job not claimed")?;
    let audit_before = store.audit_head(&b).await.map_err(show)?;
    let ghost = engagement(&b, "must-not-persist")?;
    let ghost_id = ghost.id.clone();
    let missing = engagement_id(&b, "does-not-exist")?;

    let failed = store
        .complete(
            &b,
            &spec.id,
            claimed.fencing_token,
            JobOutcome::Succeeded {
                result_jcs: "{}".to_owned(),
            },
            UnitOfWork::new()
                .with(Write::PutEngagement {
                    record: ghost,
                    expected_version: None,
                })
                .with(Write::SetEngagementStatus {
                    engagement: missing,
                    expected_version: 1,
                    status: EngagementStatus::Active,
                    at: at(12),
                }),
            audit(&b, "job.complete", 12)?,
        )
        .await;
    ensure!(
        matches!(failed, Err(StoreError::NotFound(_))),
        "failing complete must return NotFound, got {failed:?}"
    );
    ensure!(
        store
            .get_engagement(&b, &ghost_id)
            .await
            .map_err(show)?
            .is_none(),
        "failed complete persisted PutEngagement"
    );
    let job_after = store
        .job(&b, &spec.id)
        .await
        .map_err(show)?
        .ok_or("job missing")?;
    ensure!(
        job_after.state == JobState::Leased,
        "failed complete transitioned job to {:?}",
        job_after.state
    );
    ensure!(
        store.audit_head(&b).await.map_err(show)? == audit_before,
        "failed complete moved audit head"
    );
    store
        .complete(
            &b,
            &spec.id,
            claimed.fencing_token,
            JobOutcome::Succeeded {
                result_jcs: "{\"ok\":true}".to_owned(),
            },
            UnitOfWork::new(),
            audit(&b, "job.complete", 13)?,
        )
        .await
        .map_err(show)?;

    // P4 revocation preservation + telemetry seq monotonicity.
    let prn = actor(&b)?;
    let agt = AgentId::derive(&json!({"b": b, "n": 42})).map_err(show)?;
    let crv = CertRevocationId::derive(&json!({"b": b, "n": 42})).map_err(show)?;
    let active_rec = AgentRecord {
        id: agt.clone(),
        agent_group: "canary".to_owned(),
        version: "1.0.0".to_owned(),
        cert_serial: "aa42".to_owned(),
        cert_fingerprint: sha256(b"cert-42"),
        public_key_hex: "00".repeat(32),
        status: AgentStatus::Active,
        last_heartbeat_at: at(14),
        healthy: true,
        health_reason: None,
        enrolled_at: at(14),
        revoked_at: None,
    };
    commit_one(store, &b, Write::UpsertAgent(active_rec.clone()), 14)
        .await
        .map_err(show)?;
    commit_one(
        store,
        &b,
        Write::RevokeAgentCert(AgentCertRevocationRecord {
            id: crv,
            agent_id: agt.clone(),
            cert_serial: "aa42".to_owned(),
            cert_fingerprint: sha256(b"cert-42"),
            reason: "rotated".to_owned(),
            revoked_by: prn,
            revoked_at: at(15),
        }),
        15,
    )
    .await
    .map_err(show)?;
    // Re-upserting with status = Active MUST keep status = Revoked and revoked_at set!
    commit_one(store, &b, Write::UpsertAgent(active_rec), 16)
        .await
        .map_err(show)?;
    let loaded = store
        .agent(&b, &agt)
        .await
        .map_err(show)?
        .ok_or("agent missing")?;
    ensure!(
        loaded.status == AgentStatus::Revoked && loaded.revoked_at == Some(at(15)),
        "UpsertAgent cleared revocation state: {loaded:?}"
    );

    let tel1 = AgentTelemetryId::derive(&json!({"a": agt, "seq": 5})).map_err(show)?;
    let tel2 = AgentTelemetryId::derive(&json!({"a": agt, "seq": 5, "dup": true})).map_err(show)?;
    let mk_tel = |id, seq| AgentTelemetryRecord {
        id,
        agent_id: agt.clone(),
        seq,
        payload_jcs: "{}".to_owned(),
        payload_sha256: sha256(b"{}"),
        signature_hex: "00".repeat(64),
        occurred_at: at(17),
        received_at: at(17),
    };
    commit_one(store, &b, Write::PutAgentTelemetry(mk_tel(tel1, 5)), 17)
        .await
        .map_err(show)?;
    let replay_seq = commit_one(store, &b, Write::PutAgentTelemetry(mk_tel(tel2, 4)), 18).await;
    ensure!(
        matches!(replay_seq, Err(StoreError::Conflict { .. })),
        "telemetry seq regression must return Conflict, got {replay_seq:?}"
    );
    Ok(())
}

async fn findings_page_keyset<S: Store>(store: &S) -> CaseResult {
    use corro_model::FindingClass;
    use corro_store::{FindingsCursor, FindingsPageQuery, FindingsSort};

    let b1 = setup(store, "findings-page-b1").await?;
    let b2 = setup(store, "findings-page-b2").await?;
    let e1 = create_engagement(store, &b1, "eng-a").await?;
    let e2 = create_engagement(store, &b1, "eng-b").await?;
    let e3 = create_engagement(store, &b2, "eng-other").await?;

    let mk_run = |eng: &EngagementId, ord: u64| -> Result<ScanRunRecord, String> {
        let id = ScanRunId::derive(&json!({"engagement": eng, "ordinal": ord})).map_err(show)?;
        Ok(ScanRunRecord {
            id,
            engagement: eng.clone(),
            ordinal: ord,
            target: "/repo".to_owned(),
            status: ScanStatus::Completed,
            admitted_at: at(2),
            finished_at: Some(at(3)),
            run_manifest_sha256: Some(sha256(b"m")),
            coverage_status: Some(CoverageStatus::Complete),
        })
    };
    let r1 = mk_run(&e1, 1)?;
    let r2 = mk_run(&e2, 1)?;
    let r3 = mk_run(&e3, 1)?;
    commit_one(store, &b1, Write::PutScanRun(r1.clone()), 3)
        .await
        .map_err(show)?;
    commit_one(store, &b1, Write::PutScanRun(r2.clone()), 4)
        .await
        .map_err(show)?;
    commit_one(store, &b2, Write::PutScanRun(r3.clone()), 5)
        .await
        .map_err(show)?;

    let mk_f = |eng: &EngagementId, key: &str, prio: u8| -> Result<FindingUpsert, String> {
        Ok(FindingUpsert {
            id: FindingId::derive(&json!({"engagement": eng, "dedup_key": key})).map_err(show)?,
            dedup_key: key.to_owned(),
            kind: "dependency.vuln".to_owned(),
            class: FindingClass::ActionableThirdParty,
            proposed_by: None,
            proposed_by_machine: false,
            priority_score: prio,
        })
    };
    commit_one(
        store,
        &b1,
        Write::UpsertFindings {
            engagement: e1.clone(),
            scan_run: r1.id.clone(),
            findings: vec![
                mk_f(&e1, "k1", 80)?,
                mk_f(&e1, "k2", 90)?,
                mk_f(&e1, "k3", 80)?,
            ],
        },
        6,
    )
    .await
    .map_err(show)?;
    commit_one(
        store,
        &b1,
        Write::UpsertFindings {
            engagement: e2.clone(),
            scan_run: r2.id.clone(),
            findings: vec![mk_f(&e2, "k4", 95)?, mk_f(&e2, "k5", 50)?],
        },
        7,
    )
    .await
    .map_err(show)?;
    commit_one(
        store,
        &b2,
        Write::UpsertFindings {
            engagement: e3.clone(),
            scan_run: r3.id.clone(),
            findings: vec![mk_f(&e3, "k-secret", 99)?],
        },
        8,
    )
    .await
    .map_err(show)?;

    // Cross-engagement priority paging (must exclude b2 tenant row!).
    let p1 = store
        .list_findings_page(
            &b1,
            &FindingsPageQuery {
                sort: FindingsSort::Priority,
                limit: 2,
                ..Default::default()
            },
        )
        .await
        .map_err(show)?;
    ensure!(
        p1.items.len() == 2 && p1.has_more,
        "page 1 mismatch: {}",
        p1.items.len()
    );
    ensure!(
        p1.items[0].priority_score == 95 && p1.items[1].priority_score == 90,
        "wrong priority order"
    );

    let last1 = p1.items.last().ok_or("missing last1")?;
    let p2 = store
        .list_findings_page(
            &b1,
            &FindingsPageQuery {
                sort: FindingsSort::Priority,
                cursor: Some(FindingsCursor::Priority {
                    priority_score: last1.priority_score,
                    id: last1.id.as_str().to_owned(),
                }),
                limit: 2,
                ..Default::default()
            },
        )
        .await
        .map_err(show)?;
    ensure!(
        p2.items.len() == 2 && p2.has_more,
        "page 2 mismatch: {}",
        p2.items.len()
    );
    ensure!(
        p2.items[0].priority_score == 80 && p2.items[1].priority_score == 80,
        "tie priority order mismatch"
    );
    ensure!(
        p2.items[0].id < p2.items[1].id,
        "priority tie must sort ascending by id"
    );

    let last2 = p2.items.last().ok_or("missing last2")?;
    let p3 = store
        .list_findings_page(
            &b1,
            &FindingsPageQuery {
                sort: FindingsSort::Priority,
                cursor: Some(FindingsCursor::Priority {
                    priority_score: last2.priority_score,
                    id: last2.id.as_str().to_owned(),
                }),
                limit: 2,
                ..Default::default()
            },
        )
        .await
        .map_err(show)?;
    ensure!(
        p3.items.len() == 1 && !p3.has_more,
        "page 3 mismatch: {}",
        p3.items.len()
    );
    ensure!(
        p3.items[0].priority_score == 50,
        "last priority item mismatch"
    );

    let mut seen: Vec<String> = p1
        .items
        .iter()
        .chain(&p2.items)
        .chain(&p3.items)
        .map(|f| f.id.as_str().to_owned())
        .collect();
    seen.sort();
    seen.dedup();
    ensure!(
        seen.len() == 5,
        "duplicates or missing rows across keyset pages: {seen:?}"
    );

    // Engagement filter + status filter + ID sort + Status sort.
    let eng_only = store
        .list_findings_page(
            &b1,
            &FindingsPageQuery {
                engagement: Some(e2.clone()),
                status: Some("new".to_owned()),
                sort: FindingsSort::Id,
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .map_err(show)?;
    ensure!(
        eng_only.items.len() == 2 && !eng_only.has_more,
        "engagement filter mismatch"
    );

    let by_status = store
        .list_findings_page(
            &b1,
            &FindingsPageQuery {
                sort: FindingsSort::Status,
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .map_err(show)?;
    ensure!(by_status.items.len() == 5, "status sort total mismatch");
    ensure!(
        by_status
            .items
            .windows(2)
            .all(|w| (w[0].status.as_str(), w[0].id.as_str())
                <= (w[1].status.as_str(), w[1].id.as_str())),
        "status sort ordering invalid"
    );

    let after_first = store
        .list_findings_page(
            &b1,
            &FindingsPageQuery {
                sort: FindingsSort::Status,
                cursor: Some(FindingsCursor::Status {
                    status: by_status.items[0].status.clone(),
                    id: by_status.items[0].id.as_str().to_owned(),
                }),
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .map_err(show)?;
    ensure!(
        after_first.items.len() == 4,
        "status keyset cursor mismatch"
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
