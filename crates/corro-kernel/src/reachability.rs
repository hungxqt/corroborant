//! Independent append-only reachability verdicts, tighten-only supersession,
//! and audited withdrawal (`P1.6`, `INV-1`, `INV-24..INV-27`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{
    AuditOutcome, Digest32, FindingId, ReachabilityVerdictId, ReachabilityVerdictStatus,
    UndecidedReason, UtcTimestamp,
};
use corro_store::{
    ReachabilityCacheRecord, ReachabilityVerdictRecord, Store, StoreError, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};

/// Errors from reachability verdict operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReachabilityError {
    /// Wrong authorization operation presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected operation.
        expected: &'static str,
        /// Actual operation.
        found: &'static str,
    },
    /// Finding or verdict not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Negative verdict rejected because evidence/coverage/reason contract failed (`INV-24..25`).
    #[error("reachability invariant violated: {0}")]
    Invariant(&'static str),
    /// Store error.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Input to [`record_verdict`].
#[derive(Debug, Clone)]
pub struct VerdictInput {
    /// Target finding identifier.
    pub finding: FindingId,
    /// Package PURL string.
    pub purl: String,
    /// Verdict status (`Reachable`, `NotReachable`, `Undecided`).
    pub status: ReachabilityVerdictStatus,
    /// Machine-readable reason (required when `Undecided`).
    pub undecided_reason: Option<UndecidedReason>,
    /// Supporting evidence SHA-256 (required when `NotReachable`).
    pub evidence_sha256: Option<Digest32>,
    /// Complete cache key SHA-256 covering tree hash, entry points, engine version.
    pub cache_key_sha256: Digest32,
    /// Canonical JSON detail for caching.
    pub detail_jcs: String,
    /// Engine version identifier.
    pub engine_version: String,
    /// Whether underlying analysis completed with zero coverage gaps (`INV-24`, `INV-25`).
    pub coverage_complete: bool,
}

/// Records an append-only reachability verdict (`INV-24..INV-26`).
/// Refuses negative verdicts lacking complete coverage or supporting evidence,
/// and never uses a stale negative cache when the cache key differs.
pub async fn record_verdict<S: Store>(
    store: &S,
    auth: &Authorized,
    input: VerdictInput,
    now: UtcTimestamp,
) -> Result<ReachabilityVerdictRecord, ReachabilityError> {
    if auth.operation() != Operation::ReachabilityRecord {
        return Err(ReachabilityError::WrongOperation {
            expected: Operation::ReachabilityRecord.name(),
            found: auth.operation().name(),
        });
    }
    if store
        .finding(auth.boundary(), &input.finding)
        .await?
        .is_none()
    {
        return Err(ReachabilityError::NotFound(format!(
            "finding {}",
            input.finding
        )));
    }
    if input.status == ReachabilityVerdictStatus::Withdrawn {
        return Err(ReachabilityError::Invariant(
            "use withdraw_verdict for withdrawals",
        ));
    }
    if input.status == ReachabilityVerdictStatus::NotReachable {
        if !input.coverage_complete {
            return Err(ReachabilityError::Invariant(
                "not-reachable requires complete coverage (INV-24)",
            ));
        }
        if input.evidence_sha256.is_none() {
            return Err(ReachabilityError::Invariant(
                "not-reachable requires supporting evidence_sha256 (INV-25)",
            ));
        }
    }
    if input.status == ReachabilityVerdictStatus::Undecided && input.undecided_reason.is_none() {
        return Err(ReachabilityError::Invariant(
            "undecided verdict requires machine-readable undecided_reason",
        ));
    }
    let existing = store
        .reachability_verdicts(auth.boundary(), &input.finding)
        .await?;
    let prev_tip = latest_verdict(&existing);
    let supersedes_id = prev_tip.map(|v| v.id.clone());
    // INV-26: never let a stale negative or undecided verdict weaken a positive verdict under the same cache key.
    if let Some(prev) = prev_tip
        && prev.status == ReachabilityVerdictStatus::Reachable
        && matches!(
            input.status,
            ReachabilityVerdictStatus::NotReachable | ReachabilityVerdictStatus::Undecided
        )
        && prev.cache_key_sha256 == input.cache_key_sha256
    {
        return Err(ReachabilityError::Invariant(
            "cannot weaken reachable verdict on identical inputs (INV-26)",
        ));
    }
    let id = ReachabilityVerdictId::derive(&json!({
        "boundary": auth.boundary(),
        "finding": input.finding,
        "seq": existing.len() + 1,
        "cache_key": input.cache_key_sha256.to_string(),
        "status": input.status.as_str(),
        "at": now.to_string(),
    }))
    .map_err(|_| ReachabilityError::Invariant("cannot derive verdict id"))?;

    let verdict = ReachabilityVerdictRecord {
        id: id.clone(),
        finding: input.finding.clone(),
        purl: input.purl,
        status: input.status,
        undecided_reason: input.undecided_reason,
        evidence_sha256: input.evidence_sha256,
        cache_key_sha256: input.cache_key_sha256,
        supersedes_id,
        withdrawn_reason: None,
        recorded_by: auth.principal().clone(),
        recorded_at: now,
    };
    let cache = ReachabilityCacheRecord {
        cache_key_sha256: input.cache_key_sha256,
        status: input.status,
        undecided_reason: input.undecided_reason,
        detail_jcs: input.detail_jcs,
        engine_version: input.engine_version,
        computed_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ReachabilityRecord.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("finding_id", input.finding.as_str())
    .detail("status", input.status.as_str())
    .build();
    let work = UnitOfWork::new()
        .with(Write::PutReachabilityVerdict(verdict.clone()))
        .with(Write::PutReachabilityCache(cache));
    store.commit(auth.boundary(), work, audit).await?;
    Ok(verdict)
}

/// Finds the unsuperseded chain tip so same-timestamp verdicts never depend on ID sort order.
fn latest_verdict(existing: &[ReachabilityVerdictRecord]) -> Option<&ReachabilityVerdictRecord> {
    existing
        .iter()
        .rev()
        .find(|v| {
            !existing
                .iter()
                .any(|other| other.supersedes_id.as_ref() == Some(&v.id))
        })
        .or_else(|| existing.last())
}

/// Withdraws the latest reachability verdict with an audited record (`INV-27`).
pub async fn withdraw_verdict<S: Store>(
    store: &S,
    auth: &Authorized,
    finding: &FindingId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<ReachabilityVerdictRecord, ReachabilityError> {
    if auth.operation() != Operation::ReachabilityWithdraw {
        return Err(ReachabilityError::WrongOperation {
            expected: Operation::ReachabilityWithdraw.name(),
            found: auth.operation().name(),
        });
    }
    if reason.trim().is_empty() {
        return Err(ReachabilityError::Invariant("withdrawal reason required"));
    }
    let existing = store
        .reachability_verdicts(auth.boundary(), finding)
        .await?;
    let Some(prev) = latest_verdict(&existing) else {
        return Err(ReachabilityError::NotFound(format!(
            "no reachability verdict for finding {finding}"
        )));
    };
    let id = ReachabilityVerdictId::derive(&json!({
        "boundary": auth.boundary(),
        "finding": finding,
        "seq": existing.len() + 1,
        "withdrawn": prev.id,
        "at": now.to_string(),
    }))
    .map_err(|_| ReachabilityError::Invariant("cannot derive withdrawal id"))?;
    let verdict = ReachabilityVerdictRecord {
        id: id.clone(),
        finding: finding.clone(),
        purl: prev.purl.clone(),
        status: ReachabilityVerdictStatus::Withdrawn,
        undecided_reason: Some(UndecidedReason::AnalysisIncomplete),
        evidence_sha256: None,
        cache_key_sha256: prev.cache_key_sha256,
        supersedes_id: Some(prev.id.clone()),
        withdrawn_reason: Some(reason.trim().to_owned()),
        recorded_by: auth.principal().clone(),
        recorded_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ReachabilityWithdraw.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("finding_id", finding.as_str())
    .detail("supersedes", prev.id.as_str())
    .build();
    // Overwrite cache entry as `undecided` (matching DB CHECK constraint) so stale negative cache verdicts are invalidated (`INV-27`).
    let invalidated_cache = ReachabilityCacheRecord {
        cache_key_sha256: prev.cache_key_sha256,
        status: ReachabilityVerdictStatus::Undecided,
        undecided_reason: Some(UndecidedReason::AnalysisIncomplete),
        detail_jcs: r#"{"withdrawn":true}"#.to_owned(),
        engine_version: "withdrawn".to_owned(),
        computed_at: now,
    };
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new()
                .with(Write::PutReachabilityVerdict(verdict.clone()))
                .with(Write::PutReachabilityCache(invalidated_cache)),
            audit,
        )
        .await?;
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use corro_model::{BoundaryId, EngagementId, FindingClass, FindingKind, ScanRunId, sha256};
    use corro_store::FindingUpsert;
    use corro_store_sqlite::SqliteStore;

    use super::*;
    use crate::authz::ResourceRef;
    use crate::identity::OperatorKey;
    use crate::policy::EngagementPolicy;
    use crate::{Authorizer, authn, engagement};

    async fn seed_store() -> (
        tempfile::TempDir,
        SqliteStore,
        BoundaryId,
        EngagementId,
        FindingId,
        crate::Authenticated,
        Authorizer,
        UtcTimestamp,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let now = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
        let store = SqliteStore::open(&dir.path().join("corro.db"), now)
            .await
            .unwrap();
        let install_key = OperatorKey::generate().unwrap();
        let op_key = OperatorKey::generate().unwrap();
        let init = authn::initialise(&store, &install_key, &op_key, "alice", now)
            .await
            .unwrap();
        let who = authn::authenticate(&store, &init.boundary, &op_key, now)
            .await
            .unwrap();
        let authz = Authorizer::built_in().unwrap();
        let res = ResourceRef {
            boundary: init.boundary.clone(),
        };
        let eng_auth = authz
            .decide_operation_audited(&store, &who, Operation::EngagementCreate, &res, now)
            .await
            .unwrap();
        let policy = EngagementPolicy::local_quickstart("/work/app", now).unwrap();
        let eng = engagement::create(&store, &eng_auth, &policy, now)
            .await
            .unwrap();
        let run = ScanRunId::derive(&json!({"engagement": eng.id, "ordinal": 1})).unwrap();
        let finding_id = FindingId::derive(&json!({
            "engagement": eng.id,
            "dedup_key": "dependency:CVE-1:pkg:cargo/foo@1.0.0"
        }))
        .unwrap();
        store
            .commit(
                &init.boundary,
                UnitOfWork::new()
                    .with(Write::PutScanRun(corro_store::ScanRunRecord {
                        id: run.clone(),
                        engagement: eng.id.clone(),
                        ordinal: 1,
                        target: "/work/app".to_owned(),
                        status: corro_store::ScanStatus::Completed,
                        admitted_at: now,
                        finished_at: Some(now),
                        coverage_status: Some(corro_store::CoverageStatus::Complete),
                        run_manifest_sha256: Some(sha256(b"m")),
                    }))
                    .with(Write::UpsertFindings {
                        engagement: eng.id.clone(),
                        scan_run: run,
                        findings: vec![FindingUpsert {
                            id: finding_id.clone(),
                            dedup_key: "dependency:CVE-1:pkg:cargo/foo@1.0.0".to_owned(),
                            kind: FindingKind::Dependency.as_str().to_owned(),
                            class: FindingClass::ActionableThirdParty,
                            proposed_by: None,
                            proposed_by_machine: false,
                            priority_score: 50,
                        }],
                    }),
                AuditBuilder::new(
                    who.principal_id(),
                    "test.seed",
                    finding_id.as_str(),
                    AuditOutcome::Allowed,
                    now,
                )
                .build(),
            )
            .await
            .unwrap();
        (
            dir,
            store,
            init.boundary,
            eng.id,
            finding_id,
            who,
            authz,
            now,
        )
    }

    #[tokio::test]
    async fn enforces_evidence_requirements_tighten_only_and_withdrawal() {
        let (_dir, store, boundary, _eng, finding_id, who, authz, now) = seed_store().await;
        let res = ResourceRef {
            boundary: boundary.clone(),
        };
        let rec_auth = authz
            .decide_operation_audited(&store, &who, Operation::ReachabilityRecord, &res, now)
            .await
            .unwrap();
        let key1 = sha256(b"cache-key-1");
        let key2 = sha256(b"cache-key-2");

        // INV-24: NotReachable refused when coverage incomplete.
        assert!(matches!(
            record_verdict(
                &store,
                &rec_auth,
                VerdictInput {
                    finding: finding_id.clone(),
                    purl: "pkg:cargo/foo@1.0.0".to_owned(),
                    status: ReachabilityVerdictStatus::NotReachable,
                    undecided_reason: None,
                    evidence_sha256: Some(sha256(b"ev")),
                    cache_key_sha256: key1,
                    detail_jcs: "{}".to_owned(),
                    engine_version: "0.1.0".to_owned(),
                    coverage_complete: false,
                },
                now,
            )
            .await,
            Err(ReachabilityError::Invariant(_))
        ));

        // INV-25: NotReachable refused without evidence digest.
        assert!(matches!(
            record_verdict(
                &store,
                &rec_auth,
                VerdictInput {
                    finding: finding_id.clone(),
                    purl: "pkg:cargo/foo@1.0.0".to_owned(),
                    status: ReachabilityVerdictStatus::NotReachable,
                    undecided_reason: None,
                    evidence_sha256: None,
                    cache_key_sha256: key1,
                    detail_jcs: "{}".to_owned(),
                    engine_version: "0.1.0".to_owned(),
                    coverage_complete: true,
                },
                now,
            )
            .await,
            Err(ReachabilityError::Invariant(_))
        ));

        // Record Reachable verdict under key1.
        let v1 = record_verdict(
            &store,
            &rec_auth,
            VerdictInput {
                finding: finding_id.clone(),
                purl: "pkg:cargo/foo@1.0.0".to_owned(),
                status: ReachabilityVerdictStatus::Reachable,
                undecided_reason: None,
                evidence_sha256: Some(sha256(b"ev1")),
                cache_key_sha256: key1,
                detail_jcs: r#"{"files":["src/main.rs"]}"#.to_owned(),
                engine_version: "0.1.0".to_owned(),
                coverage_complete: true,
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(v1.status, ReachabilityVerdictStatus::Reachable);

        // INV-26: Weakening Reachable -> NotReachable on identical cache key is refused.
        assert!(matches!(
            record_verdict(
                &store,
                &rec_auth,
                VerdictInput {
                    finding: finding_id.clone(),
                    purl: "pkg:cargo/foo@1.0.0".to_owned(),
                    status: ReachabilityVerdictStatus::NotReachable,
                    undecided_reason: None,
                    evidence_sha256: Some(sha256(b"ev2")),
                    cache_key_sha256: key1,
                    detail_jcs: "{}".to_owned(),
                    engine_version: "0.1.0".to_owned(),
                    coverage_complete: true,
                },
                now,
            )
            .await,
            Err(ReachabilityError::Invariant(_))
        ));

        // New cache key permits superseding verdict with supersedes_id pointing to v1.
        let v2 = record_verdict(
            &store,
            &rec_auth,
            VerdictInput {
                finding: finding_id.clone(),
                purl: "pkg:cargo/foo@1.0.0".to_owned(),
                status: ReachabilityVerdictStatus::NotReachable,
                undecided_reason: None,
                evidence_sha256: Some(sha256(b"ev2")),
                cache_key_sha256: key2,
                detail_jcs: "{}".to_owned(),
                engine_version: "0.1.0".to_owned(),
                coverage_complete: true,
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(v2.supersedes_id.as_ref(), Some(&v1.id));

        // INV-27: Audited withdrawal appends Withdrawn verdict superseding v2.
        let w_auth = authz
            .decide_operation_audited(&store, &who, Operation::ReachabilityWithdraw, &res, now)
            .await
            .unwrap();
        let v3 = withdraw_verdict(&store, &w_auth, &finding_id, "evidence invalidated", now)
            .await
            .unwrap();
        assert_eq!(v3.status, ReachabilityVerdictStatus::Withdrawn);
        assert_eq!(v3.supersedes_id.as_ref(), Some(&v2.id));
        assert_eq!(
            v3.status.to_risk_reachability(),
            corro_model::Reachability::Unknown
        );
    }
}
