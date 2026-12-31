//! One storage abstraction for local and server backends (R-13).
//!
//! Every mutation goes through [`Store::commit`] (or [`WorkQueue::complete`]),
//! which applies a [`UnitOfWork`] and appends its audit entry as the last
//! statement of the same transaction (INV-52). The sole exceptions are:
//! - [`WorkQueue::claim`], which takes no actor or audit draft (operational
//!   lease dispatch; terminal outcomes are audited atomically in
//!   [`WorkQueue::complete`], F9).
//! - [`Store::append_audit`], used on its own for refusals whose audit is
//!   best-effort (INV-10).
//!
//! Every call takes a [`BoundaryId`] (INV-95) except [`Store::list_boundaries`],
//! which is local bootstrap-only; records never cross boundaries. `Future` comes
//! from the Rust 2024 prelude.

pub mod records;

pub use corro_model::{AuditDraft, AuditLink, AuditOutcome, ChainHead, EvidenceLink};
use corro_model::{
    Blake3Digest, BoundaryId, Digest32, EngagementId, EngagementStatus, FindingId, JobId,
    PrincipalId, RetentionClass, ScanRunId, SyncRunId, UtcTimestamp,
};
pub use records::*;

/// One state change inside a unit of work. Each aggregate write states the
/// version (or chain head) the caller read, for optimistic concurrency.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Write {
    /// Creates the boundary (once).
    PutBoundary(BoundaryRecord),
    /// Creates a principal (once).
    PutPrincipal(PrincipalRecord),
    /// Enrols a credential (once).
    PutCredential(CredentialRecord),
    /// Revokes a credential.
    RevokeCredential {
        /// SHA-256 of the credential's public key.
        key_sha256: Digest32,
        /// Revocation time.
        at: UtcTimestamp,
    },
    /// Grants a role (idempotent).
    PutRoleBinding(RoleBinding),
    /// Records an acceptable-use acceptance (idempotent for the same text).
    PutAupAcceptance(AupAcceptance),
    /// Creates (`expected_version = None`) or replaces an engagement; the store
    /// sets the version to 1 on creation and to `expected + 1` on replacement.
    PutEngagement {
        /// The engagement; its `version` field is ignored.
        record: EngagementRecord,
        /// Version the caller read, or `None` when the engagement must not exist.
        expected_version: Option<u64>,
    },
    /// Changes an engagement's status if its version still matches.
    SetEngagementStatus {
        /// Engagement.
        engagement: EngagementId,
        /// Version the caller read.
        expected_version: u64,
        /// New status.
        status: EngagementStatus,
        /// Transition time (sets `archived_at` when archiving).
        at: UtcTimestamp,
    },
    /// Asserts that an engagement still has `expected_version`; writes nothing.
    /// The gate adds it to the commit of an allow (time-of-check guard).
    AssertEngagementVersion {
        /// Engagement.
        engagement: EngagementId,
        /// Version the caller checked.
        expected_version: u64,
    },
    /// Appends a link to an engagement's evidence chain if the head still matches.
    ///
    /// The idempotency key is checked first: a key already sealed with the
    /// same content fails with [`StoreError::AlreadySealed`] (carrying the
    /// existing link), with other content with [`StoreError::IdempotencyConflict`],
    /// whatever `expected_head` says. Only then does a moved head give
    /// [`StoreError::Conflict`], on which the caller re-reads the head and
    /// re-chains (INV-46, INV-50).
    AppendEvidence {
        /// Head the caller read (`None` for an empty chain).
        expected_head: Option<ChainHead>,
        /// The link, built on `expected_head`.
        link: EvidenceLink,
    },
    /// Stores a signed evidence checkpoint.
    PutEvidenceCheckpoint(EvidenceCheckpoint),
    /// Stores a content-addressed blob (idempotent by BLAKE3). Writing stored
    /// content again keeps it for the longest-lived of its classes, counts its
    /// retention from the latest write, and restores purged content.
    PutBlob(BlobWrite),
    /// Creates a scan run (insert only): a run with the same id, or the same
    /// engagement and ordinal, is a [`StoreError::Conflict`].
    PutScanRun(ScanRunRecord),
    /// Ends a running scan run. The record's `status` must be completed or
    /// failed and `finished_at` must be set; its engagement, ordinal, target
    /// and admission time must equal the stored run's (else
    /// [`StoreError::Integrity`]). A run that already ended is a
    /// [`StoreError::Conflict`], so a completed run, its coverage and its
    /// manifest hash are never rewritten (INV-15, INV-100).
    FinishScanRun(ScanRunRecord),
    /// Stores a producer manifest; a second manifest for the same producer is rejected.
    PutProducerManifest {
        /// Scan run.
        scan_run: ScanRunId,
        /// The manifest.
        manifest: ProducerManifestRecord,
    },
    /// Stores a run's component inventory.
    PutComponents {
        /// Scan run.
        scan_run: ScanRunId,
        /// Components.
        components: Vec<ComponentRecord>,
        /// Dependency edges.
        edges: Vec<ComponentEdge>,
    },
    /// Stores a run's coverage entries.
    PutCoverage {
        /// Scan run.
        scan_run: ScanRunId,
        /// Entries.
        entries: Vec<CoverageEntry>,
    },
    /// Stores a run's vulnerability matches.
    PutMatches {
        /// Scan run.
        scan_run: ScanRunId,
        /// Matches.
        matches: Vec<VulnMatch>,
    },
    /// Inserts new findings and updates existing ones in place (`last_seen_run`).
    UpsertFindings {
        /// Engagement.
        engagement: EngagementId,
        /// The run that saw them.
        scan_run: ScanRunId,
        /// Findings.
        findings: Vec<FindingUpsert>,
    },
    /// Stores a run's ranking.
    PutRanking(RankingRecord),
    /// Creates or updates an advisory source.
    PutAdvisorySource(AdvisorySourceRecord),
    /// Stores an advisory revision; the source must be live, and the sync run
    /// must import the same source and either be open or have been created
    /// by this unit of work (INV-21). The same revision with the same content
    /// is a no-op; a revision older than the newest stored one is
    /// [`StoreError::Rejected`] (INV-23).
    PutAdvisoryRevision(AdvisoryRevisionRecord),
    /// Stores KEV entries; the source must be live. An entry never replaces
    /// one from a newer catalogue version.
    PutKev {
        /// Source.
        source_id: String,
        /// Entries (upserted by CVE).
        entries: Vec<KevRecord>,
    },
    /// Replaces the KEV set with catalogue `catalog_version`; the source must
    /// be live and the version newer than every stored one (versions compare
    /// as text: the feed writes `YYYY.MM.DD`), else [`StoreError::Rejected`].
    /// Every entry must carry `catalog_version`. A listed CVE missing from
    /// `entries` is marked removed in this version: [`Store::kev`] no longer
    /// returns it, [`Store::kev_entries`] keeps it for history, and the
    /// commit's audit details gain `kev_removed` (the removed CVE ids, sorted).
    ReplaceKev {
        /// Source.
        source_id: String,
        /// The new catalogue version.
        catalog_version: String,
        /// Every entry of the new catalogue.
        entries: Vec<KevRecord>,
    },
    /// Stores EPSS scores; the source must be live. A score never replaces
    /// one with a later score date.
    PutEpss {
        /// Source.
        source_id: String,
        /// Scores (upserted by CVE).
        scores: Vec<EpssRecord>,
    },
    /// Creates a sync run (insert only): a run with the same id is a
    /// [`StoreError::Conflict`]. A run created without `finished_at` is open;
    /// its status and counts are provisional until [`Write::FinishSyncRun`].
    PutSyncRun(SyncRunRecord),
    /// Advances the counts of an open sync run monotonically while a batched
    /// import is still running. `finished_at` must be `None` and `status` must
    /// be [`SyncStatus::Partial`]; identity fields must match the stored run
    /// (else [`StoreError::Integrity`]); decreasing any count is
    /// [`StoreError::Rejected`]; a run that already ended is a
    /// [`StoreError::Conflict`].
    AdvanceSyncRun(SyncRunRecord),
    /// Ends an open sync run with its final status and counts (INV-22).
    /// `finished_at` must be set; the source, input hash and start time must
    /// equal the stored run's (else [`StoreError::Integrity`]). A run that
    /// already ended is a [`StoreError::Conflict`].
    FinishSyncRun(SyncRunRecord),
    /// Enqueues a job; an existing job with the same id is left unchanged.
    EnqueueJob(JobSpec),
    /// Stores a retention policy.
    PutRetentionPolicy(RetentionPolicyRecord),
    /// Stores a legal hold.
    PutLegalHold(LegalHoldRecord),
    /// Removes a blob's content and keeps its hashes (retention purge).
    /// Refused ([`StoreError::Rejected`]) for custody content, and for content
    /// that an evidence link of a longer-lived class than the blob's names.
    PurgeBlobContent {
        /// The blob.
        blake3: Blake3Digest,
        /// Purge time.
        at: UtcTimestamp,
    },
}

/// A statement in commit order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// A domain write.
    Write(Write),
    /// The audit append that closes the transaction.
    AppendAudit(AuditDraft),
}

/// Ordered writes applied atomically by [`Store::commit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitOfWork {
    writes: Vec<Write>,
}

impl UnitOfWork {
    /// An empty unit of work.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a write; writes apply in insertion order.
    pub fn push(&mut self, write: Write) -> &mut Self {
        self.writes.push(write);
        self
    }

    /// Appends a write, by value.
    pub fn with(mut self, write: Write) -> Self {
        self.writes.push(write);
        self
    }

    /// The writes in application order.
    pub fn writes(&self) -> &[Write] {
        &self.writes
    }

    /// The statements a backend executes: every write, then the audit append (INV-52).
    pub fn into_statements(self, audit: AuditDraft) -> Vec<Statement> {
        let mut statements: Vec<Statement> =
            self.writes.into_iter().map(Statement::Write).collect();
        statements.push(Statement::AppendAudit(audit));
        statements
    }
}

/// Storage errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Optimistic-concurrency conflict (version or chain head).
    #[error("conflict on {entity}: expected {expected}, found {found}")]
    Conflict {
        /// Entity description.
        entity: String,
        /// What the caller expected.
        expected: String,
        /// What the store found.
        found: String,
    },
    /// A terminal write carried a stale fencing token.
    #[error("stale fencing token")]
    Fenced,
    /// The entity does not exist in this boundary.
    #[error("not found: {0}")]
    NotFound(String),
    /// A write's precondition does not hold (for example a source that is not live).
    #[error("write rejected: {0}")]
    Rejected(String),
    /// The backend is unavailable.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// Stored or submitted data failed an integrity check.
    #[error("integrity violation: {0}")]
    Integrity(String),
    /// The evidence idempotency key was already sealed with the same content
    /// (INV-50): nothing was written, and this is the existing link.
    #[error("already sealed as link {} of {}", .0.seq, .0.engagement)]
    AlreadySealed(Box<EvidenceLink>),
    /// The evidence idempotency key was already sealed with different content (INV-50).
    #[error("idempotency key {key:?} was already sealed with different content")]
    IdempotencyConflict {
        /// The reused key.
        key: String,
    },
}

impl StoreError {
    /// A version conflict.
    pub fn version_conflict(
        entity: impl Into<String>,
        expected: Option<u64>,
        found: Option<u64>,
    ) -> Self {
        let show = |v: Option<u64>| v.map_or_else(|| "none".to_owned(), |v| v.to_string());
        Self::Conflict {
            entity: entity.into(),
            expected: show(expected),
            found: show(found),
        }
    }

    /// A chain-head conflict.
    pub fn head_conflict(
        entity: impl Into<String>,
        expected: Option<&ChainHead>,
        found: Option<&ChainHead>,
    ) -> Self {
        let show = |h: Option<&ChainHead>| {
            h.map_or_else(
                || "empty".to_owned(),
                |h| format!("{}@{}", h.seq, h.link_hash),
            )
        };
        Self::Conflict {
            entity: entity.into(),
            expected: show(expected),
            found: show(found),
        }
    }
}

/// Receipt of a committed unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReceipt {
    /// Sequence number of the audit link appended by the commit.
    pub audit_seq: u64,
    /// Hash of that audit link.
    pub audit_hash: Digest32,
}

/// Result of a store operation.
pub type StoreResult<T> = Result<T, StoreError>;

/// The storage contract shared by every backend. Reads return rows in a
/// documented, deterministic order.
pub trait Store: Send + Sync {
    /// Applies `work`, then appends `audit` last, atomically (INV-52). Any
    /// failure, including of the audit append, rolls everything back.
    fn commit(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send;

    /// Appends an audit entry on its own; used for refusals, where audit is best-effort (INV-10).
    fn append_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send;

    /// Every boundary in the store, by id. Local bootstrap-only (the one read
    /// that does not take a [`BoundaryId`], F9).
    fn list_boundaries(&self) -> impl Future<Output = StoreResult<Vec<BoundaryRecord>>> + Send;

    /// The boundary record.
    fn get_boundary(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Option<BoundaryRecord>>> + Send;

    /// The head of the boundary's audit chain.
    fn audit_head(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Option<ChainHead>>> + Send;

    /// Audit links with `seq >= from_seq`, by sequence, at most `limit`.
    fn audit_links(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<AuditLink>>> + Send;

    /// The head of an engagement's evidence chain.
    fn evidence_head(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<ChainHead>>> + Send;

    /// Evidence links with `seq >= from_seq`, by sequence, at most `limit`.
    fn evidence_links(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        from_seq: u64,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<EvidenceLink>>> + Send;

    /// The evidence link sealed with `idempotency_key`, if any.
    fn evidence_link_by_key(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        idempotency_key: &str,
    ) -> impl Future<Output = StoreResult<Option<EvidenceLink>>> + Send;

    /// The checkpoint with the highest sequence number.
    fn latest_evidence_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<EvidenceCheckpoint>>> + Send;

    /// Every checkpoint of an engagement, highest sequence number first.
    /// Backends that do not override this return at most the latest row.
    fn evidence_checkpoints(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<EvidenceCheckpoint>>> + Send {
        async move {
            Ok(self
                .latest_evidence_checkpoint(boundary, engagement)
                .await?
                .into_iter()
                .collect())
        }
    }

    /// Every evidence link referencing `blake3` in `boundary`, by engagement and seq.
    fn evidence_links_for_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &Blake3Digest,
    ) -> impl Future<Output = StoreResult<Vec<(EngagementId, u64)>>> + Send {
        let _ = (boundary, blake3);
        async { Ok(Vec::new()) }
    }

    /// The audit sequence number of the `evidence.checkpoint` entry matching
    /// `(engagement, seq, link_hash)`, if present.
    fn checkpoint_audit_seq(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        seq: u64,
        link_hash: &Digest32,
    ) -> impl Future<Output = StoreResult<Option<u64>>> + Send {
        let _ = (boundary, engagement, seq, link_hash);
        async { Ok(None) }
    }

    /// Audit links of `boundary` with `action`, by sequence number.
    fn audit_links_by_action(
        &self,
        boundary: &BoundaryId,
        action: &str,
    ) -> impl Future<Output = StoreResult<Vec<AuditLink>>> + Send {
        let _ = (boundary, action);
        async { Ok(Vec::new()) }
    }

    /// A blob by its BLAKE3 key.
    fn get_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &Blake3Digest,
    ) -> impl Future<Output = StoreResult<Option<Blob>>> + Send;

    /// Unpurged blobs of `class` written before `created_before`, by BLAKE3;
    /// content that an evidence link of a longer-lived class names is never due.
    fn retention_due(
        &self,
        boundary: &BoundaryId,
        class: RetentionClass,
        created_before: UtcTimestamp,
    ) -> impl Future<Output = StoreResult<Vec<Blake3Digest>>> + Send;

    /// Every principal, by id.
    fn principals(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<PrincipalRecord>>> + Send;

    /// A credential by the SHA-256 of its public key.
    fn credential(
        &self,
        boundary: &BoundaryId,
        key_sha256: &Digest32,
    ) -> impl Future<Output = StoreResult<Option<CredentialRecord>>> + Send;

    /// The roles of a principal, in role order.
    fn role_bindings(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> impl Future<Output = StoreResult<Vec<Role>>> + Send;

    /// A principal's acceptable-use acceptances, by version.
    fn aup_acceptances(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> impl Future<Output = StoreResult<Vec<AupAcceptance>>> + Send;

    /// An engagement by id.
    fn get_engagement(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<EngagementRecord>>> + Send;

    /// Every engagement, by slug.
    fn list_engagements(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<EngagementRecord>>> + Send;

    /// A scan run by id.
    fn scan_run(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Option<ScanRunRecord>>> + Send;

    /// An engagement's scan runs, by ordinal.
    fn scan_runs(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<ScanRunRecord>>> + Send;

    /// A run's producer manifests, by producer.
    fn producer_manifests(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<ProducerManifestRecord>>> + Send;

    /// A run's components, by purl.
    fn components(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<ComponentRecord>>> + Send;

    /// A run's dependency edges, by parent then child.
    fn component_edges(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<ComponentEdge>>> + Send;

    /// A run's coverage entries, by dimension, subject and reason.
    fn coverage(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<CoverageEntry>>> + Send;

    /// A run's vulnerability matches, by dedup key.
    fn matches(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<VulnMatch>>> + Send;

    /// An engagement's findings, by dedup key.
    fn findings(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<FindingRecord>>> + Send;

    /// A finding by id.
    fn finding(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Option<FindingRecord>>> + Send;

    /// A run's ranking, items by position.
    fn ranking(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Option<RankingRecord>>> + Send;

    /// Every advisory source, by id.
    fn advisory_sources(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AdvisorySourceRecord>>> + Send;

    /// Every affected-package row for `(ecosystem, package)` across all
    /// revisions and sources (INV-18), by advisory id, modified time and hash.
    fn advisory_affected(
        &self,
        boundary: &BoundaryId,
        ecosystem: &str,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<AffectedRevision>>> + Send;

    /// Every revision of an advisory, by modified time (affected rows and aliases included).
    /// `aliases` on each record is the advisory-wide union read in the same snapshot (F20).
    fn advisory_revisions(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<AdvisoryRevisionRecord>>> + Send;

    /// The aliases of an advisory across all revisions, sorted and de-duplicated.
    fn advisory_aliases(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;

    /// The KEV entry of a CVE, while the catalogue lists it.
    fn kev(
        &self,
        boundary: &BoundaryId,
        cve_id: &str,
    ) -> impl Future<Output = StoreResult<Option<KevRecord>>> + Send;

    /// Every stored KEV row, listed or removed, by CVE id.
    fn kev_entries(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<KevEntry>>> + Send;

    /// The newest KEV catalogue version and EPSS score date stored.
    fn catalogue_versions(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<CatalogueVersions>> + Send;

    /// For every advisory with a revision imported from `source_id`, its
    /// newest revision across all sources (the one INV-23 compares with), by
    /// advisory id. Documents are not loaded.
    fn newest_revisions(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<RevisionHead>>> + Send;

    /// The EPSS score of a CVE.
    fn epss(
        &self,
        boundary: &BoundaryId,
        cve_id: &str,
    ) -> impl Future<Output = StoreResult<Option<EpssRecord>>> + Send;

    /// A sync run by id.
    fn sync_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &SyncRunId,
    ) -> impl Future<Output = StoreResult<Option<SyncRunRecord>>> + Send;

    /// Every source with its latest sync run, by source id.
    fn catalogue_status(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<SourceStatus>>> + Send;

    /// A job by id.
    fn job(
        &self,
        boundary: &BoundaryId,
        job: &JobId,
    ) -> impl Future<Output = StoreResult<Option<JobRecord>>> + Send;

    /// Every retention policy, by load time then id.
    fn retention_policies(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<RetentionPolicyRecord>>> + Send;

    /// Every legal hold, by placement time then id.
    fn legal_holds(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<LegalHoldRecord>>> + Send;
}

/// The job queue (INV-105): deterministic job ids, leases with fencing tokens.
pub trait WorkQueue: Send + Sync {
    /// Claims the next runnable job of `kinds` (queued, or leased with an
    /// expired lease, and `not_before <= now`), by `not_before` then id.
    /// Every claim increments the job's fencing token.
    fn claim(
        &self,
        worker: &WorkerId,
        kinds: &[JobKind],
        lease_seconds: u32,
        now: UtcTimestamp,
    ) -> impl Future<Output = StoreResult<Option<ClaimedJob>>> + Send;

    /// Ends a claimed job and applies `work` with its audit, atomically. A
    /// token other than the job's current one fails with [`StoreError::Fenced`].
    fn complete(
        &self,
        boundary: &BoundaryId,
        job: &JobId,
        fencing_token: u64,
        outcome: JobOutcome,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit() -> AuditDraft {
        AuditDraft::new(
            PrincipalId::parse("prn-00000000000000000000000000000000").unwrap(),
            "engagement.activate",
            "eng-00000000000000000000000000000000",
            AuditOutcome::Allowed,
            UtcTimestamp::from_unix_micros(0).unwrap(),
        )
    }

    #[test]
    fn audit_is_the_last_statement_of_a_unit_of_work() {
        let blob = BlobWrite {
            blake3: Blake3Digest::from_bytes([1; 32]),
            sha256: corro_model::sha256(b"blob"),
            bytes: b"blob".to_vec(),
            retention_class: RetentionClass::RawOutput,
            created_at: UtcTimestamp::from_unix_micros(0).unwrap(),
        };
        let work =
            UnitOfWork::new()
                .with(Write::PutBlob(blob.clone()))
                .with(Write::PurgeBlobContent {
                    blake3: blob.blake3,
                    at: UtcTimestamp::from_unix_micros(1).unwrap(),
                });
        let statements = work.into_statements(audit());
        assert_eq!(statements.len(), 3);
        assert!(matches!(statements[0], Statement::Write(Write::PutBlob(_))));
        assert!(matches!(statements.last(), Some(Statement::AppendAudit(_))));
    }

    #[test]
    fn an_empty_unit_of_work_still_appends_its_audit() {
        let statements = UnitOfWork::new().into_statements(audit());
        assert_eq!(statements, vec![Statement::AppendAudit(audit())]);
    }

    #[test]
    fn conflicts_describe_both_sides() {
        let error = StoreError::version_conflict("engagement eng-x", Some(2), Some(3));
        assert_eq!(
            error.to_string(),
            "conflict on engagement eng-x: expected 2, found 3"
        );
        let head = ChainHead {
            seq: 4,
            link_hash: Digest32::from_bytes([0; 32]),
        };
        let error = StoreError::head_conflict("evidence", None, Some(&head));
        assert!(
            error
                .to_string()
                .contains("expected empty, found 4@sha256:")
        );
    }
}
