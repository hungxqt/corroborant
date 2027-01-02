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

pub mod p2_records;
pub mod p3_records;
pub mod p4_records;
pub mod records;

pub use p2_records::{
    AdvisoryHitRecord, AdvisoryRetractionRecord, CampaignDeltaRecord, CampaignEngagementRecord,
    CampaignRecord, CampaignSignoffRecord, CampaignSnapshotRecord, FindingMentionRecord,
    LeaderLeaseRecord, NotificationRuleRecord, OutboxEventRecord, PublishDestinationRecord,
    RemoteWriteJournalRecord, SchedulerCursorRecord, SyncScheduleRecord,
};
pub use p3_records::{
    ClearanceRecord, GovApprovalRecord, GovPolicyEntryRecord, GovProposalRecord, HaltEventRecord,
    LegalSignoffRecord, LegalTemplateRecord, ResumeAuthRecord, SimulationEventRecord,
    SimulationRunRecord,
};
pub use p4_records::{
    AgentCertRevocationRecord, AgentEnrollmentTokenRecord, AgentRecord, AgentTelemetryRecord,
    ChainTombstoneRecord, CloudPostureResultRecord, CloudSnapshotRecord,
    CorrelationCheckpointRecord, CorrelationDlqRecord, DataExportJobRecord, DetectionRecord,
    ErasureRecord, ExpiryCheckpointRecord, IncidentEventRecord, IncidentProjectionRecord,
    ResponseHaltFenceRecord, ResponseJournalRecord, ResponseOperationRecord, RolloutPlanRecord,
    UpdateManifestRecord,
};

pub use corro_model::{AuditDraft, AuditLink, AuditOutcome, ChainHead, EvidenceLink};
use corro_model::{
    Blake3Digest, BoundaryId, ClaimId, ClaimStatus, Digest32, EngagementId, EngagementStatus,
    FindingId, JobId, OidcLinkId, PrincipalId, ProjectId, ProjectSnapshotId, RemediationStatus,
    RetentionClass, RiskAcceptanceId, ScanRunId, SuppressionId, SyncRunId, TriageStatus,
    UtcTimestamp,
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
    /// Transitions a finding's triage status with optimistic concurrency and
    /// appends an immutable `finding_history` row (INV-37, INV-38).
    TransitionFindingTriage {
        /// Finding.
        finding: FindingId,
        /// Version the caller read.
        expected_version: u64,
        /// New triage status.
        status: TriageStatus,
        /// Resulting reopen counter.
        reopen_count: u32,
        /// Confirmation signer when transitioning to `confirmed`.
        confirmed_by: Option<PrincipalId>,
        /// Confirmation confidence basis points when confirming.
        confirmed_confidence_bps: Option<u16>,
        /// Acting principal.
        actor: PrincipalId,
        /// History event kind.
        event_kind: String,
        /// Canonical JSON detail.
        detail_jcs: String,
        /// Timestamp.
        at: UtcTimestamp,
    },
    /// Updates a finding's independent remediation status with optimistic
    /// concurrency and appends a `finding_history` row (INV-64).
    SetFindingRemediation {
        /// Finding.
        finding: FindingId,
        /// Version the caller read.
        expected_version: u64,
        /// New remediation status.
        remediation_status: RemediationStatus,
        /// Acting principal.
        actor: PrincipalId,
        /// Canonical JSON detail.
        detail_jcs: String,
        /// Timestamp.
        at: UtcTimestamp,
    },
    /// Assigns (or unassigns) a finding with optimistic concurrency and records
    /// immutable assignment and history rows.
    AssignFinding {
        /// Finding.
        finding: FindingId,
        /// Version the caller read.
        expected_version: u64,
        /// Target assignee (`None` clears assignment).
        assignee: Option<PrincipalId>,
        /// Acting principal.
        actor: PrincipalId,
        /// Timestamp.
        at: UtcTimestamp,
    },
    /// Appends an immutable comment on a finding.
    AddFindingComment(FindingCommentRecord),
    /// Appends an immutable re-test record and optionally transitions triage
    /// atomically under optimistic concurrency (INV-40, R-4, R-5).
    RecordFindingRetest {
        /// Re-test record.
        retest: FindingRetestRecord,
        /// Version the caller read.
        expected_version: u64,
        /// Optional triage transition triggered by the re-test.
        new_triage_status: Option<TriageStatus>,
        /// Optional updated reopen counter.
        new_reopen_count: Option<u32>,
        /// Optional confirmation signer when confirming/reopening via proof gate.
        confirmed_by: Option<PrincipalId>,
        /// Optional confirmation confidence basis points.
        confirmed_confidence_bps: Option<u16>,
        /// Canonical JSON detail for the history entry.
        detail_jcs: String,
    },
    /// Links an exact `(issuer, subject)` OIDC identity to a principal (INV-90, P1.3).
    PutOidcLink(OidcLinkRecord),
    /// Revokes an existing OIDC identity link (P1.3).
    RevokeOidcLink {
        /// Link identifier.
        id: OidcLinkId,
        /// Revocation timestamp.
        at: UtcTimestamp,
    },
    /// Adds or updates a boundary membership record (P1.3).
    PutMembership(BoundaryMembershipRecord),
    /// Appends a signed synchronization event to the boundary chain (P1.4).
    AppendSyncEvent {
        /// Expected current head (`None` for empty chain).
        expected_head: Option<ChainHead>,
        /// Verified signed event extending `expected_head`.
        event: SyncEventRecord,
    },
    /// Records or advances a peer synchronization cursor (P1.4).
    UpsertSyncCursor(SyncCursorRecord),
    /// Creates a long-lived project (P1.5, INV-33).
    PutProject(ProjectRecord),
    /// Creates a quality profile (P1.5).
    PutQualityProfile(QualityProfileRecord),
    /// Records an immutable project snapshot and its measures (P1.5).
    PutProjectSnapshot {
        /// Immutable snapshot header.
        snapshot: ProjectSnapshotRecord,
        /// Attached metric rows.
        measures: Vec<QualityMeasureRecord>,
    },
    /// Records redacted secret fingerprints (INV-31, P1.5).
    PutSecretFingerprints(Vec<SecretFingerprintRecord>),
    /// Records SPDX licence findings for a scan run (P1.5).
    PutLicenceFindings(Vec<LicenceFindingRecord>),
    /// Records external SBOM import provenance (P1.5).
    PutSbomImport(SbomImportRecord),
    /// Creates a keep-and-flag suppression (INV-32, P1.5).
    PutFindingSuppression(FindingSuppressionRecord),
    /// Revokes an existing suppression (P1.5).
    RevokeFindingSuppression {
        /// Suppression identifier.
        id: SuppressionId,
        /// Revocation timestamp.
        at: UtcTimestamp,
    },
    /// Appends a reachability verdict (P1.6, INV-26..27).
    PutReachabilityVerdict(ReachabilityVerdictRecord),
    /// Stores or refreshes a reachability cache entry keyed by full input digest (P1.6).
    PutReachabilityCache(ReachabilityCacheRecord),
    /// Inserts a newly proposed bounded claim (P1.7, INV-42).
    PutClaim(ClaimRecord),
    /// Appends a claim verdict and updates claim status atomically (P1.7, INV-43..44).
    RecordClaimVerdict {
        /// Verdict record.
        verdict: ClaimVerdictRecord,
        /// Expected current status before transition.
        expected_status: ClaimStatus,
    },
    /// Appends an audited confidence-bar change (P1.7, INV-44).
    PutConfidenceBarAudit(ConfidenceBarAuditRecord),
    /// Upserts anchored SLA state (P1.8, INV-61..63).
    UpsertSlaState(SlaStateRecord),
    /// Inserts a human-owned self-expiring risk acceptance (P1.8, INV-64).
    PutRiskAcceptance(RiskAcceptanceRecord),
    /// Marks a risk acceptance expired (P1.8, INV-64).
    MarkRiskAcceptanceExpired {
        /// Risk acceptance identifier.
        id: RiskAcceptanceId,
        /// Timestamp when expiry was reconciled.
        at: UtcTimestamp,
    },
    /// Records a rendered deterministic report (P1.8, INV-53..54).
    PutRenderedReport(RenderedReportRecord),
    /// Records a verified signed advisory retraction (P2.1, INV-19).
    PutAdvisoryRetraction(AdvisoryRetractionRecord),
    /// Upserts an advisory hit isolated from finding records (P2.1, C4).
    UpsertAdvisoryHit(AdvisoryHitRecord),
    /// Upserts an advisory sync schedule (P2.1).
    UpsertSyncSchedule(SyncScheduleRecord),
    /// Creates or updates a re-test campaign (P2.2, C13).
    PutCampaign(CampaignRecord),
    /// Links an engagement (`baseline` or `retest`) to a campaign (P2.2, INV-55).
    PutCampaignEngagement(CampaignEngagementRecord),
    /// Seals an immutable campaign snapshot (P2.2, INV-56).
    PutCampaignSnapshot(CampaignSnapshotRecord),
    /// Stores a comparable-coverage campaign delta (P2.2, INV-57).
    PutCampaignDelta(CampaignDeltaRecord),
    /// Records or supersedes a governed campaign sign-off (P2.2, INV-58).
    PutCampaignSignoff(CampaignSignoffRecord),
    /// Replaces an in-force campaign sign-off on reopen (P2.2, INV-58).
    MarkCampaignSignoffReplaced {
        /// Sign-off identifier being superseded.
        id: corro_model::CampaignSignoffId,
    },
    /// Inserts a bounded human-only finding mention (P2.3, INV-41).
    PutFindingMention(FindingMentionRecord),
    /// Enqueues a transactional outbox event atomically (P2.3, INV-85..86).
    EnqueueOutboxEvent(OutboxEventRecord),
    /// Updates an outbox event delivery state (P2.3).
    UpdateOutboxEventState {
        /// Outbox event identifier.
        id: corro_model::OutboxEventId,
        /// Next state.
        state: corro_model::OutboxState,
        /// Attempt count.
        attempts: u32,
        /// Next retry time.
        next_attempt_at: UtcTimestamp,
        /// Optional error text.
        last_error: Option<String>,
        /// Delivery timestamp.
        delivered_at: Option<UtcTimestamp>,
    },
    /// Upserts a notification rule (P2.3, INV-86).
    PutNotificationRule(NotificationRuleRecord),
    /// Creates or updates a reviewed publish destination (P2.3, INV-88).
    PutPublishDestination(PublishDestinationRecord),
    /// Upserts a durable remote-write journal row (P2.3, INV-87).
    PutRemoteWrite(RemoteWriteJournalRecord),
    /// Transitions a remote-write journal row state (P2.3, INV-87).
    UpdateRemoteWriteState {
        /// Journal row identifier.
        id: corro_model::RemoteWriteId,
        /// Next state.
        state: corro_model::RemoteWriteState,
        /// Optional confirmed remote reference.
        remote_ref: Option<String>,
        /// Attempt count.
        attempts: u32,
        /// Optional redacted error.
        last_error: Option<String>,
        /// Update timestamp.
        updated_at: UtcTimestamp,
    },
    /// Updates scheduler fairness cursor for the boundary (P2.4, R-9).
    UpsertSchedulerCursor(SchedulerCursorRecord),
    /// Asserts the caller holds an unexpired leader lease at `fencing_token`
    /// (`P2.4`, `INV-105`); otherwise fails with [`StoreError::Fenced`].
    RequireLeaderFence {
        /// Lease identifier.
        lease_name: String,
        /// Expected holder identity.
        holder_id: String,
        /// Expected monotonic fencing token.
        fencing_token: u64,
        /// Current timestamp for expiry evaluation.
        now: UtcTimestamp,
    },
    /// Stores an abstract defensive governance policy entry (`P3.1`, `INV-65`).
    PutGovPolicyEntry(GovPolicyEntryRecord),
    /// Stores a versioned legal documentation template (`P3.1`, `INV-71`).
    PutLegalTemplate(LegalTemplateRecord),
    /// Stores a legal sign-off (`P3.1`, `INV-71`).
    PutLegalSignoff(LegalSignoffRecord),
    /// Stores a clearance record (`P3.1`, `INV-69`).
    PutClearanceRecord(ClearanceRecord),
    /// Stores a governance proposal (`P3.1`; zero executor attached).
    PutGovProposal(GovProposalRecord),
    /// Updates a governance proposal evaluation outcome.
    UpdateGovProposalStatus {
        /// Proposal identifier.
        id: corro_model::GovProposalId,
        /// Resulting lifecycle status.
        status: corro_model::ProposalStatus,
        /// Optional deterministic refusal code.
        refusal_code: Option<String>,
        /// Optional sealed approval evidence link seq (`INV-70`).
        approval_evidence_seq: Option<u64>,
    },
    /// Stores a single-use human governance approval (`P3.1`, `INV-67`).
    PutGovApproval(GovApprovalRecord),
    /// Marks a single-use approval consumed.
    MarkGovApprovalConsumed {
        /// Approval identifier.
        id: corro_model::GovApprovalId,
    },
    /// Appends a monotonic kill-switch halt event (`P3.1`, `R-7`, `INV-83`).
    PutHaltEvent(HaltEventRecord),
    /// Appends a governed monotonic resume authorization (`P3.1`, `R-7`, `INV-83`).
    PutResumeAuth(ResumeAuthRecord),
    /// Stores a segregated offline synthetic simulation run (`P3.2`, `R-18`).
    PutSimulationRun(SimulationRunRecord),
    /// Clears synthetic capture content after 90 days post-completion while keeping its hash (`P3.3`, `INV-104`).
    PurgeSimulationCapture {
        /// Simulation run identifier.
        id: corro_model::SimulationRunId,
        /// Purge timestamp.
        purged_at: UtcTimestamp,
    },
    /// Stores a segregated offline synthetic simulation event (`P3.2`, `R-18`).
    PutSimulationEvent(SimulationEventRecord),
    /// Stores a one-time hashed agent enrollment token (`P4.1`, `INV-75`).
    PutAgentEnrollmentToken(AgentEnrollmentTokenRecord),
    /// Marks a one-time enrollment token consumed by `agent_id` (`P4.1`, `INV-75`).
    ConsumeAgentEnrollmentToken {
        /// Token identifier.
        id: corro_model::EnrollTokenId,
        /// Enrolling agent ID.
        agent_id: corro_model::AgentId,
        /// Consumption timestamp.
        at: UtcTimestamp,
    },
    /// Inserts or updates a fleet agent record (`P4.1`, `INV-75`).
    UpsertAgent(AgentRecord),
    /// Records an agent certificate revocation and sets agent status to `revoked` (`P4.1`, `INV-75`).
    RevokeAgentCert(AgentCertRevocationRecord),
    /// Appends a signed canonical telemetry record (`P4.1`, `INV-76`).
    PutAgentTelemetry(AgentTelemetryRecord),
    /// Stores a signed update manifest (`P4.1`, `INV-77`).
    PutUpdateManifest(UpdateManifestRecord),
    /// Inserts or updates a canary rollout plan (`P4.1`, `INV-77`).
    UpsertRolloutPlan(RolloutPlanRecord),
    /// Stores a custody-sealed detection record (`P4.2`, `INV-78`).
    PutDetection(DetectionRecord),
    /// Upserts a deterministic correlation checkpoint (`P4.2`, `INV-79`).
    UpsertCorrelationCheckpoint(CorrelationCheckpointRecord),
    /// Records a poison-pill detection in the DLQ (`P4.2`, `INV-80`).
    PutCorrelationDlq(CorrelationDlqRecord),
    /// Upserts an event-sourced incident projection (`P4.2`, `C18`).
    UpsertIncidentProjection(IncidentProjectionRecord),
    /// Appends an immutable incident event (`P4.2`, `C18`).
    PutIncidentEvent(IncidentEventRecord),
    /// Inserts or updates a governed defensive response operation (`P4.3`, `C19`).
    UpsertResponseOperation(ResponseOperationRecord),
    /// Appends a durable response journal entry (`P4.3`, `INV-82`).
    PutResponseJournal(ResponseJournalRecord),
    /// Appends a monotonic response halt fence entry (`P4.3`, `INV-83`).
    PutResponseHaltFence(ResponseHaltFenceRecord),
    /// Stores a read-only cloud posture snapshot (`P4.4`, `C20`).
    PutCloudSnapshot(CloudSnapshotRecord),
    /// Stores a deterministic cloud posture evaluation result (`P4.4`, `INV-84`).
    PutCloudPostureResult(CloudPostureResultRecord),
    /// Inserts or updates a projection-only erasure record (`P4.5`, `INV-92`).
    UpsertErasureRecord(ErasureRecord),
    /// Erases permitted derived projection rows for `subject_id` (NEVER touches `evidence_link` or `audit_link`, `INV-92`).
    EraseDerivedProjections {
        /// Subject kind (`finding` or `engagement`).
        subject_kind: String,
        /// Subject identifier.
        subject_id: String,
    },
    /// Records a governed data export job (`P4.5`, `C24`).
    PutDataExportJob(DataExportJobRecord),
    /// Records a signed whole-chain expiry tombstone (`P4.5`, `INV-104`).
    PutChainTombstone(ChainTombstoneRecord),
    /// Records a signed whole-chain expiry checkpoint (`P4.5`, `INV-104`).
    PutExpiryCheckpoint(ExpiryCheckpointRecord),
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

/// Sort order for [`Store::list_findings_page`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FindingsSort {
    /// Ascending by `id`.
    #[default]
    Id,
    /// Descending by `priority_score`, tie-broken ascending by `id`.
    Priority,
    /// Ascending by `status`, tie-broken ascending by `id`.
    Status,
}

/// Keyset cursor for [`Store::list_findings_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingsCursor {
    /// Resume strictly after finding `id`.
    Id(String),
    /// Resume strictly after `(priority_score DESC, id ASC)`.
    Priority {
        /// Last seen priority score (`1..=100`).
        priority_score: u8,
        /// Last seen finding ID.
        id: String,
    },
    /// Resume strictly after `(status ASC, id ASC)`.
    Status {
        /// Last seen triage status.
        status: String,
        /// Last seen finding ID.
        id: String,
    },
}

/// Parameterized query for [`Store::list_findings_page`].
#[derive(Debug, Clone, Default)]
pub struct FindingsPageQuery {
    /// Optional engagement filter (cross-engagement boundary query when `None`).
    pub engagement: Option<EngagementId>,
    /// Optional exact triage status filter.
    pub status: Option<String>,
    /// Optional exact remediation status filter.
    pub remediation_status: Option<String>,
    /// Optional exact assignee principal ID filter.
    pub assignee: Option<String>,
    /// Sort order matching keyset pagination tie-breakers.
    pub sort: FindingsSort,
    /// Optional keyset cursor from the preceding page.
    pub cursor: Option<FindingsCursor>,
    /// Maximum items returned (clamped to `1..=200`).
    pub limit: usize,
}

/// Keyset-paginated findings result.
#[derive(Debug, Clone)]
pub struct FindingsPage {
    /// Page rows in deterministic sort order.
    pub items: Vec<FindingRecord>,
    /// True when at least one row follows this page.
    pub has_more: bool,
}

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

    /// Filtered, sorted, keyset-paginated findings for a boundary (single SQL query in
    /// SQLite/PostgreSQL backends; default fallback preserves compatibility for test doubles).
    fn list_findings_page(
        &self,
        boundary: &BoundaryId,
        query: &FindingsPageQuery,
    ) -> impl Future<Output = StoreResult<FindingsPage>> + Send {
        let boundary = boundary.clone();
        let query = query.clone();
        async move {
            let mut rows = if let Some(eng) = &query.engagement {
                self.findings(&boundary, eng).await?
            } else {
                let mut all = Vec::new();
                for eng in self.list_engagements(&boundary).await? {
                    all.extend(self.findings(&boundary, &eng.id).await?);
                }
                all
            };
            if let Some(st) = &query.status {
                rows.retain(|f| &f.status == st);
            }
            if let Some(rem) = &query.remediation_status {
                rows.retain(|f| f.remediation_status.as_str() == rem);
            }
            if let Some(assignee) = &query.assignee {
                rows.retain(|f| {
                    f.assignee.as_ref().map(PrincipalId::as_str) == Some(assignee.as_str())
                });
            }
            match query.sort {
                FindingsSort::Priority => rows.sort_by(|a, b| {
                    b.priority_score
                        .cmp(&a.priority_score)
                        .then(a.id.cmp(&b.id))
                }),
                FindingsSort::Status => {
                    rows.sort_by(|a, b| a.status.cmp(&b.status).then(a.id.cmp(&b.id)))
                }
                FindingsSort::Id => rows.sort_by(|a, b| a.id.cmp(&b.id)),
            }
            if let Some(cursor) = &query.cursor {
                match cursor {
                    FindingsCursor::Priority { priority_score, id } => rows.retain(|f| {
                        f.priority_score < *priority_score
                            || (f.priority_score == *priority_score && f.id.as_str() > id.as_str())
                    }),
                    FindingsCursor::Status { status, id } => rows.retain(|f| {
                        (f.status.as_str(), f.id.as_str()) > (status.as_str(), id.as_str())
                    }),
                    FindingsCursor::Id(id) => rows.retain(|f| f.id.as_str() > id.as_str()),
                }
            }
            let limit = query.limit.clamp(1, 200);
            let has_more = rows.len() > limit;
            rows.truncate(limit);
            Ok(FindingsPage {
                items: rows,
                has_more,
            })
        }
    }

    /// A finding by id.
    fn finding(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Option<FindingRecord>>> + Send;

    /// Immutable history events for a finding, ordered by `seq`.
    fn finding_history(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<FindingHistoryRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Append-only comments for a finding, ordered by `(created_at, id)`.
    fn finding_comments(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<FindingCommentRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Append-only re-test records for a finding, ordered by `(recorded_at, id)`.
    fn finding_retests(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<FindingRetestRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Append-only assignment records for a finding, ordered by `seq`.
    fn finding_assignments(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<FindingAssignmentRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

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

    /// Every credential enrolled in `boundary`, by creation time then fingerprint (P1.3).
    fn credentials(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<CredentialRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Every OIDC identity link in `boundary`, by creation time then id (P1.3).
    fn oidc_links(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<OidcLinkRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Active or revoked OIDC identity link matching exact `(issuer, subject)` (INV-90, P1.3).
    fn oidc_link_by_subject(
        &self,
        boundary: &BoundaryId,
        issuer: &str,
        subject: &str,
    ) -> impl Future<Output = StoreResult<Option<OidcLinkRecord>>> + Send {
        let _ = (boundary, issuer, subject);
        async { Ok(None) }
    }

    /// Every boundary membership record, by principal id (P1.3).
    fn memberships(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<BoundaryMembershipRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Current head of the boundary's signed sync event chain (P1.4).
    fn sync_head(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Option<ChainHead>>> + Send {
        let _ = boundary;
        async { Ok(None) }
    }

    /// Signed sync events with `seq >= from_seq`, ordered by `seq`, at most `limit` (P1.4).
    fn sync_events(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<SyncEventRecord>>> + Send {
        let _ = (boundary, from_seq, limit);
        async { Ok(Vec::new()) }
    }

    /// Synchronization cursor for `peer_id`, if present (P1.4).
    fn sync_cursor(
        &self,
        boundary: &BoundaryId,
        peer_id: &str,
    ) -> impl Future<Output = StoreResult<Option<SyncCursorRecord>>> + Send {
        let _ = (boundary, peer_id);
        async { Ok(None) }
    }

    /// Lists long-lived projects in `boundary` (P1.5).
    fn projects(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ProjectRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Fetches a single project by id (P1.5).
    fn project(
        &self,
        boundary: &BoundaryId,
        id: &ProjectId,
    ) -> impl Future<Output = StoreResult<Option<ProjectRecord>>> + Send {
        let _ = (boundary, id);
        async { Ok(None) }
    }

    /// Lists quality profiles in `boundary` (P1.5).
    fn quality_profiles(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<QualityProfileRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists immutable snapshots for a project, ordered chronologically (P1.5).
    fn project_snapshots(
        &self,
        boundary: &BoundaryId,
        project: &ProjectId,
        branch: Option<&str>,
    ) -> impl Future<Output = StoreResult<Vec<ProjectSnapshotRecord>>> + Send {
        let _ = (boundary, project, branch);
        async { Ok(Vec::new()) }
    }

    /// Lists quality measures for a snapshot (P1.5).
    fn quality_measures(
        &self,
        boundary: &BoundaryId,
        snapshot: &ProjectSnapshotId,
    ) -> impl Future<Output = StoreResult<Vec<QualityMeasureRecord>>> + Send {
        let _ = (boundary, snapshot);
        async { Ok(Vec::new()) }
    }

    /// Lists redacted secret fingerprints in `boundary` (P1.5, INV-31).
    fn secret_fingerprints(
        &self,
        boundary: &BoundaryId,
        project: Option<&ProjectId>,
    ) -> impl Future<Output = StoreResult<Vec<SecretFingerprintRecord>>> + Send {
        let _ = (boundary, project);
        async { Ok(Vec::new()) }
    }

    /// Lists licence findings for a scan run (P1.5).
    fn licence_findings(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<LicenceFindingRecord>>> + Send {
        let _ = (boundary, scan_run);
        async { Ok(Vec::new()) }
    }

    /// Lists external SBOM imports in `boundary` (P1.5).
    fn sbom_imports(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<SbomImportRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists suppressions for a finding (P1.5, INV-32).
    fn finding_suppressions(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<FindingSuppressionRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Lists all active (unrevoked) suppressions in `boundary` (P1.5).
    fn active_suppressions(
        &self,
        boundary: &BoundaryId,
        now: UtcTimestamp,
    ) -> impl Future<Output = StoreResult<Vec<FindingSuppressionRecord>>> + Send {
        let _ = (boundary, now);
        async { Ok(Vec::new()) }
    }

    /// Lists append-only reachability verdicts for a finding (P1.6).
    fn reachability_verdicts(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<ReachabilityVerdictRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Looks up a reachability cache entry by complete key digest (P1.6).
    fn reachability_cache(
        &self,
        boundary: &BoundaryId,
        cache_key_sha256: &Digest32,
    ) -> impl Future<Output = StoreResult<Option<ReachabilityCacheRecord>>> + Send {
        let _ = (boundary, cache_key_sha256);
        async { Ok(None) }
    }

    /// Lists claims for an engagement (P1.7).
    fn claims(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<ClaimRecord>>> + Send {
        let _ = (boundary, engagement);
        async { Ok(Vec::new()) }
    }

    /// Fetches a single claim by id (P1.7).
    fn get_claim(
        &self,
        boundary: &BoundaryId,
        id: &ClaimId,
    ) -> impl Future<Output = StoreResult<Option<ClaimRecord>>> + Send {
        let _ = (boundary, id);
        async { Ok(None) }
    }

    /// Lists append-only verdicts for a claim (P1.7).
    fn claim_verdicts(
        &self,
        boundary: &BoundaryId,
        claim: &ClaimId,
    ) -> impl Future<Output = StoreResult<Vec<ClaimVerdictRecord>>> + Send {
        let _ = (boundary, claim);
        async { Ok(Vec::new()) }
    }

    /// Lists confidence-bar audit entries in `boundary` (P1.7).
    fn confidence_bar_audits(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ConfidenceBarAuditRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Fetches SLA state for a finding (P1.8).
    fn sla_state(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Option<SlaStateRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(None) }
    }

    /// Lists all SLA states in `boundary` (P1.8).
    fn sla_states(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<SlaStateRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists risk acceptances for a finding, or all active acceptances when `None` (P1.8).
    fn risk_acceptances(
        &self,
        boundary: &BoundaryId,
        finding: Option<&FindingId>,
    ) -> impl Future<Output = StoreResult<Vec<RiskAcceptanceRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Lists rendered reports in `boundary`, optionally scoped to an engagement (P1.8).
    fn rendered_reports(
        &self,
        boundary: &BoundaryId,
        engagement: Option<&EngagementId>,
    ) -> impl Future<Output = StoreResult<Vec<RenderedReportRecord>>> + Send {
        let _ = (boundary, engagement);
        async { Ok(Vec::new()) }
    }

    /// Lists verified advisory retractions (P2.1, INV-19).
    fn advisory_retractions(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AdvisoryRetractionRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists advisory hits isolated from findings (P2.1, C4).
    fn advisory_hits(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AdvisoryHitRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists scheduled advisory sync configs (P2.1).
    fn sync_schedules(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<SyncScheduleRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists re-test campaigns (P2.2, C13).
    fn campaigns(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<CampaignRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists engagements linked to a campaign (P2.2).
    fn campaign_engagements(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> impl Future<Output = StoreResult<Vec<CampaignEngagementRecord>>> + Send {
        let _ = (boundary, campaign);
        async { Ok(Vec::new()) }
    }

    /// Lists immutable snapshots of a campaign (P2.2, INV-56).
    fn campaign_snapshots(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> impl Future<Output = StoreResult<Vec<CampaignSnapshotRecord>>> + Send {
        let _ = (boundary, campaign);
        async { Ok(Vec::new()) }
    }

    /// Lists computed deltas of a campaign (P2.2, INV-57).
    fn campaign_deltas(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> impl Future<Output = StoreResult<Vec<CampaignDeltaRecord>>> + Send {
        let _ = (boundary, campaign);
        async { Ok(Vec::new()) }
    }

    /// Lists governed sign-offs of a campaign (P2.2, INV-58).
    fn campaign_signoffs(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> impl Future<Output = StoreResult<Vec<CampaignSignoffRecord>>> + Send {
        let _ = (boundary, campaign);
        async { Ok(Vec::new()) }
    }

    /// Lists mentions for a finding (P2.3, INV-41).
    fn finding_mentions(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> impl Future<Output = StoreResult<Vec<FindingMentionRecord>>> + Send {
        let _ = (boundary, finding);
        async { Ok(Vec::new()) }
    }

    /// Lists outbox events in `boundary` (P2.3, INV-85).
    fn outbox_events(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<OutboxEventRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists notification rules in `boundary` (P2.3, INV-86).
    fn notification_rules(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<NotificationRuleRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists reviewed publish destinations in `boundary` (P2.3, INV-88).
    fn publish_destinations(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<PublishDestinationRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists durable remote-write journal rows in `boundary` (P2.3, INV-87).
    fn remote_writes(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<RemoteWriteJournalRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Attempts to acquire or renew a leader lease atomically, returning `Some(lease)`
    /// with incremented monotonic `fencing_token` when acquired or renewed by the same
    /// holder, or `None` when another holder holds an unexpired lease (`P2.4`, `INV-105`).
    fn acquire_leader_lease(
        &self,
        boundary: &BoundaryId,
        lease_name: &str,
        holder_id: &str,
        ttl_seconds: i64,
        now: UtcTimestamp,
    ) -> impl Future<Output = StoreResult<Option<LeaderLeaseRecord>>> + Send {
        let _ = (boundary, lease_name, holder_id, ttl_seconds, now);
        async { Ok(None) }
    }

    /// Reads the scheduler fairness cursor for `boundary` (`P2.4`, `R-9`).
    fn scheduler_cursor(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Option<SchedulerCursorRecord>>> + Send {
        let _ = boundary;
        async { Ok(None) }
    }

    /// Lists abstract defensive governance policy entries (`P3.1`, `INV-65`).
    fn gov_policy_entries(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<GovPolicyEntryRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists legal documentation templates (`P3.1`, `INV-71`).
    fn legal_templates(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<LegalTemplateRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists legal sign-offs (`P3.1`, `INV-71`).
    fn legal_signoffs(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<LegalSignoffRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists clearance records (`P3.1`).
    fn clearances(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ClearanceRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists governance proposals (`P3.1`).
    fn gov_proposals(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<GovProposalRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists single-use approvals for a proposal (`P3.1`, `INV-67`).
    fn gov_approvals(
        &self,
        boundary: &BoundaryId,
        proposal: &corro_model::GovProposalId,
    ) -> impl Future<Output = StoreResult<Vec<GovApprovalRecord>>> + Send {
        let _ = (boundary, proposal);
        async { Ok(Vec::new()) }
    }

    /// Lists monotonic halt events (`P3.1`, `R-7`).
    fn halt_events(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<HaltEventRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists monotonic resume authorizations (`P3.1`, `R-7`).
    fn resume_auths(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ResumeAuthRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists segregated offline synthetic simulation runs (`P3.2`, `R-18`).
    fn simulation_runs(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<SimulationRunRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists synthetic events of a simulation run (`P3.2`, `R-18`).
    fn simulation_events(
        &self,
        boundary: &BoundaryId,
        run: &corro_model::SimulationRunId,
    ) -> impl Future<Output = StoreResult<Vec<SimulationEventRecord>>> + Send {
        let _ = (boundary, run);
        async { Ok(Vec::new()) }
    }

    /// Looks up a one-time enrollment token by SHA-256 digest (`P4.1`, `INV-75`).
    fn agent_enrollment_token_by_hash(
        &self,
        boundary: &BoundaryId,
        token_sha256: &Digest32,
    ) -> impl Future<Output = StoreResult<Option<AgentEnrollmentTokenRecord>>> + Send {
        let _ = (boundary, token_sha256);
        async { Ok(None) }
    }

    /// Lists enrolled fleet agents (`P4.1`, `INV-75`).
    fn agents(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AgentRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Gets an enrolled fleet agent by ID (`P4.1`, `INV-75`).
    fn agent(
        &self,
        boundary: &BoundaryId,
        id: &corro_model::AgentId,
    ) -> impl Future<Output = StoreResult<Option<AgentRecord>>> + Send {
        let _ = (boundary, id);
        async { Ok(None) }
    }

    /// Lists certificate revocations (`P4.1`, `INV-75`).
    fn agent_revocations(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AgentCertRevocationRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists signed telemetry envelopes for an agent (`P4.1`, `INV-76`).
    fn agent_telemetry(
        &self,
        boundary: &BoundaryId,
        agent: &corro_model::AgentId,
    ) -> impl Future<Output = StoreResult<Vec<AgentTelemetryRecord>>> + Send {
        let _ = (boundary, agent);
        async { Ok(Vec::new()) }
    }

    /// Lists signed update manifests (`P4.1`, `INV-77`).
    fn update_manifests(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<UpdateManifestRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists staged canary rollout plans (`P4.1`, `INV-77`).
    fn rollout_plans(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<RolloutPlanRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists custody-sealed detections for an engagement ordered by `(received_at, id)` (`P4.2`, `INV-79`).
    fn detections(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<DetectionRecord>>> + Send {
        let _ = (boundary, engagement);
        async { Ok(Vec::new()) }
    }

    /// Gets correlation checkpoint for an engagement (`P4.2`, `INV-79`).
    fn correlation_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<CorrelationCheckpointRecord>>> + Send {
        let _ = (boundary, engagement);
        async { Ok(None) }
    }

    /// Lists correlation dead-letter records for an engagement (`P4.2`, `INV-80`).
    fn correlation_dlq(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<CorrelationDlqRecord>>> + Send {
        let _ = (boundary, engagement);
        async { Ok(Vec::new()) }
    }

    /// Lists event-sourced incident projections for an engagement (`P4.2`, `C18`).
    fn incidents(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<IncidentProjectionRecord>>> + Send {
        let _ = (boundary, engagement);
        async { Ok(Vec::new()) }
    }

    /// Lists incident events for an incident ordered by `seq` (`P4.2`, `C18`).
    fn incident_events(
        &self,
        boundary: &BoundaryId,
        incident: &corro_model::IncidentId,
    ) -> impl Future<Output = StoreResult<Vec<IncidentEventRecord>>> + Send {
        let _ = (boundary, incident);
        async { Ok(Vec::new()) }
    }

    /// Lists governed defensive response operations (`P4.3`, `C19`).
    fn response_operations(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ResponseOperationRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists durable journal entries for a response operation ordered by `seq` (`P4.3`, `INV-82`).
    fn response_journal(
        &self,
        boundary: &BoundaryId,
        operation: &corro_model::ResponseOpId,
    ) -> impl Future<Output = StoreResult<Vec<ResponseJournalRecord>>> + Send {
        let _ = (boundary, operation);
        async { Ok(Vec::new()) }
    }

    /// Lists monotonic response halt fence entries ordered by `epoch` (`P4.3`, `INV-83`).
    fn response_halt_fences(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ResponseHaltFenceRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists read-only cloud posture snapshots (`P4.4`, `C20`).
    fn cloud_snapshots(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<CloudSnapshotRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists deterministic cloud posture results for a snapshot (`P4.4`, `INV-84`).
    fn cloud_posture_results(
        &self,
        boundary: &BoundaryId,
        snapshot: &corro_model::CloudSnapshotId,
    ) -> impl Future<Output = StoreResult<Vec<CloudPostureResultRecord>>> + Send {
        let _ = (boundary, snapshot);
        async { Ok(Vec::new()) }
    }

    /// Lists projection-only erasure records (`P4.5`, `INV-92`).
    fn erasure_records(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ErasureRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists data export jobs (`P4.5`, `C24`).
    fn data_export_jobs(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<DataExportJobRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists signed whole-chain expiry tombstones (`P4.5`, `INV-104`).
    fn chain_tombstones(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ChainTombstoneRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }

    /// Lists signed expiry checkpoints (`P4.5`, `INV-104`).
    fn expiry_checkpoints(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<ExpiryCheckpointRecord>>> + Send {
        let _ = boundary;
        async { Ok(Vec::new()) }
    }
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
