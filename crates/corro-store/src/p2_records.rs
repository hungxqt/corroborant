//! Phase P2 stored record types (advisory intelligence, re-test campaigns,
//! mentions, outbox, remote-write journal, and fair scheduling).

use corro_model::{
    AdvisoryHitId, AdvisoryHitStatus, AdvisoryRetractionId, CampaignDeltaId, CampaignId,
    CampaignSignoffId, CampaignSnapshotId, CampaignStatus, Digest32, EngagementId,
    FindingCommentId, FindingId, FindingMentionId, OutboxEventId, OutboxState, PrincipalId,
    PublishDestinationId, RemoteWriteId, RemoteWriteState, ScanRunId, SignoffStatus, SnapshotState,
    UtcTimestamp,
};

use crate::CoverageStatus;

/// Verified signed advisory retraction record (`P2.1`, `INV-19`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryRetractionRecord {
    /// Retraction identifier (`art-…`).
    pub id: AdvisoryRetractionId,
    /// Retracted advisory identifier.
    pub advisory_id: String,
    /// Authoritative source identifier.
    pub source_id: String,
    /// Monotonic revision version.
    pub revision: String,
    /// Signer public-key SHA-256 fingerprint.
    pub signer_fp: String,
    /// Detached Ed25519 signature bytes.
    pub signature: Vec<u8>,
    /// Stated retraction rationale.
    pub reason: String,
    /// Retraction timestamp.
    pub retracted_at: UtcTimestamp,
}

/// Advisory hit strictly isolated from finding triage records (`P2.1`, `C4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryHitRecord {
    /// Hit identifier (`hit-…`).
    pub id: AdvisoryHitId,
    /// Advisory identifier.
    pub advisory_id: String,
    /// Matched package PURL.
    pub purl: String,
    /// Asset or project reference.
    pub asset_ref: String,
    /// Lifecycle status (`present`, `absent`, `retracted`).
    pub status: AdvisoryHitStatus,
    /// First observed timestamp.
    pub first_seen_at: UtcTimestamp,
    /// Most recent observation timestamp.
    pub last_seen_at: UtcTimestamp,
    /// Retraction timestamp when retracted.
    pub retracted_at: Option<UtcTimestamp>,
}

/// Scheduled advisory synchronization descriptor (`P2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncScheduleRecord {
    /// Source identifier.
    pub source_id: String,
    /// Interval in seconds (`>= 60`).
    pub interval_seconds: i64,
    /// Next scheduled UTC run timestamp.
    pub next_run_at: UtcTimestamp,
    /// Most recent completed UTC run timestamp.
    pub last_run_at: Option<UtcTimestamp>,
    /// Whether schedule is active.
    pub enabled: bool,
}

/// Re-test campaign header (`P2.2`, `C13`, `INV-55`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignRecord {
    /// Campaign identifier (`cmp-…`).
    pub id: CampaignId,
    /// Unique lowercase kebab-case slug within boundary.
    pub slug: String,
    /// Lifecycle status (`open`, `completed`, `archived`).
    pub status: CampaignStatus,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Link between a campaign and an engagement (`baseline` or `retest`, `INV-55`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignEngagementRecord {
    /// Campaign identifier.
    pub campaign: CampaignId,
    /// Engagement identifier.
    pub engagement: EngagementId,
    /// Role (`baseline` or `retest`).
    pub role: String,
}

/// Immutable sealed campaign snapshot derived from a stored scan run (`INV-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignSnapshotRecord {
    /// Snapshot identifier (`csp-…`).
    pub id: CampaignSnapshotId,
    /// Owning campaign.
    pub campaign: CampaignId,
    /// Source engagement.
    pub engagement: EngagementId,
    /// Server-stored scan run identifier.
    pub scan_run: ScanRunId,
    /// `final` or `replaced`.
    pub state: SnapshotState,
    /// Disclosed coverage status (`complete` or `partial`).
    pub coverage_status: CoverageStatus,
    /// Canonical JSON snapshot payload.
    pub content_jcs: String,
    /// SHA-256 digest of `content_jcs`.
    pub content_sha256: Digest32,
    /// Seal timestamp.
    pub sealed_at: UtcTimestamp,
}

/// Comparable-coverage delta between two campaign snapshots (`INV-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignDeltaRecord {
    /// Delta identifier (`cdl-…`).
    pub id: CampaignDeltaId,
    /// Owning campaign.
    pub campaign: CampaignId,
    /// Baseline snapshot ID.
    pub from_snapshot: CampaignSnapshotId,
    /// Retest snapshot ID.
    pub to_snapshot: CampaignSnapshotId,
    /// Count proven fixed under comparable complete coverage.
    pub fixed_count: u64,
    /// Count remaining.
    pub remaining_count: u64,
    /// Count newly seen.
    pub new_count: u64,
    /// Count inconclusive due to missing/incompatible coverage.
    pub inconclusive_count: u64,
    /// Canonical JSON delta summary.
    pub delta_jcs: String,
    /// Computation timestamp.
    pub computed_at: UtcTimestamp,
}

/// Governed campaign sign-off (`INV-58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignSignoffRecord {
    /// Sign-off identifier (`csg-…`).
    pub id: CampaignSignoffId,
    /// Owning campaign.
    pub campaign: CampaignId,
    /// Signed snapshot.
    pub snapshot: CampaignSnapshotId,
    /// `drafting`, `in-force`, or `replaced`.
    pub status: SignoffStatus,
    /// Approving human principal.
    pub signed_by: PrincipalId,
    /// Optional cohort override reason.
    pub override_reason: Option<String>,
    /// Prior sign-off replaced when reopened.
    pub supersedes_id: Option<CampaignSignoffId>,
    /// Sign-off timestamp.
    pub signed_at: UtcTimestamp,
}

/// Bounded human-only mention committed atomically with comment + outbox (`INV-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingMentionRecord {
    /// Mention identifier (`mnt-…`).
    pub id: FindingMentionId,
    /// Finding identifier.
    pub finding: FindingId,
    /// Owning comment identifier.
    pub comment: FindingCommentId,
    /// Human principal mentioned.
    pub mentioned_principal: PrincipalId,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Transactional outbox event committed atomically with domain state (`INV-85`, `INV-86`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEventRecord {
    /// Outbox event identifier (`obx-…`).
    pub id: OutboxEventId,
    /// Unique idempotency key within boundary.
    pub idempotency_key: String,
    /// Schema version (`1` for `corro.event/v1`).
    pub schema_version: u32,
    /// Event kind (e.g. `custody.break`, `finding.mention`).
    pub event_kind: String,
    /// Canonical JSON event payload.
    pub payload_jcs: String,
    /// Mandatory un-mutable alert flag (`true` for `custody.break`, `INV-86`).
    pub mandatory_alert: bool,
    /// Delivery state (`pending`, `delivered`, `failed`).
    pub state: OutboxState,
    /// Delivery attempt counter.
    pub attempts: u32,
    /// Earliest next retry timestamp.
    pub next_attempt_at: UtcTimestamp,
    /// Redacted last delivery error.
    pub last_error: Option<String>,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
    /// Delivery timestamp once delivered.
    pub delivered_at: Option<UtcTimestamp>,
}

/// Notification routing rule (`INV-86`: cannot mute `custody.break`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationRuleRecord {
    /// Rule identifier.
    pub id: String,
    /// Event kind filter.
    pub event_kind: String,
    /// Validated HTTPS sink URL (or loopback HTTP for local test sinks).
    pub channel_url: String,
    /// Enabled flag (ignored for `custody.break`).
    pub enabled: bool,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Reviewed outbound publish destination (`INV-88`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishDestinationRecord {
    /// Destination identifier (`dst-…`).
    pub id: PublishDestinationId,
    /// Unique name within boundary.
    pub name: String,
    /// Kind (e.g. `ticketing`, `docs`, `webhook`).
    pub kind: String,
    /// Canonical credential-free HTTPS URL (`INV-88`).
    pub endpoint_url: String,
    /// Enabled flag.
    pub enabled: bool,
    /// Reviewing principal.
    pub created_by: PrincipalId,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Durable remote-write journal row (`INV-87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteWriteJournalRecord {
    /// Journal row identifier (`rwj-…`).
    pub id: RemoteWriteId,
    /// Target destination.
    pub destination: PublishDestinationId,
    /// Unique idempotency key within boundary.
    pub idempotency_key: String,
    /// Canonical JSON outbound payload.
    pub payload_jcs: String,
    /// SHA-256 hash of `payload_jcs`.
    pub payload_sha256: Digest32,
    /// State (`queued`, `sending`, `confirmed`, `rejected`, `unknown`).
    pub state: RemoteWriteState,
    /// Remote ticket/doc reference once confirmed.
    pub remote_ref: Option<String>,
    /// Attempt count.
    pub attempts: u32,
    /// Redacted last error.
    pub last_error: Option<String>,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Per-boundary scheduler leader lease with monotonic fencing token (`P2.4`, `INV-105`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderLeaseRecord {
    /// Logical lease name (e.g. `scheduler`).
    pub lease_name: String,
    /// Current lease holder ID.
    pub holder_id: String,
    /// Monotonic fencing token incremented on every acquisition.
    pub fencing_token: u64,
    /// Lease expiration timestamp.
    pub expires_at: UtcTimestamp,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Per-boundary fair-scheduler cursor (`P2.4`, `R-9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerCursorRecord {
    /// Last dispatch timestamp.
    pub last_dispatched: UtcTimestamp,
    /// Total jobs dispatched for fairness ordering.
    pub dispatch_count: u64,
}
