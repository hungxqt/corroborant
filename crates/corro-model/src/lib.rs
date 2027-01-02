//! Corroborant domain model and product-owned canonical encodings.
//!
//! Everything that is hashed, compared, de-duplicated or shown to a client is
//! encoded through this crate, so results do not depend on host, platform,
//! locale or run order (INV-99, R-16).

pub mod campaign;
pub mod canon;
pub mod chain;
pub mod claim;
pub mod duration;
pub mod ecosystem;
pub mod engagement;
pub mod finding;
pub mod governance;
pub mod hash;
pub mod id;
pub mod integration;
pub mod p4;
pub mod project;
pub mod purl;
pub mod reachability;
pub mod redact;
pub mod retention;
pub mod risk;
pub mod risk_order;
pub mod sla;
pub mod sync;
pub mod time;

pub use campaign::{
    AdvisoryHitStatus, CampaignDeltaSummary, CampaignStatus, SignoffStatus, SnapshotState,
    compute_campaign_delta,
};
pub use canon::{
    CanonError, from_slice_strict, to_canonical_bytes, to_canonical_value_bytes,
    value_from_slice_strict,
};
pub use chain::{
    AuditDraft, AuditLink, AuditOutcome, ChainError, ChainHead, EvidenceDraft, EvidenceLink,
};
pub use claim::{ClaimClass, ClaimPayload, ClaimStatus, ConfidenceBars};
pub use duration::{CanonDuration, DurationError};
pub use ecosystem::Ecosystem;
pub use engagement::EngagementStatus;
pub use finding::{
    FindingClass, FindingKind, FindingPriority, RemediationStatus, RetestOutcome, TriageStatus,
};
pub use governance::{
    ClearanceLevel, DisruptionLevel, GovernanceRiskClass, ProposalStatus,
    SYNTHETIC_CAPTURE_RETENTION_DAYS, SimulationBanner, is_bare_ip_target,
};
pub use hash::{
    Blake3Digest, Digest32, DigestParseError, HashDomain, HashDomainError, framed_sha256, sha256,
};
pub use id::{
    AdvisoryHitId, AdvisoryRetractionId, AgentId, AgentTelemetryId, BoundaryId, CampaignDeltaId,
    CampaignId, CampaignSignoffId, CampaignSnapshotId, CertRevocationId, ChainTombstoneId, ClaimId,
    ClearanceId, CloudPostureId, CloudSnapshotId, DataExportId, DetectionId, EngagementId,
    EnrollTokenId, ErasureId, ExpiryCheckpointId, FindingCommentId, FindingId, FindingMentionId,
    FindingRetestId, GovApprovalId, GovPolicyId, GovProposalId, HaltEventId, IdError,
    IncidentEventId, IncidentId, JobId, LegalSignoffId, LegalTemplateId, OidcLinkId, OutboxEventId,
    PrincipalId, ProjectId, ProjectSnapshotId, PublishDestinationId, QualityProfileId,
    ReachabilityVerdictId, RemoteWriteId, ReportId, ResponseHaltId, ResponseJournalId,
    ResponseOpId, ResumeAuthId, RiskAcceptanceId, RolloutPlanId, ScanRunId, SimulationEventId,
    SimulationRunId, SuppressionId, SyncEventId, SyncRunId, UpdateManifestId,
};
pub use integration::{
    CUSTODY_BREAK_EVENT_KIND, EVENT_SCHEMA_V1, MAX_MENTIONS_PER_COMMENT, OutboxState,
    RemoteWriteState, validate_destination_url,
};
pub use p4::{
    AgentStatus, ChainKind, CloudCheckStatus, CloudCoverageStatus, DEFAULT_CORRELATION_STORM_LIMIT,
    ErasureState, IncidentState, READ_ONLY_CLOUD_OPERATIONS, ResponseActionKind,
    ResponseBlastRadius, ResponseReversalKind, ResponseReversibility, ResponseState, RolloutState,
    SEVEN_YEARS_SECONDS, SignalSeverity, is_read_only_cloud_operation, is_version_below_floor,
    is_version_downgrade,
};
pub use project::{
    GitSourceBinding, ProjectError, ProjectSnapshotKind, QualityRating, SbomQualityScore,
    compute_secret_fingerprint, is_restricted_source_path, validate_project_slug,
};
pub use purl::{Purl, PurlError};
pub use reachability::{ReachabilityCacheKey, ReachabilityVerdictStatus, UndecidedReason};
pub use redact::{Redacted, redact_text, redact_url};
pub use retention::RetentionClass;
pub use risk::{Criticality, CvssScore, EpssPcm, Exposure, Reachability, RiskError, Severity};
pub use sla::{SlaTier, anchored_deadline, compute_sla_score, validate_sla_override};
pub use time::{Clock, SystemClock, TimeError, UtcTimestamp};
