//! Phase P4 stored record types: fleet agent, runtime detection & incidents,
//! governed defensive response, read-only cloud posture, and data governance
//! (`P4.1`–`P4.5`, `INV-75..84`, `INV-92`, `INV-104`, `R-7`, `C17..20`, `C24`).

use corro_model::{
    AgentId, AgentStatus, AgentTelemetryId, CertRevocationId, ChainKind, ChainTombstoneId,
    CloudCheckStatus, CloudCoverageStatus, CloudPostureId, CloudSnapshotId, DataExportId,
    DetectionId, Digest32, EngagementId, EnrollTokenId, ErasureId, ErasureState,
    ExpiryCheckpointId, IncidentEventId, IncidentId, IncidentState, PrincipalId,
    ResponseActionKind, ResponseBlastRadius, ResponseHaltId, ResponseJournalId, ResponseOpId,
    ResponseReversalKind, ResponseReversibility, ResponseState, RolloutPlanId, RolloutState,
    SignalSeverity, UpdateManifestId, UtcTimestamp,
};

/// One-time hashed fleet agent enrollment token (`INV-75`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEnrollmentTokenRecord {
    /// Token identifier (`etk-…`).
    pub id: EnrollTokenId,
    /// SHA-256 of the raw one-time token secret (never stored in clear).
    pub token_sha256: Digest32,
    /// Initial agent group assigned on enrollment.
    pub agent_group: String,
    /// Expiry timestamp.
    pub expires_at: UtcTimestamp,
    /// Consumption timestamp (`None` while unused).
    pub consumed_at: Option<UtcTimestamp>,
    /// Agent ID that consumed the token.
    pub consumed_by_agent: Option<AgentId>,
    /// Issuing principal.
    pub created_by: PrincipalId,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Enrolled fleet agent record (`INV-75`, `INV-77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRecord {
    /// Agent identifier (`agt-…`).
    pub id: AgentId,
    /// Rollout/inventory group name.
    pub agent_group: String,
    /// Reported agent SemVer version.
    pub version: String,
    /// X.509 client cert serial hex.
    pub cert_serial: String,
    /// SHA-256 fingerprint of the client certificate DER.
    pub cert_fingerprint: Digest32,
    /// Ed25519 telemetry-signing public key hex.
    pub public_key_hex: String,
    /// Current enrollment status.
    pub status: AgentStatus,
    /// Last heartbeat timestamp.
    pub last_heartbeat_at: UtcTimestamp,
    /// Latest health check flag.
    pub healthy: bool,
    /// Optional unhealthy signal reason.
    pub health_reason: Option<String>,
    /// Enrollment timestamp.
    pub enrolled_at: UtcTimestamp,
    /// Revocation timestamp if revoked.
    pub revoked_at: Option<UtcTimestamp>,
}

/// Agent certificate revocation record (`INV-75`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCertRevocationRecord {
    /// Revocation identifier (`crv-…`).
    pub id: CertRevocationId,
    /// Agent identifier.
    pub agent_id: AgentId,
    /// Revoked X.509 certificate serial.
    pub cert_serial: String,
    /// Revoked certificate SHA-256 fingerprint.
    pub cert_fingerprint: Digest32,
    /// Revocation reason.
    pub reason: String,
    /// Revoking principal.
    pub revoked_by: PrincipalId,
    /// Revocation timestamp.
    pub revoked_at: UtcTimestamp,
}

/// Signed canonical telemetry envelope from a fleet agent (`INV-76`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTelemetryRecord {
    /// Telemetry identifier (`tel-…`).
    pub id: AgentTelemetryId,
    /// Source agent identifier.
    pub agent_id: AgentId,
    /// Strictly increasing per-agent sequence number.
    pub seq: u64,
    /// Canonical JCS payload.
    pub payload_jcs: String,
    /// Framed SHA-256 of payload under `corro.agent.telemetry.v1`.
    pub payload_sha256: Digest32,
    /// Ed25519 signature hex by the agent key.
    pub signature_hex: String,
    /// Occurrence timestamp on agent.
    pub occurred_at: UtcTimestamp,
    /// Server receipt timestamp.
    pub received_at: UtcTimestamp,
}

/// Signed agent update manifest supporting key rotation chaining (`INV-76`, `INV-77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifestRecord {
    /// Manifest identifier (`umf-…`).
    pub id: UpdateManifestId,
    /// Target SemVer version.
    pub version: String,
    /// Signer key identifier.
    pub key_id: String,
    /// Optional previous key identifier when rotating keys.
    pub previous_key_id: Option<String>,
    /// Artifact binary SHA-256 digest.
    pub artifact_sha256: Digest32,
    /// Canonical JSON manifest body.
    pub payload_jcs: String,
    /// Ed25519 signature hex over framed manifest digest.
    pub signature_hex: String,
    /// Signer Ed25519 public key hex.
    pub signer_pubkey_hex: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Staged canary rollout plan (`INV-77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutPlanRecord {
    /// Rollout plan identifier (`rol-…`).
    pub id: RolloutPlanId,
    /// Target SemVer version.
    pub target_version: String,
    /// Minimum permitted agent version floor.
    pub version_floor: String,
    /// Canonical JSON array of canary group names.
    pub canary_groups_jcs: String,
    /// Rollout lifecycle state (`canary`, `promoted`, `halted`).
    pub state: RolloutState,
    /// Halt reason when `state == Halted`.
    pub halt_reason: Option<String>,
    /// Creator principal.
    pub created_by: PrincipalId,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Custody-sealed runtime detection (`INV-78`, `C18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionRecord {
    /// Detection identifier (`det-…`).
    pub id: DetectionId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Optional originating agent identifier.
    pub agent_id: Option<AgentId>,
    /// Idempotent source event identifier.
    pub source_event_id: String,
    /// Detection event kind.
    pub event_kind: String,
    /// Severity level.
    pub severity: SignalSeverity,
    /// Canonical JSON payload (redacted).
    pub payload_jcs: String,
    /// SHA-256 of canonical payload.
    pub payload_sha256: Digest32,
    /// Sequence number of the sealing evidence link (`INV-78`).
    pub evidence_seq: u64,
    /// Original occurrence timestamp.
    pub occurred_at: UtcTimestamp,
    /// Server ingestion timestamp.
    pub received_at: UtcTimestamp,
}

/// Resumable deterministic correlation checkpoint (`INV-79`, `INV-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationCheckpointRecord {
    /// Checkpoint identifier string (`ccp-<eng>`).
    pub id: String,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Last processed detection receipt timestamp.
    pub last_received_at: UtcTimestamp,
    /// Last processed detection identifier.
    pub last_detection_id: String,
    /// Cumulative correlated count.
    pub processed_count: u64,
    /// Cumulative dead-letter count.
    pub dlq_count: u64,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Dead-letter record isolating poison-pill detections (`INV-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationDlqRecord {
    /// Dead-letter identifier string.
    pub id: String,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Poisoned detection identifier.
    pub detection_id: DetectionId,
    /// Failure reason.
    pub reason: String,
    /// Digest of raw payload.
    pub raw_sha256: Digest32,
    /// Recording timestamp.
    pub recorded_at: UtcTimestamp,
}

/// Event-sourced incident projection (`C18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentProjectionRecord {
    /// Incident identifier (`inc-…`).
    pub id: IncidentId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Deterministic correlation key.
    pub correlation_key: String,
    /// Lifecycle state.
    pub state: IncidentState,
    /// Separate disposition string (`open`, `benign`, `resolved`, etc.).
    pub disposition: String,
    /// Highest correlated signal risk.
    pub risk: SignalSeverity,
    /// Reopen count.
    pub reopen_count: u32,
    /// Correlated detection count.
    pub detection_count: u64,
    /// Optimistic concurrency version.
    pub version: u64,
    /// First detection timestamp.
    pub first_seen_at: UtcTimestamp,
    /// Latest event timestamp (monotonic non-backdated check).
    pub last_event_at: UtcTimestamp,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Append-only event-sourced incident transition record (`C18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentEventRecord {
    /// Event identifier (`iev-…`).
    pub id: IncidentEventId,
    /// Parent incident ID.
    pub incident_id: IncidentId,
    /// Engagement ID.
    pub engagement_id: EngagementId,
    /// 1-based monotonic sequence within incident.
    pub seq: u64,
    /// Event kind (`correlate`, `transition`, `reopen`, etc.).
    pub event_kind: String,
    /// Previous state (`None` on creation).
    pub from_state: Option<IncidentState>,
    /// Next state.
    pub to_state: IncidentState,
    /// Optional triggering detection ID.
    pub detection_id: Option<DetectionId>,
    /// Acting principal.
    pub actor_id: PrincipalId,
    /// Canonical JSON detail.
    pub detail_jcs: String,
    /// Event occurrence timestamp.
    pub occurred_at: UtcTimestamp,
}

/// Governed predefined defensive response operation (`C19`, `INV-81`, `INV-82`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseOperationRecord {
    /// Operation identifier (`rop-…`).
    pub id: ResponseOpId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Optional linked incident ID.
    pub incident_id: Option<IncidentId>,
    /// Predefined fixture operation (zero arbitrary commands).
    pub action_kind: ResponseActionKind,
    /// Symbolic fixture target reference.
    pub target_ref: String,
    /// Mandatory typed reversal paired with `action_kind`.
    pub reversal_kind: ResponseReversalKind,
    /// Canonical JSON reversal parameters.
    pub reversal_jcs: String,
    /// Blast radius classification.
    pub blast_radius: ResponseBlastRadius,
    /// Reversibility classification.
    pub reversibility: ResponseReversibility,
    /// Stable idempotency key (`INV-82`).
    pub idempotency_key: String,
    /// Current state (`applied != verified`).
    pub state: ResponseState,
    /// Halt fence epoch captured at approval (`INV-83`).
    pub halt_epoch_at_approve: u64,
    /// Proposing principal.
    pub proposed_by: PrincipalId,
    /// Approving human principal.
    pub approved_by: Option<PrincipalId>,
    /// Timestamp applied to fixture.
    pub applied_at: Option<UtcTimestamp>,
    /// Timestamp independently verified.
    pub verified_at: Option<UtcTimestamp>,
    /// Independent verifying principal.
    pub verified_by: Option<PrincipalId>,
    /// Redacted outcome detail.
    pub outcome_detail: Option<String>,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Durable response journal step (`INV-82`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseJournalRecord {
    /// Journal entry identifier (`rjn-…`).
    pub id: ResponseJournalId,
    /// Parent response operation ID.
    pub operation_id: ResponseOpId,
    /// 1-based monotonic sequence within operation.
    pub seq: u64,
    /// Step kind (`propose`, `approve`, `apply`, `verify`, `rollback`, `manual-required`).
    pub step_kind: String,
    /// Resulting state.
    pub state: ResponseState,
    /// Canonical JSON detail.
    pub detail_jcs: String,
    /// Acting principal.
    pub actor_id: PrincipalId,
    /// Timestamp.
    pub recorded_at: UtcTimestamp,
}

/// Separate monotonic response halt fence entry (`INV-83`, `R-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHaltFenceRecord {
    /// Fence identifier (`rhf-…`).
    pub id: ResponseHaltId,
    /// Strictly monotonic epoch (`>= 1`).
    pub epoch: u64,
    /// `true` when halted; `false` when resumed by authorized governance.
    pub halted: bool,
    /// Reason text.
    pub reason: String,
    /// Principal advancing the fence.
    pub advanced_by: PrincipalId,
    /// Timestamp.
    pub advanced_at: UtcTimestamp,
}

/// Cloud posture read-only snapshot record (`C20`, `INV-84`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSnapshotRecord {
    /// Snapshot identifier (`csn-…`).
    pub id: CloudSnapshotId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Provider label (e.g., `aws-fixture`, `gcp-fixture`, `azure-fixture`).
    pub provider: String,
    /// Allowlisted read-only operation name.
    pub operation_name: String,
    /// SHA-256 of canonical snapshot payload.
    pub snapshot_sha256: Digest32,
    /// Coverage disclosure.
    pub coverage_status: CloudCoverageStatus,
    /// Snapshot capture timestamp.
    pub captured_at: UtcTimestamp,
    /// Importing principal.
    pub imported_by: PrincipalId,
    /// Record creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Deterministic cloud posture evaluation result (`C20`, `INV-84`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudPostureResultRecord {
    /// Result identifier (`cpr-…`).
    pub id: CloudPostureId,
    /// Snapshot identifier.
    pub snapshot_id: CloudSnapshotId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Deterministic rule identifier.
    pub rule_id: String,
    /// Resource reference.
    pub resource_ref: String,
    /// Result status (`pass`, `fail`, `unknown`).
    pub status: CloudCheckStatus,
    /// Signal severity.
    pub severity: SignalSeverity,
    /// Canonical JSON explanation.
    pub detail_jcs: String,
    /// Recording timestamp.
    pub recorded_at: UtcTimestamp,
}

/// Projection-only erasure request/execution record (`C24`, `INV-92`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureRecord {
    /// Erasure identifier (`ers-…`).
    pub id: ErasureId,
    /// Subject kind (`engagement`, `finding`, etc.).
    pub subject_kind: String,
    /// Subject identifier.
    pub subject_id: String,
    /// Explicit projection scope (`derived-projections`).
    pub scope: String,
    /// Current state.
    pub state: ErasureState,
    /// Count of derived projection rows erased (never evidence/audit).
    pub rows_erased: u64,
    /// Execution attempt count (supports idempotent retry).
    pub attempts: u32,
    /// Optional last error text.
    pub last_error: Option<String>,
    /// Requesting principal.
    pub requested_by: PrincipalId,
    /// Request timestamp.
    pub requested_at: UtcTimestamp,
    /// Completion timestamp.
    pub completed_at: Option<UtcTimestamp>,
}

/// Governed data export job metadata (`C24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataExportJobRecord {
    /// Export identifier (`dex-…`).
    pub id: DataExportId,
    /// Subject kind.
    pub subject_kind: String,
    /// Subject identifier.
    pub subject_id: String,
    /// SHA-256 of canonical export payload.
    pub export_sha256: Digest32,
    /// Number of exported rows.
    pub row_count: u64,
    /// Requesting principal.
    pub requested_by: PrincipalId,
    /// Timestamp.
    pub requested_at: UtcTimestamp,
}

/// Signed whole-chain expiry tombstone (`INV-104`, 7-year floor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTombstoneRecord {
    /// Tombstone identifier (`ctb-…`).
    pub id: ChainTombstoneId,
    /// Chain kind (`evidence` or `audit`).
    pub chain_kind: ChainKind,
    /// Engagement ID (present for `evidence`).
    pub engagement_id: Option<EngagementId>,
    /// Highest expired sequence number covered by tombstone.
    pub expired_through_seq: u64,
    /// Chain tip hash at expiry boundary.
    pub tip_hash: Digest32,
    /// Cutoff timestamp (`<= now - 7y`).
    pub cutoff_at: UtcTimestamp,
    /// Signer Ed25519 public key hex.
    pub signer_key_hex: String,
    /// Ed25519 signature hex over framed `corro.chain.tombstone.v1` digest.
    pub signature_hex: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Signed checkpoint paired with a 7-year chain expiry tombstone (`INV-104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryCheckpointRecord {
    /// Checkpoint identifier (`exc-…`).
    pub id: ExpiryCheckpointId,
    /// Parent tombstone identifier.
    pub tombstone_id: ChainTombstoneId,
    /// Chain kind (`evidence` or `audit`).
    pub chain_kind: ChainKind,
    /// Engagement ID (present for `evidence`).
    pub engagement_id: Option<EngagementId>,
    /// Checkpointed sequence number.
    pub checkpoint_seq: u64,
    /// Checkpointed link hash.
    pub checkpoint_hash: Digest32,
    /// Signer Ed25519 public key hex.
    pub signer_key_hex: String,
    /// Ed25519 signature hex over framed `corro.chain.expiry-checkpoint.v1` digest.
    pub signature_hex: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}
