//! Phase P3 defensive governance workflow & offline synthetic simulation stored
//! record types (`P3.1`–`P3.3`, `INV-65..INV-73`, `INV-83`, `R-7`, `R-18`).

use corro_model::{
    ClearanceId, ClearanceLevel, Digest32, DisruptionLevel, EngagementId, GovApprovalId,
    GovPolicyId, GovProposalId, GovernanceRiskClass, HaltEventId, LegalSignoffId, LegalTemplateId,
    PrincipalId, ProposalStatus, ResumeAuthId, SimulationEventId, SimulationRunId, UtcTimestamp,
};

/// Abstract defensive governance policy entry (`INV-65`, `INV-66`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovPolicyEntryRecord {
    /// Entry identifier (`gpl-…`).
    pub id: GovPolicyId,
    /// Stable abstract policy code.
    pub code: String,
    /// Human-readable description.
    pub description: String,
    /// Read-only flag.
    pub read_only: bool,
    /// Disruption level.
    pub disruption_level: DisruptionLevel,
    /// Reversibility flag.
    pub reversible: bool,
    /// Prohibited flag (unapprovable under any role/clearance).
    pub prohibited: bool,
    /// Mechanically derived risk class.
    pub risk_class: GovernanceRiskClass,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Versioned legal documentation template record (`INV-71`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalTemplateRecord {
    /// Template identifier (`ltp-…`).
    pub id: LegalTemplateId,
    /// Version string.
    pub version: String,
    /// SHA-256 hash of template text.
    pub content_sha256: Digest32,
    /// Whether genuine external legal counsel review occurred (`false` fails closed!).
    pub counsel_reviewed: bool,
    /// Optional external counsel reference.
    pub counsel_ref: Option<String>,
    /// Revocation timestamp if revoked.
    pub revoked_at: Option<UtcTimestamp>,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Legal sign-off binding a template to an engagement (`INV-71`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalSignoffRecord {
    /// Sign-off identifier (`lsg-…`).
    pub id: LegalSignoffId,
    /// Referenced template ID.
    pub template_id: LegalTemplateId,
    /// Bound engagement ID.
    pub engagement_id: EngagementId,
    /// Signing human principal.
    pub signed_by: PrincipalId,
    /// Sign-off timestamp.
    pub signed_at: UtcTimestamp,
    /// Expiry timestamp.
    pub expires_at: UtcTimestamp,
}

/// Engagement clearance record (`INV-69`, `INV-71`, `INV-93`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearanceRecord {
    /// Clearance identifier (`clr-…`).
    pub id: ClearanceId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Clearance level (`lab`, `owned-production`, `third-party-or-cloud`).
    pub level: ClearanceLevel,
    /// Narrow-only risk cap (`low`, `medium`, `high`).
    pub risk_cap: GovernanceRiskClass,
    /// Optional legal sign-off ID (required for production/third-party).
    pub legal_signoff_id: Option<LegalSignoffId>,
    /// Granting principal.
    pub granted_by: PrincipalId,
    /// Grant timestamp.
    pub granted_at: UtcTimestamp,
    /// Expiry timestamp.
    pub expires_at: UtcTimestamp,
}

/// Governance proposal (strictly simulated/metadata only; zero executor attached).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovProposalRecord {
    /// Proposal identifier (`gpr-…`).
    pub id: GovProposalId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Referenced abstract policy entry.
    pub policy_entry_id: GovPolicyId,
    /// Symbolic target reference (bare IPs rejected at proposal, `INV-72`).
    pub target_ref: String,
    /// SHA-256 of canonical target string.
    pub target_sha256: Digest32,
    /// Mechanically derived risk class.
    pub risk_class: GovernanceRiskClass,
    /// Requested clearance level.
    pub clearance_level: ClearanceLevel,
    /// Window start timestamp (`INV-6`).
    pub window_start: UtcTimestamp,
    /// Window end timestamp (`INV-6`).
    pub window_end: UtcTimestamp,
    /// RoE completeness metadata flag (`INV-8`).
    pub roe_complete: bool,
    /// Current lifecycle status.
    pub status: ProposalStatus,
    /// Deterministic refusal code when `status == Refused`.
    pub refusal_code: Option<String>,
    /// Sealed evidence link sequence number (`INV-70`).
    pub approval_evidence_seq: Option<u64>,
    /// Non-removable simulation marker (`true`).
    pub is_simulated: bool,
    /// Proposing principal.
    pub proposed_by: PrincipalId,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Single-use human approval bound to `(proposal, policy_entry, target_sha256)` (`INV-67`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovApprovalRecord {
    /// Approval identifier (`gap-…`).
    pub id: GovApprovalId,
    /// Proposal identifier.
    pub proposal_id: GovProposalId,
    /// Policy entry identifier.
    pub policy_entry_id: GovPolicyId,
    /// Target digest binding.
    pub target_sha256: Digest32,
    /// Approving human principal.
    pub approver_id: PrincipalId,
    /// Role label recorded at approval time.
    pub approver_role: String,
    /// Whether this single-use approval has been consumed.
    pub consumed: bool,
    /// Optional sealed evidence link sequence number.
    pub evidence_seq: Option<u64>,
    /// Approval timestamp.
    pub approved_at: UtcTimestamp,
    /// Expiry timestamp.
    pub expires_at: UtcTimestamp,
}

/// Kill-switch halt event (`R-7`, `INV-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltEventRecord {
    /// Halt identifier (`hlt-…`).
    pub id: HaltEventId,
    /// Strictly monotonic halt epoch (`>= 1`).
    pub epoch: u64,
    /// Reason for halt.
    pub reason: String,
    /// Acting principal.
    pub halted_by: PrincipalId,
    /// Halt timestamp.
    pub halted_at: UtcTimestamp,
}

/// Governed monotonic resume authorization (`R-7`, `INV-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeAuthRecord {
    /// Resume identifier (`rsm-…`).
    pub id: ResumeAuthId,
    /// Referenced halt event ID.
    pub halt_event_id: HaltEventId,
    /// Strictly monotonic resume epoch matching halt epoch (`>= 1`).
    pub resume_epoch: u64,
    /// Explicit resume rationale.
    pub reason: String,
    /// Authorizing human principal.
    pub authorized_by: PrincipalId,
    /// Timestamp.
    pub authorized_at: UtcTimestamp,
}

/// Segregated offline synthetic simulation run (`R-18`: ALWAYS `is_simulated = true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationRunRecord {
    /// Run identifier (`sim-…`).
    pub id: SimulationRunId,
    /// Engagement identifier.
    pub engagement_id: EngagementId,
    /// Deterministic PRNG/fixture seed.
    pub seed: i64,
    /// Always `true`.
    pub is_simulated: bool,
    /// Number of synthetic events processed.
    pub event_count: u64,
    /// Whether run was halted via kill switch.
    pub halted: bool,
    /// Completion timestamp (used for 90-day synthetic capture purge).
    pub completed_at: Option<UtcTimestamp>,
    /// Synthetic capture body (cleared after 90 days post-completion while keeping hash).
    pub capture_content: Option<String>,
    /// Retained SHA-256 hash of `capture_content`.
    pub capture_sha256: Option<Digest32>,
    /// Timestamp when `capture_content` was purged.
    pub capture_purged_at: Option<UtcTimestamp>,
    /// Canonical JSON summary (includes `"is_simulated":true`).
    pub summary_jcs: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Segregated offline synthetic simulation event (`R-18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationEventRecord {
    /// Event identifier (`sev-…`).
    pub id: SimulationEventId,
    /// Parent simulation run ID.
    pub simulation_run_id: SimulationRunId,
    /// 1-based sequence within run.
    pub seq: u64,
    /// Event kind.
    pub event_kind: String,
    /// Evaluation outcome.
    pub outcome: String,
    /// Optional refusal code.
    pub refusal_code: Option<String>,
    /// Always `true`.
    pub is_simulated: bool,
    /// Canonical JSON payload.
    pub payload_jcs: String,
    /// Synthetic occurrence timestamp.
    pub occurred_at: UtcTimestamp,
}
