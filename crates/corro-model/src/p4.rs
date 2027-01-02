//! Phase P4 domain types: fleet agent, runtime detection & incidents,
//! governed defensive response, read-only cloud posture, and data governance
//! (`P4.1`–`P4.5`, `INV-75..INV-84`, `INV-92`, `INV-104`, `R-7`, `C17..C20`, `C24`).

use semver::Version;
use serde::{Deserialize, Serialize};

/// Default per-engagement burst limit for deterministic runtime correlation (`INV-79`).
pub const DEFAULT_CORRELATION_STORM_LIMIT: usize = 500;

/// Seven-year custody floor (`P2555D` = 2555 * 86400s) for whole-chain expiry (`INV-104`).
pub const SEVEN_YEARS_SECONDS: i64 = 2555 * 86_400;

/// Closed allowlist of cloud posture read-only operations (`INV-84`).
pub const READ_ONLY_CLOUD_OPERATIONS: &[&str] = &[
    "read_iam_policies",
    "read_storage_encryption",
    "read_network_exposure",
    "read_logging_status",
];

/// Returns `true` strictly for allowlisted read-only cloud posture operations (`INV-84`).
pub fn is_read_only_cloud_operation(name: &str) -> bool {
    READ_ONLY_CLOUD_OPERATIONS.contains(&name)
}

/// Checks whether `candidate` is strictly older than `current` (downgrade prevention, `INV-77`).
pub fn is_version_downgrade(current: &str, candidate: &str) -> Option<bool> {
    let cur = Version::parse(current).ok()?;
    let cand = Version::parse(candidate).ok()?;
    Some(cand < cur)
}

/// Checks whether `version` is strictly below `floor` (`INV-75`).
pub fn is_version_below_floor(version: &str, floor: &str) -> Option<bool> {
    let ver = Version::parse(version).ok()?;
    let flr = Version::parse(floor).ok()?;
    Some(ver < flr)
}

/// Fleet agent status (`INV-75`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentStatus {
    /// Enrolled with active unrevoked certificate.
    Active,
    /// Certificate revoked; fail-closed rejection on subsequent RPCs.
    Revoked,
    /// Below version floor or heartbeat stale.
    Stale,
}

impl AgentStatus {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Stale => "stale",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "revoked" => Some(Self::Revoked),
            "stale" => Some(Self::Stale),
            _ => None,
        }
    }
}

/// Canary rollout plan state (`INV-77`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RolloutState {
    /// Active only for canary group(s).
    Canary,
    /// Manually paused pending operator review; may resume or halt.
    Paused,
    /// Promoted after healthy canary verification.
    Promoted,
    /// Halted automatically or manually due to unhealthy signal.
    Halted,
}

impl RolloutState {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Paused => "paused",
            Self::Promoted => "promoted",
            Self::Halted => "halted",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "canary" => Some(Self::Canary),
            "paused" => Some(Self::Paused),
            "promoted" => Some(Self::Promoted),
            "halted" => Some(Self::Halted),
            _ => None,
        }
    }
}

/// Event-sourced detection severity / incident risk band (`C18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignalSeverity {
    /// Informational signal.
    Info,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
}

impl SignalSeverity {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// Event-sourced incident lifecycle state (`C18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IncidentState {
    /// Initial detection correlation report.
    Reported,
    /// Operator acknowledged.
    Acknowledged,
    /// Active investigation.
    UnderInvestigation,
    /// Contained.
    Contained,
    /// Eradicated.
    Eradicated,
    /// Recovered.
    Recovered,
    /// Closed (may reopen to `UnderInvestigation`).
    Closed,
}

impl IncidentState {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reported => "reported",
            Self::Acknowledged => "acknowledged",
            Self::UnderInvestigation => "under-investigation",
            Self::Contained => "contained",
            Self::Eradicated => "eradicated",
            Self::Recovered => "recovered",
            Self::Closed => "closed",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "reported" => Some(Self::Reported),
            "acknowledged" => Some(Self::Acknowledged),
            "under-investigation" => Some(Self::UnderInvestigation),
            "contained" => Some(Self::Contained),
            "eradicated" => Some(Self::Eradicated),
            "recovered" => Some(Self::Recovered),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }

    /// Explicit transition graph; rejects arbitrary jumps (`C18`).
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Reported, Self::Acknowledged)
                | (Self::Reported, Self::UnderInvestigation)
                | (Self::Acknowledged, Self::UnderInvestigation)
                | (Self::UnderInvestigation, Self::Contained)
                | (Self::UnderInvestigation, Self::Closed)
                | (Self::Contained, Self::Eradicated)
                | (Self::Eradicated, Self::Recovered)
                | (Self::Recovered, Self::Closed)
                | (Self::Recovered, Self::UnderInvestigation)
                | (Self::Closed, Self::UnderInvestigation)
        )
    }

    /// Returns `true` when moving back into investigation from `Recovered` or `Closed`.
    pub const fn is_reopen(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Recovered, Self::UnderInvestigation) | (Self::Closed, Self::UnderInvestigation)
        )
    }
}

/// Predefined defensive response operations (`C19`, `INV-81`): zero arbitrary commands or shells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseActionKind {
    /// Isolate a disposable test network fixture.
    IsolateNetworkFixture,
    /// Quarantine an artifact fixture.
    QuarantineArtifactFixture,
    /// Stop a synthetic process fixture.
    StopProcessFixture,
}

impl ResponseActionKind {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IsolateNetworkFixture => "isolate-network-fixture",
            Self::QuarantineArtifactFixture => "quarantine-artifact-fixture",
            Self::StopProcessFixture => "stop-process-fixture",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "isolate-network-fixture" => Some(Self::IsolateNetworkFixture),
            "quarantine-artifact-fixture" => Some(Self::QuarantineArtifactFixture),
            "stop-process-fixture" => Some(Self::StopProcessFixture),
            _ => None,
        }
    }

    /// Mandatory typed reversal paired with this defensive operation (`INV-81`).
    pub const fn required_reversal(self) -> ResponseReversalKind {
        match self {
            Self::IsolateNetworkFixture => ResponseReversalKind::RestoreNetworkFixture,
            Self::QuarantineArtifactFixture => ResponseReversalKind::RestoreArtifactFixture,
            Self::StopProcessFixture => ResponseReversalKind::RestartProcessFixture,
        }
    }
}

/// Mandatory typed reversals paired 1:1 with [`ResponseActionKind`] (`INV-81`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseReversalKind {
    /// Restore isolated network fixture.
    RestoreNetworkFixture,
    /// Restore quarantined artifact fixture.
    RestoreArtifactFixture,
    /// Restart stopped process fixture.
    RestartProcessFixture,
}

impl ResponseReversalKind {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RestoreNetworkFixture => "restore-network-fixture",
            Self::RestoreArtifactFixture => "restore-artifact-fixture",
            Self::RestartProcessFixture => "restart-process-fixture",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "restore-network-fixture" => Some(Self::RestoreNetworkFixture),
            "restore-artifact-fixture" => Some(Self::RestoreArtifactFixture),
            "restart-process-fixture" => Some(Self::RestartProcessFixture),
            _ => None,
        }
    }
}

/// Blast-radius classification for defensive response actions (`C19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseBlastRadius {
    /// Single isolated fixture.
    SingleFixture,
    /// Small bounded fixture service group.
    ServiceGroupFixture,
}

impl ResponseBlastRadius {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleFixture => "single-fixture",
            Self::ServiceGroupFixture => "service-group-fixture",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "single-fixture" => Some(Self::SingleFixture),
            "service-group-fixture" => Some(Self::ServiceGroupFixture),
            _ => None,
        }
    }
}

/// Reversibility classification for defensive response actions (`C19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseReversibility {
    /// Fully reversible via paired reversal action.
    Reversible,
    /// Reversible with possible transient disruption noted.
    PartiallyReversible,
}

impl ResponseReversibility {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reversible => "reversible",
            Self::PartiallyReversible => "partially-reversible",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "reversible" => Some(Self::Reversible),
            "partially-reversible" => Some(Self::PartiallyReversible),
            _ => None,
        }
    }
}

/// Governed response lifecycle distinguishing `Applied` from `Verified` (`INV-82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseState {
    /// Proposed awaiting approval.
    Proposed,
    /// Approved under a captured halt fence epoch.
    Approved,
    /// Applied to fixture target (NOT yet verified!).
    Applied,
    /// Independently verified after apply.
    Verified,
    /// Failed cleanly.
    Failed,
    /// Reverted via paired typed reversal.
    RolledBack,
    /// Ambiguous outcome requiring human operator resolution.
    ManualInterventionRequired,
}

impl ResponseState {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Approved => "approved",
            Self::Applied => "applied",
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::RolledBack => "rolled-back",
            Self::ManualInterventionRequired => "manual-intervention-required",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "proposed" => Some(Self::Proposed),
            "approved" => Some(Self::Approved),
            "applied" => Some(Self::Applied),
            "verified" => Some(Self::Verified),
            "failed" => Some(Self::Failed),
            "rolled-back" => Some(Self::RolledBack),
            "manual-intervention-required" => Some(Self::ManualInterventionRequired),
            _ => None,
        }
    }
}

/// Cloud posture check result status (`C20`, `INV-84`, `INV-100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloudCheckStatus {
    /// Rule satisfied with complete snapshot evidence.
    Pass,
    /// Posture misconfiguration detected.
    Fail,
    /// Missing/incomplete evidence; never reported as pass (`INV-100`).
    Unknown,
}

impl CloudCheckStatus {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Cloud posture snapshot coverage disclosure (`C20`, `INV-100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloudCoverageStatus {
    /// All allowlisted resources inspected.
    Complete,
    /// Partial snapshot coverage.
    Partial,
    /// Unknown/incomplete coverage.
    Unknown,
}

impl CloudCoverageStatus {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "complete" => Some(Self::Complete),
            "partial" => Some(Self::Partial),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Projection-only erasure request state (`INV-92`, `C24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErasureState {
    /// Pending / retryable after interruption.
    Pending,
    /// Derived projection rows erased; evidence/audit chains untouched.
    Completed,
    /// Blocked fail-closed by active legal hold or hold-check error.
    BlockedHold,
    /// Failed before completion; safe to retry idempotently.
    Failed,
}

impl ErasureState {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::BlockedHold => "blocked-hold",
            Self::Failed => "failed",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(Self::Pending),
            "completed" => Some(Self::Completed),
            "blocked-hold" => Some(Self::BlockedHold),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Chain kind eligible for 7-year whole-chain expiry via signed tombstone (`INV-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChainKind {
    /// Per-engagement evidence chain.
    Evidence,
    /// Per-boundary audit chain.
    Audit,
}

impl ChainKind {
    /// Canonical database/wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Audit => "audit",
        }
    }

    /// Parses canonical text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "evidence" => Some(Self::Evidence),
            "audit" => Some(Self::Audit),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_allowlist_permits_only_read_only_ops() {
        assert!(is_read_only_cloud_operation("read_iam_policies"));
        assert!(is_read_only_cloud_operation("read_logging_status"));
        assert!(!is_read_only_cloud_operation("delete_bucket"));
        assert!(!is_read_only_cloud_operation("put_bucket_policy"));
    }

    #[test]
    fn semver_downgrade_and_floor_checks() {
        assert_eq!(is_version_downgrade("1.2.0", "1.1.9"), Some(true));
        assert_eq!(is_version_downgrade("1.2.0", "1.2.0"), Some(false));
        assert_eq!(is_version_downgrade("1.2.0", "1.3.0"), Some(false));
        assert_eq!(is_version_below_floor("1.0.9", "1.1.0"), Some(true));
        assert_eq!(is_version_below_floor("1.1.0", "1.1.0"), Some(false));
        assert_eq!(is_version_downgrade("bad", "1.0.0"), None);
    }

    #[test]
    fn incident_graph_and_response_reversals_are_strict() {
        assert!(IncidentState::Reported.can_transition_to(IncidentState::Acknowledged));
        assert!(!IncidentState::Reported.can_transition_to(IncidentState::Closed));
        assert!(IncidentState::Closed.can_transition_to(IncidentState::UnderInvestigation));
        assert!(IncidentState::Closed.is_reopen(IncidentState::UnderInvestigation));
        assert_eq!(
            ResponseActionKind::IsolateNetworkFixture.required_reversal(),
            ResponseReversalKind::RestoreNetworkFixture
        );
    }
}
