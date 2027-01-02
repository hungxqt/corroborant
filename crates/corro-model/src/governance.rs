//! Phase P3 defensive governance workflow & offline synthetic simulation domain model
//! (`P3.1`–`P3.3`, `INV-65..INV-73`, `INV-83`, `R-7`, `R-18`).
//!
//! Strictly defensive: zero offensive execution payloads, adapters, or targets.
//! Active offensive `C16b` capabilities are explicitly excluded from scope.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Retention period in days for synthetic `offensive-capture` content purge (`INV-104`, `P3.3`).
pub const SYNTHETIC_CAPTURE_RETENTION_DAYS: i64 = 90;

/// Disruption level of an abstract governance policy entry (`INV-66`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisruptionLevel {
    /// No operational disruption.
    None,
    /// Low reversible disruption.
    Low,
    /// Medium disruption.
    Medium,
    /// High disruption.
    High,
}

impl DisruptionLevel {
    /// Stable string form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses a stored disruption level.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// Mechanically derived risk classification (`INV-66`); cannot be manually downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GovernanceRiskClass {
    /// Single human approval not required beyond policy check (lab) / standard review.
    Low,
    /// Requires one independent human approval.
    Medium,
    /// Requires two distinct human approvals (`INV-67`).
    High,
    /// Unapprovable under any clearance or role (`INV-66`).
    Prohibited,
}

impl GovernanceRiskClass {
    /// Stable string form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Prohibited => "prohibited",
        }
    }

    /// Parses a stored risk class.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "prohibited" => Some(Self::Prohibited),
            _ => None,
        }
    }

    /// Mechanically classifies an abstract policy entry (`INV-66`).
    pub const fn classify(
        read_only: bool,
        disruption: DisruptionLevel,
        reversible: bool,
        prohibited: bool,
    ) -> Self {
        if prohibited {
            return Self::Prohibited;
        }
        if !reversible {
            return Self::High;
        }
        match (read_only, disruption) {
            (true, DisruptionLevel::None) => Self::Low,
            (_, DisruptionLevel::High) => Self::High,
            (_, DisruptionLevel::Medium) => Self::Medium,
            (_, DisruptionLevel::None | DisruptionLevel::Low) => Self::Low,
        }
    }

    /// Number of distinct human approvals required (`INV-67`).
    pub const fn required_approvals(self) -> usize {
        match self {
            Self::Low => 1,
            Self::Medium => 1,
            Self::High => 2,
            Self::Prohibited => usize::MAX,
        }
    }
}

/// Three-level governance clearance (`INV-71`, `INV-93`, `INV-103`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClearanceLevel {
    /// Level 1: isolated synthetic lab only.
    Lab,
    /// Level 2: owned production metadata — requires team server (`production-requires-team-server`).
    OwnedProduction,
    /// Level 3: third-party / cloud — requires team server + external legal counsel review.
    ThirdPartyOrCloud,
}

impl ClearanceLevel {
    /// Stable string form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lab => "lab",
            Self::OwnedProduction => "owned-production",
            Self::ThirdPartyOrCloud => "third-party-or-cloud",
        }
    }

    /// Parses a stored clearance level.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "lab" => Some(Self::Lab),
            "owned-production" => Some(Self::OwnedProduction),
            "third-party-or-cloud" => Some(Self::ThirdPartyOrCloud),
            _ => None,
        }
    }

    /// True if production team-server mode is mandatory (`INV-93`, `INV-103`).
    pub const fn requires_team_server(self) -> bool {
        !matches!(self, Self::Lab)
    }

    /// True if external legal counsel review metadata is required (`INV-71`).
    pub const fn requires_legal_counsel(self) -> bool {
        !matches!(self, Self::Lab)
    }
}

/// Proposal lifecycle status (`P3.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalStatus {
    /// Submitted and awaiting governance evaluation / approvals.
    Proposed,
    /// Refused by the ordered cheapest-refusal-first governance gate (`INV-73`).
    Refused,
    /// Approved by the governance gate (NO executable action attached!).
    Approved,
    /// Halted via the kill-switch fence (`R-7`, `INV-83`).
    Halted,
    /// Synthetic run completed.
    Completed,
}

impl ProposalStatus {
    /// Stable string form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Refused => "refused",
            Self::Approved => "approved",
            Self::Halted => "halted",
            Self::Completed => "completed",
        }
    }

    /// Parses a stored proposal status.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "proposed" => Some(Self::Proposed),
            "refused" => Some(Self::Refused),
            "approved" => Some(Self::Approved),
            "halted" => Some(Self::Halted),
            "completed" => Some(Self::Completed),
            _ => None,
        }
    }
}

/// Returns `true` when `target` is a bare IPv4 or IPv6 literal (`INV-72`: refused at proposal).
pub fn is_bare_ip_target(target: &str) -> bool {
    let trimmed = target.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    stripped.parse::<IpAddr>().is_ok()
}

/// Non-removable simulation envelope (`R-18`): simulated records can never be
/// unwrapped into authoritative findings, evidence, or client reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationBanner {
    /// Always `true`; checked on deserialize.
    pub is_simulated: bool,
    /// Fixed human-visible label (`"SIMULATED"`).
    pub label: String,
}

impl Default for SimulationBanner {
    fn default() -> Self {
        Self {
            is_simulated: true,
            label: "SIMULATED".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mechanical_risk_class_cannot_be_downgraded_and_prohibited_is_unapprovable() {
        assert_eq!(
            GovernanceRiskClass::classify(true, DisruptionLevel::None, true, false),
            GovernanceRiskClass::Low
        );
        assert_eq!(
            GovernanceRiskClass::classify(false, DisruptionLevel::Medium, true, false),
            GovernanceRiskClass::Medium
        );
        assert_eq!(
            GovernanceRiskClass::classify(true, DisruptionLevel::None, false, false),
            GovernanceRiskClass::High
        );
        assert_eq!(
            GovernanceRiskClass::classify(true, DisruptionLevel::None, true, true),
            GovernanceRiskClass::Prohibited
        );
        assert_eq!(GovernanceRiskClass::High.required_approvals(), 2);
        assert_eq!(
            GovernanceRiskClass::Prohibited.required_approvals(),
            usize::MAX
        );
    }

    #[test]
    fn detects_bare_ip_literals_strictly() {
        assert!(is_bare_ip_target("10.0.0.1"));
        assert!(is_bare_ip_target("::1"));
        assert!(is_bare_ip_target("[2001:db8::1]"));
        assert!(!is_bare_ip_target("synthetic-lab-service"));
        assert!(!is_bare_ip_target("app.example.invalid"));
    }
}
