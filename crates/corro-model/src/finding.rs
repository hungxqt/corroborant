//! Findings lifecycle domain model (INV-37..INV-40, INV-64, R-2..R-5).
//!
//! Triage status follows the explicit state graph of proposal §11 #6 with no
//! `any -> any` shortcuts. `not-reproduced` is a distinct status and is never
//! conflated with `accepted-not-a-problem` (R-5). Remediation lifecycle is
//! tracked independently of triage status (INV-64).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::risk::{Reachability, Severity};

/// Closed set of finding kinds (C8, INV-39).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingKind {
    /// Software-composition dependency vulnerability.
    Dependency,
    /// Reconnaissance observation.
    Reconnaissance,
    /// Exploitation finding (always requires the proof confidence bar, INV-39).
    Exploitation,
    /// Manually authored finding.
    Manual,
    /// First-party static-analysis finding.
    StaticAnalysis,
    /// Redacted secret-detection finding.
    Secret,
    /// Infrastructure-as-code misconfiguration.
    Misconfiguration,
    /// Cloud-posture finding.
    CloudPosture,
    /// Dynamic analysis finding.
    Dynamic,
    /// Runtime threat detection.
    RuntimeThreat,
    /// Analytical hypothesis.
    Hypothesis,
    /// Code quality or reliability issue.
    Quality,
    /// Imported data shown for display only; always refused by the confirmation gate (INV-39).
    ImportedDisplayOnly,
}

impl FindingKind {
    /// Every recognized finding kind.
    pub const ALL: &'static [Self] = &[
        Self::Dependency,
        Self::Reconnaissance,
        Self::Exploitation,
        Self::Manual,
        Self::StaticAnalysis,
        Self::Secret,
        Self::Misconfiguration,
        Self::CloudPosture,
        Self::Dynamic,
        Self::RuntimeThreat,
        Self::Hypothesis,
        Self::Quality,
        Self::ImportedDisplayOnly,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dependency => "dependency",
            Self::Reconnaissance => "reconnaissance",
            Self::Exploitation => "exploitation",
            Self::Manual => "manual",
            Self::StaticAnalysis => "static-analysis",
            Self::Secret => "secret",
            Self::Misconfiguration => "misconfiguration",
            Self::CloudPosture => "cloud-posture",
            Self::Dynamic => "dynamic",
            Self::RuntimeThreat => "runtime-threat",
            Self::Hypothesis => "hypothesis",
            Self::Quality => "quality",
            Self::ImportedDisplayOnly => "imported-display-only",
        }
    }

    /// Parses a stored kind name. Unknown strings return `None` (refused by INV-39).
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == text)
    }

    /// Whether confirming this kind always requires the proof-class confidence bar (INV-39).
    pub const fn requires_proof_bar(self) -> bool {
        matches!(self, Self::Exploitation)
    }

    /// Whether this kind exists strictly for display and may never be confirmed or published (INV-39).
    pub const fn is_display_only(self) -> bool {
        matches!(self, Self::ImportedDisplayOnly)
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Finding classification controlling aggregate counts (C8).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum FindingClass {
    /// Actionable third-party issue (e.g. vulnerable dependency).
    #[default]
    ActionableThirdParty,
    /// Actionable first-party issue (e.g. SAST, secret, IaC).
    ActionableFirstParty,
    /// Informational or historical record; excluded from actionable totals.
    InformationalHistorical,
}

impl FindingClass {
    /// Every class.
    pub const ALL: &'static [Self] = &[
        Self::ActionableThirdParty,
        Self::ActionableFirstParty,
        Self::InformationalHistorical,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActionableThirdParty => "actionable-third-party",
            Self::ActionableFirstParty => "actionable-first-party",
            Self::InformationalHistorical => "informational-historical",
        }
    }

    /// Parses a stored class name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == text)
    }

    /// Whether this class counts toward actionable finding totals.
    pub const fn counts_in_totals(self) -> bool {
        !matches!(self, Self::InformationalHistorical)
    }
}

impl fmt::Display for FindingClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit triage lifecycle (proposal §11 #6, INV-38, R-3, R-5).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum TriageStatus {
    /// Newly discovered finding awaiting triage.
    #[default]
    New,
    /// Under active analyst investigation.
    Triaging,
    /// Confirmed through the shared confirmation gate (INV-39).
    Confirmed,
    /// Verified remediated (terminal until reopened).
    Remediated,
    /// Accepted as not a problem / false positive (terminal until reopened).
    AcceptedNotAProblem,
    /// Reopened after leaving a terminal state (increments `reopen_count`).
    Reopened,
    /// Re-test did not reproduce the issue; distinct from `AcceptedNotAProblem` (R-5).
    NotReproduced,
}

impl TriageStatus {
    /// Every triage status.
    pub const ALL: &'static [Self] = &[
        Self::New,
        Self::Triaging,
        Self::Confirmed,
        Self::Remediated,
        Self::AcceptedNotAProblem,
        Self::Reopened,
        Self::NotReproduced,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Triaging => "triaging",
            Self::Confirmed => "confirmed",
            Self::Remediated => "remediated",
            Self::AcceptedNotAProblem => "accepted-not-a-problem",
            Self::Reopened => "reopened",
            Self::NotReproduced => "not-reproduced",
        }
    }

    /// Parses a stored status name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == text)
    }

    /// Whether this status is terminal (`remediated` or `accepted-not-a-problem`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Remediated | Self::AcceptedNotAProblem)
    }

    /// Closed state-graph predicate (R-3, INV-38). Self-transitions are rejected.
    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::New => matches!(
                next,
                Self::Triaging | Self::Confirmed | Self::AcceptedNotAProblem | Self::NotReproduced
            ),
            Self::Triaging => matches!(
                next,
                Self::Confirmed | Self::AcceptedNotAProblem | Self::NotReproduced
            ),
            Self::Confirmed => matches!(
                next,
                Self::Remediated | Self::AcceptedNotAProblem | Self::NotReproduced
            ),
            Self::NotReproduced => {
                matches!(
                    next,
                    Self::Triaging | Self::Confirmed | Self::AcceptedNotAProblem
                )
            }
            // Leaving a terminal state MUST go through Reopened so reopen_count increments.
            Self::Remediated | Self::AcceptedNotAProblem => matches!(next, Self::Reopened),
            Self::Reopened => matches!(
                next,
                Self::Triaging
                    | Self::Confirmed
                    | Self::Remediated
                    | Self::AcceptedNotAProblem
                    | Self::NotReproduced
            ),
        }
    }

    /// Whether transitioning from `self` to `next` increments the reopen counter (INV-38).
    pub const fn increments_reopen(self, next: Self) -> bool {
        self.is_terminal() && matches!(next, Self::Reopened)
    }
}

impl fmt::Display for TriageStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Independent remediation lifecycle (INV-64).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationStatus {
    /// Not yet fixed.
    #[default]
    Open,
    /// Remediation in progress.
    BeingFixed,
    /// Fixed awaiting or after verification.
    Fixed,
    /// Governed risk acceptance with future expiry (INV-64).
    RiskAccepted,
}

impl RemediationStatus {
    /// Every remediation status.
    pub const ALL: &'static [Self] = &[
        Self::Open,
        Self::BeingFixed,
        Self::Fixed,
        Self::RiskAccepted,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::BeingFixed => "being-fixed",
            Self::Fixed => "fixed",
            Self::RiskAccepted => "risk-accepted",
        }
    }

    /// Parses a stored remediation status.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == text)
    }

    /// Closed remediation transition predicate (self-transitions rejected).
    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Open => matches!(next, Self::BeingFixed | Self::Fixed | Self::RiskAccepted),
            Self::BeingFixed => matches!(next, Self::Open | Self::Fixed | Self::RiskAccepted),
            Self::Fixed | Self::RiskAccepted => matches!(next, Self::Open),
        }
    }
}

impl fmt::Display for RemediationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Individual re-test outcome (INV-40, R-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RetestOutcome {
    /// Issue confirmed fixed.
    Remediated,
    /// Issue reproduced; must pass the shared confirmation gate (INV-40, R-4).
    Reproduced,
    /// Issue was not reproduced (distinct from `AcceptedNotAProblem`, R-5).
    NotReproduced,
}

impl RetestOutcome {
    /// Every re-test outcome.
    pub const ALL: &'static [Self] = &[Self::Remediated, Self::Reproduced, Self::NotReproduced];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remediated => "remediated",
            Self::Reproduced => "reproduced",
            Self::NotReproduced => "not-reproduced",
        }
    }

    /// Parses a stored re-test outcome.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|o| o.as_str() == text)
    }
}

impl fmt::Display for RetestOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic bounded finding priority score (`1..=100`, floored at `1`, C8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FindingPriority(u8);

impl FindingPriority {
    /// Computes priority from severity, reachability, KEV listing, and class.
    /// Unknown reachability never lowers urgency (same conservative rule as R-15).
    pub const fn compute(
        severity: Severity,
        reachability: Reachability,
        kev: bool,
        class: FindingClass,
    ) -> Self {
        let base: u16 = match severity {
            Severity::Critical => 70,
            Severity::High => 55,
            Severity::Medium => 35,
            Severity::Low => 18,
            Severity::None => 5,
        };
        let reach_bonus: u16 = match reachability {
            Reachability::Reachable => 15,
            Reachability::Unknown => 15,
            Reachability::NotReachable => 1,
        };
        let kev_bonus: u16 = if kev { 15 } else { 0 };
        let raw = match class {
            FindingClass::ActionableThirdParty | FindingClass::ActionableFirstParty => {
                base + reach_bonus + kev_bonus
            }
            FindingClass::InformationalHistorical => 1,
        };
        let clamped = if raw < 1 {
            1
        } else if raw > 100 {
            100
        } else {
            raw
        };
        Self(clamped as u8)
    }

    /// Raw score in `1..=100`.
    pub const fn score(self) -> u8 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_triage_graph_enforces_exact_edges_and_reopen_rule() {
        let allowed = [
            (TriageStatus::New, TriageStatus::Triaging),
            (TriageStatus::New, TriageStatus::Confirmed),
            (TriageStatus::New, TriageStatus::AcceptedNotAProblem),
            (TriageStatus::New, TriageStatus::NotReproduced),
            (TriageStatus::Triaging, TriageStatus::Confirmed),
            (TriageStatus::Triaging, TriageStatus::AcceptedNotAProblem),
            (TriageStatus::Triaging, TriageStatus::NotReproduced),
            (TriageStatus::Confirmed, TriageStatus::Remediated),
            (TriageStatus::Confirmed, TriageStatus::AcceptedNotAProblem),
            (TriageStatus::Confirmed, TriageStatus::NotReproduced),
            (TriageStatus::NotReproduced, TriageStatus::Triaging),
            (TriageStatus::NotReproduced, TriageStatus::Confirmed),
            (
                TriageStatus::NotReproduced,
                TriageStatus::AcceptedNotAProblem,
            ),
            (TriageStatus::Remediated, TriageStatus::Reopened),
            (TriageStatus::AcceptedNotAProblem, TriageStatus::Reopened),
            (TriageStatus::Reopened, TriageStatus::Triaging),
            (TriageStatus::Reopened, TriageStatus::Confirmed),
            (TriageStatus::Reopened, TriageStatus::Remediated),
            (TriageStatus::Reopened, TriageStatus::AcceptedNotAProblem),
            (TriageStatus::Reopened, TriageStatus::NotReproduced),
        ];

        for from in TriageStatus::ALL {
            for to in TriageStatus::ALL {
                let expect_ok = allowed.contains(&(*from, *to));
                assert_eq!(
                    from.can_transition_to(*to),
                    expect_ok,
                    "edge {from} -> {to} expected {expect_ok}"
                );
            }
        }
        assert!(TriageStatus::Remediated.increments_reopen(TriageStatus::Reopened));
        assert!(TriageStatus::AcceptedNotAProblem.increments_reopen(TriageStatus::Reopened));
        assert!(!TriageStatus::Confirmed.increments_reopen(TriageStatus::Remediated));
        assert_ne!(
            TriageStatus::NotReproduced,
            TriageStatus::AcceptedNotAProblem
        );
    }

    #[test]
    fn remediation_graph_and_kinds_round_trip() {
        assert!(RemediationStatus::Open.can_transition_to(RemediationStatus::BeingFixed));
        assert!(RemediationStatus::Fixed.can_transition_to(RemediationStatus::Open));
        assert!(!RemediationStatus::Fixed.can_transition_to(RemediationStatus::RiskAccepted));
        assert!(!RemediationStatus::Open.can_transition_to(RemediationStatus::Open));

        for kind in FindingKind::ALL {
            assert_eq!(FindingKind::parse(kind.as_str()), Some(*kind));
        }
        assert_eq!(FindingKind::parse("unknown-kind"), None);
        assert!(FindingKind::ImportedDisplayOnly.is_display_only());
        assert!(FindingKind::Exploitation.requires_proof_bar());
        assert!(!FindingKind::Dependency.requires_proof_bar());
    }

    #[test]
    fn priority_is_bounded_above_zero_and_unknown_reachability_does_not_lower_score() {
        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::None,
        ] {
            for kev in [false, true] {
                let reachable = FindingPriority::compute(
                    sev,
                    Reachability::Reachable,
                    kev,
                    FindingClass::ActionableThirdParty,
                );
                let unknown = FindingPriority::compute(
                    sev,
                    Reachability::Unknown,
                    kev,
                    FindingClass::ActionableThirdParty,
                );
                let not_reach = FindingPriority::compute(
                    sev,
                    Reachability::NotReachable,
                    kev,
                    FindingClass::ActionableThirdParty,
                );
                assert!(not_reach.score() >= 1 && reachable.score() <= 100);
                assert_eq!(unknown, reachable);
                assert!(unknown >= not_reach);
            }
        }
        assert_eq!(
            FindingPriority::compute(
                Severity::Critical,
                Reachability::Reachable,
                true,
                FindingClass::InformationalHistorical
            )
            .score(),
            1
        );
    }
}
