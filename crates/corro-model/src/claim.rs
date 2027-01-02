//! Closed typed AI/analytical claim model and fixed-point basis-point
//! confidence thresholds (P1.7, INV-1, INV-42..INV-45, R-17).

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::canon::to_canonical_bytes;
use crate::id::{ClaimId, EngagementId, FindingId, IdError};
use crate::risk::Severity;

/// Default minimum confidence threshold for standard claims (0.75 = 7500 bps).
pub const DEFAULT_STANDARD_BPS: u16 = 7_500;
/// Default minimum confidence threshold for proof-class claims (0.95 = 9500 bps).
pub const DEFAULT_PROOF_BPS: u16 = 9_500;
/// Default deterministic proof confidence score / maximum configurable bar (0.99 = 9900 bps).
pub const DETERMINISTIC_PROOF_BPS: u16 = 9_900;
/// Hard ceiling on configurable confidence thresholds (`INV-44`).
pub const MAX_CONFIGURABLE_BPS: u16 = 9_900;

/// Confidence class governing which threshold bar applies to a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimClass {
    /// Standard analytical claims (default floor 7500 bps).
    Standard,
    /// Proof-class claims (default floor 9500 bps).
    Proof,
    /// Deterministic proofs (9900 bps).
    DeterministicProof,
}

impl ClaimClass {
    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Proof => "proof",
            Self::DeterministicProof => "deterministic-proof",
        }
    }

    /// Built-in lower bound in basis points (`INV-44`: deployments may only raise).
    pub const fn floor_bps(self) -> u16 {
        match self {
            Self::Standard => DEFAULT_STANDARD_BPS,
            Self::Proof => DEFAULT_PROOF_BPS,
            Self::DeterministicProof => DETERMINISTIC_PROOF_BPS,
        }
    }
}

/// Validated deployment confidence threshold bars (`7500..=9900`, `9500..=9900`, `9900`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidenceBars {
    /// Standard claim bar (`>= 7500 && <= 9900`).
    pub standard_bps: u16,
    /// Proof claim bar (`>= 9500 && <= 9900 && >= standard_bps`).
    pub proof_bps: u16,
    /// Deterministic proof bar (must equal `9900`).
    pub deterministic_bps: u16,
}

impl Default for ConfidenceBars {
    fn default() -> Self {
        Self {
            standard_bps: DEFAULT_STANDARD_BPS,
            proof_bps: DEFAULT_PROOF_BPS,
            deterministic_bps: DETERMINISTIC_PROOF_BPS,
        }
    }
}

impl ConfidenceBars {
    /// Validates raise-only threshold constraints (`INV-44`).
    pub fn validate(
        standard_bps: u16,
        proof_bps: u16,
        deterministic_bps: u16,
    ) -> Result<Self, &'static str> {
        if !(DEFAULT_STANDARD_BPS..=MAX_CONFIGURABLE_BPS).contains(&standard_bps) {
            return Err("standard_bps must be within 7500..=9900");
        }
        if !(DEFAULT_PROOF_BPS..=MAX_CONFIGURABLE_BPS).contains(&proof_bps) {
            return Err("proof_bps must be within 9500..=9900");
        }
        if deterministic_bps != DETERMINISTIC_PROOF_BPS {
            return Err("deterministic_bps must equal 9900");
        }
        if standard_bps > proof_bps || proof_bps > deterministic_bps {
            return Err("confidence bars must be monotonically non-decreasing");
        }
        Ok(Self {
            standard_bps,
            proof_bps,
            deterministic_bps,
        })
    }

    /// Returns the bar applicable to `class`.
    pub const fn bar_for(self, class: ClaimClass) -> u16 {
        match class {
            ClaimClass::Standard => self.standard_bps,
            ClaimClass::Proof => self.proof_bps,
            ClaimClass::DeterministicProof => self.deterministic_bps,
        }
    }
}

/// Closed 10-variant typed claim payload (`INV-45`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ClaimPayload {
    /// Reachability claim referencing a finding and package.
    Reachability {
        /// Target finding.
        finding_id: FindingId,
        /// Target package PURL string.
        purl: String,
        /// Proposed reachability outcome (`reachable`, `not-reachable`, `undecided`).
        verdict: String,
        /// Supporting symbol or call path summary.
        rationale: String,
    },
    /// Static analysis claim.
    StaticAnalysis {
        /// Rule identifier.
        rule_id: String,
        /// Relative file path.
        path: String,
        /// 1-indexed line number.
        line: u32,
        /// Summary rationale.
        rationale: String,
    },
    /// Dynamic analysis claim (proof class).
    DynamicAnalysis {
        /// Target finding.
        finding_id: FindingId,
        /// Evidence link sequence backing reproduction.
        evidence_seq: u64,
        /// Summary rationale.
        rationale: String,
    },
    /// Threat assessment claim.
    ThreatAssessment {
        /// Optional finding reference.
        finding_id: Option<FindingId>,
        /// Asset or component subject.
        subject: String,
        /// Threat rationale.
        rationale: String,
    },
    /// Severity change proposal (proof class).
    SeverityChange {
        /// Target finding.
        finding_id: FindingId,
        /// Proposed severity level.
        proposed_severity: Severity,
        /// Justification.
        rationale: String,
    },
    /// Claim review comment / critique.
    ClaimReview {
        /// Target claim identifier.
        target_claim_id: ClaimId,
        /// Review stance (`support`, `challenge`, `insufficient-evidence`).
        stance: String,
        /// Review rationale.
        rationale: String,
    },
    /// VEX justification proposal.
    VexJustification {
        /// Target finding.
        finding_id: FindingId,
        /// VEX status (`not_affected`, `affected`, `under_investigation`, `fixed`).
        status: String,
        /// Optional justification code.
        justification: Option<String>,
        /// Rationale.
        rationale: String,
    },
    /// Non-authoritative risk summary proposal.
    RiskSummary {
        /// Target engagement.
        engagement_id: EngagementId,
        /// Summary text (redacted, bounded).
        summary: String,
    },
    /// Correlation note linking two findings.
    CorrelationNote {
        /// Primary finding.
        primary_finding_id: FindingId,
        /// Related finding.
        related_finding_id: FindingId,
        /// Relationship description.
        rationale: String,
    },
    /// Investigation note attached to a finding.
    InvestigationNote {
        /// Target finding.
        finding_id: FindingId,
        /// Note content (redacted, bounded).
        note: String,
    },
}

impl ClaimPayload {
    /// Stable kebab-case kind name.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Reachability { .. } => "reachability",
            Self::StaticAnalysis { .. } => "static-analysis",
            Self::DynamicAnalysis { .. } => "dynamic-analysis",
            Self::ThreatAssessment { .. } => "threat-assessment",
            Self::SeverityChange { .. } => "severity-change",
            Self::ClaimReview { .. } => "claim-review",
            Self::VexJustification { .. } => "vex-justification",
            Self::RiskSummary { .. } => "risk-summary",
            Self::CorrelationNote { .. } => "correlation-note",
            Self::InvestigationNote { .. } => "investigation-note",
        }
    }

    /// Confidence class enforced for this claim kind.
    pub const fn claim_class(&self) -> ClaimClass {
        match self {
            Self::DynamicAnalysis { .. } | Self::SeverityChange { .. } => ClaimClass::Proof,
            Self::Reachability { .. }
            | Self::StaticAnalysis { .. }
            | Self::ThreatAssessment { .. }
            | Self::ClaimReview { .. }
            | Self::VexJustification { .. }
            | Self::RiskSummary { .. }
            | Self::CorrelationNote { .. }
            | Self::InvestigationNote { .. } => ClaimClass::Standard,
        }
    }

    /// All 10 supported kind names.
    pub const ALL_KINDS: &'static [&'static str] = &[
        "reachability",
        "static-analysis",
        "dynamic-analysis",
        "threat-assessment",
        "severity-change",
        "claim-review",
        "vex-justification",
        "risk-summary",
        "correlation-note",
        "investigation-note",
    ];

    /// Strict structural validation beyond serde schema checks.
    pub fn validate(&self) -> Result<(), &'static str> {
        let non_empty_bounded = |s: &str, max: usize| {
            let t = s.trim();
            !t.is_empty() && t.len() <= max && !s.contains('\0')
        };
        match self {
            Self::Reachability {
                purl,
                verdict,
                rationale,
                ..
            } => {
                if !non_empty_bounded(purl, 512)
                    || !matches!(
                        verdict.as_str(),
                        "reachable" | "not-reachable" | "undecided"
                    )
                    || !non_empty_bounded(rationale, 2048)
                {
                    return Err("invalid reachability claim fields");
                }
            }
            Self::StaticAnalysis {
                rule_id,
                path,
                line,
                rationale,
            } => {
                if !non_empty_bounded(rule_id, 128)
                    || !non_empty_bounded(path, 512)
                    || *line == 0
                    || !non_empty_bounded(rationale, 2048)
                {
                    return Err("invalid static-analysis claim fields");
                }
            }
            Self::DynamicAnalysis {
                evidence_seq,
                rationale,
                ..
            } => {
                if *evidence_seq == 0 || !non_empty_bounded(rationale, 2048) {
                    return Err("invalid dynamic-analysis claim fields");
                }
            }
            Self::ThreatAssessment {
                subject, rationale, ..
            } => {
                if !non_empty_bounded(subject, 256) || !non_empty_bounded(rationale, 2048) {
                    return Err("invalid threat-assessment claim fields");
                }
            }
            Self::SeverityChange { rationale, .. } => {
                if !non_empty_bounded(rationale, 2048) {
                    return Err("invalid severity-change claim rationale");
                }
            }
            Self::ClaimReview {
                stance, rationale, ..
            } => {
                if !matches!(
                    stance.as_str(),
                    "support" | "challenge" | "insufficient-evidence"
                ) || !non_empty_bounded(rationale, 2048)
                {
                    return Err("invalid claim-review fields");
                }
            }
            Self::VexJustification {
                status, rationale, ..
            } => {
                if !matches!(
                    status.as_str(),
                    "not_affected" | "affected" | "under_investigation" | "fixed"
                ) || !non_empty_bounded(rationale, 2048)
                {
                    return Err("invalid vex-justification fields");
                }
            }
            Self::RiskSummary { summary, .. } => {
                if !non_empty_bounded(summary, 4096) {
                    return Err("invalid risk-summary text");
                }
            }
            Self::CorrelationNote {
                primary_finding_id,
                related_finding_id,
                rationale,
            } => {
                if primary_finding_id == related_finding_id || !non_empty_bounded(rationale, 2048) {
                    return Err("invalid correlation-note fields");
                }
            }
            Self::InvestigationNote { note, .. } => {
                if !non_empty_bounded(note, 4096) {
                    return Err("invalid investigation-note text");
                }
            }
        }
        Ok(())
    }

    /// Canonical JCS bytes of the payload.
    pub fn canonical_jcs(&self) -> Result<String, IdError> {
        let bytes = to_canonical_bytes(self)?;
        String::from_utf8(bytes).map_err(|_| IdError::Malformed {
            text: "non-utf8".to_owned(),
            prefix: "clm",
        })
    }

    /// Derives the deterministic [`ClaimId`] within `engagement`.
    pub fn derive_id(&self, engagement: &EngagementId, proposer: &str) -> Result<ClaimId, IdError> {
        ClaimId::derive(&json!({
            "engagement": engagement,
            "proposer": proposer,
            "payload": self,
        }))
    }
}

/// Lifecycle state of a claim (`Propose -> Verify -> Confirm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimStatus {
    /// Proposed; awaiting independent verification.
    Proposed,
    /// Independently verified (verifier != proposer) meeting threshold bar.
    Verified,
    /// Rejected during verification (below threshold or unsupported).
    Rejected,
    /// Confirmed by a distinct human principal via `ConfirmationGate`.
    Confirmed,
}

impl ClaimStatus {
    /// All states.
    pub const ALL: &'static [Self] = &[
        Self::Proposed,
        Self::Verified,
        Self::Rejected,
        Self::Confirmed,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Verified => "verified",
            Self::Rejected => "rejected",
            Self::Confirmed => "confirmed",
        }
    }

    /// Parses a stored status string.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_bars_reject_lowered_or_out_of_range_values() {
        assert!(ConfidenceBars::validate(7500, 9500, 9900).is_ok());
        assert!(ConfidenceBars::validate(8500, 9800, 9900).is_ok());
        assert!(ConfidenceBars::validate(9600, 9600, 9900).is_ok());
        assert!(ConfidenceBars::validate(7499, 9500, 9900).is_err());
        assert!(ConfidenceBars::validate(7500, 9499, 9900).is_err());
        assert!(ConfidenceBars::validate(9901, 9900, 9900).is_err());
        assert!(ConfidenceBars::validate(9700, 9500, 9900).is_err());
        assert!(ConfidenceBars::validate(7500, 9500, 9800).is_err());
        assert!(ConfidenceBars::validate(7500, 9500, 10000).is_err());
    }

    #[test]
    fn closed_claim_payload_rejects_unknown_fields_and_kinds() {
        let fnd = FindingId::parse("fnd-00000000000000000000000000000000").unwrap();
        let ok = format!(
            r#"{{"kind":"investigation-note","finding_id":"{fnd}","note":"checked lockfile"}}"#
        );
        let parsed: ClaimPayload = serde_json::from_str(&ok).unwrap();
        assert_eq!(parsed.kind_name(), "investigation-note");
        assert!(parsed.validate().is_ok());

        let unknown_field = format!(
            r#"{{"kind":"investigation-note","finding_id":"{fnd}","note":"x","shell":"sh"}}"#
        );
        assert!(serde_json::from_str::<ClaimPayload>(&unknown_field).is_err());

        let unknown_kind = r#"{"kind":"exec-command","cmd":"ls"}"#;
        assert!(serde_json::from_str::<ClaimPayload>(unknown_kind).is_err());
    }
}
