//! Deterministic bounded SLA scoring, fixed tier deadlines, escalation-only
//! overrides, and accepted-risk validation (P1.8, INV-61..INV-64).

use serde::{Deserialize, Serialize};

use crate::risk::{Exposure, Reachability, Severity};
use crate::time::UtcTimestamp;

/// Seconds in one UTC day.
pub const SECS_PER_DAY: i64 = 86_400;

/// Fixed remediation SLA tier mapped strictly from bounded score (`INV-62`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlaTier {
    /// Score `80..=100` -> 7 days.
    Critical,
    /// Score `60..=79` -> 30 days.
    High,
    /// Score `35..=59` -> 90 days.
    Medium,
    /// Score `0..=34` -> 180 days.
    Low,
}

impl SlaTier {
    /// All tiers in strictest-first order.
    pub const ALL: &'static [Self] = &[Self::Critical, Self::High, Self::Medium, Self::Low];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Parses a stored tier name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.as_str() == text)
    }

    /// Fixed deadline duration in days (`INV-62`).
    pub const fn window_days(self) -> i64 {
        match self {
            Self::Critical => 7,
            Self::High => 30,
            Self::Medium => 90,
            Self::Low => 180,
        }
    }

    /// Maps a bounded SLA score (`0..=100`) to its fixed tier.
    pub const fn from_score(score: u8) -> Self {
        match score {
            80..=100 => Self::Critical,
            60..=79 => Self::High,
            35..=59 => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// Deterministic bounded SLA score in `0..=100` (`INV-61`).
/// Unknown reachability or exposure never lowers the score.
pub const fn compute_sla_score(
    severity: Severity,
    kev: bool,
    reachability: Reachability,
    exposure: Exposure,
) -> u8 {
    let base: u16 = match severity {
        Severity::Critical => 70,
        Severity::High => 55,
        Severity::Medium => 35,
        Severity::Low => 15,
        Severity::None => 0,
    };
    let kev_pts: u16 = if kev { 20 } else { 0 };
    let reach_pts: u16 = match reachability {
        Reachability::Reachable | Reachability::Unknown => 5,
        Reachability::NotReachable => 0,
    };
    let exp_pts: u16 = match exposure {
        Exposure::Exposed | Exposure::Unknown => 5,
        Exposure::NotExposed => 0,
    };
    let sum = base + kev_pts + reach_pts + exp_pts;
    if sum > 100 { 100 } else { sum as u8 }
}

/// Computes the deadline anchored to `anchor_detected_at` (`INV-63`).
pub fn anchored_deadline(anchor_detected_at: UtcTimestamp, tier: SlaTier) -> Option<UtcTimestamp> {
    let micros = tier
        .window_days()
        .checked_mul(SECS_PER_DAY)?
        .checked_mul(1_000_000)?;
    UtcTimestamp::from_unix_micros(anchor_detected_at.unix_micros().checked_add(micros)?).ok()
}

/// Enforces escalation-only overrides (`INV-63`): an override may tighten a tier
/// (shorter window / earlier deadline) but never delay a deadline past `existing_deadline`.
pub fn validate_sla_override(
    base_tier: SlaTier,
    override_tier: SlaTier,
    existing_deadline: UtcTimestamp,
    anchor_detected_at: UtcTimestamp,
) -> Result<UtcTimestamp, &'static str> {
    if override_tier.window_days() > base_tier.window_days() {
        return Err("SLA override cannot relax tier window (escalation-only)");
    }
    let proposed = anchored_deadline(anchor_detected_at, override_tier)
        .ok_or("computed SLA deadline overflowed timestamp bounds")?;
    if proposed > existing_deadline {
        return Err("SLA deadline cannot move later than original anchored deadline");
    }
    Ok(proposed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sla_score_is_bounded_and_tier_mapping_is_fixed() {
        let max = compute_sla_score(
            Severity::Critical,
            true,
            Reachability::Reachable,
            Exposure::Exposed,
        );
        assert_eq!(max, 100);
        assert_eq!(SlaTier::from_score(max), SlaTier::Critical);
        assert_eq!(SlaTier::Critical.window_days(), 7);
        assert_eq!(SlaTier::High.window_days(), 30);
        assert_eq!(SlaTier::Medium.window_days(), 90);
        assert_eq!(SlaTier::Low.window_days(), 180);

        // Unknown reachability/exposure never lowers score compared to reachable/exposed.
        assert_eq!(
            compute_sla_score(
                Severity::High,
                false,
                Reachability::Unknown,
                Exposure::Unknown
            ),
            compute_sla_score(
                Severity::High,
                false,
                Reachability::Reachable,
                Exposure::Exposed
            )
        );
    }

    #[test]
    fn escalation_only_override_rejects_later_deadlines() {
        let anchor = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
        let high_deadline = anchored_deadline(anchor, SlaTier::High).unwrap();
        let tightened =
            validate_sla_override(SlaTier::High, SlaTier::Critical, high_deadline, anchor).unwrap();
        assert!(tightened < high_deadline);
        assert!(
            validate_sla_override(SlaTier::High, SlaTier::Medium, high_deadline, anchor).is_err()
        );
        assert!(validate_sla_override(SlaTier::High, SlaTier::High, tightened, anchor).is_err());
    }
}
