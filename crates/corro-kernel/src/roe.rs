//! Rules of engagement: permitted tool families and blackouts (INV-7).

use std::collections::BTreeSet;

use corro_model::UtcTimestamp;

use crate::window::SkewTolerance;

/// A period during which nothing runs; start inclusive, end exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blackout {
    /// First instant of the blackout.
    pub start: UtcTimestamp,
    /// First instant after the blackout.
    pub end: UtcTimestamp,
}

impl Blackout {
    /// Whether `now` falls in the blackout widened by `skew` at both edges,
    /// so a tolerance never shrinks a prohibition.
    pub fn is_active(&self, now: UtcTimestamp, skew: SkewTolerance) -> bool {
        let skew_seconds = i64::from(skew.seconds());
        let start = self
            .start
            .checked_add_seconds(-skew_seconds)
            .unwrap_or(self.start);
        let end = self
            .end
            .checked_add_seconds(skew_seconds)
            .unwrap_or(self.end);
        start <= now && now < end
    }
}

/// Invalid rules of engagement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoeError {
    /// INV-7 requires a non-empty set of tool families.
    #[error("rules of engagement must permit at least one tool family")]
    NoToolFamily,
}

/// Permitted tool families (non-empty) and blackouts. Blackouts only forbid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesOfEngagement {
    tool_families: BTreeSet<String>,
    blackouts: Vec<Blackout>,
}

impl RulesOfEngagement {
    /// Validates and builds the rules.
    pub fn new(
        tool_families: BTreeSet<String>,
        blackouts: Vec<Blackout>,
    ) -> Result<Self, RoeError> {
        if tool_families.is_empty() {
            return Err(RoeError::NoToolFamily);
        }
        Ok(Self {
            tool_families,
            blackouts,
        })
    }

    /// Whether the tool family is permitted.
    pub fn permits_family(&self, family: &str) -> bool {
        self.tool_families.contains(family)
    }

    /// The permitted tool families.
    pub fn tool_families(&self) -> &BTreeSet<String> {
        &self.tool_families
    }

    /// The blackouts.
    pub fn blackouts(&self) -> &[Blackout] {
        &self.blackouts
    }

    /// Whether any blackout is active at `now`.
    pub fn active_blackout(&self, now: UtcTimestamp, skew: SkewTolerance) -> bool {
        self.blackouts
            .iter()
            .any(|blackout| blackout.is_active(now, skew))
    }
}

#[cfg(test)]
mod tests {
    use corro_testkit::at_seconds as ts;

    use super::*;

    #[test]
    fn rules_need_at_least_one_tool_family() {
        assert_eq!(
            RulesOfEngagement::new(BTreeSet::new(), Vec::new()),
            Err(RoeError::NoToolFamily)
        );
    }

    #[test]
    fn blackouts_forbid_and_widen_by_skew() {
        let families: BTreeSet<String> = ["sca".to_owned()].into_iter().collect();
        let blackout = Blackout {
            start: ts(100),
            end: ts(200),
        };
        let roe = RulesOfEngagement::new(families, vec![blackout]).unwrap();
        let none = SkewTolerance::default();
        assert!(roe.permits_family("sca"));
        assert!(!roe.permits_family("recon"));
        assert!(!roe.active_blackout(ts(99), none));
        assert!(roe.active_blackout(ts(100), none));
        assert!(!roe.active_blackout(ts(200), none));
        assert!(roe.active_blackout(ts(95), SkewTolerance::new(5).unwrap()));
    }
}
