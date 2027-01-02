//! Re-test campaign, immutable snapshot, comparable-coverage delta, and
//! governed sign-off domain model (`P2.2`, `C13`, `INV-55..INV-58`).

use serde::{Deserialize, Serialize};

/// Campaign lifecycle status (`open -> completed -> archived`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CampaignStatus {
    /// Active campaign accepting re-test engagements and snapshots.
    Open,
    /// Completed campaign (may still be reopened).
    Completed,
    /// Archived terminal campaign.
    Archived,
}

impl CampaignStatus {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Completed => "completed",
            Self::Archived => "archived",
        }
    }

    /// Parses a stored status string.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(Self::Open),
            "completed" => Some(Self::Completed),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

/// Snapshot immutability state (`INV-56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotState {
    /// Current sealed snapshot.
    Final,
    /// Superseded by a newer snapshot.
    Replaced,
}

impl SnapshotState {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Final => "final",
            Self::Replaced => "replaced",
        }
    }

    /// Parses a stored state string.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "final" => Some(Self::Final),
            "replaced" => Some(Self::Replaced),
            _ => None,
        }
    }
}

/// Governed sign-off status (`INV-58`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignoffStatus {
    /// Drafting sign-off (not yet authoritative).
    Drafting,
    /// In-force sign-off.
    InForce,
    /// Superseded on reopen.
    Replaced,
}

impl SignoffStatus {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Drafting => "drafting",
            Self::InForce => "in-force",
            Self::Replaced => "replaced",
        }
    }

    /// Parses a stored sign-off status.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "drafting" => Some(Self::Drafting),
            "in-force" => Some(Self::InForce),
            "replaced" => Some(Self::Replaced),
            _ => None,
        }
    }
}

/// Advisory hit lifecycle strictly separated from findings (`P2.1`, `C4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryHitStatus {
    /// Currently matched against stored inventory.
    Present,
    /// No longer matched in the latest complete inventory pass.
    Absent,
    /// Retracted via a verified signed retraction document (`INV-19`).
    Retracted,
}

impl AdvisoryHitStatus {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
            Self::Retracted => "retracted",
        }
    }

    /// Parses a stored hit status.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "present" => Some(Self::Present),
            "absent" => Some(Self::Absent),
            "retracted" => Some(Self::Retracted),
            _ => None,
        }
    }
}

/// Comparable-coverage campaign delta computation (`INV-57`).
///
/// Refuses to classify any missing finding as `fixed` unless BOTH snapshots
/// have complete coverage and matching scanner sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignDeltaSummary {
    /// Findings confirmed present in baseline and absent in comparable complete re-test.
    pub fixed: Vec<String>,
    /// Findings present in both baseline and re-test.
    pub remaining: Vec<String>,
    /// Findings newly introduced in re-test.
    pub new_items: Vec<String>,
    /// Findings that cannot be proven fixed due to incomplete/incompatible coverage (`INV-57`).
    pub inconclusive: Vec<String>,
}

/// Computes a conservative campaign delta strictly enforcing `INV-57`.
pub fn compute_campaign_delta(
    baseline_keys: &[String],
    baseline_complete: bool,
    baseline_scanners: &[String],
    retest_keys: &[String],
    retest_complete: bool,
    retest_scanners: &[String],
) -> CampaignDeltaSummary {
    use std::collections::BTreeSet;
    let b_set: BTreeSet<&str> = baseline_keys.iter().map(String::as_str).collect();
    let r_set: BTreeSet<&str> = retest_keys.iter().map(String::as_str).collect();
    let b_scan: BTreeSet<&str> = baseline_scanners.iter().map(String::as_str).collect();
    let r_scan: BTreeSet<&str> = retest_scanners.iter().map(String::as_str).collect();

    let comparable = baseline_complete && retest_complete && !b_scan.is_empty() && b_scan == r_scan;

    let mut fixed = Vec::new();
    let mut remaining = Vec::new();
    let mut new_items = Vec::new();
    let mut inconclusive = Vec::new();

    for k in &b_set {
        if r_set.contains(k) {
            remaining.push((*k).to_owned());
        } else if comparable {
            fixed.push((*k).to_owned());
        } else {
            inconclusive.push((*k).to_owned());
        }
    }
    for k in &r_set {
        if !b_set.contains(k) {
            new_items.push((*k).to_owned());
        }
    }
    CampaignDeltaSummary {
        fixed,
        remaining,
        new_items,
        inconclusive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_infers_fixed_when_coverage_incomplete_or_scanners_drift() {
        let base = vec!["a".to_owned(), "b".to_owned()];
        let retest = vec!["b".to_owned(), "c".to_owned()];
        let scanners = vec!["sca".to_owned(), "static".to_owned()];

        let ok = compute_campaign_delta(&base, true, &scanners, &retest, true, &scanners);
        assert_eq!(ok.fixed, vec!["a"]);
        assert_eq!(ok.remaining, vec!["b"]);
        assert_eq!(ok.new_items, vec!["c"]);
        assert!(ok.inconclusive.is_empty());

        // Partial coverage on retest -> `a` is inconclusive, NOT fixed.
        let partial = compute_campaign_delta(&base, true, &scanners, &retest, false, &scanners);
        assert!(partial.fixed.is_empty());
        assert_eq!(partial.inconclusive, vec!["a"]);

        // Scanner disabled / missing on retest -> `a` is inconclusive, NOT fixed.
        let drift =
            compute_campaign_delta(&base, true, &scanners, &retest, true, &["sca".to_owned()]);
        assert!(drift.fixed.is_empty());
        assert_eq!(drift.inconclusive, vec!["a"]);
    }
}
