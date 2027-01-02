//! Dependency reachability verdict types and cache keys
//! (P1.6, INV-24..INV-29, INV-100).

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::canon::to_canonical_bytes;
use crate::hash::{Digest32, sha256};

/// Status of an independent reachability verdict (`INV-24..INV-27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReachabilityVerdictStatus {
    /// Positive reachability evidence from call/import analysis.
    Reachable,
    /// Negative verdict allowed ONLY with complete supported-ecosystem evidence
    /// and zero symbol/import mentions (`INV-24`, `INV-25`, `INV-29`).
    NotReachable,
    /// Evidence was incomplete, unsupported, or ambiguous.
    Undecided,
    /// Previously stored verdict withdrawn due to invalidated/lost evidence (`INV-27`).
    Withdrawn,
}

impl ReachabilityVerdictStatus {
    /// All statuses.
    pub const ALL: &'static [Self] = &[
        Self::Reachable,
        Self::NotReachable,
        Self::Undecided,
        Self::Withdrawn,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::NotReachable => "not-reachable",
            Self::Undecided => "undecided",
            Self::Withdrawn => "withdrawn",
        }
    }

    /// Parses a stored status string.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == text)
    }

    /// Converts to the risk-ordering [`crate::Reachability`] scale conservatively:
    /// both `Undecided` and `Withdrawn` map to `Unknown`, which never lowers rank.
    pub const fn to_risk_reachability(self) -> crate::Reachability {
        match self {
            Self::Reachable => crate::Reachability::Reachable,
            Self::NotReachable => crate::Reachability::NotReachable,
            Self::Undecided | Self::Withdrawn => crate::Reachability::Unknown,
        }
    }
}

/// Machine-readable reason why reachability could not be decided (`INV-25`, `INV-28`, `INV-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UndecidedReason {
    /// Ecosystem is outside the analyzer's supported set (`INV-28`).
    UnsupportedEcosystem,
    /// Source coverage had gaps or missing files (`INV-24`).
    IncompleteCoverage,
    /// No deterministic entry points were available to anchor the graph.
    MissingEntryPoints,
    /// Package or symbol was mentioned, blocking a negative verdict (`INV-29`).
    SymbolMentionedNoCallGraph,
    /// Dynamic dispatch/reflection prevented sound negative proof.
    DynamicDispatch,
    /// Source parsing encountered errors.
    ParseError,
    /// Analysis run did not complete (`INV-25`).
    AnalysisIncomplete,
}

impl UndecidedReason {
    /// All undecided reasons.
    pub const ALL: &'static [Self] = &[
        Self::UnsupportedEcosystem,
        Self::IncompleteCoverage,
        Self::MissingEntryPoints,
        Self::SymbolMentionedNoCallGraph,
        Self::DynamicDispatch,
        Self::ParseError,
        Self::AnalysisIncomplete,
    ];

    /// Stable kebab-case code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedEcosystem => "unsupported-ecosystem",
            Self::IncompleteCoverage => "incomplete-coverage",
            Self::MissingEntryPoints => "missing-entry-points",
            Self::SymbolMentionedNoCallGraph => "symbol-mentioned-no-call-graph",
            Self::DynamicDispatch => "dynamic-dispatch",
            Self::ParseError => "parse-error",
            Self::AnalysisIncomplete => "analysis-incomplete",
        }
    }

    /// Parses a stored reason code.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.as_str() == text)
    }
}

/// Complete cache key covering every input that can change a reachability verdict (`P1.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityCacheKey {
    /// Package-URL without guessing.
    pub purl: String,
    /// Exact pinned package version.
    pub version: String,
    /// Supported ecosystem code (`cargo`, `npm`, `golang`, `pypi`).
    pub ecosystem: String,
    /// SHA-256 over the full sorted source tree content.
    pub source_tree_sha256: Digest32,
    /// Sorted list of analyzed entry point paths.
    pub entry_points: Vec<String>,
    /// Analyzer engine version identifier.
    pub engine_version: String,
}

impl ReachabilityCacheKey {
    /// Computes the canonical SHA-256 key string.
    pub fn digest(&self) -> Result<Digest32, crate::CanonError> {
        let mut sorted_entries = self.entry_points.clone();
        sorted_entries.sort();
        sorted_entries.dedup();
        let bytes = to_canonical_bytes(&json!({
            "ecosystem": self.ecosystem,
            "engine_version": self.engine_version,
            "entry_points": sorted_entries,
            "purl": self.purl,
            "source_tree_sha256": self.source_tree_sha256.to_string(),
            "version": self.version,
        }))?;
        Ok(sha256(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undecided_and_withdrawn_map_conservatively_to_unknown() {
        assert_eq!(
            ReachabilityVerdictStatus::Undecided.to_risk_reachability(),
            crate::Reachability::Unknown
        );
        assert_eq!(
            ReachabilityVerdictStatus::Withdrawn.to_risk_reachability(),
            crate::Reachability::Unknown
        );
        assert_eq!(
            ReachabilityVerdictStatus::NotReachable.to_risk_reachability(),
            crate::Reachability::NotReachable
        );
    }

    #[test]
    fn cache_key_changes_when_any_relevant_input_changes() {
        let base = ReachabilityCacheKey {
            purl: "pkg:cargo/foo@1.0.0".to_owned(),
            version: "1.0.0".to_owned(),
            ecosystem: "cargo".to_owned(),
            source_tree_sha256: sha256(b"tree-v1"),
            entry_points: vec!["src/main.rs".to_owned(), "src/lib.rs".to_owned()],
            engine_version: "0.1.0".to_owned(),
        };
        let mut reordered = base.clone();
        reordered.entry_points.reverse();
        assert_eq!(base.digest().unwrap(), reordered.digest().unwrap());

        let mut tree_changed = base.clone();
        tree_changed.source_tree_sha256 = sha256(b"tree-v2");
        assert_ne!(base.digest().unwrap(), tree_changed.digest().unwrap());

        let mut engine_changed = base.clone();
        engine_changed.engine_version = "0.2.0".to_owned();
        assert_ne!(base.digest().unwrap(), engine_changed.digest().unwrap());

        let mut entry_changed = base.clone();
        entry_changed.entry_points.push("src/bin/cli.rs".to_owned());
        assert_ne!(base.digest().unwrap(), entry_changed.digest().unwrap());
    }
}
