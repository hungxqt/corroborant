//! Export inputs: the plain data the writers read.
//!
//! These types hold only what the writers need, so `corro-export` depends on
//! `corro-model` alone. The pipeline (M7 7.1) fills them from its run records,
//! both right after a scan and later from the store (`sbom export --run`), so
//! the same run always exports the same bytes. Writers sort every list
//! themselves; the order of the input never changes the output.

use corro_model::risk_order::{RankedItem, Ranking};
use corro_model::{
    CvssScore, Digest32, Ecosystem, EngagementId, FindingId, Purl, ScanRunId, Severity,
    UtcTimestamp,
};
use serde_json::Value;

/// The program that produced a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// Program name, for example `corro`.
    pub name: String,
    /// Program version.
    pub version: String,
}

/// Hash algorithm of a checksum declared by a lockfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// Go module hash `h1` (the `go.sum` format), carried as its base64 text.
    GoH1,
}

impl HashAlgorithm {
    /// Stable code, equal to the analyzer contract's code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::GoH1 => "go-h1",
        }
    }

    /// Number of lowercase hex digits of a digest; `None` for [`Self::GoH1`].
    pub(crate) const fn hex_len(self) -> Option<usize> {
        match self {
            Self::Md5 => Some(32),
            Self::Sha1 => Some(40),
            Self::Sha256 => Some(64),
            Self::Sha384 => Some(96),
            Self::Sha512 => Some(128),
            Self::GoH1 => None,
        }
    }
}

/// A checksum declared by a lockfile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Checksum {
    /// Algorithm.
    pub algorithm: HashAlgorithm,
    /// Lowercase hex digest; for [`HashAlgorithm::GoH1`] the base64 text after `h1:`.
    pub value: String,
}

/// Where a component's content comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// A package registry or index.
    Registry,
    /// A version-control checkout.
    Git,
    /// A directory or file inside or beside the project.
    Path,
    /// A direct archive URL that is not a registry.
    Url,
}

impl Origin {
    /// Stable code, equal to the analyzer contract's code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Git => "git",
            Self::Path => "path",
            Self::Url => "url",
        }
    }
}

/// One component of a scan run. Package-URLs are unique within an SBOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Canonical Package-URL, with the version when the lockfile pins one.
    pub purl: Purl,
    /// Where the content comes from.
    pub origin: Origin,
    /// Declared checksums; empty when withheld.
    pub checksums: Vec<Checksum>,
    /// True when lockfiles disagreed on the checksum, so none is reported (INV-17).
    pub checksum_withheld: bool,
    /// Lockfiles that declare the component, relative to the scan root, `/`-separated.
    pub source_paths: Vec<String>,
}

/// A dependency edge between two components of the same SBOM.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dependency {
    /// Depending component.
    pub parent: Purl,
    /// Dependency.
    pub child: Purl,
}

/// Everything an SBOM is written from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sbom {
    /// The producing program.
    pub tool: Tool,
    /// Name of the scanned project, for example its directory name; never an absolute path.
    pub subject: String,
    /// The scan run.
    pub run: ScanRunId,
    /// Admission time of the run; the only timestamp in the document.
    pub admitted_at: UtcTimestamp,
    /// Canonical JSON of the run manifest; the serial number is derived from it.
    pub run_manifest: Vec<u8>,
    /// Components; Package-URLs must be unique.
    pub components: Vec<Component>,
    /// Dependency edges between listed components.
    pub dependencies: Vec<Dependency>,
}

/// Coverage status of a run or of one dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoverageStatus {
    /// Everything in the declared target was analysed.
    Complete,
    /// Something was not analysed; the gaps say what and why.
    Partial,
}

impl CoverageStatus {
    /// `complete` or `partial`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
        }
    }
}

/// One coverage entry: a gap or a declared exclusion.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoverageEntry {
    /// What the entry is about, for example a relative path or an ecosystem.
    pub subject: String,
    /// Stable reason code, for example `missing-lockfile` or `excluded-by-policy`.
    pub reason: String,
}

/// Coverage of one dimension (P0 has `sca`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DimensionCoverage {
    /// Dimension name.
    pub dimension: String,
    /// Status of the dimension.
    pub status: CoverageStatus,
    /// Gaps; any gap makes the dimension partial.
    pub gaps: Vec<CoverageEntry>,
    /// Exclusions declared by the engagement policy; disclosed, never a gap.
    pub exclusions: Vec<CoverageEntry>,
}

/// Age of the advisory catalogue for one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogueAge {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Catalogue version or date; `None` when the ecosystem was never imported.
    pub as_of: Option<String>,
}

/// Coverage disclosure of a run (INV-15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// Status of the run, as decided by the pipeline.
    pub status: CoverageStatus,
    /// Per-dimension detail.
    pub dimensions: Vec<DimensionCoverage>,
    /// Catalogue age per ecosystem of the run's components.
    pub catalogues: Vec<CatalogueAge>,
}

/// Whether an advisory affects a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchStatus {
    /// The component's version is affected.
    Affected,
    /// The advisory could not be evaluated for the component's version.
    Undecided,
}

impl MatchStatus {
    /// `affected` or `undecided`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Affected => "affected",
            Self::Undecided => "undecided",
        }
    }
}

/// A finding's place in the risk order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rank {
    /// Position, starting at 1.
    pub position: u32,
    /// Tier number, 1 to 4.
    pub tier: u8,
    /// The canonical rank explanation.
    pub explanation: Value,
}

impl From<&RankedItem> for Rank {
    fn from(item: &RankedItem) -> Self {
        Self {
            position: item.position,
            tier: item.tier.number(),
            explanation: item.explanation.as_value().clone(),
        }
    }
}

/// A dependency finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Finding identifier.
    pub id: FindingId,
    /// Dedup key, `dependency:<winner_id>:<purl>`.
    pub dedup_key: String,
    /// Winner advisory id of the alias group.
    pub advisory: String,
    /// The other ids of the alias group (INV-20).
    pub withheld_aliases: Vec<String>,
    /// The affected component.
    pub component: Purl,
    /// Match status.
    pub status: MatchStatus,
    /// Severity band (R-2; a missing CVSS score counts as critical).
    pub severity: Severity,
    /// CVSS base score, when known.
    pub cvss: Option<CvssScore>,
    /// Lockfiles that declare the component, relative to the scan root, `/`-separated.
    pub locations: Vec<String>,
    /// Place in the risk order; `None` when the finding was not ranked.
    pub rank: Option<Rank>,
}

/// The risk-ordering policy a report was ranked with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankingPolicy {
    /// Policy identifier.
    pub id: String,
    /// Policy version.
    pub version: u32,
    /// Hash of the policy descriptor.
    pub sha256: Digest32,
    /// Whether every catalogue the policy reads was available.
    pub ordering: CoverageStatus,
    /// One reason code per missing catalogue.
    pub ordering_reasons: Vec<String>,
}

impl From<&Ranking> for RankingPolicy {
    fn from(ranking: &Ranking) -> Self {
        let ordering = if ranking.ordering_coverage.is_complete() {
            CoverageStatus::Complete
        } else {
            CoverageStatus::Partial
        };
        Self {
            id: ranking.policy_id.to_owned(),
            version: ranking.policy_version,
            sha256: ranking.policy_sha256,
            ordering,
            ordering_reasons: ranking
                .ordering_coverage
                .reasons()
                .iter()
                .map(|reason| (*reason).to_owned())
                .collect(),
        }
    }
}

/// Everything a findings report (JSON or SARIF) is written from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsReport {
    /// The producing program.
    pub tool: Tool,
    /// The engagement.
    pub engagement: EngagementId,
    /// The scan run.
    pub run: ScanRunId,
    /// The ranking policy.
    pub policy: RankingPolicy,
    /// Coverage of the run.
    pub coverage: Coverage,
    /// Findings; ranked ones are written in rank order, then unranked ones by dedup key.
    pub findings: Vec<Finding>,
}

/// Summary of one scan run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    /// The producing program.
    pub tool: Tool,
    /// The engagement.
    pub engagement: EngagementId,
    /// The scan run.
    pub run: ScanRunId,
    /// Name of the scanned project; never an absolute path.
    pub subject: String,
    /// Admission time.
    pub admitted_at: UtcTimestamp,
    /// Completion time.
    pub finished_at: UtcTimestamp,
    /// Hash of the run manifest.
    pub run_manifest_sha256: Digest32,
    /// Number of components.
    pub components: u64,
    /// Number of findings.
    pub findings: u64,
    /// Coverage of the run.
    pub coverage: Coverage,
}
