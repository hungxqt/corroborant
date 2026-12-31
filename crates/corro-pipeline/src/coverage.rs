//! Coverage of the `sca` dimension (INV-15, INV-60 P0 part).
//!
//! A run's `sca` coverage is complete exactly when the run was executed and
//! sealed by the product, the analyzer finished within its limits, no gap was
//! recorded, and the run manifest still hashes to the value stored with the
//! run. Exclusions declared by the engagement policy are disclosed but never
//! make coverage partial.

use corro_plugin_sdk::GapReason;

/// The coverage dimension of P0.
pub const SCA: &str = "sca";

/// Stored status of a gap entry.
pub const GAP: &str = "gap";
/// Stored status of an exclusion entry.
pub const EXCLUDED: &str = "excluded";

/// Reason codes of coverage entries.
pub mod reasons {
    /// A file or directory could not be read.
    pub const UNREADABLE: &str = "unreadable";
    /// A file, the total input or the entry count exceeded the acquisition limits.
    pub const SIZE_LIMIT: &str = "size-limit";
    /// A symbolic link to a directory, or one named like a manifest, was not followed.
    pub const SYMLINK_NOT_FOLLOWED: &str = "symlink-not-followed";
    /// A file could not be parsed.
    pub const PARSE_ERROR: &str = "parse-error";
    /// A file format or version is not supported.
    pub const UNSUPPORTED_FORMAT: &str = "unsupported-format";
    /// A manifest has no lockfile.
    pub const MISSING_LOCKFILE: &str = "missing-lockfile";
    /// A requirement does not pin an exact version.
    pub const UNPINNED_VERSION: &str = "unpinned-version";
    /// An (advisory, component) pair could not be evaluated.
    pub const RANGE_UNEVALUABLE: &str = "range-unevaluable";
    /// Components of an ecosystem exist but its catalogue was never imported.
    pub const ADVISORY_COVERAGE_MISSING: &str = "advisory-coverage-missing";
    /// The analyzer reached a resource limit.
    pub const RESOURCE_LIMIT: &str = "resource-limit";
    /// The run manifest no longer hashes to the stored value.
    pub const RUN_MANIFEST_MISMATCH: &str = "run-manifest-mismatch";
    /// A directory excluded by the engagement policy (disclosed, not a gap).
    pub const EXCLUDED_BY_POLICY: &str = "excluded-by-policy";
}

/// Every gap reason; each one makes the dimension partial.
pub const GAP_REASONS: [&str; 11] = [
    reasons::UNREADABLE,
    reasons::SIZE_LIMIT,
    reasons::SYMLINK_NOT_FOLLOWED,
    reasons::PARSE_ERROR,
    reasons::UNSUPPORTED_FORMAT,
    reasons::MISSING_LOCKFILE,
    reasons::UNPINNED_VERSION,
    reasons::RANGE_UNEVALUABLE,
    reasons::ADVISORY_COVERAGE_MISSING,
    reasons::RESOURCE_LIMIT,
    reasons::RUN_MANIFEST_MISMATCH,
];

/// Maps an analyzer gap reason to its stable coverage reason code.
/// Every reason (including `unsupported-format`) makes coverage partial.
pub const fn from_sdk_gap(reason: GapReason) -> &'static str {
    match reason {
        GapReason::ParseError => reasons::PARSE_ERROR,
        GapReason::UnsupportedFormat => reasons::UNSUPPORTED_FORMAT,
        GapReason::MissingLockfile => reasons::MISSING_LOCKFILE,
        GapReason::UnpinnedVersion => reasons::UNPINNED_VERSION,
        GapReason::ResourceLimit => reasons::RESOURCE_LIMIT,
    }
}

/// One coverage entry before it is stored.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gap {
    /// What the entry is about (a relative path, an ecosystem or a dedup key).
    pub subject: String,
    /// Reason code.
    pub reason: &'static str,
}

impl Gap {
    /// A gap.
    pub fn new(subject: impl Into<String>, reason: &'static str) -> Self {
        Self {
            subject: subject.into(),
            reason,
        }
    }
}
