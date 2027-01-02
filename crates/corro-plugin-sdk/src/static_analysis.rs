//! Plain Rust mirror types for the `corroborant:static-analysis@0.1.0` WIT contract
//! (`wit-static/static.wit`, P1.5, INV-30..INV-32).

/// Version of the `corroborant:static-analysis` WIT package.
pub const STATIC_CONTRACT_VERSION: &str = "0.1.0";

/// The WIT source of the static analyzer contract.
pub const STATIC_WIT: &str = include_str!("../wit-static/static.wit");

/// Category of a static-analysis finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StaticCategory {
    /// Source-code static analysis rule hit.
    Sast,
    /// Fingerprinted and redacted secret detection (INV-31).
    Secret,
    /// Infrastructure-as-code misconfiguration.
    Iac,
}

impl StaticCategory {
    /// Stable code matching the WIT enum case name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Sast => "sast",
            Self::Secret => "secret",
            Self::Iac => "iac",
        }
    }
}

/// Severity matching the single Corroborant scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StaticSeverity {
    /// Critical severity.
    Critical,
    /// High severity.
    High,
    /// Medium severity.
    Medium,
    /// Low severity.
    Low,
}

impl StaticSeverity {
    /// Stable code matching the WIT enum case name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// One deterministic static, secret, or IaC finding. Never stores raw secrets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StaticFinding {
    /// Category.
    pub category: StaticCategory,
    /// Stable rule identifier.
    pub rule_id: String,
    /// Severity.
    pub severity: StaticSeverity,
    /// Relative POSIX path.
    pub path: String,
    /// 1-indexed line number.
    pub line: u32,
    /// Concise explanation without raw secrets.
    pub message: String,
    /// Optional SHA-256 fingerprint (present for secrets, INV-31).
    pub fingerprint_sha256: Option<String>,
    /// Optional masked preview (never contains the secret value).
    pub redacted_preview: Option<String>,
}

/// Why a file was not statically analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StaticGapReason {
    /// Non-text binary file skipped.
    BinaryFile,
    /// File exceeded analyzer limits.
    ResourceLimit,
    /// Unsupported extension.
    UnsupportedExtension,
    /// Invalid UTF-8 text.
    InvalidUtf8,
}

impl StaticGapReason {
    /// Stable code matching the WIT enum case name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::BinaryFile => "binary-file",
            Self::ResourceLimit => "resource-limit",
            Self::UnsupportedExtension => "unsupported-extension",
            Self::InvalidUtf8 => "invalid-utf8",
        }
    }
}

/// Static-analysis coverage gap.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StaticCoverageGap {
    /// Relative POSIX path.
    pub path: String,
    /// Reason.
    pub reason: StaticGapReason,
    /// Safe explanation without file contents.
    pub detail: String,
}

/// Output of a static-analysis plugin run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticOutput {
    /// Sorted, deduplicated findings.
    pub findings: Vec<StaticFinding>,
    /// Sorted, deduplicated coverage gaps.
    pub gaps: Vec<StaticCoverageGap>,
    /// Number of text files scanned.
    pub files_scanned: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_wit_package_version_and_cases_match() {
        let header = format!("package corroborant:static-analysis@{STATIC_CONTRACT_VERSION};");
        assert!(STATIC_WIT.lines().any(|l| l.trim() == header));
        for code in [
            StaticCategory::Sast.code(),
            StaticCategory::Secret.code(),
            StaticCategory::Iac.code(),
            StaticSeverity::Critical.code(),
            StaticSeverity::High.code(),
            StaticSeverity::Medium.code(),
            StaticSeverity::Low.code(),
            StaticGapReason::BinaryFile.code(),
            StaticGapReason::ResourceLimit.code(),
            StaticGapReason::UnsupportedExtension.code(),
            StaticGapReason::InvalidUtf8.code(),
        ] {
            let case = format!("{code},");
            assert!(
                STATIC_WIT.lines().any(|l| l.trim() == case),
                "`{code}` missing in wit-static/static.wit"
            );
        }
    }
}
