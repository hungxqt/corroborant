//! Output formats: CycloneDX 1.7 and 1.6, SPDX 2.3, SARIF 2.1.0 and canonical JSON.
//!
//! Every document is deterministic (INV-14, INV-99): the writers sort their
//! input, the only timestamp is the run's admission time, the SBOM serial
//! number is derived from the pre-SBOM serial seed, and the bytes are canonical
//! JSON (RFC 8785, profile `corro-jcs-1`).

pub mod cyclonedx;
pub mod input;
pub mod json;
pub mod openvex;
pub mod quality;
pub mod report;
pub mod sarif;
pub mod serial;
pub mod spdx;
pub mod spdx3;

use corro_model::CanonError;

pub use input::{
    CatalogueAge, Checksum, Component, Coverage, CoverageEntry, CoverageStatus, Dependency,
    DimensionCoverage, Finding, FindingsReport, GateOutcome, GateResult, HashAlgorithm,
    MatchStatus, Origin, Rank, RankingPolicy, Sbom, ScanSummary, Tool,
};

/// Output formats supported by `corro-export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// CycloneDX 1.7 JSON.
    CycloneDx17,
    /// CycloneDX 1.6 JSON.
    CycloneDx16,
    /// SPDX 2.3 JSON.
    Spdx23,
    /// SPDX 3.0.1 JSON-LD (P1.5).
    Spdx301,
    /// SARIF 2.1.0.
    Sarif210,
    /// Canonical JSON (RFC 8785 profile `corro-jcs-1`).
    Json,
}

impl Format {
    /// Every format.
    pub const ALL: [Self; 6] = [
        Self::CycloneDx17,
        Self::CycloneDx16,
        Self::Spdx23,
        Self::Spdx301,
        Self::Sarif210,
        Self::Json,
    ];

    /// The specification version written into documents of this format.
    pub const fn spec_version(self) -> &'static str {
        match self {
            Self::CycloneDx17 => "1.7",
            Self::CycloneDx16 => "1.6",
            Self::Spdx23 => "SPDX-2.3",
            Self::Spdx301 => "SPDX-3.0.1",
            Self::Sarif210 => "2.1.0",
            Self::Json => "corro-jcs-1",
        }
    }

    /// True for the SBOM formats.
    pub const fn is_sbom(self) -> bool {
        matches!(
            self,
            Self::CycloneDx17 | Self::CycloneDx16 | Self::Spdx23 | Self::Spdx301
        )
    }
}

/// Export errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    /// Two components share a Package-URL.
    #[error("component {0} is listed more than once")]
    DuplicateComponent(String),
    /// A dependency edge names a component that is not listed.
    #[error("dependency {parent} -> {child} names a component that is not listed")]
    UnknownDependency {
        /// Depending component.
        parent: String,
        /// Dependency.
        child: String,
    },
    /// A checksum is not lowercase hex of the algorithm's length.
    #[error("{algorithm} checksum of {purl} is not lowercase hex of the expected length")]
    InvalidChecksum {
        /// The component.
        purl: String,
        /// Algorithm code.
        algorithm: &'static str,
    },
    /// `checksum_withheld` is true while checksum values are also present (INV-17).
    #[error("component {0} sets checksum_withheld while also carrying checksums")]
    ChecksumWithheldWithValue(String),
    /// A coverage status contradicts its dimensions or gaps (INV-15).
    #[error("inconsistent coverage disclosure: {0}")]
    InconsistentCoverage(String),
    /// Two coverage dimensions share the same name.
    #[error("coverage dimension {0} is listed more than once")]
    DuplicateDimension(String),
    /// Two catalogue entries share the same ecosystem.
    #[error("catalogue entry for ecosystem {0} is listed more than once")]
    DuplicateCatalogue(&'static str),
    /// A relative path field holds an absolute path, backslash, NUL or `..` segment.
    #[error("invalid relative path in {field}: {value:?}")]
    InvalidPath {
        /// Field name.
        field: &'static str,
        /// Rejected value.
        value: String,
    },
    /// A project subject name is empty or looks like a path.
    #[error("invalid subject name: {0:?}")]
    InvalidSubject(String),
    /// The format does not apply to the document kind.
    #[error("format {format:?} cannot export {document}")]
    UnsupportedFormat {
        /// The requested format.
        format: Format,
        /// The document kind.
        document: &'static str,
    },
    /// Canonical encoding failed.
    #[error("canonical encoding failed: {0}")]
    Canon(#[from] CanonError),
}

/// Writes an SBOM in one of the SBOM formats.
pub fn export_sbom(format: Format, sbom: &Sbom) -> Result<Vec<u8>, ExportError> {
    match format {
        Format::CycloneDx17 => cyclonedx::render(sbom, cyclonedx::SpecVersion::V1_7),
        Format::CycloneDx16 => cyclonedx::render(sbom, cyclonedx::SpecVersion::V1_6),
        Format::Spdx23 => spdx::render(sbom),
        Format::Spdx301 => spdx3::render(sbom),
        Format::Sarif210 | Format::Json => Err(ExportError::UnsupportedFormat {
            format,
            document: "an SBOM",
        }),
    }
}

/// Writes a findings report as SARIF or canonical JSON (`corro.findings/v1`).
pub fn export_findings(format: Format, report: &FindingsReport) -> Result<Vec<u8>, ExportError> {
    match format {
        Format::Sarif210 => sarif::render(report),
        Format::Json => json::findings(report),
        Format::CycloneDx17 | Format::CycloneDx16 | Format::Spdx23 | Format::Spdx301 => {
            Err(ExportError::UnsupportedFormat {
                format,
                document: "a findings report",
            })
        }
    }
}

/// Sorted, de-duplicated copy of `items`.
pub(crate) fn sorted<T: Ord + Clone>(items: &[T]) -> Vec<T> {
    let mut out = items.to_vec();
    out.sort();
    out.dedup();
    out
}

/// Rejects empty, absolute, backslash-separated, drive-prefixed, NUL-bearing or `..`-segment
/// paths so absolute host paths never leak into exported artifacts (m14).
pub(crate) fn validate_relative_path(field: &'static str, path: &str) -> Result<(), ExportError> {
    let bytes = path.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let invalid = path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || has_drive
        || path.split('/').any(|segment| segment == "..");
    if invalid {
        return Err(ExportError::InvalidPath {
            field,
            value: path.to_owned(),
        });
    }
    Ok(())
}

/// Rejects empty or path-like project names so absolute host paths never leak as `subject` (m14).
pub(crate) fn validate_subject(subject: &str) -> Result<(), ExportError> {
    let bytes = subject.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let invalid = subject.is_empty()
        || subject == "."
        || subject == ".."
        || subject.contains('/')
        || subject.contains('\\')
        || subject.contains('\0')
        || has_drive;
    if invalid {
        return Err(ExportError::InvalidSubject(subject.to_owned()));
    }
    Ok(())
}

/// Validates an SBOM and returns its components sorted by Package-URL, with
/// their checksums and source paths sorted, and its edges sorted.
pub(crate) fn normalise(sbom: &Sbom) -> Result<(Vec<Component>, Vec<Dependency>), ExportError> {
    validate_subject(&sbom.subject)?;
    let mut components: Vec<Component> = sbom
        .components
        .iter()
        .map(|component| Component {
            checksums: sorted(&component.checksums),
            source_paths: sorted(&component.source_paths),
            ..component.clone()
        })
        .collect();
    components.sort_by(|a, b| a.purl.cmp(&b.purl));
    for pair in components.windows(2) {
        if pair[0].purl == pair[1].purl {
            return Err(ExportError::DuplicateComponent(
                pair[0].purl.as_str().to_owned(),
            ));
        }
    }
    for component in &components {
        if component.checksum_withheld && !component.checksums.is_empty() {
            return Err(ExportError::ChecksumWithheldWithValue(
                component.purl.as_str().to_owned(),
            ));
        }
        for path in &component.source_paths {
            validate_relative_path("source_paths", path)?;
        }
        for checksum in &component.checksums {
            if let Some(len) = checksum.algorithm.hex_len() {
                let hex = checksum.value.len() == len
                    && checksum
                        .value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                if !hex {
                    return Err(ExportError::InvalidChecksum {
                        purl: component.purl.as_str().to_owned(),
                        algorithm: checksum.algorithm.code(),
                    });
                }
            }
        }
    }
    let dependencies = sorted(&sbom.dependencies);
    let known = |purl: &corro_model::Purl| {
        components
            .binary_search_by(|component| component.purl.cmp(purl))
            .is_ok()
    };
    for edge in &dependencies {
        if !known(&edge.parent) || !known(&edge.child) {
            return Err(ExportError::UnknownDependency {
                parent: edge.parent.as_str().to_owned(),
                child: edge.child.as_str().to_owned(),
            });
        }
    }
    Ok((components, dependencies))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_versions_are_distinct() {
        let mut versions: Vec<&str> = Format::ALL.iter().map(|f| f.spec_version()).collect();
        versions.sort_unstable();
        versions.dedup();
        assert_eq!(versions.len(), Format::ALL.len());
    }

    #[test]
    fn only_sbom_formats_are_sbom_formats() {
        let sbom: Vec<Format> = Format::ALL.into_iter().filter(|f| f.is_sbom()).collect();
        assert_eq!(
            sbom,
            vec![
                Format::CycloneDx17,
                Format::CycloneDx16,
                Format::Spdx23,
                Format::Spdx301
            ]
        );
    }
}
