//! Plugin contract for Corroborant analyzers.
//!
//! The authoritative contracts are the WIT packages in `wit/sca.wit` and
//! `wit-static/static.wit`. This crate exposes their versions and plain Rust
//! mirrors of their types, so analyzer logic can be tested natively and
//! compiled to WebAssembly components (M5, P1.5).

pub mod static_analysis;

pub use static_analysis::{
    STATIC_CONTRACT_VERSION, STATIC_WIT, StaticCategory, StaticCoverageGap, StaticFinding,
    StaticGapReason, StaticOutput, StaticSeverity,
};

/// Version of the `corroborant:sca` WIT package.
pub const SCA_CONTRACT_VERSION: &str = "0.1.0";

/// The WIT source of the SCA analyzer contract.
pub const SCA_WIT: &str = include_str!("../wit/sca.wit");

/// Package ecosystems understood by the P0 analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// Rust crates.
    Cargo,
    /// npm packages.
    Npm,
    /// Go modules.
    Go,
    /// Python packages.
    PyPi,
}

impl Ecosystem {
    /// Every ecosystem, in declaration order.
    pub const ALL: [Self; 4] = [Self::Cargo, Self::Npm, Self::Go, Self::PyPi];

    /// Stable code, equal to the WIT enum case name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::Go => "go",
            Self::PyPi => "pypi",
        }
    }
}

/// One input file handed to an analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputFile {
    /// Path relative to the scan root, `/`-separated.
    pub path: String,
    /// File content.
    pub bytes: Vec<u8>,
}

/// Where a component's content comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// A package registry (crates.io or an alternative registry, the npm registry, a Go module
    /// proxy, PyPI or another package index).
    Registry,
    /// A version-control checkout.
    Git,
    /// A directory or file inside or beside the project (workspace member, path dependency,
    /// local replacement, editable install).
    Path,
    /// A direct archive URL that is not a registry.
    Url,
}

impl Origin {
    /// Stable code, equal to the WIT enum case name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Git => "git",
            Self::Path => "path",
            Self::Url => "url",
        }
    }
}

/// Hash algorithm of a declared checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    /// MD5 (only as declared by a lockfile; never trusted on its own).
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// Go module hash `h1`: SHA-256 over the module's file list (the `go.sum` format).
    GoH1,
}

impl HashAlgorithm {
    /// Stable code, equal to the WIT enum case name.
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
}

/// A checksum declared by a lockfile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Checksum {
    /// Algorithm.
    pub algorithm: HashAlgorithm,
    /// Lowercase hex digest; for [`HashAlgorithm::GoH1`] the base64 text after `h1:`.
    pub value: String,
}

/// A component declared by one or more lockfiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Package name (PyPI names are normalised as in PEP 503).
    pub name: String,
    /// Exact version, when the lockfile pins one.
    pub version: Option<String>,
    /// Where the content comes from.
    pub origin: Origin,
    /// Registry, repository or archive locations, or relative paths, with credentials, query
    /// and fragment removed. Sorted, without duplicates.
    pub locations: Vec<String>,
    /// Declared checksums, sorted, without duplicates. Empty when withheld.
    pub checksums: Vec<Checksum>,
    /// True when lockfiles disagreed on the checksum, so none is reported (INV-17).
    pub checksum_withheld: bool,
    /// Paths of the lockfiles that declare the component. Sorted, without duplicates.
    pub lockfiles: Vec<String>,
}

/// A dependency edge between two components, by index into
/// [`AnalyzeOutput::components`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Edge {
    /// Depending component.
    pub parent: u32,
    /// Dependency.
    pub child: u32,
}

/// Why part of the input was not analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GapReason {
    /// The file could not be parsed.
    ParseError,
    /// The file format or version is not supported.
    UnsupportedFormat,
    /// A manifest has no lockfile beside it.
    MissingLockfile,
    /// A requirement does not pin an exact version.
    UnpinnedVersion,
    /// A resource limit was reached.
    ResourceLimit,
}

impl GapReason {
    /// Stable code, equal to the WIT enum case name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ParseError => "parse-error",
            Self::UnsupportedFormat => "unsupported-format",
            Self::MissingLockfile => "missing-lockfile",
            Self::UnpinnedVersion => "unpinned-version",
            Self::ResourceLimit => "resource-limit",
        }
    }
}

/// A coverage gap.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoverageGap {
    /// Path of the file the gap concerns.
    pub path: String,
    /// Reason.
    pub reason: GapReason,
    /// Human-readable detail. Never contains file content beyond package names.
    pub detail: String,
}

/// Analyzer result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalyzeOutput {
    /// Components, sorted by ecosystem, name, version and origin.
    pub components: Vec<Component>,
    /// Dependency edges, sorted, without duplicates.
    pub edges: Vec<Edge>,
    /// Coverage gaps, sorted, without duplicates.
    pub gaps: Vec<CoverageGap>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_package_version_matches_the_constant() {
        let header = format!("package corroborant:sca@{SCA_CONTRACT_VERSION};");
        assert!(SCA_WIT.lines().any(|line| line.trim() == header));
    }

    #[test]
    fn every_rust_code_is_a_wit_enum_case() {
        let codes = Ecosystem::ALL
            .iter()
            .map(|e| e.code())
            .chain([Origin::Registry, Origin::Git, Origin::Path, Origin::Url].map(Origin::code))
            .chain(
                [
                    HashAlgorithm::Md5,
                    HashAlgorithm::Sha1,
                    HashAlgorithm::Sha256,
                    HashAlgorithm::Sha384,
                    HashAlgorithm::Sha512,
                    HashAlgorithm::GoH1,
                ]
                .map(HashAlgorithm::code),
            )
            .chain(
                [
                    GapReason::ParseError,
                    GapReason::UnsupportedFormat,
                    GapReason::MissingLockfile,
                    GapReason::UnpinnedVersion,
                    GapReason::ResourceLimit,
                ]
                .map(GapReason::code),
            );
        for code in codes {
            let case = format!("{code},");
            assert!(
                SCA_WIT.lines().any(|line| line.trim() == case),
                "`{code}` is not a case in wit/sca.wit"
            );
        }
    }
}
