//! Plugin contract for Corroborant analyzers.
//!
//! The authoritative contract is the WIT package in `wit/sca.wit`. This crate
//! exposes its version and plain Rust mirrors of its types, so analyzer logic
//! can be tested natively and compiled to a WebAssembly component (M5).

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

/// One input file handed to an analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputFile {
    /// Path relative to the scan root, `/`-separated.
    pub path: String,
    /// File content.
    pub bytes: Vec<u8>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_package_version_matches_the_constant() {
        let header = format!("package corroborant:sca@{SCA_CONTRACT_VERSION};");
        assert!(SCA_WIT.lines().any(|line| line.trim() == header));
    }
}
