//! Version parsing and ordering for each P0 ecosystem (M6 6.3).
//!
//! - crates.io, npm and Go use SemVer 2.0.0 precedence. One leading `v` is removed before
//!   parsing, so a Go module version (`v1.2.3`) and an OSV `SEMVER` event (`1.2.3`) compare
//!   directly. Build metadata (`+incompatible`, `+build.5`) takes no part in the order.
//! - PyPI uses PEP 440: epochs, pre-, post- and development releases, local version labels,
//!   and the spellings the standard normalises (`1.0-alpha1` equals `1.0a1`).
//!
//! Each order is total over the versions of one scheme. Versions of different schemes are
//! never compared: [`Version::compare`] returns `None` for them.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use corro_model::Ecosystem;

/// The version scheme of an ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VersionScheme {
    /// SemVer 2.0.0 precedence (crates.io, npm, Go).
    SemVer,
    /// PEP 440 (PyPI).
    Pep440,
}

impl VersionScheme {
    /// The scheme an ecosystem uses.
    pub const fn of(ecosystem: Ecosystem) -> Self {
        match ecosystem {
            Ecosystem::Cargo | Ecosystem::Npm | Ecosystem::Go => Self::SemVer,
            Ecosystem::PyPi => Self::Pep440,
        }
    }

    /// Stable lowercase name (`semver`, `pep440`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::SemVer => "semver",
            Self::Pep440 => "pep440",
        }
    }
}

impl fmt::Display for VersionScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A version string that its scheme does not accept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a valid {scheme} version: {reason}")]
pub struct VersionError {
    scheme: VersionScheme,
    reason: String,
}

impl VersionError {
    fn new(scheme: VersionScheme, reason: impl fmt::Display) -> Self {
        Self {
            scheme,
            reason: reason.to_string(),
        }
    }

    /// The scheme that rejected the text.
    pub const fn scheme(&self) -> VersionScheme {
        self.scheme
    }

    /// Why the text was rejected.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// A SemVer 2.0.0 version, ordered by precedence (build metadata ignored).
///
/// Equality and hashing follow the same rule, so `1.0.0+a` equals `1.0.0`.
#[derive(Clone)]
pub struct SemVersion(semver::Version);

impl SemVersion {
    /// Parses a SemVer version, removing one leading `v` first.
    pub fn parse(text: &str) -> Result<Self, VersionError> {
        let bare = text.strip_prefix('v').unwrap_or(text);
        semver::Version::parse(bare)
            .map(Self)
            .map_err(|error| VersionError::new(VersionScheme::SemVer, error))
    }
}

impl Ord for SemVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp_precedence(&other.0)
    }
}

impl PartialOrd for SemVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for SemVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SemVersion {}

impl Hash for SemVersion {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Numeric identifiers cannot have leading zeros, so equal precedence means equal
        // pre-release text; build metadata is left out, as in `cmp`.
        self.0.major.hash(state);
        self.0.minor.hash(state);
        self.0.patch.hash(state);
        self.0.pre.as_str().hash(state);
    }
}

impl fmt::Display for SemVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for SemVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SemVersion({})", self.0)
    }
}

impl FromStr for SemVersion {
    type Err = VersionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// A PEP 440 version, ordered as the standard requires (`1.0` equals `1.0.0`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pep440Version(pep440_rs::Version);

impl Pep440Version {
    /// Parses a PEP 440 version, accepting the spellings the standard normalises.
    pub fn parse(text: &str) -> Result<Self, VersionError> {
        pep440_rs::Version::from_str(text)
            .map(Self)
            .map_err(|error| VersionError::new(VersionScheme::Pep440, error))
    }
}

impl fmt::Display for Pep440Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for Pep440Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pep440Version({})", self.0)
    }
}

impl FromStr for Pep440Version {
    type Err = VersionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// A version parsed under the scheme of its ecosystem.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Version {
    /// A SemVer version (crates.io, npm, Go).
    SemVer(SemVersion),
    /// A PEP 440 version (PyPI).
    Pep440(Pep440Version),
}

impl Version {
    /// Parses `text` under `scheme`.
    pub fn parse(scheme: VersionScheme, text: &str) -> Result<Self, VersionError> {
        match scheme {
            VersionScheme::SemVer => SemVersion::parse(text).map(Self::SemVer),
            VersionScheme::Pep440 => Pep440Version::parse(text).map(Self::Pep440),
        }
    }

    /// Parses `text` under the scheme of `ecosystem`.
    pub fn for_ecosystem(ecosystem: Ecosystem, text: &str) -> Result<Self, VersionError> {
        Self::parse(VersionScheme::of(ecosystem), text)
    }

    /// The scheme of this version.
    pub const fn scheme(&self) -> VersionScheme {
        match self {
            Self::SemVer(_) => VersionScheme::SemVer,
            Self::Pep440(_) => VersionScheme::Pep440,
        }
    }

    /// Orders two versions of the same scheme; `None` when the schemes differ.
    pub fn compare(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::SemVer(left), Self::SemVer(right)) => Some(left.cmp(right)),
            (Self::Pep440(left), Self::Pep440(right)) => Some(left.cmp(right)),
            _ => None,
        }
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.compare(other)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SemVer(version) => fmt::Display::fmt(version, f),
            Self::Pep440(version) => fmt::Display::fmt(version, f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystems_map_to_their_schemes() {
        assert_eq!(VersionScheme::of(Ecosystem::Cargo), VersionScheme::SemVer);
        assert_eq!(VersionScheme::of(Ecosystem::Npm), VersionScheme::SemVer);
        assert_eq!(VersionScheme::of(Ecosystem::Go), VersionScheme::SemVer);
        assert_eq!(VersionScheme::of(Ecosystem::PyPi), VersionScheme::Pep440);
    }

    #[test]
    fn different_schemes_are_not_compared() {
        let semver = Version::parse(VersionScheme::SemVer, "1.0.0").unwrap();
        let pep440 = Version::parse(VersionScheme::Pep440, "1.0.0").unwrap();
        assert_eq!(semver.compare(&pep440), None);
        assert_eq!(semver.partial_cmp(&pep440), None);
        assert_ne!(semver, pep440);
    }

    #[test]
    fn errors_name_the_scheme() {
        let error = Version::for_ecosystem(Ecosystem::PyPi, "not a version").unwrap_err();
        assert_eq!(error.scheme(), VersionScheme::Pep440);
        assert!(
            error
                .to_string()
                .starts_with("not a valid pep440 version: ")
        );
    }
}
