//! Retention classes (INV-104), assigned when data is written.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Error for an unknown retention class name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown retention class {0:?}")]
pub struct UnknownRetentionClass(pub String);

/// How long a piece of data is kept; each default is also its floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RetentionClass {
    /// Raw analyzer output, acquired snapshots and tool logs: 30 days locally.
    RawOutput,
    /// Findings and their history: engagement lifetime plus 2 years after archive.
    FindingHistory,
    /// Evidence and audit chains: 7 years, append-only.
    Custody,
    /// Secret fingerprints: the lifetime of the finding.
    SecretFingerprint,
    /// Operational logs: 30 days.
    OperationalLog,
    /// Data captured by offensive work (reserved; not produced in P0).
    OffensiveCapture,
}

impl RetentionClass {
    /// Every class.
    pub const ALL: [Self; 6] = [
        Self::RawOutput,
        Self::FindingHistory,
        Self::Custody,
        Self::SecretFingerprint,
        Self::OperationalLog,
        Self::OffensiveCapture,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawOutput => "raw-output",
            Self::FindingHistory => "finding-history",
            Self::Custody => "custody",
            Self::SecretFingerprint => "secret-fingerprint",
            Self::OperationalLog => "operational-log",
            Self::OffensiveCapture => "offensive-capture",
        }
    }

    /// Parses a stable kebab-case name.
    pub fn parse(text: &str) -> Result<Self, UnknownRetentionClass> {
        Self::ALL
            .into_iter()
            .find(|class| class.as_str() == text)
            .ok_or_else(|| UnknownRetentionClass(text.to_owned()))
    }
}

impl fmt::Display for RetentionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for RetentionClass {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RetentionClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for class in RetentionClass::ALL {
            assert_eq!(RetentionClass::parse(class.as_str()), Ok(class));
        }
        assert!(RetentionClass::parse("forever").is_err());
    }
}
