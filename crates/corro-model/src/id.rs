//! Deterministic, typed identifiers.
//!
//! An identifier is `<prefix>-<32 lowercase hex>`: the first 128 bits of the
//! framed SHA-256 of the canonical JSON of its natural key (INV-99, INV-105).

use std::fmt;

use serde::Serialize;

use crate::canon::{CanonError, to_canonical_bytes};
use crate::hash::{HashDomain, domains, framed_sha256};

/// Errors raised when deriving or parsing identifiers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The natural key could not be canonicalised.
    #[error("natural key is not canonical JSON: {0}")]
    Canon(#[from] CanonError),
    /// The text is not `<prefix>-<32 lowercase hex>`.
    #[error("malformed identifier {text:?}, expected prefix {prefix:?}")]
    Malformed {
        /// The rejected text.
        text: String,
        /// The expected prefix.
        prefix: &'static str,
    },
}

fn format_id(prefix: &str, domain: HashDomain, canonical: &[u8]) -> String {
    let hex = framed_sha256(domain, canonical).to_hex();
    format!("{prefix}-{}", &hex[..32])
}

fn is_well_formed(prefix: &str, text: &str) -> bool {
    match text
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
    {
        Some(hex) => {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

macro_rules! typed_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, $domain:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Text prefix of this identifier kind.
            pub const PREFIX: &'static str = $prefix;

            /// Derives the identifier from its natural key.
            pub fn derive<K: Serialize + ?Sized>(natural_key: &K) -> Result<Self, IdError> {
                let canonical = to_canonical_bytes(natural_key)?;
                Ok(Self(format_id($prefix, $domain, &canonical)))
            }

            /// Parses and validates the text form.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                if is_well_formed($prefix, text) {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(IdError::Malformed {
                        text: text.to_owned(),
                        prefix: $prefix,
                    })
                }
            }

            /// The text form.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

typed_id!(
    /// Identifier of an isolation boundary (`bnd-…`).
    BoundaryId,
    "bnd",
    domains::ID_BOUNDARY
);

typed_id!(
    /// Identifier of a principal (`prn-…`).
    PrincipalId,
    "prn",
    domains::ID_PRINCIPAL
);

typed_id!(
    /// Identifier of an engagement (`eng-…`).
    EngagementId,
    "eng",
    domains::ID_ENGAGEMENT
);

typed_id!(
    /// Identifier of a scan run (`run-…`), keyed by `{"engagement","ordinal"}`.
    ScanRunId,
    "run",
    domains::ID_SCAN_RUN
);

typed_id!(
    /// Identifier of a job (`job-…`), keyed by `{"boundary","kind","idempotency_key"}`.
    JobId,
    "job",
    domains::ID_JOB
);

typed_id!(
    /// Identifier of an advisory sync run (`syn-…`), keyed by `{"boundary","source","input_sha256"}`.
    SyncRunId,
    "syn",
    domains::ID_SYNC_RUN
);

typed_id!(
    /// Identifier of a finding (`fnd-…`), keyed by `{"engagement","dedup_key"}`.
    FindingId,
    "fnd",
    domains::ID_FINDING
);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn engagement_id_matches_the_golden_vector() {
        let key = json!({
            "boundary": "bnd-00000000000000000000000000000000",
            "slug": "local-quickstart"
        });
        let id = EngagementId::derive(&key).unwrap();
        assert_eq!(id.as_str(), "eng-817aa4dbc2006a8f80e8250252e818e8");
    }

    #[test]
    fn derivation_ignores_member_order() {
        let a = BoundaryId::derive(&json!({"x": 1, "y": 2})).unwrap();
        let b = BoundaryId::derive(&json!({"y": 2, "x": 1})).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn parse_accepts_only_the_canonical_text_form() {
        assert!(BoundaryId::parse("bnd-00000000000000000000000000000000").is_ok());
        assert!(BoundaryId::parse("bnd-0000000000000000000000000000000A").is_err());
        assert!(BoundaryId::parse("eng-00000000000000000000000000000000").is_err());
        assert!(BoundaryId::parse("bnd-000").is_err());
    }
}
