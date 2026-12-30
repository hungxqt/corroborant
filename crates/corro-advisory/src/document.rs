//! OSV documents as the catalogue stores them (M6 6.1).
//!
//! A document is parsed strictly (a repeated member name anywhere rejects it rather than
//! letting one value silently win), validated as an [`OsvRecord`], and encoded as canonical
//! JSON (`corro-jcs-1`). Its content digest is the plain SHA-256 of the canonical bytes, so the
//! same advisory content always has the same digest whatever its original formatting. A
//! document that fails any step is quarantined by the importer.

use std::fmt;

use corro_model::{CanonError, Digest32, sha256, to_canonical_value_bytes};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::osv::{OsvError, OsvRecord};

/// Why a document is quarantined.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocumentProblem {
    /// Not JSON, or a member name repeats within one object.
    #[error("not strict JSON: {0}")]
    Json(String),
    /// The record breaks an OSV schema rule that matching depends on.
    #[error(transparent)]
    Record(#[from] OsvError),
    /// The document cannot be encoded as `corro-jcs-1` (for example a fractional number).
    #[error("document has no canonical form: {0}")]
    NotCanonical(#[from] CanonError),
}

impl DocumentProblem {
    /// Stable quarantine reason code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Json(_) => "invalid-json",
            Self::Record(_) => "invalid-record",
            Self::NotCanonical(_) => "not-canonical",
        }
    }
}

/// A validated OSV document with its canonical encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvDocument {
    record: OsvRecord,
    canonical: Vec<u8>,
    sha256: Digest32,
}

impl OsvDocument {
    /// Parses, validates and canonicalises one document.
    pub fn parse(bytes: &[u8]) -> Result<Self, DocumentProblem> {
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        let StrictValue(value) = StrictValue::deserialize(&mut deserializer)
            .map_err(|error| DocumentProblem::Json(error.to_string()))?;
        deserializer
            .end()
            .map_err(|error| DocumentProblem::Json(error.to_string()))?;
        let canonical = to_canonical_value_bytes(&value)?;
        let record = OsvRecord::from_value(value)?;
        let sha256 = sha256(&canonical);
        Ok(Self {
            record,
            canonical,
            sha256,
        })
    }

    /// The validated record.
    pub const fn record(&self) -> &OsvRecord {
        &self.record
    }

    /// The canonical JSON bytes (`doc_jcs`).
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    /// SHA-256 of the canonical bytes (`doc_sha256`).
    pub const fn sha256(&self) -> Digest32 {
        self.sha256
    }
}

/// A JSON value whose objects never repeat a member name.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(StrictValue)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            if members.contains_key(&name) {
                return Err(de::Error::custom(format_args!(
                    "member name {name:?} repeats"
                )));
            }
            let StrictValue(value) = map.next_value()?;
            members.insert(name, value);
        }
        Ok(Value::Object(members))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = r#"{
      "id": "GHSA-aaaa-bbbb-cccc",
      "modified": "2026-11-02T10:00:00Z",
      "affected": [{"package": {"ecosystem": "npm", "name": "x"},
                    "database_specific": {"z": 1, "a": [true, null]}}]
    }"#;

    #[test]
    fn documents_are_stored_in_canonical_form() {
        let document = OsvDocument::parse(RECORD.as_bytes()).unwrap();
        assert_eq!(
            std::str::from_utf8(document.canonical()).unwrap(),
            r#"{"affected":[{"database_specific":{"a":[true,null],"z":1},"package":{"ecosystem":"npm","name":"x"}}],"id":"GHSA-aaaa-bbbb-cccc","modified":"2026-11-02T10:00:00Z"}"#
        );
        assert_eq!(document.sha256(), sha256(document.canonical()));
        assert_eq!(document.record().id, "GHSA-aaaa-bbbb-cccc");
        assert!(document.record().names_ecosystem("npm"));
        assert!(!document.record().names_ecosystem("PyPI"));
    }

    #[test]
    fn formatting_does_not_change_the_digest() {
        let compact: Value = serde_json::from_str(RECORD).unwrap();
        let compact = serde_json::to_vec(&compact).unwrap();
        assert_eq!(
            OsvDocument::parse(&compact).unwrap().sha256(),
            OsvDocument::parse(RECORD.as_bytes()).unwrap().sha256()
        );
    }

    #[test]
    fn problems_are_classified() {
        let repeated = r#"{"id": "A-1", "modified": "2026-01-01T00:00:00Z",
            "database_specific": {"k": 1, "k": 2}}"#;
        let problem = OsvDocument::parse(repeated.as_bytes()).unwrap_err();
        assert_eq!(problem.code(), "invalid-json");
        let fraction = r#"{"id": "A-1", "modified": "2026-01-01T00:00:00Z", "database_specific": {"cvss": 7.5}}"#;
        let problem = OsvDocument::parse(fraction.as_bytes()).unwrap_err();
        assert_eq!(
            problem,
            DocumentProblem::NotCanonical(CanonError::NonIntegerNumber)
        );
        assert_eq!(problem.code(), "not-canonical");
        let invalid = r#"{"id": "A-1", "modified": "yesterday"}"#;
        let problem = OsvDocument::parse(invalid.as_bytes()).unwrap_err();
        assert_eq!(
            problem,
            DocumentProblem::Record(OsvError::InvalidModified { id: "A-1".into() })
        );
        assert_eq!(problem.code(), "invalid-record");
        assert_eq!(
            OsvDocument::parse(b"{} trailing").unwrap_err().code(),
            "invalid-json"
        );
    }
}
