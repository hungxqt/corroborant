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

/// A validated document together with any partial-parse drop reasons (m7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialParse {
    /// The canonical document ready to store.
    pub document: OsvDocument,
    /// Stable reason codes describing fields or `affected[]` entries dropped.
    pub dropped: Vec<&'static str>,
}

/// Parses a JSON value strictly: repeated member names in any object and trailing bytes fail.
pub(crate) fn parse_strict_json(bytes: &[u8]) -> Result<Value, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let StrictValue(value) =
        StrictValue::deserialize(&mut deserializer).map_err(|error| error.to_string())?;
    deserializer.end().map_err(|error| error.to_string())?;
    Ok(value)
}

fn is_freeform_key(key: &str) -> bool {
    matches!(key, "database_specific" | "ecosystem_specific")
}

/// Removes non-canonical numbers (such as fractional floats) inside free-form objects/arrays.
/// Returns `true` when anything was removed.
fn strip_non_canonical_freeform_value(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            let mut dropped = false;
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let remove = match map.get_mut(&key) {
                    Some(Value::Number(_)) => to_canonical_value_bytes(&map[&key]).is_err(),
                    Some(child) => {
                        if strip_non_canonical_freeform_value(child) {
                            dropped = true;
                        }
                        false
                    }
                    None => false,
                };
                if remove {
                    map.remove(&key);
                    dropped = true;
                }
            }
            dropped
        }
        Value::Array(items) => {
            let mut dropped = false;
            let mut kept = Vec::with_capacity(items.len());
            for mut item in std::mem::take(items) {
                match &item {
                    Value::Number(_) if to_canonical_value_bytes(&item).is_err() => {
                        dropped = true;
                    }
                    _ => {
                        if strip_non_canonical_freeform_value(&mut item) {
                            dropped = true;
                        }
                        kept.push(item);
                    }
                }
            }
            *items = kept;
            dropped
        }
        _ => false,
    }
}

fn strip_non_canonical_freeform(value: &mut Value) -> bool {
    let mut dropped = false;
    if let Value::Object(map) = value {
        for (key, child) in map.iter_mut() {
            if is_freeform_key(key) {
                dropped |= strip_non_canonical_freeform_value(child);
            } else if key == "affected"
                && let Value::Array(items) = child
            {
                for item in items {
                    if let Value::Object(entry) = item {
                        for (ekey, echild) in entry.iter_mut() {
                            if is_freeform_key(ekey) {
                                dropped |= strip_non_canonical_freeform_value(echild);
                            }
                        }
                    }
                }
            }
        }
    }
    dropped
}

/// Parses, validates and canonicalises a document for import, dropping only uncanonicalisable
/// values inside free-form `database_specific`/`ecosystem_specific` fields and individual
/// malformed `affected[]` entries (when at least one valid entry remains).
pub fn parse_for_import(bytes: &[u8]) -> Result<PartialParse, DocumentProblem> {
    let mut value = parse_strict_json(bytes).map_err(DocumentProblem::Json)?;
    let mut dropped = Vec::new();
    if to_canonical_value_bytes(&value).is_err() && strip_non_canonical_freeform(&mut value) {
        dropped.push("dropped-freeform-field");
    }
    let (record, pruned, dropped_affected) = OsvRecord::from_value_partial(value)?;
    if dropped_affected {
        dropped.push("dropped-affected-entry");
    }
    let canonical = to_canonical_value_bytes(&pruned)?;
    let sha256 = sha256(&canonical);
    Ok(PartialParse {
        document: OsvDocument {
            record,
            canonical,
            sha256,
        },
        dropped,
    })
}

impl OsvDocument {
    /// Parses, validates and canonicalises one document.
    pub fn parse(bytes: &[u8]) -> Result<Self, DocumentProblem> {
        let value = parse_strict_json(bytes).map_err(DocumentProblem::Json)?;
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

    #[test]
    fn partial_import_keeps_valid_entries_despite_freeform_float_or_bad_affected() {
        let doc = br#"{
            "id": "GHSA-part-0001-0001",
            "modified": "2026-06-01T00:00:00Z",
            "database_specific": {"score": 7.5, "source": "feed"},
            "affected": [
                {"package": {"ecosystem": "npm", "name": ""}, "versions": ["1.0.0"]},
                {"package": {"ecosystem": "npm", "name": "good-pkg"}, "versions": ["2.0.0"]}
            ]
        }"#;
        let parsed = parse_for_import(doc).unwrap();
        assert_eq!(parsed.document.record().affected.len(), 1);
        assert_eq!(
            parsed.document.record().affected[0]
                .package
                .as_ref()
                .map(|p| p.name.as_str()),
            Some("good-pkg")
        );
        assert!(parsed.dropped.contains(&"dropped-freeform-field"));
        assert!(parsed.dropped.contains(&"dropped-affected-entry"));
    }
}
