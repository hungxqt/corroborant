//! OSV records (schema 1.x), reduced to the fields that matching and ranking read.
//!
//! [`OsvRecord::from_json`] checks the schema rules those fields depend on; a record that
//! fails is quarantined by the importer. Fields that are not modelled here are ignored by this
//! view; the catalogue stores the whole document.

use corro_model::UtcTimestamp;
use serde::{Deserialize, Deserializer};

/// Longest advisory identifier or alias accepted, in bytes.
pub const MAX_ID_LEN: usize = 128;

/// One OSV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvRecord {
    /// Advisory identifier (`GHSA-…`, `RUSTSEC-…`, `CVE-…`).
    pub id: String,
    /// The `modified` timestamp (RFC 3339 in the record, normalised to UTC).
    pub modified: UtcTimestamp,
    /// The `withdrawn` timestamp, when present. P0 has no retraction path (INV-19), so
    /// matching does not read it.
    pub withdrawn: Option<String>,
    /// Other identifiers of the same vulnerability.
    pub aliases: Vec<String>,
    /// Record-level severity entries.
    pub severity: Vec<Severity>,
    /// Affected packages.
    pub affected: Vec<Affected>,
}

/// One `affected[]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affected {
    /// The package; `None` when the entry names none.
    pub package: Option<Package>,
    /// Version ranges.
    pub ranges: Vec<Range>,
    /// Explicitly enumerated affected versions.
    pub versions: Vec<String>,
    /// Package-level severity entries.
    pub severity: Vec<Severity>,
}

/// `affected[].package`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// OSV ecosystem name (`crates.io`, `npm`, `Go`, `PyPI`, …).
    pub ecosystem: String,
    /// Package name as written in the record.
    pub name: String,
    /// Package-URL, when present.
    pub purl: Option<String>,
}

/// `affected[].ranges[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range {
    /// The range type.
    pub kind: RangeKind,
    /// Repository URL (required for `GIT`).
    pub repo: Option<String>,
    /// Events, in the order the record lists them.
    pub events: Vec<Event>,
}

/// The type of a range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RangeKind {
    /// `SEMVER`: SemVer 2.0.0 precedence.
    SemVer,
    /// `ECOSYSTEM`: the ecosystem's own ordering.
    Ecosystem,
    /// `GIT`: commit hashes; not evaluable without the repository.
    Git,
    /// A type the schema does not define.
    Other(String),
}

impl RangeKind {
    fn from_schema(name: String) -> Self {
        match name.as_str() {
            "SEMVER" => Self::SemVer,
            "ECOSYSTEM" => Self::Ecosystem,
            "GIT" => Self::Git,
            _ => Self::Other(name),
        }
    }
}

/// One event of a range timeline.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    /// The vulnerability starts at this version (`"0"`: before every version).
    Introduced(String),
    /// The vulnerability is fixed at this version.
    Fixed(String),
    /// The last version known to be affected.
    LastAffected(String),
    /// An upper limit on the range (`"*"` anywhere in the text: no limit).
    Limit(String),
}

/// A severity entry (`CVSS_V3`, `CVSS_V4`, …) with its vector or score text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Severity {
    /// The `type` field.
    pub kind: String,
    /// The `score` field.
    pub score: String,
}

/// What is wrong with a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeProblem {
    /// `events` is empty.
    #[error("the range has no events")]
    NoEvents,
    /// No `introduced` event.
    #[error("the range has no introduced event")]
    NoIntroduced,
    /// Both `fixed` and `last_affected` events.
    #[error("the range mixes fixed and last_affected events")]
    FixedAndLastAffected,
    /// An event object with zero or several of the four event keys.
    #[error("an event must have exactly one of introduced, fixed, last_affected, limit")]
    EventKeys,
    /// An event with an empty version.
    #[error("an event has an empty version")]
    EmptyVersion,
    /// A `GIT` range without `repo`.
    #[error("a GIT range has no repo")]
    GitWithoutRepo,
}

/// Why a record was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OsvError {
    /// Not JSON, or a field has the wrong JSON type.
    #[error("not an OSV record: {0}")]
    Json(String),
    /// The record identifier is malformed.
    #[error("malformed record id")]
    InvalidId,
    /// An alias is malformed.
    #[error("record {id}: malformed alias at index {index}")]
    InvalidAlias {
        /// Record identifier.
        id: String,
        /// Index in `aliases`.
        index: usize,
    },
    /// `modified` is missing or not an RFC 3339 date-time.
    #[error("record {id}: modified is not an RFC 3339 date-time")]
    InvalidModified {
        /// Record identifier.
        id: String,
    },
    /// A package has an empty ecosystem or name.
    #[error("record {id}: affected[{affected}] has an empty package ecosystem or name")]
    InvalidPackage {
        /// Record identifier.
        id: String,
        /// Index in `affected`.
        affected: usize,
    },
    /// A range breaks a schema rule.
    #[error("record {id}: affected[{affected}].ranges[{range}]: {problem}")]
    InvalidRange {
        /// Record identifier.
        id: String,
        /// Index in `affected`.
        affected: usize,
        /// Index in `ranges`.
        range: usize,
        /// The rule that was broken.
        problem: RangeProblem,
    },
    /// A severity entry has an empty type or score.
    #[error("record {id}: a severity entry has an empty type or score")]
    InvalidSeverity {
        /// Record identifier.
        id: String,
    },
}

/// Whether `text` is a well-formed advisory identifier: 1 to 128 bytes of ASCII letters,
/// digits, `-`, `_`, `.` and `:`.
pub fn is_valid_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_ID_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

impl OsvRecord {
    /// Parses and validates one OSV JSON document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, OsvError> {
        let raw: RawRecord =
            serde_json::from_slice(bytes).map_err(|error| OsvError::Json(error.to_string()))?;
        raw.validate()
    }

    /// Validates an already parsed JSON value.
    pub fn from_value(value: serde_json::Value) -> Result<Self, OsvError> {
        let raw: RawRecord =
            serde_json::from_value(value).map_err(|error| OsvError::Json(error.to_string()))?;
        raw.validate()
    }

    /// Validates an already parsed JSON value, dropping individual malformed `affected[]`
    /// entries when at least one valid entry remains (or when the record had none). Returns
    /// the validated record, the pruned JSON value, and whether any entry was dropped.
    pub(crate) fn from_value_partial(
        mut value: serde_json::Value,
    ) -> Result<(Self, serde_json::Value, bool), OsvError> {
        let Some(object) = value.as_object_mut() else {
            return Err(OsvError::Json("expected an object".to_owned()));
        };
        let mut raw_affected_values = match object.get("affected") {
            Some(serde_json::Value::Array(items)) => items.clone(),
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(_) => {
                return Err(OsvError::Json("affected must be an array".to_owned()));
            }
        };
        // Validate top-level fields without affected first.
        object.insert("affected".to_owned(), serde_json::Value::Array(Vec::new()));
        let mut record = Self::from_value(value.clone())?;
        let had_entries = !raw_affected_values.is_empty();
        let mut kept_entries = Vec::with_capacity(raw_affected_values.len());
        let mut kept_values = Vec::with_capacity(raw_affected_values.len());
        let mut first_error = None;
        let mut dropped = false;
        for (index, item) in raw_affected_values.drain(..).enumerate() {
            let parsed = serde_json::from_value::<RawAffected>(item.clone())
                .map_err(|error| OsvError::Json(error.to_string()))
                .and_then(|raw| raw.validate(&record.id, index));
            match parsed {
                Ok(entry) => {
                    kept_entries.push(entry);
                    kept_values.push(item);
                }
                Err(error) => {
                    dropped = true;
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if had_entries
            && kept_entries.is_empty()
            && let Some(error) = first_error
        {
            return Err(error);
        }
        record.affected = kept_entries;
        if let Some(object) = value.as_object_mut() {
            object.insert("affected".to_owned(), serde_json::Value::Array(kept_values));
        }
        Ok((record, value, dropped))
    }

    /// Whether some `affected[]` entry names a package in OSV ecosystem `ecosystem`.
    pub fn names_ecosystem(&self, ecosystem: &str) -> bool {
        self.affected.iter().any(|entry| {
            entry
                .package
                .as_ref()
                .is_some_and(|package| package.ecosystem == ecosystem)
        })
    }

    /// The affected entries whose package is `name` in OSV ecosystem `ecosystem`.
    pub fn affected_for<'a>(
        &'a self,
        ecosystem: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a Affected> + 'a {
        self.affected.iter().filter(move |entry| {
            entry
                .package
                .as_ref()
                .is_some_and(|package| package.ecosystem == ecosystem && package.name == name)
        })
    }
}

/// `null` and a missing field both mean "empty".
fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct RawRecord {
    id: String,
    #[serde(default, deserialize_with = "nullable")]
    modified: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    aliases: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    severity: Vec<RawSeverity>,
    #[serde(default, deserialize_with = "nullable")]
    affected: Vec<RawAffected>,
}

#[derive(Deserialize)]
struct RawAffected {
    #[serde(default)]
    package: Option<RawPackage>,
    #[serde(default, deserialize_with = "nullable")]
    ranges: Vec<RawRange>,
    #[serde(default, deserialize_with = "nullable")]
    versions: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    severity: Vec<RawSeverity>,
}

#[derive(Deserialize)]
struct RawPackage {
    #[serde(default, deserialize_with = "nullable")]
    ecosystem: String,
    #[serde(default, deserialize_with = "nullable")]
    name: String,
    #[serde(default)]
    purl: Option<String>,
}

#[derive(Deserialize)]
struct RawRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    events: Vec<RawEvent>,
}

#[derive(Deserialize)]
struct RawEvent {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
    #[serde(default)]
    limit: Option<String>,
}

#[derive(Deserialize)]
struct RawSeverity {
    #[serde(rename = "type", default, deserialize_with = "nullable")]
    kind: String,
    #[serde(default, deserialize_with = "nullable")]
    score: String,
}

impl RawRecord {
    fn validate(self) -> Result<OsvRecord, OsvError> {
        if !is_valid_id(&self.id) {
            return Err(OsvError::InvalidId);
        }
        let id = self.id;
        if let Some(index) = self.aliases.iter().position(|alias| !is_valid_id(alias)) {
            return Err(OsvError::InvalidAlias { id, index });
        }
        let Ok(modified) = UtcTimestamp::parse_lenient(&self.modified) else {
            return Err(OsvError::InvalidModified { id });
        };
        let severity = validate_severity(&id, self.severity)?;
        let mut affected = Vec::with_capacity(self.affected.len());
        for (index, entry) in self.affected.into_iter().enumerate() {
            affected.push(entry.validate(&id, index)?);
        }
        Ok(OsvRecord {
            id,
            modified,
            withdrawn: self.withdrawn,
            aliases: self.aliases,
            severity,
            affected,
        })
    }
}

impl RawAffected {
    fn validate(self, id: &str, index: usize) -> Result<Affected, OsvError> {
        let package = match self.package {
            None => None,
            Some(package) if package.ecosystem.is_empty() || package.name.is_empty() => {
                return Err(OsvError::InvalidPackage {
                    id: id.to_owned(),
                    affected: index,
                });
            }
            Some(package) => Some(Package {
                ecosystem: package.ecosystem,
                name: package.name,
                purl: package.purl,
            }),
        };
        let mut ranges = Vec::with_capacity(self.ranges.len());
        for (range_index, range) in self.ranges.into_iter().enumerate() {
            let range = range.validate().map_err(|problem| OsvError::InvalidRange {
                id: id.to_owned(),
                affected: index,
                range: range_index,
                problem,
            })?;
            ranges.push(range);
        }
        Ok(Affected {
            package,
            ranges,
            versions: self.versions,
            severity: validate_severity(id, self.severity)?,
        })
    }
}

impl RawRange {
    fn validate(self) -> Result<Range, RangeProblem> {
        if self.events.is_empty() {
            return Err(RangeProblem::NoEvents);
        }
        let events = self
            .events
            .into_iter()
            .map(RawEvent::validate)
            .collect::<Result<Vec<_>, _>>()?;
        if !events.iter().any(|e| matches!(e, Event::Introduced(_))) {
            return Err(RangeProblem::NoIntroduced);
        }
        let has_fixed = events.iter().any(|e| matches!(e, Event::Fixed(_)));
        let has_last = events.iter().any(|e| matches!(e, Event::LastAffected(_)));
        if has_fixed && has_last {
            return Err(RangeProblem::FixedAndLastAffected);
        }
        let kind = RangeKind::from_schema(self.kind);
        if kind == RangeKind::Git && self.repo.as_deref().is_none_or(str::is_empty) {
            return Err(RangeProblem::GitWithoutRepo);
        }
        Ok(Range {
            kind,
            repo: self.repo,
            events,
        })
    }
}

impl RawEvent {
    fn validate(self) -> Result<Event, RangeProblem> {
        let event = match (self.introduced, self.fixed, self.last_affected, self.limit) {
            (Some(v), None, None, None) => Event::Introduced(v),
            (None, Some(v), None, None) => Event::Fixed(v),
            (None, None, Some(v), None) => Event::LastAffected(v),
            (None, None, None, Some(v)) => Event::Limit(v),
            _ => return Err(RangeProblem::EventKeys),
        };
        let (Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) | Event::Limit(v)) =
            &event;
        if v.is_empty() {
            return Err(RangeProblem::EmptyVersion);
        }
        Ok(event)
    }
}

fn validate_severity(id: &str, raw: Vec<RawSeverity>) -> Result<Vec<Severity>, OsvError> {
    raw.into_iter()
        .map(|entry| {
            if entry.kind.is_empty() || entry.score.is_empty() {
                Err(OsvError::InvalidSeverity { id: id.to_owned() })
            } else {
                Ok(Severity {
                    kind: entry.kind,
                    score: entry.score,
                })
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = r#"{
      "schema_version": "1.9.3",
      "id": "GHSA-aaaa-bbbb-cccc",
      "modified": "2026-11-02T10:00:00Z",
      "published": "2026-10-01T00:00:00Z",
      "aliases": ["CVE-2026-0001"],
      "summary": "example",
      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
      "affected": [{
        "package": {"ecosystem": "npm", "name": "left-pad", "purl": "pkg:npm/left-pad"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.1"}]}],
        "versions": ["1.3.0"],
        "database_specific": {"source": "x"}
      }],
      "references": [{"type": "WEB", "url": "https://example.invalid/advisory"}]
    }"#;

    fn with(edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_str(RECORD).unwrap();
        edit(&mut value);
        serde_json::to_vec(&value).unwrap()
    }

    fn range_problem(bytes: &[u8]) -> RangeProblem {
        match OsvRecord::from_json(bytes) {
            Err(OsvError::InvalidRange { problem, .. }) => problem,
            other => panic!("expected a range problem, got {other:?}"),
        }
    }

    #[test]
    fn parses_the_fields_matching_reads() {
        let record = OsvRecord::from_json(RECORD.as_bytes()).unwrap();
        assert_eq!(record.id, "GHSA-aaaa-bbbb-cccc");
        assert_eq!(record.modified.to_string(), "2026-11-02T10:00:00.000000Z");
        assert_eq!(record.aliases, ["CVE-2026-0001"]);
        assert_eq!(record.severity[0].kind, "CVSS_V3");
        let affected = &record.affected[0];
        assert_eq!(
            affected.package.as_ref().map(|p| p.name.as_str()),
            Some("left-pad")
        );
        assert_eq!(affected.ranges[0].kind, RangeKind::SemVer);
        assert_eq!(
            affected.ranges[0].events,
            [Event::Introduced("0".into()), Event::Fixed("1.3.1".into())]
        );
        assert_eq!(affected.versions, ["1.3.0"]);
        assert_eq!(record.affected_for("npm", "left-pad").count(), 1);
        assert_eq!(record.affected_for("npm", "right-pad").count(), 0);
        assert_eq!(record.affected_for("PyPI", "left-pad").count(), 0);
    }

    #[test]
    fn null_arrays_read_as_empty() {
        let bytes = with(|v| {
            v["aliases"] = serde_json::Value::Null;
            v["affected"][0]["versions"] = serde_json::Value::Null;
        });
        let record = OsvRecord::from_json(&bytes).unwrap();
        assert!(record.aliases.is_empty());
        assert!(record.affected[0].versions.is_empty());
    }

    #[test]
    fn unknown_range_types_are_kept_for_the_matcher() {
        let bytes = with(|v| v["affected"][0]["ranges"][0]["type"] = "CALVER".into());
        let record = OsvRecord::from_json(&bytes).unwrap();
        assert_eq!(
            record.affected[0].ranges[0].kind,
            RangeKind::Other("CALVER".into())
        );
    }

    #[test]
    fn malformed_records_are_rejected() {
        assert!(matches!(
            OsvRecord::from_json(b"[]"),
            Err(OsvError::Json(_))
        ));
        assert!(matches!(
            OsvRecord::from_json(br#"{"modified": "2026-01-01T00:00:00Z"}"#),
            Err(OsvError::Json(_))
        ));
        assert_eq!(
            OsvRecord::from_json(&with(|v| v["id"] = "GHSA aaaa".into())),
            Err(OsvError::InvalidId)
        );
        assert_eq!(
            OsvRecord::from_json(&with(|v| v["id"] = "".into())),
            Err(OsvError::InvalidId)
        );
        assert!(matches!(
            OsvRecord::from_json(&with(|v| v["aliases"] = serde_json::json!(["CVE-1", "a b"]))),
            Err(OsvError::InvalidAlias { index: 1, .. })
        ));
        assert!(matches!(
            OsvRecord::from_json(&with(|v| {
                v.as_object_mut().unwrap().remove("modified");
            })),
            Err(OsvError::InvalidModified { .. })
        ));
        assert!(matches!(
            OsvRecord::from_json(&with(|v| v["affected"][0]["package"]["name"] = "".into())),
            Err(OsvError::InvalidPackage { affected: 0, .. })
        ));
        assert!(matches!(
            OsvRecord::from_json(&with(|v| v["severity"][0]["score"] = "".into())),
            Err(OsvError::InvalidSeverity { .. })
        ));
        // Duplicate member names are rejected rather than resolved silently.
        assert!(matches!(
            OsvRecord::from_json(br#"{"id": "A-1", "id": "A-2", "modified": "x"}"#),
            Err(OsvError::Json(_))
        ));
    }

    #[test]
    fn range_rules_are_enforced() {
        let events = |events: serde_json::Value| {
            with(move |v| v["affected"][0]["ranges"][0]["events"] = events)
        };
        assert_eq!(
            range_problem(&events(serde_json::json!([]))),
            RangeProblem::NoEvents
        );
        assert_eq!(
            range_problem(&events(serde_json::json!([{"fixed": "1.0.0"}]))),
            RangeProblem::NoIntroduced
        );
        assert_eq!(
            range_problem(&events(serde_json::json!([
                {"introduced": "0"}, {"fixed": "1.0.0"}, {"last_affected": "0.9.0"}
            ]))),
            RangeProblem::FixedAndLastAffected
        );
        assert_eq!(
            range_problem(&events(serde_json::json!([
                {"introduced": "0", "fixed": "1.0.0"}
            ]))),
            RangeProblem::EventKeys
        );
        assert_eq!(
            range_problem(&events(serde_json::json!([{}]))),
            RangeProblem::EventKeys
        );
        assert_eq!(
            range_problem(&events(serde_json::json!([{"introduced": ""}]))),
            RangeProblem::EmptyVersion
        );
        assert_eq!(
            range_problem(&with(
                |v| v["affected"][0]["ranges"][0]["type"] = "GIT".into()
            )),
            RangeProblem::GitWithoutRepo
        );
    }

    #[test]
    fn identifiers_follow_the_documented_alphabet() {
        for id in [
            "CVE-2021-44228",
            "GHSA-jfh8-c2jp-5v3q",
            "RUSTSEC-2021-0001",
            "GO-2022-0001",
            "PYSEC-2021-1",
            "RHSA-2020:1234",
            "openSUSE-SU-2024:1.2",
        ] {
            assert!(is_valid_id(id), "{id}");
        }
        for id in [
            "",
            "a b",
            "a/b",
            "CVE-2021-44228\n",
            &"x".repeat(MAX_ID_LEN + 1),
        ] {
            assert!(!is_valid_id(id), "{id:?}");
        }
    }
}
