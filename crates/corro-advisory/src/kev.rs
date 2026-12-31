//! Known Exploited Vulnerabilities catalogue (JSON feed) parsing (M6 6.1).
//!
//! Only the fields ranking reads are kept: the catalogue version and, per entry, the CVE
//! identifier and the date it was added. An entry that is malformed is quarantined and
//! counted; it never stops the rest of the catalogue from loading.

use std::collections::BTreeMap;

use corro_model::UtcTimestamp;
use corro_model::risk_order::{CatalogueState, KevListing};
use serde::Deserialize;

use crate::date::{IsoDate, is_cve_id};
use crate::document::parse_strict_json;

/// One KEV entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KevEntry {
    /// The CVE identifier.
    pub cve_id: String,
    /// The date the entry was added to the catalogue.
    pub date_added: IsoDate,
}

/// A parsed KEV catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevCatalogue {
    /// The `catalogVersion` field.
    pub catalog_version: String,
    /// The `dateReleased` timestamp, when present.
    pub date_released: Option<UtcTimestamp>,
    /// Valid entries, one per CVE, ordered by CVE identifier.
    pub entries: Vec<KevEntry>,
    /// Malformed entries that were dropped.
    pub quarantined: usize,
    /// Repeated CVE entries folded into one (the earliest date is kept).
    pub skipped: usize,
    /// The `count` field, when present.
    pub declared_count: Option<u64>,
}

impl KevCatalogue {
    /// The catalogue state the ranking policy reads (`as_of` = `catalogVersion`).
    pub fn state(&self) -> CatalogueState {
        CatalogueState::Imported {
            as_of: self.catalog_version.clone(),
        }
    }

    /// The listing of `cve`, when the catalogue has one.
    pub fn lookup(&self, cve: &str) -> Option<KevListing> {
        self.entries
            .binary_search_by(|entry| entry.cve_id.as_str().cmp(cve))
            .ok()
            .map(|index| KevListing {
                date_added: self.entries[index].date_added.to_string(),
            })
    }

    /// When `count` is present and disagrees with the entries read, returns `(declared, read)`.
    pub fn count_mismatch(&self) -> Option<(u64, u64)> {
        let read = u64::try_from(self.entries.len() + self.skipped + self.quarantined).ok()?;
        self.declared_count
            .filter(|declared| *declared != read)
            .map(|declared| (declared, read))
    }

    /// Whether every listed entry was loaded: nothing quarantined, and the declared count (when
    /// present) matches the number of entries read (INV-22).
    pub fn is_complete(&self) -> bool {
        self.quarantined == 0 && self.count_mismatch().is_none()
    }
}

/// Why a KEV document could not be read at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KevError {
    /// Not JSON, or the top level has the wrong shape.
    #[error("not a KEV catalogue: {0}")]
    Json(String),
    /// `catalogVersion` is missing or empty.
    #[error("the KEV catalogue has no catalogVersion")]
    MissingVersion,
    /// `dateReleased` is present but not a valid RFC 3339 timestamp.
    #[error("the KEV catalogue has an invalid dateReleased")]
    InvalidDateReleased,
}

#[derive(Deserialize)]
struct RawCatalogue {
    #[serde(rename = "catalogVersion", default)]
    catalog_version: Option<String>,
    #[serde(rename = "dateReleased", default)]
    date_released: Option<String>,
    #[serde(default)]
    count: Option<u64>,
    vulnerabilities: Vec<serde_json::Value>,
}

/// Parses a KEV JSON document strictly (rejecting duplicate member names and trailing bytes).
pub fn parse_kev(bytes: &[u8]) -> Result<KevCatalogue, KevError> {
    let value = parse_strict_json(bytes).map_err(KevError::Json)?;
    let raw: RawCatalogue =
        serde_json::from_value(value).map_err(|error| KevError::Json(error.to_string()))?;
    let catalog_version = raw
        .catalog_version
        .filter(|version| !version.is_empty())
        .ok_or(KevError::MissingVersion)?;
    let date_released = raw
        .date_released
        .as_deref()
        .map(|text| UtcTimestamp::parse_lenient(text).map_err(|_| KevError::InvalidDateReleased))
        .transpose()?;
    let mut entries: BTreeMap<String, IsoDate> = BTreeMap::new();
    let (mut quarantined, mut skipped) = (0, 0);
    for value in &raw.vulnerabilities {
        let field = |name: &str| value.get(name).and_then(serde_json::Value::as_str);
        let cve = field("cveID").filter(|cve| is_cve_id(cve));
        let date = field("dateAdded").and_then(IsoDate::parse);
        let (Some(cve), Some(date)) = (cve, date) else {
            quarantined += 1;
            continue;
        };
        match entries.get_mut(cve) {
            Some(existing) => {
                skipped += 1;
                if date < *existing {
                    *existing = date;
                }
            }
            None => {
                entries.insert(cve.to_owned(), date);
            }
        }
    }
    Ok(KevCatalogue {
        catalog_version,
        date_released,
        entries: entries
            .into_iter()
            .map(|(cve_id, date_added)| KevEntry { cve_id, date_added })
            .collect(),
        quarantined,
        skipped,
        declared_count: raw.count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEED: &str = r#"{
      "title": "Known Exploited Vulnerabilities Catalog",
      "catalogVersion": "2026.12.29",
      "dateReleased": "2026-12-29T16:00:00.0000Z",
      "count": 5,
      "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
         "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "notes": ""},
        {"cveID": "CVE-2014-0160", "dateAdded": "2022-05-04"},
        {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-09"},
        {"cveID": "not-a-cve", "dateAdded": "2022-01-01"},
        {"cveID": "CVE-2020-0001", "dateAdded": "2022-02-30"}
      ]
    }"#;

    #[test]
    fn valid_entries_load_and_bad_ones_are_counted() {
        let catalogue = parse_kev(FEED.as_bytes()).unwrap();
        assert_eq!(catalogue.catalog_version, "2026.12.29");
        let entries: Vec<(&str, &str)> = catalogue
            .entries
            .iter()
            .map(|e| (e.cve_id.as_str(), e.date_added.as_str()))
            .collect();
        assert_eq!(
            entries,
            [
                ("CVE-2014-0160", "2022-05-04"),
                ("CVE-2021-44228", "2021-12-09")
            ]
        );
        assert_eq!(catalogue.quarantined, 2);
        assert_eq!(catalogue.skipped, 1);
        assert_eq!(catalogue.declared_count, Some(5));
        assert!(!catalogue.is_complete());
        assert_eq!(
            catalogue.lookup("CVE-2021-44228"),
            Some(KevListing {
                date_added: "2021-12-09".into()
            })
        );
        assert_eq!(catalogue.lookup("CVE-1999-0001"), None);
        assert_eq!(
            catalogue.state(),
            CatalogueState::Imported {
                as_of: "2026.12.29".into()
            }
        );
    }

    #[test]
    fn a_clean_feed_is_complete() {
        let feed = r#"{"catalogVersion": "1", "count": 1,
            "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}"#;
        assert!(parse_kev(feed.as_bytes()).unwrap().is_complete());
        let short = r#"{"catalogVersion": "1", "count": 2,
            "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}"#;
        assert!(!parse_kev(short.as_bytes()).unwrap().is_complete());
    }

    #[test]
    fn unusable_documents_are_rejected() {
        assert!(matches!(parse_kev(b"{}"), Err(KevError::Json(_))));
        assert!(matches!(parse_kev(b"not json"), Err(KevError::Json(_))));
        assert_eq!(
            parse_kev(br#"{"vulnerabilities": []}"#),
            Err(KevError::MissingVersion)
        );
    }

    #[test]
    fn duplicate_member_names_are_rejected_and_shortfall_is_reported() {
        let dup = br#"{"catalogVersion": "2026.12.29", "count": 1,
            "vulnerabilities": [{"cveID": "CVE-2021-44228", "cveID": "CVE-2014-0160", "dateAdded": "2021-12-10"}]}"#;
        assert!(matches!(parse_kev(dup), Err(KevError::Json(_))));
        let short = br#"{"catalogVersion": "2026.12.29", "count": 3,
            "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}"#;
        let catalogue = parse_kev(short).unwrap();
        assert_eq!(catalogue.count_mismatch(), Some((3, 1)));
    }
}
