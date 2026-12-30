//! CVSS base scores from OSV severity entries (input to ranking, M6 6.5).
//!
//! CVSS v3.0, v3.1 and v4.0 vectors are scored with the `cvss` crate. When several vectors
//! apply, the highest score wins; ties go to the newer CVSS version, then to the vector text,
//! so the choice is deterministic. Entries of other types (`CVSS_V2`, ecosystem ratings) and
//! vectors that do not parse are not scored; ranking treats a missing score as critical.

use std::cmp::Ordering;
use std::str::FromStr;

use corro_model::CvssScore;

use crate::osv::Severity;

/// The CVSS version a score was computed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CvssVersion {
    /// CVSS v3.0.
    V3_0,
    /// CVSS v3.1.
    V3_1,
    /// CVSS v4.0.
    V4_0,
}

impl CvssVersion {
    /// Stable name (`3.0`, `3.1`, `4.0`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V3_0 => "3.0",
            Self::V3_1 => "3.1",
            Self::V4_0 => "4.0",
        }
    }
}

/// A scored CVSS vector.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CvssRating {
    /// The base score.
    pub score: CvssScore,
    /// The CVSS version of the vector.
    pub version: CvssVersion,
    /// The vector text as written in the record.
    pub vector: String,
}

impl CvssRating {
    /// Orders ratings so that the preferred one is the greatest: score, then version, then
    /// the smaller vector text.
    pub fn preference(&self, other: &Self) -> Ordering {
        self.score
            .cmp(&other.score)
            .then(self.version.cmp(&other.version))
            .then_with(|| other.vector.as_bytes().cmp(self.vector.as_bytes()))
    }
}

/// Scores one severity entry; `None` when it is not a CVSS v3 or v4 vector that parses.
pub fn rate(entry: &Severity) -> Option<CvssRating> {
    let (version, value) = match cvss::Cvss::from_str(&entry.score).ok()? {
        cvss::Cvss::CvssV30(vector) => (CvssVersion::V3_0, vector.base_score().value()),
        cvss::Cvss::CvssV31(vector) => (CvssVersion::V3_1, vector.base_score().value()),
        cvss::Cvss::CvssV40(vector) => (CvssVersion::V4_0, vector.score().value()),
        _ => return None,
    };
    let score = CvssScore::from_score(value).ok()?;
    Some(CvssRating {
        score,
        version,
        vector: entry.score.clone(),
    })
}

/// The preferred rating among `entries`, if any entry can be scored.
pub fn highest<'a>(entries: impl IntoIterator<Item = &'a Severity>) -> Option<CvssRating> {
    entries
        .into_iter()
        .filter_map(rate)
        .max_by(CvssRating::preference)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, score: &str) -> Severity {
        Severity {
            kind: kind.into(),
            score: score.into(),
        }
    }

    const V31_CRITICAL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    const V30_HIGH: &str = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
    const V40: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

    #[test]
    fn v3_and_v4_vectors_are_scored() {
        let rating = rate(&entry("CVSS_V3", V31_CRITICAL)).unwrap();
        assert_eq!(rating.score.tenths(), 98);
        assert_eq!(rating.version, CvssVersion::V3_1);
        let rating = rate(&entry("CVSS_V3", V30_HIGH)).unwrap();
        assert_eq!(rating.score.tenths(), 75);
        assert_eq!(rating.version, CvssVersion::V3_0);
        let rating = rate(&entry("CVSS_V4", V40)).unwrap();
        assert_eq!(rating.score.tenths(), 93);
        assert_eq!(rating.version, CvssVersion::V4_0);
    }

    #[test]
    fn other_entries_are_not_scored() {
        assert_eq!(rate(&entry("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P")), None);
        assert_eq!(rate(&entry("Ubuntu", "high")), None);
        assert_eq!(rate(&entry("CVSS_V3", "CVSS:3.1/AV:X")), None);
    }

    #[test]
    fn the_highest_score_wins_and_ties_prefer_the_newer_version() {
        let entries = [
            entry("CVSS_V3", V30_HIGH),
            entry("CVSS_V3", V31_CRITICAL),
            entry("Ubuntu", "low"),
        ];
        assert_eq!(highest(&entries).unwrap().vector, V31_CRITICAL);
        let same_score = [
            entry("CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            entry("CVSS_V3", V31_CRITICAL),
        ];
        assert_eq!(highest(&same_score).unwrap().version, CvssVersion::V3_1);
        let reversed: Vec<_> = same_score.iter().rev().cloned().collect();
        assert_eq!(highest(&reversed), highest(&same_score));
        assert_eq!(highest(&[entry("Ubuntu", "high")]), None);
    }
}
