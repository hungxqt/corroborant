//! EPSS score file (CSV, optionally gzip-compressed) parsing (M6 6.1).
//!
//! Layout: a metadata comment line (`#model_version:…,score_date:…`), the header
//! `cve,epss,percentile`, then one row per CVE. Scores become fixed-point
//! [`EpssPcm`] values without floating point. A malformed row is quarantined and counted.

use std::collections::BTreeMap;
use std::io::Read;

use corro_model::EpssPcm;
use corro_model::risk_order::{self, CatalogueState};

use crate::date::{IsoDate, is_cve_id};

/// Largest decompressed EPSS file accepted, in bytes.
pub const MAX_EPSS_BYTES: u64 = 256 * 1024 * 1024;

/// One EPSS score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpssScore {
    /// Probability of exploitation activity.
    pub score: EpssPcm,
    /// Percentile among all scored CVEs.
    pub percentile: EpssPcm,
}

/// A parsed EPSS file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpssCatalogue {
    /// The `model_version` metadata value.
    pub model_version: String,
    /// The date part of the `score_date` metadata value.
    pub score_date: IsoDate,
    /// Scores by CVE identifier.
    pub scores: BTreeMap<String, EpssScore>,
    /// Malformed rows that were dropped.
    pub quarantined: usize,
    /// Repeated CVE rows folded into one (the highest score is kept).
    pub skipped: usize,
}

impl EpssCatalogue {
    /// The catalogue state the ranking policy reads (`as_of` = the score date).
    pub fn state(&self) -> CatalogueState {
        CatalogueState::Imported {
            as_of: self.score_date.to_string(),
        }
    }

    /// The score of `cve` in the form the ranking policy reads, when the file has one.
    pub fn lookup(&self, cve: &str) -> Option<risk_order::EpssScore> {
        self.scores.get(cve).map(|entry| risk_order::EpssScore {
            score: entry.score,
            score_date: self.score_date.to_string(),
        })
    }

    /// Whether every row was loaded (INV-22).
    pub const fn is_complete(&self) -> bool {
        self.quarantined == 0
    }
}

/// Why an EPSS file could not be read at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EpssError {
    /// The gzip stream is corrupt.
    #[error("EPSS file is not valid gzip: {0}")]
    Gzip(String),
    /// The decompressed file is larger than [`MAX_EPSS_BYTES`].
    #[error("EPSS file is larger than {MAX_EPSS_BYTES} bytes")]
    TooLarge,
    /// The metadata line is missing or lacks `model_version` or `score_date`.
    #[error("EPSS file has no model_version/score_date metadata line")]
    MissingMetadata,
    /// The header is not `cve,epss,percentile`.
    #[error("EPSS header must be cve,epss,percentile")]
    BadHeader,
    /// The CSV structure is unreadable.
    #[error("EPSS CSV is unreadable: {0}")]
    Csv(String),
}

fn decompress(bytes: &[u8]) -> Result<Vec<u8>, EpssError> {
    let mut out = Vec::new();
    if bytes.starts_with(&[0x1f, 0x8b]) {
        flate2::read::MultiGzDecoder::new(bytes)
            .take(MAX_EPSS_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|error| EpssError::Gzip(error.to_string()))?;
    } else {
        out.extend_from_slice(bytes);
    }
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_EPSS_BYTES {
        return Err(EpssError::TooLarge);
    }
    Ok(out)
}

fn metadata(line: &[u8]) -> Option<(String, IsoDate)> {
    let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let mut model_version = None;
    let mut score_date = None;
    for pair in line.strip_prefix('#')?.split(',') {
        match pair.trim().split_once(':') {
            Some(("model_version", value)) if !value.is_empty() => {
                model_version = Some(value.to_owned());
            }
            Some(("score_date", value)) => score_date = value.get(..10).and_then(IsoDate::parse),
            _ => {}
        }
    }
    Some((model_version?, score_date?))
}

/// Parses an EPSS CSV file, gzip-compressed or not.
pub fn parse_epss(bytes: &[u8]) -> Result<EpssCatalogue, EpssError> {
    let text = decompress(bytes)?;
    let (first, rest) = match text.iter().position(|b| *b == b'\n') {
        Some(index) => (&text[..index], &text[index + 1..]),
        None => (&text[..], &[][..]),
    };
    let (model_version, score_date) = metadata(first).ok_or(EpssError::MissingMetadata)?;
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(rest);
    let headers = reader
        .byte_headers()
        .map_err(|error| EpssError::Csv(error.to_string()))?;
    if headers.iter().collect::<Vec<_>>() != [&b"cve"[..], b"epss", b"percentile"] {
        return Err(EpssError::BadHeader);
    }
    let mut scores: BTreeMap<String, EpssScore> = BTreeMap::new();
    let (mut quarantined, mut skipped) = (0, 0);
    for record in reader.byte_records() {
        let Ok(record) = record else {
            quarantined += 1;
            continue;
        };
        let field = |index: usize| record.get(index).and_then(|f| std::str::from_utf8(f).ok());
        let row = match (record.len(), field(0), field(1), field(2)) {
            (3, Some(cve), Some(score), Some(percentile)) if is_cve_id(cve) => {
                match (
                    EpssPcm::parse_decimal(score),
                    EpssPcm::parse_decimal(percentile),
                ) {
                    (Ok(score), Ok(percentile)) => Some((cve, EpssScore { score, percentile })),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some((cve, score)) = row else {
            quarantined += 1;
            continue;
        };
        match scores.get_mut(cve) {
            Some(existing) => {
                skipped += 1;
                if score > *existing {
                    *existing = score;
                }
            }
            None => {
                scores.insert(cve.to_owned(), score);
            }
        }
    }
    Ok(EpssCatalogue {
        model_version,
        score_date,
        scores,
        quarantined,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const FILE: &str = "#model_version:v2025.03.14,score_date:2026-12-29T00:00:00+0000\n\
cve,epss,percentile\n\
CVE-1999-0001,0.01141,0.83405\n\
CVE-2021-44228,0.94358,0.99950\n\
CVE-2021-44228,0.5,0.9\n\
CVE-2020-0001,4.3e-04,0.10000\n\
CVE-2020-0002,1.5,0.1\n\
bad,0.1,0.1\n\
CVE-2020-0003,0.1\n";

    fn pcm(value: u32) -> EpssPcm {
        EpssPcm::from_pcm(value).unwrap()
    }

    #[test]
    fn rows_become_fixed_point_scores() {
        let catalogue = parse_epss(FILE.as_bytes()).unwrap();
        assert_eq!(catalogue.model_version, "v2025.03.14");
        assert_eq!(catalogue.score_date.as_str(), "2026-12-29");
        assert_eq!(
            catalogue.scores.get("CVE-1999-0001"),
            Some(&EpssScore {
                score: pcm(1141),
                percentile: pcm(83405)
            })
        );
        assert_eq!(
            catalogue.scores.get("CVE-2021-44228").map(|s| s.score),
            Some(pcm(94358))
        );
        assert_eq!(
            catalogue.scores.get("CVE-2020-0001").map(|s| s.score),
            Some(pcm(43))
        );
        assert_eq!(catalogue.scores.len(), 3);
        assert_eq!(catalogue.skipped, 1);
        assert_eq!(catalogue.quarantined, 3);
        assert!(!catalogue.is_complete());
        assert_eq!(
            catalogue.lookup("CVE-1999-0001"),
            Some(risk_order::EpssScore {
                score: pcm(1141),
                score_date: "2026-12-29".into()
            })
        );
        assert_eq!(catalogue.lookup("CVE-2020-0002"), None);
    }

    #[test]
    fn gzip_input_reads_the_same() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(FILE.as_bytes()).unwrap();
        let gz = encoder.finish().unwrap();
        assert_eq!(parse_epss(&gz), parse_epss(FILE.as_bytes()));
        assert!(matches!(
            parse_epss(&[0x1f, 0x8b, 0, 1, 2]),
            Err(EpssError::Gzip(_))
        ));
    }

    #[test]
    fn crlf_files_are_accepted() {
        let crlf = FILE.replace('\n', "\r\n");
        let catalogue = parse_epss(crlf.as_bytes()).unwrap();
        assert_eq!(catalogue.scores.len(), 3);
        assert_eq!(catalogue.score_date.as_str(), "2026-12-29");
    }

    #[test]
    fn structure_errors_reject_the_file() {
        assert_eq!(
            parse_epss(b"cve,epss,percentile\nCVE-1999-0001,0.1,0.1\n"),
            Err(EpssError::MissingMetadata)
        );
        assert_eq!(
            parse_epss(b"#model_version:v1\ncve,epss,percentile\n"),
            Err(EpssError::MissingMetadata)
        );
        assert_eq!(
            parse_epss(b"#model_version:v1,score_date:2026-01-01\ncve,score\n"),
            Err(EpssError::BadHeader)
        );
    }
}
