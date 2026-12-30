//! Calendar dates (`YYYY-MM-DD`) and CVE identifiers as the KEV and EPSS catalogues use them.

use std::fmt;

/// A validated calendar date, `YYYY-MM-DD`, years 0001 to 9999. The text sorts
/// chronologically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IsoDate(String);

impl IsoDate {
    /// Parses exactly `YYYY-MM-DD` with a valid day of month.
    pub fn parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let number = |range: std::ops::Range<usize>| -> Option<u32> {
            let digits = b.get(range)?;
            if !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            Some(digits.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
        };
        let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (year >= 1 && (1..=days).contains(&day)).then(|| Self(text.to_owned()))
    }

    /// The date text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IsoDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `text` is a CVE identifier: `CVE-`, a four-digit year, `-`, four or more digits.
pub fn is_cve_id(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && number.len() >= 4
        && number.len() <= 19
        && number.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_validated_against_the_calendar() {
        for ok in [
            "2024-02-29",
            "2000-02-29",
            "2021-11-03",
            "0001-01-01",
            "9999-12-31",
        ] {
            assert_eq!(IsoDate::parse(ok).map(|d| d.to_string()), Some(ok.into()));
        }
        for bad in [
            "2023-02-29",
            "1900-02-29",
            "2021-13-01",
            "2021-00-10",
            "2021-04-31",
            "0000-01-01",
            "2021-1-01",
            "2021/11/03",
            "2021-11-03T00:00:00Z",
            "",
        ] {
            assert_eq!(IsoDate::parse(bad), None, "{bad}");
        }
        assert!(IsoDate::parse("2021-11-03") < IsoDate::parse("2022-01-01"));
    }

    #[test]
    fn cve_identifiers() {
        for ok in ["CVE-2021-44228", "CVE-1999-0001", "CVE-2024-1234567"] {
            assert!(is_cve_id(ok), "{ok}");
        }
        for bad in [
            "cve-2021-44228",
            "CVE-21-44228",
            "CVE-2021-123",
            "CVE-2021-12a4",
            "GHSA-x",
        ] {
            assert!(!is_cve_id(bad), "{bad}");
        }
    }
}
