//! Canonical durations: ISO 8601 restricted to days, hours, minutes and seconds.
//!
//! Accepted forms are `PnD`, `PTnH`, `PTnM`, `PTnS` and their combinations in
//! that order (`PnDTnHnMnS`). Years, months and weeks are rejected because
//! their length varies; fractions and signs are rejected too. A day is 86 400
//! seconds. The canonical text omits zero components and is `PT0S` for zero,
//! so `PT90M` is written `PT1H30M`. Internally a duration is whole seconds.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_DAY: u64 = 86_400;

/// Errors for durations outside the accepted ISO 8601 subset.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DurationError {
    /// The text is not in the accepted subset.
    #[error("duration {0:?} must be ISO 8601 PnDTnHnMnS (no years, months or weeks)")]
    Invalid(String),
    /// The text is valid but not canonical.
    #[error("duration {text:?} is not canonical; write {canonical:?}")]
    NotCanonical {
        /// The rejected text.
        text: String,
        /// The canonical spelling of the same duration.
        canonical: String,
    },
    /// The duration does not fit in 2^63 - 1 seconds.
    #[error("duration {0:?} is too long")]
    Overflow(String),
}

/// A non-negative duration in whole seconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CanonDuration(u64);

impl CanonDuration {
    /// The zero duration (`PT0S`).
    pub const ZERO: Self = Self(0);

    /// Largest representable duration: 2^63 - 1 seconds, so it can always be
    /// added to a timestamp as a signed number of seconds.
    pub const MAX_SECONDS: u64 = i64::MAX as u64;

    /// A duration of `seconds` seconds; `None` above [`Self::MAX_SECONDS`].
    pub const fn from_seconds(seconds: u64) -> Option<Self> {
        if seconds <= Self::MAX_SECONDS {
            Some(Self(seconds))
        } else {
            None
        }
    }

    /// A duration of whole days.
    pub const fn from_days(days: u32) -> Self {
        Self(days as u64 * SECONDS_PER_DAY)
    }

    /// The duration in seconds.
    pub const fn seconds(self) -> u64 {
        self.0
    }

    /// Parses any spelling in the accepted subset and normalises it.
    pub fn parse(text: &str) -> Result<Self, DurationError> {
        parse_components(text)
    }

    /// Parses the canonical spelling only.
    pub fn parse_canonical(text: &str) -> Result<Self, DurationError> {
        let duration = parse_components(text)?;
        let canonical = duration.to_string();
        if canonical == text {
            Ok(duration)
        } else {
            Err(DurationError::NotCanonical {
                text: text.to_owned(),
                canonical,
            })
        }
    }
}

fn parse_components(text: &str) -> Result<CanonDuration, DurationError> {
    let invalid = || DurationError::Invalid(text.to_owned());
    let overflow = || DurationError::Overflow(text.to_owned());
    let rest = text.strip_prefix('P').ok_or_else(invalid)?;
    let (date_part, time_part) = match rest.split_once('T') {
        Some((date_part, time_part)) => (date_part, Some(time_part)),
        None => (rest, None),
    };
    let mut total: u64 = 0;
    let mut components = 0;
    let mut add = |part: &str, units: &[(u8, u64)]| -> Result<(), DurationError> {
        let mut remaining = part.as_bytes();
        let mut next_unit = 0;
        while !remaining.is_empty() {
            let digits = remaining.iter().take_while(|b| b.is_ascii_digit()).count();
            let (number, after) = remaining.split_at(digits);
            let (&designator, after) = after.split_first().ok_or_else(invalid)?;
            let position = units[next_unit..]
                .iter()
                .position(|(unit, _)| *unit == designator)
                .ok_or_else(invalid)?;
            if number.is_empty() {
                return Err(invalid());
            }
            let multiplier = units[next_unit + position].1;
            let mut value: u64 = 0;
            for &digit in number {
                value = value
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(digit - b'0')))
                    .ok_or_else(overflow)?;
            }
            total = value
                .checked_mul(multiplier)
                .and_then(|seconds| total.checked_add(seconds))
                .filter(|seconds| *seconds <= CanonDuration::MAX_SECONDS)
                .ok_or_else(overflow)?;
            next_unit += position + 1;
            components += 1;
            remaining = after;
        }
        Ok(())
    };
    add(date_part, &[(b'D', SECONDS_PER_DAY)])?;
    if let Some(time_part) = time_part {
        if time_part.is_empty() {
            return Err(invalid());
        }
        add(
            time_part,
            &[
                (b'H', SECONDS_PER_HOUR),
                (b'M', SECONDS_PER_MINUTE),
                (b'S', 1),
            ],
        )?;
    }
    if components == 0 {
        return Err(invalid());
    }
    Ok(CanonDuration(total))
}

impl fmt::Display for CanonDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return f.write_str("PT0S");
        }
        let days = self.0 / SECONDS_PER_DAY;
        let hours = self.0 % SECONDS_PER_DAY / SECONDS_PER_HOUR;
        let minutes = self.0 % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
        let seconds = self.0 % SECONDS_PER_MINUTE;
        f.write_str("P")?;
        if days > 0 {
            write!(f, "{days}D")?;
        }
        if hours > 0 || minutes > 0 || seconds > 0 {
            f.write_str("T")?;
            if hours > 0 {
                write!(f, "{hours}H")?;
            }
            if minutes > 0 {
                write!(f, "{minutes}M")?;
            }
            if seconds > 0 {
                write!(f, "{seconds}S")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for CanonDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CanonDuration({self})")
    }
}

/// Serialises as the canonical text.
impl Serialize for CanonDuration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Accepts every spelling in the subset and normalises it (configuration
/// files may write `PT720H`); the canonical text is used on output.
impl<'de> Deserialize<'de> for CanonDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn golden_spellings_normalise() {
        let cases = [
            ("P30D", 30 * SECONDS_PER_DAY, "P30D"),
            ("PT0S", 0, "PT0S"),
            ("P0D", 0, "PT0S"),
            ("PT90M", 90 * 60, "PT1H30M"),
            ("PT720H", 30 * SECONDS_PER_DAY, "P30D"),
            (
                "P1DT2H3M4S",
                SECONDS_PER_DAY + 2 * 3_600 + 3 * 60 + 4,
                "P1DT2H3M4S",
            ),
            ("PT3600S", 3_600, "PT1H"),
            ("P2DT0H", 2 * SECONDS_PER_DAY, "P2D"),
            ("PT1H0M1S", 3_601, "PT1H1S"),
            ("P007D", 7 * SECONDS_PER_DAY, "P7D"),
        ];
        for (text, seconds, canonical) in cases {
            let duration = CanonDuration::parse(text).unwrap();
            assert_eq!(duration.seconds(), seconds, "{text}");
            assert_eq!(duration.to_string(), canonical, "{text}");
        }
    }

    #[test]
    fn variable_length_and_malformed_units_are_rejected() {
        for text in [
            "", "P", "PT", "P1Y", "P1M", "P1W", "PT1.5S", "P-1D", "PT1H2H", "PT1M1H", "P1DT",
            "PTS", "1D", "p1d", "P1D2D", "PT1S ", " P1D", "P1H", "PT1D",
        ] {
            assert!(
                matches!(CanonDuration::parse(text), Err(DurationError::Invalid(_))),
                "{text:?}"
            );
        }
        assert!(matches!(
            CanonDuration::parse("PT99999999999999999999S"),
            Err(DurationError::Overflow(_))
        ));
        assert!(matches!(
            CanonDuration::parse("P106751991167301D"),
            Err(DurationError::Overflow(_))
        ));
    }

    #[test]
    fn canonical_parse_requires_the_canonical_spelling() {
        assert_eq!(
            CanonDuration::parse_canonical("P30D"),
            Ok(CanonDuration::from_days(30))
        );
        assert_eq!(
            CanonDuration::parse_canonical("PT720H"),
            Err(DurationError::NotCanonical {
                text: "PT720H".into(),
                canonical: "P30D".into()
            })
        );
    }

    #[test]
    fn serde_writes_canonical_text() {
        let duration: CanonDuration = serde_json::from_str("\"PT90M\"").unwrap();
        assert_eq!(serde_json::to_string(&duration).unwrap(), "\"PT1H30M\"");
        assert_eq!(
            CanonDuration::from_seconds(CanonDuration::MAX_SECONDS + 1),
            None
        );
    }

    proptest! {
        #[test]
        fn canonical_text_round_trips(seconds in 0..=CanonDuration::MAX_SECONDS) {
            let duration = CanonDuration::from_seconds(seconds).unwrap();
            let text = duration.to_string();
            prop_assert_eq!(CanonDuration::parse_canonical(&text), Ok(duration));
        }

        #[test]
        fn every_spelling_of_the_same_length_has_one_text(
            days in 0_u64..1_000,
            hours in 0_u64..100,
            minutes in 0_u64..1_000,
            seconds in 0_u64..10_000,
        ) {
            let text = format!("P{days}DT{hours}H{minutes}M{seconds}S");
            let total = days * SECONDS_PER_DAY + hours * 3_600 + minutes * 60 + seconds;
            let duration = CanonDuration::parse(&text).unwrap();
            prop_assert_eq!(duration.seconds(), total);
            prop_assert_eq!(
                duration.to_string(),
                CanonDuration::from_seconds(total).unwrap().to_string()
            );
        }
    }
}
