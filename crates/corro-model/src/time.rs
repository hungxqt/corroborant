//! Canonical UTC timestamps: RFC 3339, `Z` suffix, exactly six fractional digits.
//!
//! Example: `2027-01-04T09:30:00.000000Z`. The text form sorts lexically in
//! chronological order. Range: years 0001 to 9999; no leap seconds.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::duration::CanonDuration;

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;
/// 0001-01-01T00:00:00Z in microseconds since the Unix epoch.
const MIN_MICROS: i64 = -62_135_596_800 * MICROS_PER_SECOND;
/// 9999-12-31T23:59:59.999999Z in microseconds since the Unix epoch.
const MAX_MICROS: i64 = 253_402_300_799 * MICROS_PER_SECOND + 999_999;

/// Errors for timestamps outside the canonical form or range.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// The value is outside years 0001..=9999.
    #[error("timestamp outside years 0001..=9999")]
    OutOfRange,
    /// The text is not in the canonical form.
    #[error("timestamp {0:?} is not canonical (YYYY-MM-DDTHH:MM:SS.ffffffZ)")]
    NotCanonical(String),
    /// The system clock is before the Unix epoch or unreadable.
    #[error("system clock unavailable")]
    ClockUnavailable,
    /// The text is not an RFC 3339 date-time.
    #[error("timestamp {0:?} is not an RFC 3339 date-time")]
    Invalid(String),
}

/// A UTC instant with microsecond precision.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp(i64);

impl UtcTimestamp {
    /// 1970-01-01T00:00:00.000000Z.
    pub const EPOCH: Self = Self(0);

    /// Builds a timestamp from microseconds since the Unix epoch.
    pub fn from_unix_micros(micros: i64) -> Result<Self, TimeError> {
        if (MIN_MICROS..=MAX_MICROS).contains(&micros) {
            Ok(Self(micros))
        } else {
            Err(TimeError::OutOfRange)
        }
    }

    /// Microseconds since the Unix epoch.
    pub const fn unix_micros(self) -> i64 {
        self.0
    }

    /// Adds (or, when negative, subtracts) whole seconds.
    pub fn checked_add_seconds(self, seconds: i64) -> Result<Self, TimeError> {
        let delta = seconds
            .checked_mul(MICROS_PER_SECOND)
            .ok_or(TimeError::OutOfRange)?;
        let micros = self.0.checked_add(delta).ok_or(TimeError::OutOfRange)?;
        Self::from_unix_micros(micros)
    }

    /// Parses the canonical text form only.
    pub fn parse_canonical(text: &str) -> Result<Self, TimeError> {
        parse(text).ok_or_else(|| TimeError::NotCanonical(text.to_owned()))
    }

    /// Parses any RFC 3339 date-time and normalises it to UTC.
    ///
    /// Accepts `T`, `t` or a space between date and time, any number of
    /// fractional digits (digits after the sixth are truncated), and `Z`, `z`
    /// or a `±HH:MM` offset (`-00:00` is read as UTC). Leap seconds are
    /// rejected. The same instant always yields the same canonical text,
    /// whatever the offset it was written in.
    pub fn parse_lenient(text: &str) -> Result<Self, TimeError> {
        parse_rfc3339(text)
    }

    /// Adds a duration.
    pub fn checked_add_duration(self, duration: CanonDuration) -> Result<Self, TimeError> {
        let seconds = i64::try_from(duration.seconds()).map_err(|_| TimeError::OutOfRange)?;
        self.checked_add_seconds(seconds)
    }

    /// Subtracts a duration.
    pub fn checked_sub_duration(self, duration: CanonDuration) -> Result<Self, TimeError> {
        let seconds = i64::try_from(duration.seconds()).map_err(|_| TimeError::OutOfRange)?;
        self.checked_add_seconds(-seconds)
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.0.div_euclid(MICROS_PER_SECOND);
        let micros = self.0.rem_euclid(MICROS_PER_SECOND);
        let days = seconds.div_euclid(SECONDS_PER_DAY);
        let second_of_day = seconds.rem_euclid(SECONDS_PER_DAY);
        let (year, month, day) = civil_from_days(days);
        let hour = second_of_day / 3_600;
        let minute = (second_of_day % 3_600) / 60;
        let second = second_of_day % 60;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z"
        )
    }
}

impl fmt::Debug for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UtcTimestamp({self})")
    }
}

/// Serialises as the canonical text.
impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Accepts the canonical text only, so stored records round-trip byte for byte.
impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_canonical(&text).map_err(serde::de::Error::custom)
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// (year, month, day) to days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
    }
}

fn digits(bytes: &[u8], start: usize, len: usize) -> Option<i64> {
    let slice = bytes.get(start..start + len)?;
    let mut value = 0_i64;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

fn parse(text: &str) -> Option<UtcTimestamp> {
    let b = text.as_bytes();
    if b.len() != 27 {
        return None;
    }
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (26, b'Z'),
    ];
    if separators
        .iter()
        .any(|&(index, expected)| b[index] != expected)
    {
        return None;
    }
    let year = digits(b, 0, 4)?;
    let month = digits(b, 5, 2)?;
    let day = digits(b, 8, 2)?;
    let hour = digits(b, 11, 2)?;
    let minute = digits(b, 14, 2)?;
    let second = digits(b, 17, 2)?;
    let micros = digits(b, 20, 6)?;
    let valid = (1..=9_999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return None;
    }
    let seconds =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second;
    UtcTimestamp::from_unix_micros(seconds * MICROS_PER_SECOND + micros).ok()
}

fn valid_civil(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> bool {
    (1..=9_999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
}

/// RFC 3339 `date-time` with any offset, normalised to UTC.
fn parse_rfc3339(text: &str) -> Result<UtcTimestamp, TimeError> {
    let invalid = || TimeError::Invalid(text.to_owned());
    let b = text.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(invalid());
    }
    let field = |start, len| digits(b, start, len).ok_or_else(invalid);
    let (year, month, day) = (field(0, 4)?, field(5, 2)?, field(8, 2)?);
    let (hour, minute, second) = (field(11, 2)?, field(14, 2)?, field(17, 2)?);
    if !valid_civil(year, month, day, hour, minute, second) {
        return Err(invalid());
    }
    let mut index = 19;
    let mut micros = 0_i64;
    if b[index] == b'.' {
        index += 1;
        let start = index;
        while b.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        let fraction = &b[start..index];
        if fraction.is_empty() {
            return Err(invalid());
        }
        for position in 0..6 {
            let digit = fraction.get(position).map_or(0, |d| i64::from(d - b'0'));
            micros = micros * 10 + digit;
        }
    }
    let offset_seconds = match &b[index..] {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let hours = field(index + 1, 2)?;
            let minutes = field(index + 4, 2)?;
            if hours > 23 || minutes > 59 {
                return Err(invalid());
            }
            let magnitude = hours * 3_600 + minutes * 60;
            if *sign == b'-' { -magnitude } else { magnitude }
        }
        _ => return Err(invalid()),
    };
    let local_seconds =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second;
    UtcTimestamp::from_unix_micros((local_seconds - offset_seconds) * MICROS_PER_SECOND + micros)
}

/// Source of the current time; injected so the kernel stays deterministic in tests.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Result<UtcTimestamp, TimeError>;
}

/// Clock backed by the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<UtcTimestamp, TimeError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TimeError::ClockUnavailable)?;
        let micros = i64::try_from(elapsed.as_micros()).map_err(|_| TimeError::OutOfRange)?;
        UtcTimestamp::from_unix_micros(micros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(micros: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_micros(micros).unwrap()
    }

    #[test]
    fn formats_known_instants() {
        assert_eq!(ts(0).to_string(), "1970-01-01T00:00:00.000000Z");
        assert_eq!(
            ts(951_782_400_000_000).to_string(),
            "2000-02-29T00:00:00.000000Z"
        );
        assert_eq!(ts(-1).to_string(), "1969-12-31T23:59:59.999999Z");
        assert_eq!(ts(MIN_MICROS).to_string(), "0001-01-01T00:00:00.000000Z");
        assert_eq!(ts(MAX_MICROS).to_string(), "9999-12-31T23:59:59.999999Z");
    }

    #[test]
    fn parse_round_trips_the_canonical_form() {
        for micros in [0, 1, -1, 951_782_400_123_456, MIN_MICROS, MAX_MICROS] {
            let text = ts(micros).to_string();
            assert_eq!(UtcTimestamp::parse_canonical(&text), Ok(ts(micros)));
        }
    }

    #[test]
    fn parse_rejects_non_canonical_text() {
        for text in [
            "2027-01-04T09:30:00Z",
            "2027-01-04T09:30:00.000000+00:00",
            "2027-02-29T00:00:00.000000Z",
            "2027-01-04t09:30:00.000000Z",
            "2027-01-04T24:00:00.000000Z",
            "2027-01-04T23:59:60.000000Z",
        ] {
            assert!(UtcTimestamp::parse_canonical(text).is_err(), "{text}");
        }
    }

    #[test]
    fn range_is_enforced() {
        assert_eq!(
            UtcTimestamp::from_unix_micros(MAX_MICROS + 1),
            Err(TimeError::OutOfRange)
        );
        assert_eq!(
            UtcTimestamp::from_unix_micros(MIN_MICROS - 1),
            Err(TimeError::OutOfRange)
        );
    }

    #[test]
    fn lenient_parse_normalises_golden_inputs() {
        let cases = [
            ("2027-01-04T09:30:00Z", "2027-01-04T09:30:00.000000Z"),
            ("2027-01-04t09:30:00z", "2027-01-04T09:30:00.000000Z"),
            ("2027-01-04 09:30:00.5Z", "2027-01-04T09:30:00.500000Z"),
            ("2027-01-04T16:30:00+07:00", "2027-01-04T09:30:00.000000Z"),
            ("2027-01-04T05:00:00-04:30", "2027-01-04T09:30:00.000000Z"),
            ("2027-01-04T09:30:00-00:00", "2027-01-04T09:30:00.000000Z"),
            (
                "2027-01-04T09:30:00.123456789Z",
                "2027-01-04T09:30:00.123456Z",
            ),
            (
                "2027-01-01T00:59:59.999999+01:00",
                "2026-12-31T23:59:59.999999Z",
            ),
            ("2024-02-29T23:00:00-01:00", "2024-03-01T00:00:00.000000Z"),
            ("2027-01-04T09:30:00.000000Z", "2027-01-04T09:30:00.000000Z"),
        ];
        for (input, canonical) in cases {
            let parsed = UtcTimestamp::parse_lenient(input).unwrap();
            assert_eq!(parsed.to_string(), canonical, "{input}");
        }
    }

    #[test]
    fn lenient_parse_rejects_invalid_text_and_range() {
        for text in [
            "2027-01-04",
            "2027-01-04T09:30Z",
            "2027-01-04T09:30:00",
            "2027-01-04T09:30:00.Z",
            "2027-01-04T09:30:60Z",
            "2027-02-29T09:30:00Z",
            "2027-01-04T09:30:00+24:00",
            "2027-01-04T09:30:00+07:60",
            "2027-01-04T09:30:00+0700",
            "2027-01-04T09:30:00Z ",
            "2027-01-04X09:30:00Z",
            "0000-12-31T23:00:00Z",
        ] {
            assert!(
                matches!(
                    UtcTimestamp::parse_lenient(text),
                    Err(TimeError::Invalid(_))
                ),
                "{text}"
            );
        }
        assert_eq!(
            UtcTimestamp::parse_lenient("0001-01-01T00:30:00+01:00"),
            Err(TimeError::OutOfRange)
        );
        assert_eq!(
            UtcTimestamp::parse_lenient("9999-12-31T23:30:00-01:00"),
            Err(TimeError::OutOfRange)
        );
    }

    #[test]
    fn durations_add_and_subtract() {
        let start = ts(0);
        let day = CanonDuration::from_days(1);
        let later = start.checked_add_duration(day).unwrap();
        assert_eq!(later.to_string(), "1970-01-02T00:00:00.000000Z");
        assert_eq!(later.checked_sub_duration(day), Ok(start));
        assert_eq!(
            ts(MAX_MICROS).checked_add_duration(day),
            Err(TimeError::OutOfRange)
        );
    }

    #[test]
    fn serde_uses_the_canonical_text_only() {
        let instant = ts(951_782_400_123_456);
        let json = serde_json::to_string(&instant).unwrap();
        assert_eq!(json, "\"2000-02-29T00:00:00.123456Z\"");
        assert_eq!(
            serde_json::from_str::<UtcTimestamp>(&json).unwrap(),
            instant
        );
        assert!(serde_json::from_str::<UtcTimestamp>("\"2000-02-29T00:00:00Z\"").is_err());
    }

    proptest::proptest! {
        #[test]
        fn same_instant_gives_same_text_in_every_offset(
            micros in MIN_MICROS + 86_400_000_000..MAX_MICROS - 86_400_000_000,
            offset_minutes in -1_439_i64..=1_439,
            extra_digits in 0_usize..4,
        ) {
            let instant = ts(micros);
            let local = ts(micros + offset_minutes * 60 * MICROS_PER_SECOND);
            let local_text = local.to_string();
            let sign = if offset_minutes < 0 { '-' } else { '+' };
            let magnitude = offset_minutes.abs();
            let text = format!(
                "{}{}{sign}{:02}:{:02}",
                &local_text[..26],
                "0".repeat(extra_digits),
                magnitude / 60,
                magnitude % 60
            );
            let parsed = UtcTimestamp::parse_lenient(&text).unwrap();
            proptest::prop_assert_eq!(parsed, instant);
            proptest::prop_assert_eq!(parsed.to_string(), instant.to_string());
            proptest::prop_assert_eq!(
                UtcTimestamp::parse_lenient(&instant.to_string()),
                Ok(instant)
            );
        }
    }
}
