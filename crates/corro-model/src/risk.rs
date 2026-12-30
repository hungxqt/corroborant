//! The single risk vocabulary (R-2).
//!
//! One severity scale (`critical > high > medium > low > none`) is used for
//! finding severity, gate thresholds and asset criticality, so no other part of
//! the product keeps a parallel scale or converts between scales. Decimal
//! inputs are fixed-point integers: CVSS in tenths (0..=100) and EPSS
//! probabilities in parts per 100 000 (0..=100 000), so canonical encodings
//! never contain floating-point numbers.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Errors for risk values outside their range or form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RiskError {
    /// The name is not a known level of the scale.
    #[error("unknown {kind} {text:?}")]
    UnknownName {
        /// What was being parsed (`severity`, `criticality`, …).
        kind: &'static str,
        /// The rejected text.
        text: String,
    },
    /// A CVSS score outside 0.0..=10.0.
    #[error("CVSS score must be within 0.0..=10.0 (0..=100 tenths), got {0}")]
    CvssOutOfRange(String),
    /// An EPSS value outside 0..=1.
    #[error("EPSS value must be within 0..=1 (0..=100000 pcm), got {0}")]
    EpssOutOfRange(String),
    /// The text is not a plain non-negative decimal number.
    #[error("{0:?} is not a non-negative decimal number")]
    NotDecimal(String),
}

/// The one severity scale, ordered `None < Low < Medium < High < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// No severity (CVSS 0.0).
    None,
    /// Low (CVSS 0.1–3.9).
    Low,
    /// Medium (CVSS 4.0–6.9).
    Medium,
    /// High (CVSS 7.0–8.9).
    High,
    /// Critical (CVSS 9.0–10.0).
    Critical,
}

impl Severity {
    /// Every level, highest first.
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::None,
    ];

    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::None => "none",
        }
    }

    /// Parses a stable lowercase name.
    pub fn parse(text: &str) -> Result<Self, RiskError> {
        Self::ALL
            .into_iter()
            .find(|level| level.as_str() == text)
            .ok_or_else(|| RiskError::UnknownName {
                kind: "severity",
                text: text.to_owned(),
            })
    }

    /// The band of a CVSS base score (CVSS v3.1 and v4.0 qualitative rating scale).
    pub const fn from_cvss(score: CvssScore) -> Self {
        match score.tenths() {
            0 => Self::None,
            1..=39 => Self::Low,
            40..=69 => Self::Medium,
            70..=89 => Self::High,
            _ => Self::Critical,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = RiskError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl Serialize for Severity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Severity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A CVSS base score in tenths (`98` is 9.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct CvssScore(u8);

impl CvssScore {
    /// The highest score, 10.0.
    pub const MAX: Self = Self(100);

    /// Builds a score from tenths (0..=100).
    pub fn from_tenths(tenths: u8) -> Result<Self, RiskError> {
        if tenths <= Self::MAX.0 {
            Ok(Self(tenths))
        } else {
            Err(RiskError::CvssOutOfRange(format!("{tenths} tenths")))
        }
    }

    /// Parses a decimal score such as `9.8` or `10`; extra digits round half up.
    pub fn parse_decimal(text: &str) -> Result<Self, RiskError> {
        let tenths = parse_scaled(text, 1).ok_or_else(|| RiskError::NotDecimal(text.to_owned()))?;
        u8::try_from(tenths)
            .ok()
            .filter(|t| *t <= Self::MAX.0)
            .map(Self)
            .ok_or_else(|| RiskError::CvssOutOfRange(text.to_owned()))
    }

    /// Converts a computed score (for example from a CVSS vector calculator),
    /// rounding half up to one decimal place.
    pub fn from_score(score: f64) -> Result<Self, RiskError> {
        let tenths = (score * 10.0).round();
        if (0.0..=100.0).contains(&tenths) {
            Ok(Self(tenths as u8))
        } else {
            Err(RiskError::CvssOutOfRange(format!("{score}")))
        }
    }

    /// The score in tenths.
    pub const fn tenths(self) -> u8 {
        self.0
    }

    /// The severity band of this score.
    pub const fn severity(self) -> Severity {
        Severity::from_cvss(self)
    }
}

impl TryFrom<u8> for CvssScore {
    type Error = RiskError;

    fn try_from(tenths: u8) -> Result<Self, Self::Error> {
        Self::from_tenths(tenths)
    }
}

impl From<CvssScore> for u8 {
    fn from(score: CvssScore) -> Self {
        score.0
    }
}

impl fmt::Display for CvssScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

/// An EPSS probability or percentile in parts per 100 000 (`10000` is 0.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct EpssPcm(u32);

impl EpssPcm {
    /// Parts per unit: 100 000.
    pub const SCALE: u32 = 100_000;

    /// Builds a value from parts per 100 000 (0..=100 000).
    pub fn from_pcm(pcm: u32) -> Result<Self, RiskError> {
        if pcm <= Self::SCALE {
            Ok(Self(pcm))
        } else {
            Err(RiskError::EpssOutOfRange(format!("{pcm} pcm")))
        }
    }

    /// Parses a decimal such as `0.00043` or `4.3e-04`; extra digits round half up.
    pub fn parse_decimal(text: &str) -> Result<Self, RiskError> {
        let pcm = parse_scaled(text, 5).ok_or_else(|| RiskError::NotDecimal(text.to_owned()))?;
        u32::try_from(pcm)
            .ok()
            .filter(|p| *p <= Self::SCALE)
            .map(Self)
            .ok_or_else(|| RiskError::EpssOutOfRange(text.to_owned()))
    }

    /// The value in parts per 100 000.
    pub const fn pcm(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for EpssPcm {
    type Error = RiskError;

    fn try_from(pcm: u32) -> Result<Self, Self::Error> {
        Self::from_pcm(pcm)
    }
}

impl From<EpssPcm> for u32 {
    fn from(value: EpssPcm) -> Self {
        value.0
    }
}

impl fmt::Display for EpssPcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:05}", self.0 / Self::SCALE, self.0 % Self::SCALE)
    }
}

/// Asset criticality on the one severity scale, or unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Criticality {
    /// No asset record states the criticality.
    Unknown,
    /// A recorded criticality.
    Known(Severity),
}

impl Criticality {
    /// Stable lowercase name: a severity name or `unknown`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Known(level) => level.as_str(),
        }
    }

    /// Parses a stable lowercase name.
    pub fn parse(text: &str) -> Result<Self, RiskError> {
        if text == "unknown" {
            return Ok(Self::Unknown);
        }
        Severity::parse(text)
            .map(Self::Known)
            .map_err(|_| RiskError::UnknownName {
                kind: "criticality",
                text: text.to_owned(),
            })
    }
}

/// Whether vulnerable code is reachable from the analysed application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reachability {
    /// Reachability evidence shows the code is reachable.
    Reachable,
    /// No sealed verdict exists.
    Unknown,
    /// A sealed verdict with complete evidence shows the code is not reachable.
    NotReachable,
}

impl Reachability {
    /// Every value.
    pub const ALL: [Self; 3] = [Self::Reachable, Self::Unknown, Self::NotReachable];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Unknown => "unknown",
            Self::NotReachable => "not-reachable",
        }
    }

    /// Parses a stable kebab-case name.
    pub fn parse(text: &str) -> Result<Self, RiskError> {
        Self::ALL
            .into_iter()
            .find(|value| value.as_str() == text)
            .ok_or_else(|| RiskError::UnknownName {
                kind: "reachability",
                text: text.to_owned(),
            })
    }
}

/// Whether the affected asset is exposed to untrusted networks or users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Exposure {
    /// The asset is known to be exposed.
    Exposed,
    /// No asset record states the exposure.
    Unknown,
    /// The asset is known not to be exposed.
    NotExposed,
}

impl Exposure {
    /// Every value.
    pub const ALL: [Self; 3] = [Self::Exposed, Self::Unknown, Self::NotExposed];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exposed => "exposed",
            Self::Unknown => "unknown",
            Self::NotExposed => "not-exposed",
        }
    }

    /// Parses a stable kebab-case name.
    pub fn parse(text: &str) -> Result<Self, RiskError> {
        Self::ALL
            .into_iter()
            .find(|value| value.as_str() == text)
            .ok_or_else(|| RiskError::UnknownName {
                kind: "exposure",
                text: text.to_owned(),
            })
    }
}

macro_rules! string_serde {
    ($($name:ident),*) => {$(
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = RiskError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                Self::parse(text)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    )*};
}

string_serde!(Criticality, Reachability, Exposure);

/// Largest decimal exponent accepted by [`parse_scaled`].
const MAX_EXPONENT: i64 = 64;

/// Parses a non-negative decimal (`D+[.D+][(e|E)[+-]D+]`) into an integer
/// scaled by `10^places`, rounding half up. Returns `None` for any other form
/// or on overflow. Works on the digit string only, so no floating point is used.
fn parse_scaled(text: &str, places: i64) -> Option<u64> {
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(index) => {
            let raw = &text[index + 1..];
            let digits = raw.strip_prefix(['+', '-']).unwrap_or(raw);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let exponent: i64 = raw.parse().ok()?;
            if exponent.abs() > MAX_EXPONENT {
                return None;
            }
            (&text[..index], exponent)
        }
        None => (text, 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((int_part, frac_part)) if !frac_part.is_empty() => (int_part, frac_part),
        Some(_) => return None,
        None => (mantissa, ""),
    };
    if int_part.is_empty() {
        return None;
    }
    let digits: Vec<u8> = int_part.bytes().chain(frac_part.bytes()).collect();
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let point = i64::try_from(int_part.len()).ok()? + exponent;
    let cut = point + places;
    let digit_at = |index: i64| -> u64 {
        usize::try_from(index)
            .ok()
            .and_then(|i| digits.get(i))
            .map_or(0, |d| u64::from(d - b'0'))
    };
    let mut value: u64 = 0;
    for index in 0..cut.max(0) {
        value = value.checked_mul(10)?.checked_add(digit_at(index))?;
    }
    if digit_at(cut) >= 5 {
        value = value.checked_add(1)?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_names_are_stable_and_ordered() {
        let names: Vec<&str> = Severity::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(names, ["critical", "high", "medium", "low", "none"]);
        assert!(Severity::ALL.windows(2).all(|pair| pair[0] > pair[1]));
        for level in Severity::ALL {
            assert_eq!(Severity::parse(level.as_str()), Ok(level));
            assert_eq!(level.to_string().parse::<Severity>(), Ok(level));
        }
        assert!(Severity::parse("Critical").is_err());
        assert!(Severity::parse("severe").is_err());
    }

    #[test]
    fn cvss_bands_follow_the_qualitative_rating_scale() {
        let cases = [
            (0, Severity::None),
            (1, Severity::Low),
            (39, Severity::Low),
            (40, Severity::Medium),
            (69, Severity::Medium),
            (70, Severity::High),
            (89, Severity::High),
            (90, Severity::Critical),
            (100, Severity::Critical),
        ];
        for (tenths, band) in cases {
            assert_eq!(CvssScore::from_tenths(tenths).unwrap().severity(), band);
        }
    }

    #[test]
    fn cvss_scores_are_tenths_within_range() {
        assert!(CvssScore::from_tenths(101).is_err());
        assert_eq!(CvssScore::parse_decimal("9.8").unwrap().tenths(), 98);
        assert_eq!(CvssScore::parse_decimal("10").unwrap(), CvssScore::MAX);
        assert_eq!(CvssScore::parse_decimal("10.0").unwrap(), CvssScore::MAX);
        assert_eq!(CvssScore::parse_decimal("0.0").unwrap().tenths(), 0);
        assert_eq!(CvssScore::parse_decimal("7.25").unwrap().tenths(), 73);
        assert_eq!(CvssScore::parse_decimal("7.24").unwrap().tenths(), 72);
        assert!(CvssScore::parse_decimal("10.1").is_err());
        for bad in ["", "-1.0", "9.", ".9", "9,8", "nine", "1e", "0x10"] {
            assert!(CvssScore::parse_decimal(bad).is_err(), "{bad:?}");
        }
        assert_eq!(CvssScore::from_score(9.8).unwrap().tenths(), 98);
        assert_eq!(CvssScore::from_score(7.5).unwrap().tenths(), 75);
        assert_eq!(CvssScore::from_score(10.0).unwrap(), CvssScore::MAX);
        assert!(CvssScore::from_score(f64::NAN).is_err());
        assert!(CvssScore::from_score(10.06).is_err());
        assert!(CvssScore::from_score(-0.1).is_err());
        assert_eq!(CvssScore::from_tenths(98).unwrap().to_string(), "9.8");
        assert_eq!(CvssScore::MAX.to_string(), "10.0");
    }

    #[test]
    fn epss_values_are_parts_per_hundred_thousand() {
        assert_eq!(EpssPcm::parse_decimal("0.00043").unwrap().pcm(), 43);
        assert_eq!(EpssPcm::parse_decimal("0.1").unwrap().pcm(), 10_000);
        assert_eq!(EpssPcm::parse_decimal("1").unwrap().pcm(), 100_000);
        assert_eq!(EpssPcm::parse_decimal("1.00000").unwrap().pcm(), 100_000);
        assert_eq!(EpssPcm::parse_decimal("4.3e-04").unwrap().pcm(), 43);
        assert_eq!(EpssPcm::parse_decimal("4.3E-4").unwrap().pcm(), 43);
        assert_eq!(EpssPcm::parse_decimal("0.000435").unwrap().pcm(), 44);
        assert_eq!(EpssPcm::parse_decimal("0.000434999").unwrap().pcm(), 43);
        assert_eq!(EpssPcm::parse_decimal("0.0000049").unwrap().pcm(), 0);
        assert_eq!(EpssPcm::parse_decimal("0.999996").unwrap().pcm(), 100_000);
        assert!(EpssPcm::parse_decimal("1.00001").is_err());
        assert!(EpssPcm::parse_decimal("1e999").is_err());
        assert!(EpssPcm::parse_decimal("-0.1").is_err());
        assert!(EpssPcm::from_pcm(100_001).is_err());
        assert_eq!(EpssPcm::from_pcm(43).unwrap().to_string(), "0.00043");
        assert_eq!(EpssPcm::from_pcm(100_000).unwrap().to_string(), "1.00000");
    }

    #[test]
    fn fixed_point_values_serialise_as_integers() {
        let score = CvssScore::from_tenths(98).unwrap();
        assert_eq!(serde_json::to_string(&score).unwrap(), "98");
        assert_eq!(serde_json::from_str::<CvssScore>("98").unwrap(), score);
        assert!(serde_json::from_str::<CvssScore>("101").is_err());
        let epss = EpssPcm::from_pcm(10_000).unwrap();
        assert_eq!(serde_json::to_string(&epss).unwrap(), "10000");
        assert!(serde_json::from_str::<EpssPcm>("100001").is_err());
    }

    #[test]
    fn criticality_uses_the_severity_scale() {
        assert_eq!(Criticality::parse("unknown"), Ok(Criticality::Unknown));
        for level in Severity::ALL {
            let criticality = Criticality::parse(level.as_str()).unwrap();
            assert_eq!(criticality, Criticality::Known(level));
            assert_eq!(criticality.as_str(), level.as_str());
        }
        assert!(Criticality::parse("mission-critical").is_err());
        assert_eq!(
            serde_json::to_string(&Criticality::Known(Severity::High)).unwrap(),
            "\"high\""
        );
    }

    #[test]
    fn reachability_and_exposure_names_round_trip() {
        for value in Reachability::ALL {
            assert_eq!(Reachability::parse(value.as_str()), Ok(value));
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(serde_json::from_str::<Reachability>(&json).unwrap(), value);
        }
        for value in Exposure::ALL {
            assert_eq!(Exposure::parse(value.as_str()), Ok(value));
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(serde_json::from_str::<Exposure>(&json).unwrap(), value);
        }
        assert_eq!(Reachability::NotReachable.as_str(), "not-reachable");
        assert_eq!(Exposure::NotExposed.as_str(), "not-exposed");
        assert!(Reachability::parse("maybe").is_err());
    }
}
