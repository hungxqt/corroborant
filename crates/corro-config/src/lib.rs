//! Typed, validated deployment configuration with named profiles (R-12).
//! Every error here is fatal at start-up (`corro` exit code 2).

use corro_kernel::window::{SkewError, SkewTolerance};

/// Named profiles shipped with Corroborant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinProfile {
    /// Interactive defaults.
    Default,
    /// CI gate: fail at `high`, strict coverage, SARIF output.
    CiStrict,
}

impl BuiltinProfile {
    /// Every built-in profile.
    pub const ALL: [Self; 2] = [Self::Default, Self::CiStrict];

    /// The profile name used on the command line.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::CiStrict => "ci-strict",
        }
    }

    /// Looks a profile up by name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|profile| profile.name() == name)
    }
}

/// Configuration errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// `gate.skew_seconds` is out of range.
    #[error("gate.skew_seconds: {0}")]
    Skew(#[from] SkewError),
}

/// Gate settings shared by every execution path (one window rule, INV-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateSettings {
    /// Clock-skew tolerance.
    pub skew: SkewTolerance,
}

impl GateSettings {
    /// Validates raw settings.
    pub fn from_raw(skew_seconds: u32) -> Result<Self, ConfigError> {
        Ok(Self {
            skew: SkewTolerance::new(skew_seconds)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles_round_trip_by_name() {
        for profile in BuiltinProfile::ALL {
            assert_eq!(BuiltinProfile::from_name(profile.name()), Some(profile));
        }
        assert_eq!(BuiltinProfile::from_name("ci-lenient"), None);
    }

    #[test]
    fn skew_above_the_cap_is_a_fatal_config_error() {
        assert!(GateSettings::from_raw(300).is_ok());
        assert_eq!(
            GateSettings::from_raw(301),
            Err(ConfigError::Skew(SkewError::AboveCap { seconds: 301 }))
        );
    }
}
