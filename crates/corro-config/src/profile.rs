//! Named profiles: the gate settings `fail_at`, `strict_coverage` and `format`.
//!
//! Two profiles are built in. A configuration file may add profiles under
//! `[profiles.<name>]`, with only those three keys; a key it leaves out takes
//! the value of the built-in `default` profile. Built-in names cannot be
//! redefined, so `--profile ci-strict` means the same on every machine.

use corro_model::Severity;
use serde::{Deserialize, Serialize};

/// Output format of findings reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    /// Human-readable table.
    Table,
    /// Canonical JSON.
    Json,
    /// SARIF 2.1.0.
    Sarif,
}

impl ReportFormat {
    /// The name used in the file and on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Json => "json",
            Self::Sarif => "sarif",
        }
    }
}

/// The settings a profile carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// Findings at or above this severity band fail the gate (never `none`).
    pub fail_at: Severity,
    /// Incomplete coverage fails the gate (exit code 3).
    pub strict_coverage: bool,
    /// Report format; `None` means a table on a terminal and JSON otherwise.
    pub format: Option<ReportFormat>,
}

/// Named profiles shipped with Corroborant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinProfile {
    /// Interactive defaults: fail at `high`, coverage disclosed but not enforced.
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

    /// The profile's settings.
    pub const fn settings(self) -> Profile {
        match self {
            Self::Default => Profile {
                fail_at: Severity::High,
                strict_coverage: false,
                format: None,
            },
            Self::CiStrict => Profile {
                fail_at: Severity::High,
                strict_coverage: true,
                format: Some(ReportFormat::Sarif),
            },
        }
    }
}

/// Longest profile name.
pub const MAX_PROFILE_NAME: usize = 64;

/// True when `name` matches `[a-z0-9][a-z0-9-]*` and is at most [`MAX_PROFILE_NAME`] bytes.
pub fn is_valid_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    first_ok
        && bytes.len() <= MAX_PROFILE_NAME
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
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
    fn ci_strict_is_fail_at_high_strict_coverage_sarif() {
        assert_eq!(
            BuiltinProfile::CiStrict.settings(),
            Profile {
                fail_at: Severity::High,
                strict_coverage: true,
                format: Some(ReportFormat::Sarif),
            }
        );
    }

    #[test]
    fn profile_names_are_lowercase_kebab_case() {
        assert!(is_valid_profile_name("nightly-2"));
        assert!(!is_valid_profile_name(""));
        assert!(!is_valid_profile_name("-x"));
        assert!(!is_valid_profile_name("Nightly"));
        assert!(!is_valid_profile_name("a_b"));
        assert!(!is_valid_profile_name(&"a".repeat(65)));
    }
}
