//! Stable exit codes: a CI contract (INV-94). Values never change once released.

use std::process::ExitCode;

/// Process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Finished; nothing at or above the threshold (and coverage complete under `--strict-coverage`).
    Success = 0,
    /// Unexpected runtime error.
    Runtime = 1,
    /// Invalid arguments or configuration.
    Usage = 2,
    /// Coverage incomplete under `--strict-coverage`; never a pass.
    IncompleteCoverage = 3,
    /// Findings at or above the threshold.
    FindingsOverThreshold = 4,
    /// Governance refused the action (gate, authorisation or acceptable use).
    Refused = 5,
    /// An evidence or audit chain is not intact.
    CustodyNotIntact = 6,
}

impl Exit {
    /// Every code, in numeric order.
    pub const ALL: [Self; 7] = [
        Self::Success,
        Self::Runtime,
        Self::Usage,
        Self::IncompleteCoverage,
        Self::FindingsOverThreshold,
        Self::Refused,
        Self::CustodyNotIntact,
    ];

    /// The numeric code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The stable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Runtime => "runtime-error",
            Self::Usage => "usage-error",
            Self::IncompleteCoverage => "incomplete-coverage",
            Self::FindingsOverThreshold => "findings-over-threshold",
            Self::Refused => "refused",
            Self::CustodyNotIntact => "custody-not-intact",
        }
    }

    /// Outcome of a completed gate run: findings over the threshold first,
    /// then incomplete coverage when `strict_coverage` is set.
    pub const fn gate_outcome(
        over_threshold: bool,
        coverage_complete: bool,
        strict_coverage: bool,
    ) -> Self {
        if over_threshold {
            Self::FindingsOverThreshold
        } else if strict_coverage && !coverage_complete {
            Self::IncompleteCoverage
        } else {
            Self::Success
        }
    }

    /// Short contract meaning shown in `docs/reference/exit-codes.md`.
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Success => {
                "Finished; nothing at or above the threshold (and coverage complete under `--strict-coverage`)."
            }
            Self::Runtime => {
                "Unexpected runtime error (including panics caught by `catch_unwind`)."
            }
            Self::Usage => {
                "Invalid arguments or configuration (including fatal config errors and newer database schemas)."
            }
            Self::IncompleteCoverage => {
                "Coverage incomplete under `--strict-coverage` (or a review item or missing required catalogue); never a pass."
            }
            Self::FindingsOverThreshold => {
                "Findings at or above the threshold (wins over incomplete coverage)."
            }
            Self::Refused => {
                "Governance refused the action (gate, authorisation, acceptable use or plugin verification); `scope test` returns 5 on deny."
            }
            Self::CustodyNotIntact => "An evidence or audit chain is not intact.",
        }
    }
}

/// The reference table `docs/reference/exit-codes.md`, generated from [`Exit::ALL`].
pub fn reference_table() -> String {
    let mut out = String::from(
        "# Exit codes\n\n\
         Generated from `corro::exit::Exit`; do not edit by hand.\n\
         Run `corro exit-codes` for the tab-separated contract table.\n\n\
         | Code | Name | Meaning |\n| --- | --- | --- |\n",
    );
    for exit in Exit::ALL {
        out.push_str(&format!(
            "| {} | `{}` | {} |\n",
            exit.code(),
            exit.name(),
            exit.meaning()
        ));
    }
    out
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_the_published_contract() {
        let table: Vec<(u8, &str)> = Exit::ALL.iter().map(|e| (e.code(), e.name())).collect();
        assert_eq!(
            table,
            vec![
                (0, "success"),
                (1, "runtime-error"),
                (2, "usage-error"),
                (3, "incomplete-coverage"),
                (4, "findings-over-threshold"),
                (5, "refused"),
                (6, "custody-not-intact"),
            ]
        );
    }

    #[test]
    fn incomplete_coverage_is_never_a_pass_under_strict_coverage() {
        assert_eq!(
            Exit::gate_outcome(false, false, true),
            Exit::IncompleteCoverage
        );
        assert_eq!(Exit::gate_outcome(false, true, true), Exit::Success);
        assert_eq!(Exit::gate_outcome(false, false, false), Exit::Success);
        assert_eq!(
            Exit::gate_outcome(true, false, true),
            Exit::FindingsOverThreshold
        );
    }
}
