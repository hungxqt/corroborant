//! Matching one component against the advisory catalogue (M6 6.4).
//!
//! - Every stored revision of every record counts: a component is affected when any of them
//!   says so (INV-18; P0 has no retraction path, INV-19).
//! - Records that share identifiers are one vulnerability with a deterministic winner
//!   (INV-20); see [`crate::alias`].
//! - A pair that cannot be evaluated is reported as undecided with coverage gap
//!   `range-unevaluable`, and an ecosystem whose catalogue was never imported gives gap
//!   `advisory-coverage-missing` (INV-15). Neither is ever reported as clean.

use std::collections::{BTreeMap, BTreeSet};

use corro_model::Ecosystem;

use crate::affected::{UndecidedReason, Verdict, assess};
use crate::alias::{AliasGraph, AliasGroup, compare_ids};
use crate::osv::{OsvRecord, Package};
use crate::osv_ecosystem;

/// The status of a reported match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchStatus {
    /// The component version is affected.
    Affected,
    /// The pair could not be decided; reported with gap `range-unevaluable`.
    Undecided,
}

impl MatchStatus {
    /// Stable code (`affected`, `undecided`).
    pub const fn code(self) -> &'static str {
        match self {
            Self::Affected => "affected",
            Self::Undecided => "undecided",
        }
    }
}

/// One vulnerability (alias group) reported for a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryMatch {
    group: AliasGroup,
    status: MatchStatus,
    reasons: BTreeSet<UndecidedReason>,
    records: Vec<String>,
}

impl AdvisoryMatch {
    /// The winning identifier.
    pub fn winner_id(&self) -> &str {
        self.group.winner()
    }

    /// The other identifiers of the vulnerability, in winner order.
    pub fn withheld_aliases(&self) -> &[String] {
        self.group.withheld()
    }

    /// Affected or undecided.
    pub const fn status(&self) -> MatchStatus {
        self.status
    }

    /// Why the pair is undecided; empty when affected.
    pub const fn undecided_reasons(&self) -> &BTreeSet<UndecidedReason> {
        &self.reasons
    }

    /// Identifiers of the catalogue records in the group, in winner order.
    pub fn records(&self) -> &[String] {
        &self.records
    }
}

/// Package names are compared as their ecosystem defines identity: PyPI names after PEP 503
/// normalisation, every other ecosystem byte for byte.
pub fn same_package(ecosystem: Ecosystem, left: &str, right: &str) -> bool {
    match ecosystem {
        Ecosystem::PyPi => pep503(left) == pep503(right),
        Ecosystem::Cargo | Ecosystem::Npm | Ecosystem::Go => left == right,
    }
}

/// PEP 503: lowercase, and every run of `-`, `_` and `.` becomes one `-`.
fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_run = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !in_run {
                out.push('-');
            }
            in_run = true;
        } else {
            out.extend(c.to_lowercase());
            in_run = false;
        }
    }
    out
}

fn names_package(ecosystem: Ecosystem, name: &str, package: Option<&Package>) -> bool {
    package.is_some_and(|package| {
        package.ecosystem == osv_ecosystem(ecosystem)
            && same_package(ecosystem, &package.name, name)
    })
}

/// Matches `name@version` in `ecosystem` against `revisions`: every stored revision of every
/// record that may name the package. Records that do not name it are ignored.
///
/// The result has one entry per affected or undecided vulnerability, ordered by winner. It
/// depends only on the set of revisions, not on their order.
pub fn match_component<'a>(
    ecosystem: Ecosystem,
    name: &str,
    version: &str,
    revisions: impl IntoIterator<Item = &'a OsvRecord>,
) -> Vec<AdvisoryMatch> {
    let mut graph = AliasGraph::new();
    let mut verdicts: BTreeMap<&str, Verdict> = BTreeMap::new();
    for record in revisions {
        let entries: Vec<_> = record
            .affected
            .iter()
            .filter(|entry| names_package(ecosystem, name, entry.package.as_ref()))
            .collect();
        if entries.is_empty() {
            continue;
        }
        graph.add(&record.id, &record.aliases);
        let verdict = Verdict::union_all(
            entries
                .into_iter()
                .map(|entry| assess(ecosystem, version, entry)),
        );
        let slot = verdicts
            .entry(record.id.as_str())
            .or_insert(Verdict::NotAffected);
        *slot = std::mem::replace(slot, Verdict::NotAffected).union(verdict);
    }
    graph
        .groups()
        .into_iter()
        .filter_map(|group| {
            let mut records: Vec<String> = verdicts
                .keys()
                .filter(|id| group.contains(id))
                .map(|id| (*id).to_owned())
                .collect();
            records.sort_by(|a, b| compare_ids(a, b));
            let verdict = Verdict::union_all(
                records
                    .iter()
                    .filter_map(|id| verdicts.get(id.as_str()).cloned()),
            );
            let (status, reasons) = match verdict {
                Verdict::NotAffected => return None,
                Verdict::Affected => (MatchStatus::Affected, BTreeSet::new()),
                Verdict::Undecided(reasons) => (MatchStatus::Undecided, reasons),
            };
            Some(AdvisoryMatch {
                group,
                status,
                reasons,
                records,
            })
        })
        .collect()
}

/// A coverage gap raised by matching.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchGap {
    /// Components of `ecosystem` exist but its advisory catalogue was never imported.
    AdvisoryCoverageMissing {
        /// The ecosystem without a catalogue.
        ecosystem: Ecosystem,
    },
    /// An (advisory, component) pair could not be evaluated.
    RangeUnevaluable {
        /// Winner of the undecided vulnerability.
        winner_id: String,
        /// Why it is undecided.
        reasons: BTreeSet<UndecidedReason>,
    },
}

impl MatchGap {
    /// The coverage reason code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::AdvisoryCoverageMissing { .. } => "advisory-coverage-missing",
            Self::RangeUnevaluable { .. } => "range-unevaluable",
        }
    }
}

/// One `advisory-coverage-missing` gap per inventory ecosystem whose catalogue was never
/// imported, in ecosystem order.
pub fn missing_catalogues(
    inventory: impl IntoIterator<Item = Ecosystem>,
    imported: &BTreeSet<Ecosystem>,
) -> Vec<MatchGap> {
    inventory
        .into_iter()
        .filter(|ecosystem| !imported.contains(ecosystem))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|ecosystem| MatchGap::AdvisoryCoverageMissing { ecosystem })
        .collect()
}

/// One `range-unevaluable` gap per undecided match.
pub fn undecided_gaps(matches: &[AdvisoryMatch]) -> Vec<MatchGap> {
    matches
        .iter()
        .filter(|m| m.status == MatchStatus::Undecided)
        .map(|m| MatchGap::RangeUnevaluable {
            winner_id: m.winner_id().to_owned(),
            reasons: m.reasons.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pep503_normalises_pypi_names_only() {
        assert!(same_package(Ecosystem::PyPi, "Django", "django"));
        assert!(same_package(
            Ecosystem::PyPi,
            "zope.interface",
            "Zope__Interface"
        ));
        assert!(same_package(Ecosystem::PyPi, "a-_.b", "A-B"));
        assert!(!same_package(Ecosystem::PyPi, "ab", "a-b"));
        assert!(!same_package(Ecosystem::Npm, "Left-Pad", "left-pad"));
        assert!(!same_package(Ecosystem::Cargo, "serde_json", "serde-json"));
    }

    #[test]
    fn missing_catalogues_are_listed_once_per_ecosystem() {
        let imported = BTreeSet::from([Ecosystem::Cargo]);
        let gaps = missing_catalogues(
            [
                Ecosystem::Npm,
                Ecosystem::Cargo,
                Ecosystem::Npm,
                Ecosystem::Go,
            ],
            &imported,
        );
        assert_eq!(
            gaps,
            [
                MatchGap::AdvisoryCoverageMissing {
                    ecosystem: Ecosystem::Npm
                },
                MatchGap::AdvisoryCoverageMissing {
                    ecosystem: Ecosystem::Go
                },
            ]
        );
        assert_eq!(gaps[0].code(), "advisory-coverage-missing");
    }
}
