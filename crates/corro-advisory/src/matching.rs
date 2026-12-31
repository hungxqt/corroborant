//! Matching one component against the advisory catalogue (M6 6.4).
//!
//! - Every stored revision of every record counts: a component is affected when any of them
//!   says so (INV-18; P0 has no retraction path, INV-19). Because the store skips older
//!   revisions on import (INV-23), the stored union reflects revisions in arrival order
//!   (owner decision pending on whether older revisions should also be kept as evidence).
//! - For CVSS severity, each record contributes the preferred rating of its newest revision
//!   (so downward corrections take effect), and the alias group takes the highest across its
//!   records.
//! - Records that share identifiers are one vulnerability with a deterministic winner
//!   (INV-20); see [`crate::alias`].
//! - A pair that cannot be evaluated is reported as undecided with coverage gap
//!   `range-unevaluable`, and an ecosystem whose catalogue was never imported gives gap
//!   `advisory-coverage-missing` (INV-15). Neither is ever reported as clean.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use corro_model::{Ecosystem, Purl, UtcTimestamp};

use crate::affected::{UndecidedReason, Verdict, assess};
use crate::alias::{AliasGraph, AliasGroup, compare_ids};
use crate::osv::{OsvRecord, Package};
use crate::osv_ecosystem;
use crate::score::{self, CvssRating};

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
    affected_revisions: Vec<(String, UtcTimestamp)>,
    cvss: Option<SourcedRating>,
}

/// A CVSS rating with the record revision it came from (for the rank explanation).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourcedRating {
    /// The rating.
    pub rating: CvssRating,
    /// Identifier of the record that carries the vector.
    pub record_id: String,
    /// `modified` of that record revision.
    pub modified: UtcTimestamp,
}

impl SourcedRating {
    /// Orders sourced ratings so the preferred one is the greatest: rating preference, then
    /// the earlier record in winner order, then the earlier revision.
    fn preference(&self, other: &Self) -> Ordering {
        self.rating
            .preference(&other.rating)
            .then_with(|| compare_ids(&other.record_id, &self.record_id))
            .then_with(|| other.modified.cmp(&self.modified))
    }

    fn best(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) => Some(if left.preference(&right) == Ordering::Less {
                right
            } else {
                left
            }),
            (left, right) => left.or(right),
        }
    }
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

    /// The revisions that say the component is affected, as (record id, `modified`), in winner
    /// order of the records and time order of `modified`; empty when undecided.
    pub fn affected_revisions(&self) -> &[(String, UtcTimestamp)] {
        &self.affected_revisions
    }

    /// The highest CVSS rating across the group's records, using each record's newest revision
    /// (record-level and package-level vectors); `None` when no vector can be scored.
    pub const fn cvss(&self) -> Option<&SourcedRating> {
        self.cvss.as_ref()
    }

    /// The finding dedup key for this vulnerability on `component` (§2.7 step 7).
    pub fn dedup_key(&self, component: &Purl) -> String {
        dedup_key(self.winner_id(), component)
    }
}

/// `dependency:<winner_id>:<purl@version>`.
pub fn dedup_key(winner_id: &str, component: &Purl) -> String {
    format!("dependency:{winner_id}:{component}")
}

/// Whether an OSV package names the component. PyPI names compare after PEP 503
/// normalisation (as in the component's Package-URL); other ecosystems compare the
/// ecosystem-native name byte for byte.
fn names_package(component: &Purl, package_name: &str, package: Option<&Package>) -> bool {
    let ecosystem = component.ecosystem();
    package.is_some_and(|package| {
        package.ecosystem == osv_ecosystem(ecosystem)
            && match ecosystem {
                Ecosystem::PyPi => Purl::new(ecosystem, &package.name, None)
                    .is_ok_and(|osv| osv.name() == component.name()),
                Ecosystem::Cargo | Ecosystem::Npm | Ecosystem::Go => package.name == package_name,
            }
    })
}

/// Matches `component` (a Package-URL with version) against `revisions`: every stored
/// revision of every record that may name the package. Records that do not name it are
/// ignored. A component without a version is undecided for every record that names it.
///
/// The result has one entry per affected or undecided vulnerability, ordered by winner. It
/// depends only on the set of revisions, not on their order.
pub fn match_component<'a>(
    component: &Purl,
    revisions: impl IntoIterator<Item = &'a OsvRecord>,
) -> Vec<AdvisoryMatch> {
    let ecosystem = component.ecosystem();
    let package_name = component.package_name();
    let version = component.version().unwrap_or_default();
    let mut graph = AliasGraph::new();
    let mut states: BTreeMap<&str, RecordState> = BTreeMap::new();
    for record in revisions {
        let entries: Vec<_> = record
            .affected
            .iter()
            .filter(|entry| names_package(component, &package_name, entry.package.as_ref()))
            .collect();
        if entries.is_empty() {
            continue;
        }
        graph.add(&record.id, &record.aliases);
        let rating = score::highest(
            record
                .severity
                .iter()
                .chain(entries.iter().flat_map(|entry| &entry.severity)),
        )
        .map(|rating| SourcedRating {
            rating,
            record_id: record.id.clone(),
            modified: record.modified,
        });
        let verdict = Verdict::union_all(
            entries
                .into_iter()
                .map(|entry| assess(ecosystem, version, entry)),
        );
        let state = states.entry(record.id.as_str()).or_default();
        if verdict == Verdict::Affected {
            state.affected_revisions.insert(record.modified);
        }
        state.verdict = std::mem::replace(&mut state.verdict, Verdict::NotAffected).union(verdict);
        match state.latest_modified {
            None => {
                state.latest_modified = Some(record.modified);
                state.rating = rating;
            }
            Some(prev) if record.modified > prev => {
                state.latest_modified = Some(record.modified);
                state.rating = rating;
            }
            Some(prev) if record.modified == prev => {
                state.rating = SourcedRating::best(state.rating.take(), rating);
            }
            Some(_) => {}
        }
    }
    graph
        .groups()
        .into_iter()
        .filter_map(|group| {
            let mut records: Vec<String> = states
                .keys()
                .filter(|id| group.contains(id))
                .map(|id| (*id).to_owned())
                .collect();
            records.sort_by(|a, b| compare_ids(a, b));
            let members: Vec<(&String, &RecordState)> = records
                .iter()
                .filter_map(|id| states.get(id.as_str()).map(|state| (id, state)))
                .collect();
            let verdict = Verdict::union_all(members.iter().map(|(_, s)| s.verdict.clone()));
            let cvss = members.iter().fold(None, |best, (_, state)| {
                SourcedRating::best(best, state.rating.clone())
            });
            let affected_revisions = members
                .iter()
                .flat_map(|(id, state)| {
                    state
                        .affected_revisions
                        .iter()
                        .map(|modified| ((*id).clone(), *modified))
                })
                .collect();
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
                affected_revisions,
                cvss,
            })
        })
        .collect()
}

/// What matching learned about one record across its revisions.
#[derive(Default)]
struct RecordState {
    verdict: Verdict,
    affected_revisions: BTreeSet<UtcTimestamp>,
    latest_modified: Option<UtcTimestamp>,
    rating: Option<SourcedRating>,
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

    fn names(component: (Ecosystem, &str), osv: (&str, &str)) -> bool {
        let purl = Purl::new(component.0, component.1, Some("1.0.0")).unwrap();
        let package = Package {
            ecosystem: osv.0.to_owned(),
            name: osv.1.to_owned(),
            purl: None,
        };
        names_package(&purl, &purl.package_name(), Some(&package))
    }

    #[test]
    fn package_identity_follows_the_ecosystem() {
        assert!(names((Ecosystem::PyPi, "django"), ("PyPI", "Django")));
        assert!(names(
            (Ecosystem::PyPi, "Zope__Interface"),
            ("PyPI", "zope.interface")
        ));
        assert!(!names((Ecosystem::PyPi, "ab"), ("PyPI", "a-b")));
        assert!(!names((Ecosystem::PyPi, "django"), ("pypi", "django")));
        assert!(names(
            (Ecosystem::Npm, "@types/node"),
            ("npm", "@types/node")
        ));
        assert!(!names((Ecosystem::Npm, "left-pad"), ("npm", "Left-Pad")));
        assert!(!names(
            (Ecosystem::Cargo, "serde_json"),
            ("crates.io", "serde-json")
        ));
        assert!(names(
            (Ecosystem::Go, "golang.org/x/net"),
            ("Go", "golang.org/x/net")
        ));
        assert!(!names(
            (Ecosystem::Go, "golang.org/x/net"),
            ("npm", "golang.org/x/net")
        ));
    }

    #[test]
    fn dedup_keys_carry_the_winner_and_the_versioned_purl() {
        let purl = Purl::new(Ecosystem::Npm, "@scope/pkg", Some("1.2.3")).unwrap();
        assert_eq!(
            dedup_key("CVE-2026-0001", &purl),
            "dependency:CVE-2026-0001:pkg:npm/%40scope/pkg@1.2.3"
        );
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
