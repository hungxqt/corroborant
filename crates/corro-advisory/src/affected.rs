//! Whether one package version is affected by an OSV `affected[]` entry (M6 6.4).
//!
//! Evaluation follows the OSV schema algorithm (`IncludedInVersions`, `IncludedInRanges`,
//! `BeforeLimits`). `SEMVER` ranges compare by SemVer precedence; `ECOSYSTEM` ranges use the
//! ecosystem's scheme (SemVer for crates.io, npm and Go, PEP 440 for PyPI). A range that
//! cannot be evaluated (a `GIT` or unknown type, a version that does not parse) never counts
//! as "not affected": the result is [`Verdict::Undecided`] unless another part of the record
//! already says affected.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use corro_model::Ecosystem;

use crate::osv::{Affected, Event, Range, RangeKind};
use crate::version::{Version, VersionScheme};

/// Why an (advisory, component) pair could not be decided. Each maps to the coverage gap
/// `range-unevaluable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UndecidedReason {
    /// A `GIT` range: commit ancestry is not available offline.
    GitRange,
    /// A range type the OSV schema does not define.
    UnknownRangeType,
    /// An event version does not parse under the range's scheme.
    InvalidEventVersion,
    /// The component version does not parse under the range's scheme.
    ComponentVersionUnparsable,
    /// A range without an `introduced` event.
    NoIntroducedEvent,
}

impl UndecidedReason {
    /// Every reason, in order.
    pub const ALL: [Self; 5] = [
        Self::GitRange,
        Self::UnknownRangeType,
        Self::InvalidEventVersion,
        Self::ComponentVersionUnparsable,
        Self::NoIntroducedEvent,
    ];

    /// Stable kebab-case code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::GitRange => "git-range",
            Self::UnknownRangeType => "unknown-range-type",
            Self::InvalidEventVersion => "invalid-event-version",
            Self::ComponentVersionUnparsable => "component-version-unparsable",
            Self::NoIntroducedEvent => "no-introduced-event",
        }
    }
}

/// The outcome for one (advisory, component) pair.
///
/// [`Verdict::union`] joins outcomes from several entries, revisions or documents: affected
/// wins, then undecided (reasons are united), then not affected. It is commutative,
/// associative and idempotent, so the order in which revisions are read never matters
/// (INV-18).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum Verdict {
    /// No evaluated part of the record covers the version.
    #[default]
    NotAffected,
    /// Some part of the record could not be evaluated, and no other part says affected.
    Undecided(BTreeSet<UndecidedReason>),
    /// The version is affected.
    Affected,
}

impl Verdict {
    fn undecided(reason: UndecidedReason) -> Self {
        Self::Undecided(BTreeSet::from([reason]))
    }

    /// Joins two outcomes.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Affected, _) | (_, Self::Affected) => Self::Affected,
            (Self::Undecided(mut left), Self::Undecided(right)) => {
                left.extend(right);
                Self::Undecided(left)
            }
            (Self::Undecided(reasons), Self::NotAffected)
            | (Self::NotAffected, Self::Undecided(reasons)) => Self::Undecided(reasons),
            (Self::NotAffected, Self::NotAffected) => Self::NotAffected,
        }
    }

    /// Joins any number of outcomes; empty input gives [`Verdict::NotAffected`].
    pub fn union_all(verdicts: impl IntoIterator<Item = Self>) -> Self {
        verdicts.into_iter().fold(Self::NotAffected, Self::union)
    }
}

/// Evaluates one `affected[]` entry for `version` of a package in `ecosystem`. An empty
/// `version` stands for an unknown version: it is undecided for every range that would need
/// it.
pub fn assess(ecosystem: Ecosystem, version: &str, entry: &Affected) -> Verdict {
    if in_versions(ecosystem, version, &entry.versions) {
        return Verdict::Affected;
    }
    let mut verdict = if version.is_empty() && !entry.versions.is_empty() {
        Verdict::undecided(UndecidedReason::ComponentVersionUnparsable)
    } else {
        Verdict::NotAffected
    };
    for range in &entry.ranges {
        verdict = verdict.union(assess_range(ecosystem, version, range));
        if verdict == Verdict::Affected {
            break;
        }
    }
    verdict
}

/// `IncludedInVersions`: equal text, or equal under the ecosystem's scheme when both parse.
/// An empty (unknown) version is never listed.
fn in_versions(ecosystem: Ecosystem, version: &str, versions: &[String]) -> bool {
    if version.is_empty() {
        return false;
    }
    let parsed = Version::for_ecosystem(ecosystem, version).ok();
    versions.iter().any(|listed| {
        listed == version
            || parsed.as_ref().is_some_and(|parsed| {
                Version::for_ecosystem(ecosystem, listed)
                    .is_ok_and(|listed| parsed.compare(&listed) == Some(Ordering::Equal))
            })
    })
}

/// A parsed event bound; `Zero` is `introduced: "0"`, before every version.
#[derive(Debug, Clone)]
enum Bound {
    Zero,
    At(Version),
}

impl Bound {
    fn cmp_version(&self, version: &Version) -> Ordering {
        match self {
            Self::Zero => Ordering::Less,
            Self::At(bound) => bound.compare(version).unwrap_or(Ordering::Equal),
        }
    }

    fn cmp_bound(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Zero, Self::Zero) => Ordering::Equal,
            (Self::Zero, Self::At(_)) => Ordering::Less,
            (Self::At(_), Self::Zero) => Ordering::Greater,
            (Self::At(left), Self::At(right)) => left.compare(right).unwrap_or(Ordering::Equal),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    // At equal versions, `introduced` is applied before `fixed` or `last_affected`, so
    // `introduced X, fixed X` is the empty interval and `introduced X, last_affected X` is {X}.
    Introduced,
    Fixed,
    LastAffected,
}

/// `IncludedInRanges` for one range, with `BeforeLimits`.
fn assess_range(ecosystem: Ecosystem, version: &str, range: &Range) -> Verdict {
    let scheme = match &range.kind {
        RangeKind::SemVer => VersionScheme::SemVer,
        RangeKind::Ecosystem => VersionScheme::of(ecosystem),
        RangeKind::Git => return Verdict::undecided(UndecidedReason::GitRange),
        RangeKind::Other(_) => return Verdict::undecided(UndecidedReason::UnknownRangeType),
    };
    let Ok(version) = Version::parse(scheme, version) else {
        return Verdict::undecided(UndecidedReason::ComponentVersionUnparsable);
    };
    let mut steps = Vec::with_capacity(range.events.len());
    let mut limits = Vec::new();
    for event in &range.events {
        let parse = |text: &str| Version::parse(scheme, text).map(Bound::At);
        let parsed = match event {
            Event::Introduced(text) if text == "0" => Ok((Step::Introduced, Bound::Zero)),
            Event::Introduced(text) => parse(text).map(|b| (Step::Introduced, b)),
            Event::Fixed(text) => parse(text).map(|b| (Step::Fixed, b)),
            Event::LastAffected(text) => parse(text).map(|b| (Step::LastAffected, b)),
            Event::Limit(text) if text.contains('*') => continue,
            Event::Limit(text) => {
                match Version::parse(scheme, text) {
                    Ok(limit) => limits.push(limit),
                    Err(_) => return Verdict::undecided(UndecidedReason::InvalidEventVersion),
                }
                continue;
            }
        };
        match parsed {
            Ok(step) => steps.push(step),
            Err(_) => return Verdict::undecided(UndecidedReason::InvalidEventVersion),
        }
    }
    if !steps.iter().any(|(step, _)| *step == Step::Introduced) {
        return Verdict::undecided(UndecidedReason::NoIntroducedEvent);
    }
    let has_limit_event = range
        .events
        .iter()
        .any(|event| matches!(event, Event::Limit(_)));
    let before_limits = !has_limit_event
        || range
            .events
            .iter()
            .any(|event| matches!(event, Event::Limit(text) if text.contains('*')))
        || limits
            .iter()
            .any(|limit| version.compare(limit) == Some(Ordering::Less));
    if !before_limits {
        return Verdict::NotAffected;
    }
    steps.sort_by(|(left_step, left), (right_step, right)| {
        left.cmp_bound(right).then(left_step.cmp(right_step))
    });
    let mut vulnerable = false;
    for (step, bound) in &steps {
        let position = bound.cmp_version(&version);
        match step {
            // bound <= version
            Step::Introduced if position != Ordering::Greater => vulnerable = true,
            Step::Fixed if position != Ordering::Greater => vulnerable = false,
            // version > bound
            Step::LastAffected if position == Ordering::Less => vulnerable = false,
            _ => {}
        }
    }
    if vulnerable {
        Verdict::Affected
    } else {
        Verdict::NotAffected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(kind: RangeKind, events: &[Event]) -> Range {
        Range {
            kind,
            repo: Some("https://example.invalid/repo".into()),
            events: events.to_vec(),
        }
    }

    fn entry(ranges: Vec<Range>, versions: &[&str]) -> Affected {
        Affected {
            package: None,
            ranges,
            versions: versions.iter().map(|v| (*v).to_owned()).collect(),
            severity: Vec::new(),
        }
    }

    fn intro(v: &str) -> Event {
        Event::Introduced(v.into())
    }
    fn fixed(v: &str) -> Event {
        Event::Fixed(v.into())
    }
    fn last(v: &str) -> Event {
        Event::LastAffected(v.into())
    }
    fn limit(v: &str) -> Event {
        Event::Limit(v.into())
    }

    fn undecided(reason: UndecidedReason) -> Verdict {
        Verdict::undecided(reason)
    }

    /// (version, expected) rows against one entry.
    fn check(ecosystem: Ecosystem, entry: &Affected, rows: &[(&str, Verdict)]) {
        for (version, expected) in rows {
            assert_eq!(
                &assess(ecosystem, version, entry),
                expected,
                "{ecosystem:?} {version}"
            );
        }
    }

    use Verdict::{Affected as A, NotAffected as N};

    #[test]
    fn introduced_zero_and_fixed() {
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("0"), fixed("1.0.2")])],
            &[],
        );
        check(
            Ecosystem::Cargo,
            &e,
            &[
                ("0.0.0", A),
                ("1.0.1", A),
                ("1.0.2-rc.1", A),
                ("1.0.2", N),
                ("1.0.2+build", N),
                ("2.0.0", N),
            ],
        );
    }

    #[test]
    fn several_intervals_in_one_range_in_any_event_order() {
        let events = [
            intro("3.0.0"),
            fixed("3.2.5"),
            intro("1.0.0"),
            fixed("1.0.2"),
        ];
        let e = entry(vec![range(RangeKind::SemVer, &events)], &[]);
        check(
            Ecosystem::Npm,
            &e,
            &[
                ("0.9.9", N),
                ("1.0.0", A),
                ("1.0.1", A),
                ("1.0.2", N),
                ("2.9.9", N),
                ("3.0.0", A),
                ("3.2.4", A),
                ("3.2.5", N),
            ],
        );
    }

    #[test]
    fn last_affected_is_inclusive() {
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("0"), last("2.1.214")])],
            &[],
        );
        check(
            Ecosystem::Cargo,
            &e,
            &[("2.1.214", A), ("2.1.213", A), ("2.1.215", N)],
        );
    }

    #[test]
    fn equal_introduced_and_fixed_is_empty() {
        let e = entry(
            vec![range(RangeKind::SemVer, &[fixed("1.0.0"), intro("1.0.0")])],
            &[],
        );
        check(Ecosystem::Cargo, &e, &[("1.0.0", N), ("0.9.0", N)]);
        let e = entry(
            vec![range(RangeKind::SemVer, &[last("1.0.0"), intro("1.0.0")])],
            &[],
        );
        check(Ecosystem::Cargo, &e, &[("1.0.0", A), ("1.0.1", N)]);
    }

    #[test]
    fn limits_cap_the_range() {
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("1.0.0"), limit("2.0.0")])],
            &[],
        );
        check(
            Ecosystem::Cargo,
            &e,
            &[("1.5.0", A), ("2.0.0", N), ("0.5.0", N)],
        );
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("1.0.0"), limit("*")])],
            &[],
        );
        check(Ecosystem::Cargo, &e, &[("99.0.0", A)]);
    }

    #[test]
    fn go_versions_drop_the_prefix() {
        let e = entry(
            vec![range(
                RangeKind::SemVer,
                &[intro("0"), fixed("0.0.0-20220314234659-1baeb1ce4c0b")],
            )],
            &[],
        );
        check(
            Ecosystem::Go,
            &e,
            &[
                ("v0.0.0-20210101000000-abcdefabcdef", A),
                ("v0.0.0-20220314234659-1baeb1ce4c0b", N),
                ("v0.1.0", N),
            ],
        );
    }

    #[test]
    fn pypi_ecosystem_ranges_use_pep440() {
        let e = entry(
            vec![range(RangeKind::Ecosystem, &[intro("0"), fixed("2.0")])],
            &[],
        );
        check(
            Ecosystem::PyPi,
            &e,
            &[
                ("0.dev0", A),
                ("1.9.post3", A),
                ("2.0rc1", A),
                ("2.0.0", N),
                ("2.0.post1", N),
                ("1!0.1", N),
            ],
        );
    }

    #[test]
    fn explicit_versions_match_by_scheme_equality() {
        let e = entry(Vec::new(), &["1.0", "weird-tag"]);
        check(
            Ecosystem::PyPi,
            &e,
            &[("1.0.0", A), ("1.0", A), ("weird-tag", A), ("1.1", N)],
        );
        let e = entry(Vec::new(), &["1.2.3"]);
        check(
            Ecosystem::Go,
            &e,
            &[("v1.2.3", A), ("v1.2.3+incompatible", A), ("v1.2.4", N)],
        );
    }

    #[test]
    fn unevaluable_ranges_are_undecided_unless_something_says_affected() {
        let git = range(RangeKind::Git, &[intro("abc"), fixed("def")]);
        let semver = range(RangeKind::SemVer, &[intro("0"), fixed("1.0.0")]);
        let e = entry(vec![git.clone(), semver], &[]);
        check(
            Ecosystem::Cargo,
            &e,
            &[
                ("0.5.0", A),
                ("1.5.0", undecided(UndecidedReason::GitRange)),
            ],
        );
        let e = entry(vec![git], &["1.5.0"]);
        check(
            Ecosystem::Cargo,
            &e,
            &[
                ("1.5.0", A),
                ("1.6.0", undecided(UndecidedReason::GitRange)),
            ],
        );
        let other = range(RangeKind::Other("CALVER".into()), &[intro("2020.01")]);
        check(
            Ecosystem::Cargo,
            &entry(vec![other], &[]),
            &[("1.0.0", undecided(UndecidedReason::UnknownRangeType))],
        );
    }

    #[test]
    fn unparsable_versions_are_undecided() {
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("0"), fixed("1.0")])],
            &[],
        );
        check(
            Ecosystem::Cargo,
            &e,
            &[("0.5.0", undecided(UndecidedReason::InvalidEventVersion))],
        );
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("0"), fixed("1.0.0")])],
            &[],
        );
        check(
            Ecosystem::Npm,
            &e,
            &[(
                "github:owner/repo#abc",
                undecided(UndecidedReason::ComponentVersionUnparsable),
            )],
        );
        let e = entry(
            vec![range(RangeKind::SemVer, &[intro("0"), limit("x.y")])],
            &[],
        );
        check(
            Ecosystem::Cargo,
            &e,
            &[("0.5.0", undecided(UndecidedReason::InvalidEventVersion))],
        );
    }

    #[test]
    fn an_unknown_version_is_undecided() {
        let listed = entry(Vec::new(), &["1.0.0"]);
        check(
            Ecosystem::Cargo,
            &listed,
            &[("", undecided(UndecidedReason::ComponentVersionUnparsable))],
        );
        let ranged = entry(
            vec![range(RangeKind::SemVer, &[intro("0"), fixed("1.0.0")])],
            &[],
        );
        check(
            Ecosystem::Cargo,
            &ranged,
            &[("", undecided(UndecidedReason::ComponentVersionUnparsable))],
        );
    }

    #[test]
    fn a_range_without_introduced_is_undecided() {
        let e = entry(vec![range(RangeKind::SemVer, &[fixed("1.0.0")])], &[]);
        check(
            Ecosystem::Cargo,
            &e,
            &[("0.5.0", undecided(UndecidedReason::NoIntroducedEvent))],
        );
    }

    #[test]
    fn union_joins_reasons() {
        let joined = undecided(UndecidedReason::GitRange)
            .union(undecided(UndecidedReason::UnknownRangeType));
        assert_eq!(
            joined,
            Verdict::Undecided(BTreeSet::from([
                UndecidedReason::GitRange,
                UndecidedReason::UnknownRangeType
            ]))
        );
        assert_eq!(joined.clone().union(N), joined);
        assert_eq!(joined.union(A), A);
        assert_eq!(Verdict::union_all([]), N);
    }

    #[test]
    fn reason_codes_are_unique_kebab_case() {
        let codes: BTreeSet<&str> = UndecidedReason::ALL.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), UndecidedReason::ALL.len());
        for code in codes {
            assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
        }
    }
}
