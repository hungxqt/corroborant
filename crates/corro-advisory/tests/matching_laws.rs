//! Property tests: merging advisory evidence is a union that is commutative and associative
//! (INV-18), and matching depends only on the set of revisions (M6 6.4).

use std::collections::BTreeSet;

use corro_advisory::affected::{UndecidedReason, Verdict};
use corro_advisory::matching::{AdvisoryMatch, MatchStatus, SourcedRating, match_component};
use corro_advisory::osv::{Affected, Event, OsvRecord, Package, Range, RangeKind, Severity};
use corro_model::{Ecosystem, Purl, UtcTimestamp};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};

fn verdict() -> impl Strategy<Value = Verdict> {
    prop_oneof![
        Just(Verdict::NotAffected),
        Just(Verdict::Affected),
        subsequence(UndecidedReason::ALL.to_vec(), 1..=3)
            .prop_map(|reasons| Verdict::Undecided(reasons.into_iter().collect())),
    ]
}

const IDS: [&str; 6] = ["CVE-1", "GHSA-1", "RUSTSEC-1", "GO-1", "PYSEC-1", "X-1"];
const VERSIONS: [&str; 5] = ["0.1.0", "1.0.0", "1.5.0", "2.0.0", "3.0.0"];
const VECTORS: [&str; 3] = [
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
];

fn range() -> impl Strategy<Value = Range> {
    prop_oneof![
        (select(VERSIONS.to_vec()), select(VERSIONS.to_vec())).prop_map(|(from, to)| Range {
            kind: RangeKind::SemVer,
            repo: None,
            events: vec![Event::Introduced(from.into()), Event::Fixed(to.into())],
        }),
        select(VERSIONS.to_vec()).prop_map(|from| Range {
            kind: RangeKind::SemVer,
            repo: None,
            events: vec![Event::Introduced(from.into())],
        }),
        Just(Range {
            kind: RangeKind::Git,
            repo: Some("https://example.invalid/r".into()),
            events: vec![Event::Introduced("aaaa".into())],
        }),
    ]
}

fn record() -> impl Strategy<Value = OsvRecord> {
    (
        select(IDS.to_vec()),
        subsequence(IDS.to_vec(), 0..=2),
        select(vec!["2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"]),
        vec(range(), 0..3),
        subsequence(VERSIONS.to_vec(), 0..=2),
        select(vec!["acme", "other"]),
        subsequence(VECTORS.to_vec(), 0..=2),
    )
        .prop_map(
            |(id, aliases, modified, ranges, versions, name, vectors)| OsvRecord {
                id: id.into(),
                modified: UtcTimestamp::parse_lenient(modified)
                    .unwrap_or_else(|e| panic!("{modified}: {e}")),
                withdrawn: None,
                aliases: aliases.into_iter().map(str::to_owned).collect(),
                severity: vectors
                    .into_iter()
                    .map(|score| Severity {
                        kind: "CVSS_V3".into(),
                        score: score.into(),
                    })
                    .collect(),
                affected: vec![Affected {
                    package: Some(Package {
                        ecosystem: "crates.io".into(),
                        name: name.into(),
                        purl: None,
                    }),
                    ranges,
                    versions: versions.into_iter().map(str::to_owned).collect(),
                    severity: Vec::new(),
                }],
            },
        )
}

fn acme(version: &str) -> Purl {
    Purl::new(Ecosystem::Cargo, "acme", Some(version)).unwrap_or_else(|e| panic!("{e}"))
}

/// Matching output reduced to comparable values.
type Summary = (
    String,
    Vec<String>,
    MatchStatus,
    Vec<String>,
    Vec<(String, UtcTimestamp)>,
    Option<SourcedRating>,
);

fn summary(matches: &[AdvisoryMatch]) -> Vec<Summary> {
    matches
        .iter()
        .map(|m| {
            (
                m.winner_id().to_owned(),
                m.withheld_aliases().to_vec(),
                m.status(),
                m.records().to_vec(),
                m.affected_revisions().to_vec(),
                m.cvss().cloned(),
            )
        })
        .collect()
}

/// For every identifier, the strongest status any match containing it reports.
fn status_of(matches: &[AdvisoryMatch], id: &str) -> Option<MatchStatus> {
    matches
        .iter()
        .filter(|m| m.records().iter().any(|r| r == id))
        .map(AdvisoryMatch::status)
        .min()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn union_is_commutative_associative_and_idempotent(
        a in verdict(), b in verdict(), c in verdict()
    ) {
        prop_assert_eq!(a.clone().union(b.clone()), b.clone().union(a.clone()));
        prop_assert_eq!(
            a.clone().union(b.clone()).union(c.clone()),
            a.clone().union(b.clone().union(c))
        );
        prop_assert_eq!(a.clone().union(a.clone()), a.clone());
        prop_assert_eq!(a.clone().union(Verdict::NotAffected), a.clone());
        prop_assert_eq!(a.union(Verdict::Affected), Verdict::Affected);
    }

    #[test]
    fn matching_ignores_revision_order_and_duplicates(
        records in vec(record(), 0..8),
        version in select(VERSIONS.to_vec()),
    ) {
        let forward = match_component(&acme(version), &records);
        let mut reversed = records.clone();
        reversed.reverse();
        let backward = match_component(&acme(version), &reversed);
        prop_assert_eq!(summary(&forward), summary(&backward));
        let doubled: Vec<&OsvRecord> = records.iter().chain(&records).collect();
        let twice = match_component(&acme(version), doubled);
        prop_assert_eq!(summary(&forward), summary(&twice));
    }

    #[test]
    fn adding_revisions_never_clears_an_affected_record(
        left in vec(record(), 0..5),
        right in vec(record(), 0..5),
        version in select(VERSIONS.to_vec()),
    ) {
        let only_left = match_component(&acme(version), &left);
        let both: Vec<&OsvRecord> = left.iter().chain(&right).collect();
        let merged = match_component(&acme(version), both);
        let ids: BTreeSet<&str> = left.iter().map(|r| r.id.as_str()).collect();
        for id in ids {
            if status_of(&only_left, id) == Some(MatchStatus::Affected) {
                prop_assert_eq!(status_of(&merged, id), Some(MatchStatus::Affected));
            }
            if status_of(&only_left, id).is_some() {
                prop_assert!(status_of(&merged, id).is_some());
            }
        }
    }

    #[test]
    fn every_identifier_appears_in_exactly_one_match(
        records in vec(record(), 0..8),
        version in select(VERSIONS.to_vec()),
    ) {
        let matches = match_component(&acme(version), &records);
        let mut seen = BTreeSet::new();
        for m in &matches {
            prop_assert!(seen.insert(m.winner_id().to_owned()));
            for alias in m.withheld_aliases() {
                prop_assert!(seen.insert(alias.clone()));
            }
            prop_assert!(m.withheld_aliases().iter().all(|a| a.as_str() != m.winner_id()));
        }
    }
}
