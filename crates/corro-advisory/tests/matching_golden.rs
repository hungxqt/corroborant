//! Golden matching results for the OSV fixtures, and coverage disclosure (M6 6.4).
//!
//! Set `CORRO_BLESS=1` to rewrite `tests/golden/matching.txt` after an intended change.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use corro_advisory::matching::{
    AdvisoryMatch, MatchGap, MatchStatus, match_component, missing_catalogues, undecided_gaps,
};
use corro_advisory::osv::OsvRecord;
use corro_model::Ecosystem;

fn fixtures() -> Vec<OsvRecord> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/osv");
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut paths: Vec<_> = entries
        .map(|entry| entry.unwrap_or_else(|e| panic!("{e}")).path())
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            OsvRecord::from_json(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        })
        .collect()
}

const COMPONENTS: &[(Ecosystem, &str, &str)] = &[
    (Ecosystem::Cargo, "acme-parser", "1.1.0"),
    (Ecosystem::Cargo, "acme-parser", "1.1.9"),
    (Ecosystem::Cargo, "acme-parser", "1.2.0"),
    (Ecosystem::Npm, "left-widget", "1.8.0"),
    (Ecosystem::Npm, "left-widget", "2.0.0"),
    (Ecosystem::Npm, "odd-pkg", "1.0.0"),
    (Ecosystem::Go, "example.com/mod", "v1.4.1"),
    (Ecosystem::Go, "example.com/mod", "v1.5.0"),
    (Ecosystem::PyPi, "data-tool", "1.0.0"),
    (Ecosystem::PyPi, "data-tool", "2.9"),
    (Ecosystem::PyPi, "data-tool", "3.0"),
    (Ecosystem::PyPi, "unrelated", "1.0"),
];

fn render(matches: &[AdvisoryMatch]) -> String {
    if matches.is_empty() {
        return " none".to_owned();
    }
    let mut out = String::new();
    for m in matches {
        out.push_str(&format!(
            "\n  {} {} withheld=[{}] records=[{}]",
            m.status().code(),
            m.winner_id(),
            m.withheld_aliases().join(","),
            m.records().join(","),
        ));
        if m.status() == MatchStatus::Undecided {
            let reasons: Vec<&str> = m.undecided_reasons().iter().map(|r| r.code()).collect();
            out.push_str(&format!(" reasons=[{}]", reasons.join(",")));
        }
    }
    out
}

#[test]
fn matching_results_match_the_golden_file() {
    let records = fixtures();
    let mut actual = String::new();
    for (ecosystem, name, version) in COMPONENTS {
        let matches = match_component(*ecosystem, name, version, &records);
        writeln!(
            actual,
            "{} {name} {version}:{}",
            corro_advisory::osv_ecosystem(*ecosystem),
            render(&matches)
        )
        .unwrap();
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/matching.txt");
    if std::env::var_os("CORRO_BLESS").is_some() {
        std::fs::write(&path, &actual).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        actual, expected,
        "golden mismatch; actual output:\n{actual}"
    );
}

#[test]
fn every_revision_counts_even_when_a_later_one_narrows_the_range() {
    let records = fixtures();
    let newest_only: Vec<&OsvRecord> = records
        .iter()
        .filter(|r| r.id != "GHSA-bbbb-0002-0002" || r.modified.starts_with("2026-06"))
        .collect();
    assert!(match_component(Ecosystem::Npm, "left-widget", "1.8.0", newest_only).is_empty());
    let all = match_component(Ecosystem::Npm, "left-widget", "1.8.0", &records);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status(), MatchStatus::Affected);
}

#[test]
fn coverage_is_never_clean_without_a_catalogue_or_with_undecided_pairs() {
    let records = fixtures();
    // npm was never imported: its components get a gap whatever matching says.
    let imported = BTreeSet::from([Ecosystem::Cargo, Ecosystem::Go, Ecosystem::PyPi]);
    let gaps = missing_catalogues([Ecosystem::Cargo, Ecosystem::Npm], &imported);
    assert_eq!(
        gaps,
        [MatchGap::AdvisoryCoverageMissing {
            ecosystem: Ecosystem::Npm
        }]
    );
    // Nothing imported at all: every inventory ecosystem is disclosed.
    assert_eq!(
        missing_catalogues(Ecosystem::ALL, &BTreeSet::new()).len(),
        4
    );
    // An undecided pair is disclosed as range-unevaluable.
    let matches = match_component(Ecosystem::Go, "example.com/mod", "v1.5.0", &records);
    let gaps = undecided_gaps(&matches);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].code(), "range-unevaluable");
    // Affected pairs are findings, not gaps.
    let matches = match_component(Ecosystem::Go, "example.com/mod", "v1.4.1", &records);
    assert!(undecided_gaps(&matches).is_empty());
}
