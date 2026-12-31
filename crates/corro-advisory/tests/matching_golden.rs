//! Golden matching results for the OSV fixtures, and coverage disclosure (M6 6.4).
//!
//! Set `CORRO_BLESS=1` to rewrite `tests/golden/matching.txt` after an intended change.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use common::{assert_golden, osv_fixtures as fixtures, purl};
use corro_advisory::matching::{
    AdvisoryMatch, MatchGap, MatchStatus, match_component, missing_catalogues, undecided_gaps,
};
use corro_advisory::osv::OsvRecord;
use corro_model::{Ecosystem, Purl};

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
    (Ecosystem::PyPi, "Data.Tool", "2.9"),
    (Ecosystem::PyPi, "data-tool", "3.0"),
    (Ecosystem::PyPi, "unrelated", "1.0"),
];

fn render(component: &Purl, matches: &[AdvisoryMatch]) -> String {
    if matches.is_empty() {
        return " none".to_owned();
    }
    let mut out = String::new();
    for m in matches {
        out.push_str(&format!(
            "\n  {} {} withheld=[{}] records=[{}] key={}",
            m.status().code(),
            m.winner_id(),
            m.withheld_aliases().join(","),
            m.records().join(","),
            m.dedup_key(component),
        ));
        if m.status() == MatchStatus::Undecided {
            let reasons: Vec<&str> = m.undecided_reasons().iter().map(|r| r.code()).collect();
            out.push_str(&format!(" reasons=[{}]", reasons.join(",")));
        }
        let revisions: Vec<String> = m
            .affected_revisions()
            .iter()
            .map(|(id, modified)| format!("{id}@{modified}"))
            .collect();
        out.push_str(&format!(" affected_by=[{}]", revisions.join(",")));
        match m.cvss() {
            Some(cvss) => out.push_str(&format!(
                " cvss={} v{} from {}@{}",
                cvss.rating.score,
                cvss.rating.version.as_str(),
                cvss.record_id,
                cvss.modified
            )),
            None => out.push_str(" cvss=none"),
        }
    }
    out
}

#[test]
fn matching_results_match_the_golden_file() {
    let records = fixtures();
    let mut actual = String::new();
    for (ecosystem, name, version) in COMPONENTS {
        let component = purl(*ecosystem, name, version);
        let matches = match_component(&component, &records);
        writeln!(actual, "{component}:{}", render(&component, &matches)).unwrap();
    }
    assert_golden("golden/matching.txt", &actual);
}

#[test]
fn every_revision_counts_even_when_a_later_one_narrows_the_range() {
    let records = fixtures();
    let component = purl(Ecosystem::Npm, "left-widget", "1.8.0");
    let newest_only: Vec<&OsvRecord> = records
        .iter()
        .filter(|r| r.id != "GHSA-bbbb-0002-0002" || r.modified.to_string().starts_with("2026-06"))
        .collect();
    assert!(match_component(&component, newest_only).is_empty());
    let all = match_component(&component, &records);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status(), MatchStatus::Affected);
}

#[test]
fn a_component_without_a_version_is_never_clean() {
    let records = fixtures();
    let component = Purl::new(Ecosystem::Cargo, "acme-parser", None).unwrap();
    let matches = match_component(&component, &records);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].status(), MatchStatus::Undecided);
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
    let component = purl(Ecosystem::Go, "example.com/mod", "v1.5.0");
    let gaps = undecided_gaps(&match_component(&component, &records));
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].code(), "range-unevaluable");
    // Affected pairs are findings, not gaps.
    let component = purl(Ecosystem::Go, "example.com/mod", "v1.4.1");
    assert!(undecided_gaps(&match_component(&component, &records)).is_empty());
}

#[test]
fn newer_revision_cvss_correction_takes_effect_for_its_record() {
    // m3: r1 scored 9.3 v4.0, r2 lowered it to 4.8 v3.1.
    let records = fixtures();
    let component = purl(Ecosystem::Npm, "left-widget", "1.8.0");
    let matches = match_component(&component, &records);
    assert_eq!(matches.len(), 1);
    let cvss = matches[0].cvss().unwrap();
    assert_eq!(cvss.rating.score.tenths(), 48);
    assert_eq!(cvss.rating.version.as_str(), "3.1");
    assert_eq!(cvss.modified.to_string(), "2026-06-10T00:00:00.000000Z");
}

#[test]
fn adding_a_cve_alias_in_a_later_revision_changes_the_winner_today() {
    // m2 (owner decision pending, INV-16 vs INV-20): documents current prefix-rank behaviour.
    let r1 = OsvRecord::from_json(
        br#"{"id":"GHSA-test-0001-0001","modified":"2026-01-01T00:00:00Z",
             "affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}"#,
    )
    .unwrap();
    let r2 = OsvRecord::from_json(
        br#"{"id":"GHSA-test-0001-0001","modified":"2026-02-01T00:00:00Z",
             "aliases":["CVE-2026-4242"],
             "affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}"#,
    )
    .unwrap();
    let component = purl(Ecosystem::Npm, "x", "1.0.0");
    assert_eq!(
        match_component(&component, [&r1])[0].winner_id(),
        "GHSA-test-0001-0001"
    );
    assert_eq!(
        match_component(&component, [&r1, &r2])[0].winner_id(),
        "CVE-2026-4242"
    );
}
