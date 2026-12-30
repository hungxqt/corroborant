//! Golden rankings for the "demo-app" fixture with risk-order policy v1 (M6 6.5), with every
//! combination of the KEV and EPSS catalogues imported or missing (decision 0002).
//!
//! Set `CORRO_BLESS=1` to rewrite `tests/golden/ranking-demo-app.txt` after an intended change.

mod common;

use std::fmt::Write as _;

use common::{assert_golden, osv_fixtures, purl, test_path};
use corro_advisory::epss::{EpssCatalogue, parse_epss};
use corro_advisory::kev::{KevCatalogue, parse_kev};
use corro_advisory::matching::{AdvisoryMatch, MatchStatus, match_component};
use corro_advisory::ranking::{Finding, rank};
use corro_model::risk_order::{CatalogueState, Catalogues, Ranking};
use corro_model::{Ecosystem, Purl};
use proptest::prelude::*;

const DEMO_APP: &[(Ecosystem, &str, &str)] = &[
    (Ecosystem::Cargo, "acme-parser", "1.1.0"),
    (Ecosystem::Npm, "left-widget", "1.8.0"),
    (Ecosystem::Npm, "small-lib", "2.0.1"),
    (Ecosystem::Go, "example.com/mod", "v1.4.1"),
    (Ecosystem::PyPi, "data-tool", "2.9"),
];

fn kev_fixture() -> KevCatalogue {
    let path = test_path("fixtures/demo-app/kev.json");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_kev(&bytes).unwrap_or_else(|e| panic!("{e}"))
}

fn epss_fixture() -> EpssCatalogue {
    let path = test_path("fixtures/demo-app/epss.csv");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_epss(&bytes).unwrap_or_else(|e| panic!("{e}"))
}

/// The affected matches of the demo-app components (undecided pairs are coverage gaps).
fn demo_matches() -> Vec<(Purl, AdvisoryMatch)> {
    let records = osv_fixtures();
    let mut out = Vec::new();
    for (ecosystem, name, version) in DEMO_APP {
        let component = purl(*ecosystem, name, version);
        for m in match_component(&component, &records) {
            if m.status() == MatchStatus::Affected {
                out.push((component.clone(), m));
            }
        }
    }
    out
}

fn rank_demo(kev: Option<&KevCatalogue>, epss: Option<&EpssCatalogue>) -> Ranking {
    let matches = demo_matches();
    let findings: Vec<Finding<'_>> = matches
        .iter()
        .map(|(component, matched)| Finding { component, matched })
        .collect();
    let catalogues = Catalogues {
        kev: kev.map_or(CatalogueState::NotImported, KevCatalogue::state),
        epss: epss.map_or(CatalogueState::NotImported, EpssCatalogue::state),
    };
    rank(
        &catalogues,
        &findings,
        |cve| kev.and_then(|kev| kev.lookup(cve)),
        |cve| epss.and_then(|epss| epss.lookup(cve)),
    )
}

#[test]
fn demo_app_rankings_match_the_golden_file() {
    let (kev, epss) = (kev_fixture(), epss_fixture());
    let scenarios = [
        ("kev+epss", Some(&kev), Some(&epss)),
        ("kev-missing", None, Some(&epss)),
        ("epss-missing", Some(&kev), None),
        ("both-missing", None, None),
    ];
    let mut actual = String::new();
    for (name, kev, epss) in scenarios {
        let ranking = rank_demo(kev, epss);
        writeln!(
            actual,
            "# {name}: policy={}@{} sha256={} ordering_coverage={} reasons=[{}]",
            ranking.policy_id,
            ranking.policy_version,
            ranking.policy_sha256,
            ranking.ordering_coverage.status(),
            ranking.ordering_coverage.reasons().join(","),
        )
        .unwrap();
        for item in &ranking.items {
            let explanation = item.explanation.to_canonical_bytes().unwrap();
            writeln!(
                actual,
                "{} tier={} {}\n  {}",
                item.position,
                item.tier.number(),
                item.dedup_key,
                String::from_utf8(explanation).unwrap()
            )
            .unwrap();
        }
    }
    assert_golden("golden/ranking-demo-app.txt", &actual);
}

#[test]
fn imported_without_a_record_is_not_listed_and_complete() {
    let (kev, epss) = (kev_fixture(), epss_fixture());
    let ranking = rank_demo(Some(&kev), Some(&epss));
    assert!(ranking.ordering_coverage.is_complete());
    // left-widget has no CVE, so KEV has no record for it: not listed, nothing treated.
    let item = ranking
        .items
        .iter()
        .find(|item| item.dedup_key.contains("left-widget"))
        .unwrap();
    let kev_value = &item.explanation.as_value()["kev"];
    assert_eq!(kev_value["value"], "not-listed");
    assert!(kev_value.get("treated_as").is_none());

    let ranking = rank_demo(None, Some(&epss));
    assert!(!ranking.ordering_coverage.is_complete());
    let item = ranking
        .items
        .iter()
        .find(|item| item.dedup_key.contains("left-widget"))
        .unwrap();
    let kev_value = &item.explanation.as_value()["kev"];
    assert_eq!(kev_value["treated_as"], "not-listed");
    assert_eq!(kev_value["reason"], "catalogue-not-imported");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Ordering coverage is partial exactly when a catalogue was never imported, every
    /// "treated as" KEV or EPSS value names its missing catalogue, and the input order of the
    /// findings does not matter.
    #[test]
    fn coverage_and_explanations_follow_the_catalogue_state(
        kev_imported in any::<bool>(),
        epss_imported in any::<bool>(),
        keep in proptest::collection::vec(any::<bool>(), 8),
        reverse in any::<bool>(),
    ) {
        let (kev, epss) = (kev_fixture(), epss_fixture());
        let kev = kev_imported.then_some(&kev);
        let epss = epss_imported.then_some(&epss);
        let mut matches: Vec<(Purl, AdvisoryMatch)> = demo_matches()
            .into_iter()
            .zip(keep.iter().copied().chain(std::iter::repeat(true)))
            .filter_map(|(entry, keep)| keep.then_some(entry))
            .collect();
        let forward = matches.clone();
        if reverse {
            matches.reverse();
        }
        let catalogues = Catalogues {
            kev: kev.map_or(CatalogueState::NotImported, KevCatalogue::state),
            epss: epss.map_or(CatalogueState::NotImported, EpssCatalogue::state),
        };
        let run = |matches: &[(Purl, AdvisoryMatch)]| {
            let list: Vec<Finding<'_>> = matches
                .iter()
                .map(|(component, matched)| Finding { component, matched })
                .collect();
            rank(
                &catalogues,
                &list,
                |cve| kev.and_then(|kev| kev.lookup(cve)),
                |cve| epss.and_then(|epss| epss.lookup(cve)),
            )
        };
        let ranking = run(&matches);
        prop_assert_eq!(&ranking, &run(&forward));
        prop_assert_eq!(
            ranking.ordering_coverage.is_complete(),
            kev_imported && epss_imported
        );
        prop_assert_eq!(
            ranking.ordering_coverage.reasons().contains(&"kev-catalogue-not-imported"),
            !kev_imported
        );
        prop_assert_eq!(
            ranking.ordering_coverage.reasons().contains(&"epss-catalogue-not-imported"),
            !epss_imported
        );
        for item in &ranking.items {
            let explanation = item.explanation.as_value();
            for (name, imported) in [("kev", kev_imported), ("epss", epss_imported)] {
                let value = &explanation[name];
                if value.get("treated_as").is_some() {
                    let expected = if imported { "no-record" } else { "catalogue-not-imported" };
                    prop_assert_eq!(&value["reason"], expected, "{} of {}", name, item.dedup_key);
                }
                if !imported {
                    prop_assert_eq!(&value["value"], "unknown");
                }
            }
        }
    }
}
