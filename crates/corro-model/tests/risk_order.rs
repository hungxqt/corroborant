//! Risk-ordering policy v1: golden order, explanations and properties (M1 1.4).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_model::risk_order::{
    CatalogueState, Catalogues, CvssEvidence, EpssScore, KevListing, RankInput, Ranking, Tier, v1,
};
use corro_model::{Criticality, CvssScore, EpssPcm, Exposure, Reachability, Severity};
use proptest::prelude::*;
use serde_json::Value;

fn imported() -> Catalogues {
    Catalogues {
        kev: CatalogueState::Imported {
            as_of: "2026.12.29".into(),
        },
        epss: CatalogueState::Imported {
            as_of: "2026-12-29".into(),
        },
    }
}

/// Shorthand for the golden table: `cvss` in tenths, `epss` in pcm.
struct Row {
    key: &'static str,
    kev: bool,
    epss: Option<u32>,
    cvss: Option<u8>,
    reach: Reachability,
    crit: Criticality,
    exposure: Exposure,
}

impl Row {
    fn input(&self) -> RankInput {
        RankInput {
            dedup_key: self.key.into(),
            advisory_revision: Some(format!("{}@2026-12-01T00:00:00.000000Z", self.key)),
            kev: self.kev.then(|| KevListing {
                date_added: "2026-11-03".into(),
            }),
            epss: self.epss.map(|pcm| EpssScore {
                score: EpssPcm::from_pcm(pcm).unwrap(),
                score_date: "2026-12-29".into(),
            }),
            cvss: self.cvss.map(|tenths| CvssEvidence {
                score: CvssScore::from_tenths(tenths).unwrap(),
                source: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
            }),
            reachability: self.reach,
            criticality: self.crit,
            exposure: self.exposure,
        }
    }
}

use Criticality::{Known, Unknown as CritUnknown};
use Exposure::{Exposed, NotExposed, Unknown as ExpUnknown};
use Reachability::{NotReachable, Reachable, Unknown as ReachUnknown};
use Severity::{Critical, High, Low, Medium, None as NoSeverity};

#[rustfmt::skip]
fn golden_rows() -> Vec<Row> {
    let row = |key, kev, epss, cvss, reach, crit, exposure| Row { key, kev, epss, cvss, reach, crit, exposure };
    // Written in a scrambled order; the expected order is in `EXPECTED`.
    vec![
        row("t4-none-b", false, None, Some(0), Reachable, Known(Critical), Exposed),
        row("t1-a", true, None, Some(98), Reachable, Known(Critical), Exposed),
        row("t3-a", false, Some(10_000), Some(30), Reachable, Known(Critical), Exposed),
        row("t4-high-89", false, None, Some(89), Reachable, Known(Critical), Exposed),
        row("t2-a", true, None, Some(90), NotReachable, Known(Critical), NotExposed),
        row("t4-crit-missing", false, None, None, ReachUnknown, CritUnknown, ExpUnknown),
        row("t1-c", true, None, Some(98), Reachable, Known(Critical), Exposed),
        row("t4-med-69", false, None, Some(69), Reachable, Known(Critical), Exposed),
        row("t1-b", true, None, None, ReachUnknown, CritUnknown, ExpUnknown),
        row("t3-d", false, Some(50_000), Some(98), NotReachable, Known(Critical), Exposed),
        row("t4-low-39", false, None, Some(39), Reachable, Known(Critical), Exposed),
        row("t1-e", true, None, Some(100), Reachable, Known(Critical), NotExposed),
        row("t2-b", true, None, None, NotReachable, CritUnknown, NotExposed),
        row("t4-crit-95", false, None, Some(95), Reachable, Known(Critical), Exposed),
        row("t3-b", false, Some(20_000), Some(70), ReachUnknown, CritUnknown, NotExposed),
        row("t4-high-75", false, None, Some(75), Reachable, CritUnknown, Exposed),
        row("t1-g", true, None, Some(100), NotReachable, Known(Critical), Exposed),
        row("t4-none-a", false, None, Some(0), Reachable, Known(Critical), Exposed),
        row("t2-0", true, None, Some(90), NotReachable, Known(Critical), NotExposed),
        row("t4-med-40-reach", false, None, Some(40), NotReachable, Known(Critical), Exposed),
        row("t1-f", true, Some(90_000), Some(60), Reachable, CritUnknown, NotExposed),
        row("t4-crit-91-epss", false, Some(9_999), Some(91), Reachable, Known(Critical), Exposed),
        row("t3-0", false, Some(99_000), Some(30), Reachable, Known(Critical), Exposed),
        row("t4-high-70a", false, None, Some(70), Reachable, Known(Critical), Exposed),
        row("t2-c", true, None, Some(99), NotReachable, Known(Medium), NotExposed),
        row("t4-low-01", false, None, Some(1), Reachable, Known(Critical), Exposed),
        row("t1-h", true, None, Some(50), NotReachable, CritUnknown, ExpUnknown),
        row("t4-crit-90", false, None, Some(90), Reachable, Known(Critical), Exposed),
        row("t3-c", false, Some(10_000), Some(100), Reachable, Known(High), Exposed),
        row("t4-high-80-notexp", false, None, Some(80), Reachable, Known(Critical), NotExposed),
        row("t1-d", true, None, Some(100), Reachable, Known(High), Exposed),
        row("t4-med-55-none", false, None, Some(55), ReachUnknown, Known(NoSeverity), Exposed),
        row("t2-d", true, Some(95_000), Some(20), NotReachable, Known(Low), NotExposed),
        row("t4-crit-100-notreach", false, None, Some(100), NotReachable, Known(Critical), Exposed),
        row("t1-i", true, None, Some(90), NotReachable, Known(Low), Exposed),
        row("t4-high-70b", false, Some(9_999), Some(70), Reachable, Known(Critical), Exposed),
        row("t3-missing", false, Some(10_000), None, ReachUnknown, Known(Critical), ExpUnknown),
        row("t4-med-40-medium", false, None, Some(40), Reachable, Known(Medium), ExpUnknown),
        row("t4-low-20-notreach", false, None, Some(20), NotReachable, CritUnknown, NotExposed),
        row("t4-high-80-low", false, None, Some(80), ReachUnknown, Known(Low), Exposed),
    ]
}

/// Expected order: (dedup key, tier number). Derived by hand from the policy text.
const EXPECTED: [(&str, u8); 40] = [
    // Tier 1: KEV and reachable or exposed.
    ("t1-b", 1), // all unknown, CVSS missing = 10.0
    ("t1-a", 1), // 9.8
    ("t1-c", 1), // 9.8, key after t1-a
    ("t1-e", 1), // not exposed, 10.0
    ("t1-f", 1), // not exposed, 6.0
    ("t1-d", 1), // criticality high
    ("t1-g", 1), // not reachable but exposed, 10.0
    ("t1-h", 1), // not reachable, exposure unknown, 5.0
    ("t1-i", 1), // not reachable, criticality low
    // Tier 2: KEV, not reachable and not exposed.
    ("t2-b", 2), // criticality unknown, CVSS missing
    ("t2-0", 2), // 9.0, key before t2-a
    ("t2-a", 2), // 9.0
    ("t2-c", 2), // criticality medium
    ("t2-d", 2), // criticality low (EPSS does not matter in tier 2)
    // Tier 3: EPSS >= 0.10.
    ("t3-missing", 3), // CVSS missing = 10.0
    ("t3-0", 3),       // 3.0, key before t3-a
    ("t3-a", 3),       // exactly 0.10
    ("t3-b", 3),       // not exposed
    ("t3-c", 3),       // criticality high
    ("t3-d", 3),       // not reachable
    // Tier 4, critical band.
    ("t4-crit-missing", 4),
    ("t4-crit-95", 4),
    ("t4-crit-91-epss", 4), // EPSS 0.09999 stays below the band
    ("t4-crit-90", 4),
    ("t4-crit-100-notreach", 4),
    // Tier 4, high band.
    ("t4-high-89", 4),
    ("t4-high-75", 4), // criticality unknown = critical
    ("t4-high-70a", 4),
    ("t4-high-70b", 4),
    ("t4-high-80-notexp", 4),
    ("t4-high-80-low", 4),
    // Tier 4, medium band.
    ("t4-med-69", 4),
    ("t4-med-40-medium", 4),
    ("t4-med-55-none", 4),
    ("t4-med-40-reach", 4),
    // Tier 4, low band.
    ("t4-low-39", 4),
    ("t4-low-01", 4),
    ("t4-low-20-notreach", 4),
    // Tier 4, none band.
    ("t4-none-a", 4),
    ("t4-none-b", 4),
];

fn order(ranking: &Ranking) -> Vec<(&str, u8)> {
    ranking
        .items
        .iter()
        .map(|item| (item.dedup_key.as_str(), item.tier.number()))
        .collect()
}

#[test]
fn golden_order_of_forty_items() {
    let inputs: Vec<RankInput> = golden_rows().iter().map(Row::input).collect();
    let ranking = v1(&imported(), &inputs);
    assert_eq!(order(&ranking), EXPECTED);
    let positions: Vec<u32> = ranking.items.iter().map(|item| item.position).collect();
    assert_eq!(positions, (1..=40).collect::<Vec<u32>>());
    assert!(ranking.ordering_coverage.is_complete());

    let mut reversed = inputs.clone();
    reversed.reverse();
    assert_eq!(v1(&imported(), &reversed), ranking);
}

#[test]
fn tiers_carry_the_cvss_band() {
    let inputs: Vec<RankInput> = golden_rows().iter().map(Row::input).collect();
    let ranking = v1(&imported(), &inputs);
    let tier_of = |key: &str| {
        ranking
            .items
            .iter()
            .find(|item| item.dedup_key == key)
            .unwrap()
            .tier
    };
    assert_eq!(tier_of("t4-crit-missing"), Tier::Cvss(Critical));
    assert_eq!(tier_of("t4-high-70a"), Tier::Cvss(High));
    assert_eq!(tier_of("t4-med-69"), Tier::Cvss(Medium));
    assert_eq!(tier_of("t4-low-01"), Tier::Cvss(Low));
    assert_eq!(tier_of("t4-none-a"), Tier::Cvss(NoSeverity));
    assert_eq!(tier_of("t3-a"), Tier::EpssHigh);
    assert_eq!(tier_of("t2-a"), Tier::Kev);
    assert_eq!(tier_of("t1-g"), Tier::KevReachableOrExposed);
}

#[test]
fn golden_explanation_names_every_treated_value() {
    let input = Row {
        key: "dependency:CVE-2026-0001:pkg:npm/a@1.0.0",
        kev: true,
        epss: None,
        cvss: None,
        reach: ReachUnknown,
        crit: CritUnknown,
        exposure: ExpUnknown,
    }
    .input();
    let catalogues = Catalogues {
        kev: CatalogueState::Imported {
            as_of: "2026.12.29".into(),
        },
        epss: CatalogueState::NotImported,
    };
    let ranking = v1(&catalogues, &[input]);
    let text =
        String::from_utf8(ranking.items[0].explanation.to_canonical_bytes().unwrap()).unwrap();
    let expected = concat!(
        r#"{"advisory":"dependency:CVE-2026-0001:pkg:npm/a@1.0.0@2026-12-01T00:00:00.000000Z","#,
        r#""criticality":{"reason":"no-asset-record","treated_as":"critical","value":"unknown"},"#,
        r#""cvss":{"band":"critical","reason":"no-cvss-score","treated_as":100,"value":"missing"},"#,
        r#""epss":{"reason":"catalogue-not-imported","treated_as":"below-band","value":"unknown"},"#,
        r#""exposure":{"reason":"no-asset-record","treated_as":"exposed","value":"unknown"},"#,
        r#""kev":{"date_added":"2026-11-03","value":"listed"},"#,
        r#""matched":["kev-listed","reachable"],"#,
        r#""policy":{"id":"corro.risk-order","sha256":"sha256:"#,
        "1eafbf8d0c961c65d51d36bb6fdef8eac6aa97d43ac9fc152a5545baf14d7ca9",
        r#"","version":1},"#,
        r#""reachability":{"reason":"no-verdict","treated_as":"reachable","value":"unknown"},"#,
        r#""tier":1,"tier_rule":"kev-and-reachable-or-exposed"}"#,
    );
    assert_eq!(text, expected);
    assert_eq!(ranking.ordering_coverage.status(), "partial");
    assert_eq!(
        ranking.ordering_coverage.reasons(),
        ["epss-catalogue-not-imported"]
    );
}

#[test]
fn missing_catalogues_are_explained_as_not_listed() {
    let input = Row {
        key: "k",
        kev: false,
        epss: None,
        cvss: Some(50),
        reach: Reachable,
        crit: Known(High),
        exposure: Exposed,
    }
    .input();
    let none = Catalogues {
        kev: CatalogueState::NotImported,
        epss: CatalogueState::NotImported,
    };
    let ranking = v1(&none, std::slice::from_ref(&input));
    let explanation = ranking.items[0].explanation.as_value();
    assert_eq!(
        explanation["kev"],
        serde_json::json!({"value":"unknown","treated_as":"not-listed","reason":"catalogue-not-imported"})
    );
    assert_eq!(explanation["epss"]["treated_as"], "below-band");
    assert_eq!(
        ranking.ordering_coverage.reasons(),
        ["kev-catalogue-not-imported", "epss-catalogue-not-imported"]
    );
    // An imported catalogue without a record is complete coverage and still "not listed".
    let ranking = v1(&imported(), &[input]);
    let explanation = ranking.items[0].explanation.as_value();
    assert_eq!(explanation["kev"]["value"], "not-listed");
    assert!(explanation["kev"].get("treated_as").is_none());
    assert_eq!(explanation["epss"]["value"], "not-scored");
    assert!(ranking.ordering_coverage.is_complete());
}

fn arb_reach() -> impl Strategy<Value = Reachability> {
    prop::sample::select(Reachability::ALL.to_vec())
}

fn arb_exposure() -> impl Strategy<Value = Exposure> {
    prop::sample::select(Exposure::ALL.to_vec())
}

fn arb_criticality() -> impl Strategy<Value = Criticality> {
    prop_oneof![
        Just(Criticality::Unknown),
        prop::sample::select(Severity::ALL.to_vec()).prop_map(Criticality::Known),
    ]
}

fn arb_input(index: usize) -> impl Strategy<Value = RankInput> {
    (
        any::<bool>(),
        prop::option::of(0_u32..=100_000),
        prop::option::of(0_u8..=100),
        arb_reach(),
        arb_criticality(),
        arb_exposure(),
    )
        .prop_map(move |(kev, epss, cvss, reach, crit, exposure)| RankInput {
            dedup_key: format!("k{index:03}"),
            advisory_revision: None,
            kev: kev.then(|| KevListing {
                date_added: "2026-01-01".into(),
            }),
            epss: epss.map(|pcm| EpssScore {
                score: EpssPcm::from_pcm(pcm).unwrap(),
                score_date: "2026-01-01".into(),
            }),
            cvss: cvss.map(|tenths| CvssEvidence {
                score: CvssScore::from_tenths(tenths).unwrap(),
                source: "test".into(),
            }),
            reachability: reach,
            criticality: crit,
            exposure,
        })
}

fn arb_inputs() -> impl Strategy<Value = Vec<RankInput>> {
    (1_usize..24).prop_flat_map(|len| (0..len).map(arb_input).collect::<Vec<_>>())
}

fn arb_catalogues() -> impl Strategy<Value = Catalogues> {
    let state = prop_oneof![
        Just(CatalogueState::NotImported),
        Just(CatalogueState::Imported {
            as_of: "2026-01-01".into()
        }),
    ];
    (state.clone(), state).prop_map(|(kev, epss)| Catalogues { kev, epss })
}

fn position_of(ranking: &Ranking, key: &str) -> u32 {
    ranking
        .items
        .iter()
        .find(|item| item.dedup_key == key)
        .map(|item| item.position)
        .unwrap()
}

/// Replaces one known value of the item with "unknown" or "missing"; `None` if nothing changes.
fn forget(input: &RankInput, which: u8) -> Option<RankInput> {
    let mut changed = input.clone();
    match which % 4 {
        0 if input.reachability != Reachability::Unknown => {
            changed.reachability = Reachability::Unknown
        }
        1 if input.criticality != Criticality::Unknown => {
            changed.criticality = Criticality::Unknown
        }
        2 if input.exposure != Exposure::Unknown => changed.exposure = Exposure::Unknown,
        3 if input.cvss.is_some() => changed.cvss = None,
        _ => return None,
    }
    Some(changed)
}

proptest! {
    #[test]
    fn unknown_reachability_never_ranks_below_reachable(
        inputs in arb_inputs(),
        catalogues in arb_catalogues(),
        pick in any::<prop::sample::Index>(),
    ) {
        let index = pick.index(inputs.len());
        let mut reachable = inputs.clone();
        reachable[index].reachability = Reachability::Reachable;
        let mut unknown = inputs;
        unknown[index].reachability = Reachability::Unknown;
        let key = unknown[index].dedup_key.clone();
        let before = position_of(&v1(&catalogues, &reachable), &key);
        let after = position_of(&v1(&catalogues, &unknown), &key);
        prop_assert!(after <= before, "unknown at {after}, reachable at {before}");
    }

    #[test]
    fn missing_data_never_demotes(
        inputs in arb_inputs(),
        catalogues in arb_catalogues(),
        pick in any::<prop::sample::Index>(),
        which in any::<u8>(),
    ) {
        let index = pick.index(inputs.len());
        if let Some(changed) = forget(&inputs[index], which) {
            let key = changed.dedup_key.clone();
            let before = position_of(&v1(&catalogues, &inputs), &key);
            let mut forgotten = inputs.clone();
            forgotten[index] = changed;
            let after = position_of(&v1(&catalogues, &forgotten), &key);
            prop_assert!(after <= before, "forgotten at {after}, known at {before}");
        }
    }

    #[test]
    fn order_does_not_depend_on_input_order(
        inputs in arb_inputs(),
        catalogues in arb_catalogues(),
    ) {
        let mut reversed = inputs.clone();
        reversed.reverse();
        prop_assert_eq!(v1(&catalogues, &inputs), v1(&catalogues, &reversed));
    }

    #[test]
    fn every_treated_value_is_explained(
        inputs in arb_inputs(),
        catalogues in arb_catalogues(),
    ) {
        let ranking = v1(&catalogues, &inputs);
        for item in &ranking.items {
            let input = inputs.iter().find(|i| i.dedup_key == item.dedup_key).unwrap();
            let explanation = item.explanation.as_value();
            let treated = |key: &str| explanation[key].get("treated_as").cloned();
            prop_assert_eq!(
                treated("reachability").is_some(),
                input.reachability == Reachability::Unknown
            );
            prop_assert_eq!(
                treated("criticality").is_some(),
                input.criticality == Criticality::Unknown
            );
            prop_assert_eq!(treated("exposure").is_some(), input.exposure == Exposure::Unknown);
            prop_assert_eq!(treated("cvss").is_some(), input.cvss.is_none());
            prop_assert_eq!(treated("kev").is_some(), input.kev.is_none()
                && catalogues.kev == CatalogueState::NotImported);
            prop_assert_eq!(treated("epss").is_some(), input.epss.is_none());
            for key in ["reachability", "criticality", "exposure", "cvss", "kev", "epss"] {
                if treated(key).is_some() {
                    prop_assert!(explanation[key]["reason"].is_string(), "{key}");
                }
            }
            if input.kev.is_none() && catalogues.kev == CatalogueState::NotImported {
                prop_assert_eq!(&explanation["kev"]["reason"], &Value::from("catalogue-not-imported"));
            }
            if input.epss.is_none() && catalogues.epss == CatalogueState::NotImported {
                prop_assert_eq!(&explanation["epss"]["reason"], &Value::from("catalogue-not-imported"));
            }
            prop_assert_eq!(explanation["tier"].as_u64(), Some(u64::from(item.tier.number())));
        }
        prop_assert_eq!(
            ranking.ordering_coverage.is_complete(),
            catalogues.kev != CatalogueState::NotImported
                && catalogues.epss != CatalogueState::NotImported
        );
    }
}
