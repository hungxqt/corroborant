//! Risk-ordering policy v1 (`corro.risk-order`, version 1).
//!
//! A pure, deterministic function from findings to an order. Each item falls
//! into the first tier it satisfies:
//!
//! 1. listed in KEV **and** reachable or exposed;
//! 2. listed in KEV;
//! 3. EPSS probability at or above the high band (10 000 pcm, that is 0.10);
//! 4. its CVSS band, critical > high > medium > low > none.
//!
//! Within a tier (and within a band in tier 4) the tie-breaks are, in order:
//! reachability (reachable and unknown before not reachable), asset
//! criticality (unknown counts as critical), exposure (unknown counts as
//! exposed), CVSS base score (higher first), then the dedup key (byte order).
//!
//! Missing data never demotes an item: unknown reachability counts as
//! reachable, a missing CVSS score counts as 10.0 (critical). A KEV or EPSS
//! catalogue that was never imported counts as "not listed" / "below the band"
//! and makes the ranking's ordering coverage partial. Every value that was
//! "treated as" something else is named in the item's [`RankExplanation`].

use std::cmp::Reverse;

use serde::{Serialize, Serializer};
use serde_json::{Map, Value, json};

use crate::canon::{CanonError, to_canonical_value_bytes};
use crate::hash::{Digest32, sha256};
use crate::risk::{Criticality, CvssScore, EpssPcm, Exposure, Reachability, Severity};

/// Policy identifier.
pub const POLICY_ID: &str = "corro.risk-order";
/// Policy version implemented by [`v1`].
pub const POLICY_VERSION: u32 = 1;
/// EPSS high band of policy v1, in parts per 100 000 (0.10).
pub const EPSS_HIGH_BAND_PCM: u32 = 10_000;

/// Canonical JSON of the policy descriptor.
pub fn descriptor_bytes() -> Vec<u8> {
    // The descriptor is integers and ASCII strings only, so encoding cannot fail.
    to_canonical_value_bytes(&descriptor_value()).unwrap_or_default()
}

fn descriptor_value() -> Value {
    json!({
        "id": POLICY_ID,
        "version": POLICY_VERSION,
        "epss_high_band_pcm": EPSS_HIGH_BAND_PCM,
    })
}

/// Plain SHA-256 of [`descriptor_bytes`], recorded with every ranking.
pub fn policy_sha256() -> Digest32 {
    sha256(&descriptor_bytes())
}

/// Whether a KEV or EPSS catalogue has ever been imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueState {
    /// Imported; `as_of` names the catalogue version or date.
    Imported {
        /// Catalogue version or date, as published by its source.
        as_of: String,
    },
    /// Never imported.
    NotImported,
}

/// State of the catalogues the policy reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogues {
    /// The KEV catalogue.
    pub kev: CatalogueState,
    /// The EPSS scores.
    pub epss: CatalogueState,
}

/// A KEV catalogue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevListing {
    /// The date the entry was added to the catalogue.
    pub date_added: String,
}

/// An EPSS score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpssScore {
    /// Probability of exploitation.
    pub score: EpssPcm,
    /// The date of the score.
    pub score_date: String,
}

/// The CVSS base score chosen for an item (the highest of its vectors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvssEvidence {
    /// The base score.
    pub score: CvssScore,
    /// Where the score comes from, for example the vector string.
    pub source: String,
}

/// One item to rank. Dedup keys are unique within a ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankInput {
    /// The finding dedup key.
    pub dedup_key: String,
    /// The advisory revision the values come from, if any.
    pub advisory_revision: Option<String>,
    /// The KEV entry, when listed.
    pub kev: Option<KevListing>,
    /// The EPSS score, when scored.
    pub epss: Option<EpssScore>,
    /// The CVSS base score, when known.
    pub cvss: Option<CvssEvidence>,
    /// Reachability of the vulnerable code.
    pub reachability: Reachability,
    /// Criticality of the affected asset.
    pub criticality: Criticality,
    /// Exposure of the affected asset.
    pub exposure: Exposure,
}

/// The tier an item falls into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tier {
    /// Tier 1: KEV and reachable or exposed.
    KevReachableOrExposed,
    /// Tier 2: KEV.
    Kev,
    /// Tier 3: EPSS at or above the high band.
    EpssHigh,
    /// Tier 4: CVSS band.
    Cvss(Severity),
}

impl Tier {
    /// Tier number, 1 (highest risk) to 4.
    pub const fn number(self) -> u8 {
        match self {
            Self::KevReachableOrExposed => 1,
            Self::Kev => 2,
            Self::EpssHigh => 3,
            Self::Cvss(_) => 4,
        }
    }

    /// Stable name of the tier rule.
    pub const fn rule(self) -> &'static str {
        match self {
            Self::KevReachableOrExposed => "kev-and-reachable-or-exposed",
            Self::Kev => "kev",
            Self::EpssHigh => "epss-high-band",
            Self::Cvss(_) => "cvss-band",
        }
    }
}

/// Reason codes for partial ordering coverage.
pub mod coverage_reasons {
    /// The KEV catalogue was never imported.
    pub const KEV_NOT_IMPORTED: &str = "kev-catalogue-not-imported";
    /// The EPSS scores were never imported.
    pub const EPSS_NOT_IMPORTED: &str = "epss-catalogue-not-imported";
}

/// Whether every input the policy reads was available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderingCoverage {
    reasons: Vec<&'static str>,
}

impl OrderingCoverage {
    /// `true` when no catalogue was missing.
    pub fn is_complete(&self) -> bool {
        self.reasons.is_empty()
    }

    /// `complete` or `partial`.
    pub fn status(&self) -> &'static str {
        if self.is_complete() {
            "complete"
        } else {
            "partial"
        }
    }

    /// One reason code per missing catalogue, in a fixed order.
    pub fn reasons(&self) -> &[&'static str] {
        &self.reasons
    }
}

impl Serialize for OrderingCoverage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        json!({"status": self.status(), "reasons": self.reasons}).serialize(serializer)
    }
}

/// Canonical explanation of an item's place in the order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankExplanation(Value);

impl RankExplanation {
    /// The explanation as a JSON value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// The canonical JSON bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CanonError> {
        to_canonical_value_bytes(&self.0)
    }
}

impl Serialize for RankExplanation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

/// One ranked item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedItem {
    /// Position in the order, starting at 1.
    pub position: u32,
    /// The finding dedup key.
    pub dedup_key: String,
    /// The tier the item fell into.
    pub tier: Tier,
    /// Why the item is where it is.
    pub explanation: RankExplanation,
}

/// The result of ranking a set of items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranking {
    /// Policy identifier ([`POLICY_ID`]).
    pub policy_id: &'static str,
    /// Policy version ([`POLICY_VERSION`]).
    pub policy_version: u32,
    /// Hash of the policy descriptor ([`policy_sha256`]).
    pub policy_sha256: Digest32,
    /// Whether every catalogue the policy reads was available.
    pub ordering_coverage: OrderingCoverage,
    /// The items, highest risk first.
    pub items: Vec<RankedItem>,
}

/// The values an item is ordered by, after "treated as" substitutions.
struct Effective {
    tier: Tier,
    reachable: bool,
    criticality: Severity,
    exposed: bool,
    cvss_tenths: u8,
}

fn effective(input: &RankInput) -> Effective {
    let reachable = !matches!(input.reachability, Reachability::NotReachable);
    let exposed = !matches!(input.exposure, Exposure::NotExposed);
    let criticality = match input.criticality {
        Criticality::Known(level) => level,
        Criticality::Unknown => Severity::Critical,
    };
    let cvss = input
        .cvss
        .as_ref()
        .map_or(CvssScore::MAX, |evidence| evidence.score);
    let epss_high = input
        .epss
        .as_ref()
        .is_some_and(|epss| epss.score.pcm() >= EPSS_HIGH_BAND_PCM);
    let tier = if input.kev.is_some() && (reachable || exposed) {
        Tier::KevReachableOrExposed
    } else if input.kev.is_some() {
        Tier::Kev
    } else if epss_high {
        Tier::EpssHigh
    } else {
        Tier::Cvss(cvss.severity())
    };
    Effective {
        tier,
        reachable,
        criticality,
        exposed,
        cvss_tenths: cvss.tenths(),
    }
}

type SortKey<'a> = (
    u8,
    Reverse<Severity>,
    bool,
    Reverse<Severity>,
    bool,
    Reverse<u8>,
    &'a [u8],
);

fn sort_key<'a>(input: &'a RankInput, values: &Effective) -> SortKey<'a> {
    let band = match values.tier {
        Tier::Cvss(level) => level,
        _ => Severity::Critical,
    };
    (
        values.tier.number(),
        Reverse(band),
        !values.reachable,
        Reverse(values.criticality),
        !values.exposed,
        Reverse(values.cvss_tenths),
        input.dedup_key.as_bytes(),
    )
}

/// Ranks `inputs` with policy v1.
pub fn v1(catalogues: &Catalogues, inputs: &[RankInput]) -> Ranking {
    let policy_hash = policy_sha256();
    let mut entries: Vec<(&RankInput, Effective, RankExplanation, Vec<u8>)> = inputs
        .iter()
        .map(|input| {
            let values = effective(input);
            let explanation = explain(catalogues, input, &values, &policy_hash);
            // F17: tie-break on canonical explanation bytes so duplicate dedup keys stay order-independent.
            let tie = explanation.to_canonical_bytes().unwrap_or_default();
            (input, values, explanation, tie)
        })
        .collect();
    entries.sort_by(|a, b| {
        sort_key(a.0, &a.1)
            .cmp(&sort_key(b.0, &b.1))
            .then_with(|| a.3.cmp(&b.3))
    });
    let items = entries
        .into_iter()
        .zip(1_u32..)
        .map(|((input, values, explanation, _), position)| RankedItem {
            position,
            dedup_key: input.dedup_key.clone(),
            tier: values.tier,
            explanation,
        })
        .collect();
    let mut reasons = Vec::new();
    if catalogues.kev == CatalogueState::NotImported {
        reasons.push(coverage_reasons::KEV_NOT_IMPORTED);
    }
    if catalogues.epss == CatalogueState::NotImported {
        reasons.push(coverage_reasons::EPSS_NOT_IMPORTED);
    }
    Ranking {
        policy_id: POLICY_ID,
        policy_version: POLICY_VERSION,
        policy_sha256: policy_hash,
        ordering_coverage: OrderingCoverage { reasons },
        items,
    }
}

fn explain(
    catalogues: &Catalogues,
    input: &RankInput,
    values: &Effective,
    policy_hash: &Digest32,
) -> RankExplanation {
    let kev = match (&input.kev, &catalogues.kev) {
        (Some(listing), _) => json!({"value": "listed", "date_added": listing.date_added}),
        (None, CatalogueState::Imported { as_of }) => {
            json!({"value": "not-listed", "catalogue_as_of": as_of})
        }
        (None, CatalogueState::NotImported) => json!({
            "value": "unknown",
            "treated_as": "not-listed",
            "reason": "catalogue-not-imported",
        }),
    };
    let epss = match (&input.epss, &catalogues.epss) {
        (Some(score), _) => {
            let band = if score.score.pcm() >= EPSS_HIGH_BAND_PCM {
                "high"
            } else {
                "below"
            };
            json!({"value": score.score.pcm(), "band": band, "score_date": score.score_date})
        }
        (None, CatalogueState::Imported { as_of }) => json!({
            "value": "not-scored",
            "treated_as": "below-band",
            "reason": "no-record",
            "catalogue_as_of": as_of,
        }),
        (None, CatalogueState::NotImported) => json!({
            "value": "unknown",
            "treated_as": "below-band",
            "reason": "catalogue-not-imported",
        }),
    };
    let cvss = match &input.cvss {
        Some(evidence) => json!({
            "value": evidence.score.tenths(),
            "band": evidence.score.severity().as_str(),
            "source": evidence.source,
        }),
        None => json!({
            "value": "missing",
            "treated_as": CvssScore::MAX.tenths(),
            "band": Severity::Critical.as_str(),
            "reason": "no-cvss-score",
        }),
    };
    let reachability = match input.reachability {
        Reachability::Unknown => json!({
            "value": "unknown",
            "treated_as": Reachability::Reachable.as_str(),
            "reason": "no-verdict",
        }),
        known => json!({"value": known.as_str()}),
    };
    let criticality = match input.criticality {
        Criticality::Unknown => json!({
            "value": "unknown",
            "treated_as": Severity::Critical.as_str(),
            "reason": "no-asset-record",
        }),
        known => json!({"value": known.as_str()}),
    };
    let exposure = match input.exposure {
        Exposure::Unknown => json!({
            "value": "unknown",
            "treated_as": Exposure::Exposed.as_str(),
            "reason": "no-asset-record",
        }),
        known => json!({"value": known.as_str()}),
    };
    let matched: Vec<String> = match values.tier {
        Tier::KevReachableOrExposed if values.reachable => {
            vec!["kev-listed".into(), "reachable".into()]
        }
        Tier::KevReachableOrExposed => vec!["kev-listed".into(), "exposed".into()],
        Tier::Kev => vec![
            "kev-listed".into(),
            "not-reachable".into(),
            "not-exposed".into(),
        ],
        Tier::EpssHigh => vec![format!("epss-at-least-{EPSS_HIGH_BAND_PCM}-pcm")],
        Tier::Cvss(level) => vec![format!("cvss-band-{}", level.as_str())],
    };
    let mut explanation = Map::new();
    explanation.insert(
        "policy".into(),
        json!({"id": POLICY_ID, "version": POLICY_VERSION, "sha256": policy_hash.to_string()}),
    );
    explanation.insert("tier".into(), json!(values.tier.number()));
    explanation.insert("tier_rule".into(), json!(values.tier.rule()));
    explanation.insert("matched".into(), json!(matched));
    explanation.insert("kev".into(), kev);
    explanation.insert("epss".into(), epss);
    explanation.insert("cvss".into(), cvss);
    explanation.insert("reachability".into(), reachability);
    explanation.insert("criticality".into(), criticality);
    explanation.insert("exposure".into(), exposure);
    if let Some(revision) = &input.advisory_revision {
        explanation.insert("advisory".into(), json!(revision));
    }
    RankExplanation(Value::Object(explanation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_is_canonical_and_pinned() {
        assert_eq!(
            String::from_utf8(descriptor_bytes()).unwrap(),
            r#"{"epss_high_band_pcm":10000,"id":"corro.risk-order","version":1}"#
        );
        // Independently computed with `printf '%s' '<descriptor>' | sha256sum`.
        assert_eq!(
            policy_sha256().to_hex(),
            "1eafbf8d0c961c65d51d36bb6fdef8eac6aa97d43ac9fc152a5545baf14d7ca9"
        );
    }

    #[test]
    fn coverage_is_partial_exactly_when_a_catalogue_is_missing() {
        let imported = || CatalogueState::Imported {
            as_of: "2027-01-01".into(),
        };
        let cases = [
            (imported(), imported(), vec![]),
            (
                CatalogueState::NotImported,
                imported(),
                vec![coverage_reasons::KEV_NOT_IMPORTED],
            ),
            (
                imported(),
                CatalogueState::NotImported,
                vec![coverage_reasons::EPSS_NOT_IMPORTED],
            ),
            (
                CatalogueState::NotImported,
                CatalogueState::NotImported,
                vec![
                    coverage_reasons::KEV_NOT_IMPORTED,
                    coverage_reasons::EPSS_NOT_IMPORTED,
                ],
            ),
        ];
        for (kev, epss, reasons) in cases {
            let ranking = v1(&Catalogues { kev, epss }, &[]);
            assert_eq!(ranking.ordering_coverage.reasons(), reasons.as_slice());
            assert_eq!(ranking.ordering_coverage.is_complete(), reasons.is_empty());
        }
    }

    #[test]
    fn duplicate_dedup_keys_are_order_independent() {
        let catalogues = Catalogues {
            kev: CatalogueState::Imported {
                as_of: "2027-01-01".into(),
            },
            epss: CatalogueState::Imported {
                as_of: "2027-01-01".into(),
            },
        };
        let item_a = RankInput {
            dedup_key: "dependency:ADV-1:pkg:npm/a@1.0.0".into(),
            advisory_revision: Some("rev-a".into()),
            kev: None,
            epss: None,
            cvss: None,
            reachability: Reachability::Unknown,
            criticality: Criticality::Unknown,
            exposure: Exposure::Unknown,
        };
        let item_b = RankInput {
            advisory_revision: Some("rev-b".into()),
            ..item_a.clone()
        };
        let forward = v1(&catalogues, &[item_a.clone(), item_b.clone()]);
        let reverse = v1(&catalogues, &[item_b, item_a]);
        assert_eq!(forward.items, reverse.items);
    }
}
