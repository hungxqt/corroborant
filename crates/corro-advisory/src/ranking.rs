//! Ranking matched vulnerabilities with risk-ordering policy v1 (M6 6.5).
//!
//! This module turns matches and catalogue lookups into [`RankInput`]s and calls
//! [`risk_order::v1`]. For an alias group, the KEV listing is the earliest one among
//! the group's CVE identifiers, and the EPSS score is the highest one. P0 has no reachability
//! analysis and no asset records, so reachability, criticality and exposure are unknown, and
//! the policy treats them as reachable, critical and exposed.

use corro_model::risk_order::{
    self, Catalogues, CvssEvidence, EpssScore, KevListing, RankInput, Ranking,
};
use corro_model::{Criticality, Exposure, Purl, Reachability};

use crate::date::is_cve_id;
use crate::matching::AdvisoryMatch;

/// One matched vulnerability on one component.
#[derive(Debug, Clone, Copy)]
pub struct Finding<'a> {
    /// The component, as a Package-URL with version.
    pub component: &'a Purl,
    /// The vulnerability matched on it.
    pub matched: &'a AdvisoryMatch,
}

/// The CVE identifiers of a match (winner and withheld aliases), in winner order.
pub fn cve_ids(matched: &AdvisoryMatch) -> impl Iterator<Item = &str> {
    std::iter::once(matched.winner_id())
        .chain(matched.withheld_aliases().iter().map(String::as_str))
        .filter(|id| is_cve_id(id))
}

/// Builds the policy input for one finding. `kev` and `epss` look one CVE up in the stored
/// catalogues; whether those catalogues were imported at all is passed to [`rank`].
pub fn rank_input(
    finding: Finding<'_>,
    kev: impl Fn(&str) -> Option<KevListing>,
    epss: impl Fn(&str) -> Option<EpssScore>,
) -> RankInput {
    let cves: Vec<&str> = cve_ids(finding.matched).collect();
    let kev = cves
        .iter()
        .filter_map(|cve| kev(cve))
        .min_by(|a, b| a.date_added.cmp(&b.date_added));
    // Highest score; among equal scores the first CVE in winner order is kept.
    let epss = cves
        .iter()
        .filter_map(|cve| epss(cve))
        .reduce(|best, next| if next.score > best.score { next } else { best });
    let cvss = finding.matched.cvss().map(|sourced| CvssEvidence {
        score: sourced.rating.score,
        source: sourced.rating.vector.clone(),
    });
    // The revision the CVSS score comes from; without a score, the first revision that says
    // the component is affected.
    let advisory_revision = finding
        .matched
        .cvss()
        .map(|sourced| (sourced.record_id.as_str(), sourced.modified.as_str()))
        .or_else(|| {
            finding
                .matched
                .affected_revisions()
                .first()
                .map(|(id, modified)| (id.as_str(), modified.as_str()))
        })
        .map(|(id, modified)| format!("{id}@{modified}"));
    RankInput {
        dedup_key: finding.matched.dedup_key(finding.component),
        advisory_revision,
        kev,
        epss,
        cvss,
        reachability: Reachability::Unknown,
        criticality: Criticality::Unknown,
        exposure: Exposure::Unknown,
    }
}

/// Ranks `findings` with policy v1. Dedup keys must be unique among `findings` (one finding
/// per vulnerability and component).
pub fn rank(
    catalogues: &Catalogues,
    findings: &[Finding<'_>],
    kev: impl Fn(&str) -> Option<KevListing>,
    epss: impl Fn(&str) -> Option<EpssScore>,
) -> Ranking {
    let inputs: Vec<RankInput> = findings
        .iter()
        .map(|finding| rank_input(*finding, &kev, &epss))
        .collect();
    risk_order::v1(catalogues, &inputs)
}
