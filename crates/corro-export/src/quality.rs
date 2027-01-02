//! Informational SBOM quality scoring (`P1.5`, `C3`).
//! Scores are strictly informational and never block the CI gate.

use corro_model::SbomQualityScore;

use crate::input::Sbom;

/// Computes a deterministic informational SBOM quality score (`0..=100`).
/// `licences_present` counts components with a known SPDX licence expression.
pub fn score_sbom_quality(sbom: &Sbom, licences_present: usize) -> SbomQualityScore {
    let total = sbom.components.len();
    let with_version = sbom
        .components
        .iter()
        .filter(|c| c.purl.version().is_some())
        .count();
    let with_checksum = sbom
        .components
        .iter()
        .filter(|c| !c.checksum_withheld && !c.checksums.is_empty())
        .count();
    let with_origin = sbom
        .components
        .iter()
        .filter(|c| !c.source_paths.is_empty())
        .count();
    SbomQualityScore::compute(
        total,
        with_version,
        with_checksum,
        licences_present,
        with_origin,
    )
}

#[cfg(test)]
mod tests {
    use corro_model::{Ecosystem, Purl, ScanRunId, UtcTimestamp};

    use super::*;
    use crate::input::{Checksum, Component, HashAlgorithm, Origin, Tool};

    #[test]
    fn quality_score_is_informational_and_deterministic() {
        let sbom = Sbom {
            subject: "app".to_owned(),
            run: ScanRunId::parse("run-00000000000000000000000000000000").unwrap(),
            serial_seed: b"s".to_vec(),
            admitted_at: UtcTimestamp::EPOCH,
            tool: Tool {
                name: "corro".to_owned(),
                version: "0.1.0".to_owned(),
            },
            components: vec![Component {
                purl: Purl::new(Ecosystem::Cargo, "foo", Some("1.0.0")).unwrap(),
                origin: Origin::Registry,
                checksums: vec![Checksum {
                    algorithm: HashAlgorithm::Sha256,
                    value: "ab".repeat(32),
                }],
                checksum_withheld: false,
                source_paths: vec!["Cargo.lock".to_owned()],
            }],
            dependencies: vec![],
        };
        let score = score_sbom_quality(&sbom, 1);
        assert_eq!(score.total, 100);
        assert!(!score.blocks_ci_gate());
        let no_lic = score_sbom_quality(&sbom, 0);
        assert_eq!(no_lic.total, 75);
        assert!(!no_lic.blocks_ci_gate());
    }
}
