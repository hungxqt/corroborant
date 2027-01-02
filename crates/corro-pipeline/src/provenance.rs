//! Multi-producer canonical run manifest assembler (`P1.8`, `INV-59`, `INV-60`).
//!
//! Rejects duplicate producer IDs and enforces strict complete-coverage semantics
//! (all declared producers must complete with zero gaps).

use std::collections::BTreeSet;

use corro_model::hash::{Digest32, domains, framed_sha256};
use corro_model::{ScanRunId, to_canonical_value_bytes};
use serde::Serialize;
use serde_json::json;

/// Manifest entry for a single producer within a scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProducerEntry {
    /// Unique producer name (e.g. `sca`, `static`, `reachability`).
    pub producer: String,
    /// Producer version string.
    pub version: String,
    /// SHA-256 digest of the producer's canonical output.
    pub output_sha256: Digest32,
    /// Whether this producer completed cleanly with zero gaps.
    pub coverage_complete: bool,
    /// Count of disclosed gaps emitted by this producer.
    pub gap_count: usize,
}

/// Errors assembling a canonical multi-producer run manifest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProvenanceError {
    /// Two entries share the same producer ID (`INV-59`).
    #[error("duplicate producer {0:?} in run manifest")]
    DuplicateProducer(String),
    /// Manifest contained zero producers.
    #[error("run manifest must declare at least one producer")]
    EmptyProducers,
    /// Canonical JSON encoding failed.
    #[error("canonical encoding failed: {0}")]
    Canon(String),
}

/// Assembled canonical multi-producer run manifest (`corro.run-manifest/v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledRunManifest {
    /// Canonical RFC 8785 bytes.
    pub canonical_bytes: Vec<u8>,
    /// Framed SHA-256 manifest digest under `domains::RUN_MANIFEST`.
    pub manifest_sha256: Digest32,
    /// Strict complete coverage flag (`INV-60`).
    pub coverage_complete: bool,
}

/// Assembles and hashes a multi-producer run manifest (`INV-59`, `INV-60`).
pub fn assemble_run_manifest(
    scan_run: &ScanRunId,
    producers: &[ProducerEntry],
) -> Result<AssembledRunManifest, ProvenanceError> {
    if producers.is_empty() {
        return Err(ProvenanceError::EmptyProducers);
    }
    let mut seen = BTreeSet::new();
    for p in producers {
        if !seen.insert(p.producer.as_str()) {
            return Err(ProvenanceError::DuplicateProducer(p.producer.clone()));
        }
    }
    let mut sorted = producers.to_vec();
    sorted.sort_by(|a, b| a.producer.cmp(&b.producer));
    let coverage_complete = sorted
        .iter()
        .all(|p| p.coverage_complete && p.gap_count == 0);

    let producer_values: Vec<serde_json::Value> = sorted
        .iter()
        .map(|p| {
            json!({
                "coverage_complete": p.coverage_complete,
                "gap_count": p.gap_count,
                "output_sha256": p.output_sha256.to_string(),
                "producer": p.producer,
                "version": p.version,
            })
        })
        .collect();
    let doc = json!({
        "coverage_status": if coverage_complete { "complete" } else { "partial" },
        "producers": producer_values,
        "scan_run": scan_run.as_str(),
        "schema": "corro.run-manifest/v1",
    });
    let canonical_bytes =
        to_canonical_value_bytes(&doc).map_err(|e| ProvenanceError::Canon(e.to_string()))?;
    let manifest_sha256 = framed_sha256(domains::RUN_MANIFEST, &canonical_bytes);
    Ok(AssembledRunManifest {
        canonical_bytes,
        manifest_sha256,
        coverage_complete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use corro_model::sha256;

    #[test]
    fn rejects_duplicate_producers_and_enforces_strict_coverage() {
        let run = ScanRunId::parse("run-00000000000000000000000000000000").unwrap();
        let sca = ProducerEntry {
            producer: "sca".to_owned(),
            version: "0.1.0".to_owned(),
            output_sha256: sha256(b"sca"),
            coverage_complete: true,
            gap_count: 0,
        };
        let stat = ProducerEntry {
            producer: "static".to_owned(),
            version: "0.1.0".to_owned(),
            output_sha256: sha256(b"static"),
            coverage_complete: true,
            gap_count: 0,
        };
        let a = assemble_run_manifest(&run, &[sca.clone(), stat.clone()]).unwrap();
        let b = assemble_run_manifest(&run, &[stat, sca.clone()]).unwrap();
        assert_eq!(a.manifest_sha256, b.manifest_sha256);
        assert!(a.coverage_complete);

        assert!(matches!(
            assemble_run_manifest(&run, &[sca.clone(), sca.clone()]),
            Err(ProvenanceError::DuplicateProducer(_))
        ));

        let partial = ProducerEntry {
            producer: "reachability".to_owned(),
            version: "0.1.0".to_owned(),
            output_sha256: sha256(b"r"),
            coverage_complete: false,
            gap_count: 1,
        };
        let m = assemble_run_manifest(&run, &[sca, partial]).unwrap();
        assert!(!m.coverage_complete);
    }
}
