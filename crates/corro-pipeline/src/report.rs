//! Reconstructs export inputs (`Sbom`, `FindingsReport`, `ScanSummary`) from
//! stored scan records and sealed evidence blobs.

use std::collections::{BTreeMap, BTreeSet};

use corro_advisory::catalogue;
use corro_export::{
    CatalogueAge, Component as ExportComponent, Coverage, CoverageEntry as ExportCoverageEntry,
    CoverageStatus as ExportCoverageStatus, Dependency as ExportDependency, DimensionCoverage,
    Finding as ExportFinding, FindingsReport, MatchStatus as ExportMatchStatus, Origin, Rank,
    RankingPolicy, Sbom, ScanSummary, Tool,
};
use corro_model::canon::value_from_slice_strict;
use corro_model::{
    BoundaryId, CvssScore, Digest32, EngagementId, FindingId, Purl, ScanRunId, Severity, sha256,
};
use corro_store::{CatalogueVersions, CoverageStatus, MatchStatus, ScanStatus, Store, StoreError};
use serde_json::{Value, json};

use crate::coverage::{self, reasons};
use crate::documents::{parse_checksums, parse_raw_component_meta};

/// Errors from loading a run report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportError {
    /// The scan run does not exist in this boundary.
    #[error("scan run {0} not found")]
    NotFound(ScanRunId),
    /// The scan run has not completed.
    #[error("scan run {0} is not completed (status: {1})")]
    NotCompleted(ScanRunId, ScanStatus),
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Stored canonical JSON or identifiers could not be decoded.
    #[error("stored report data is invalid: {0}")]
    Invalid(String),
}

/// Complete exportable view of a completed scan run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// Engagement identifier.
    pub engagement: EngagementId,
    /// Scan run identifier.
    pub scan_run: ScanRunId,
    /// Project name (never an absolute path).
    pub subject: String,
    /// SBOM input (with canonical run manifest bytes for serial derivation).
    pub sbom: Sbom,
    /// Findings report input (affected ranked findings plus unranked undecided review items).
    pub findings: FindingsReport,
    /// Scan summary input (`gate` is `None`; CLI attaches `GateResult` for `gate ci`).
    pub summary: ScanSummary,
    /// KEV and EPSS catalogue versions stored in the boundary.
    pub catalogue_versions: CatalogueVersions,
}

/// Returns the latest completed scan run of an engagement, if any.
pub async fn latest_completed_run<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> Result<Option<corro_store::ScanRunRecord>, ReportError> {
    let runs = store.scan_runs(boundary, engagement).await?;
    Ok(runs
        .into_iter()
        .filter(|run| run.status == ScanStatus::Completed)
        .max_by_key(|run| run.ordinal))
}

fn parse_severity(text: Option<&str>) -> Severity {
    match text {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        Some("none") => Severity::None,
        _ => Severity::Critical,
    }
}

fn parse_cvss_from_explanation(explanation: &Value) -> (Severity, Option<CvssScore>) {
    let cvss_val = &explanation["cvss"];
    let score = cvss_val["value"]
        .as_u64()
        .and_then(|t| u8::try_from(t).ok())
        .and_then(|t| CvssScore::from_tenths(t).ok());
    let severity = match score {
        Some(score) => score.severity(),
        None => parse_severity(cvss_val["band"].as_str()),
    };
    (severity, score)
}

async fn load_evidence_blob<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    idempotency_key: &str,
) -> Result<Option<Vec<u8>>, ReportError> {
    let Some(link) = store
        .evidence_link_by_key(boundary, engagement, idempotency_key)
        .await?
    else {
        return Ok(None);
    };
    let Some(blob) = store.get_blob(boundary, &link.content_blake3).await? else {
        return Ok(None);
    };
    Ok(blob.content)
}

/// Loads all exportable data for a completed scan run from the store.
///
/// Re-verifies the sealed `run-manifest` blob against `scan_run.run_manifest_sha256`:
/// if missing or mismatched, records `run-manifest-mismatch` and marks coverage
/// `partial` (INV-15, INV-60 P0 part).
pub async fn load_report<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    scan_run_id: &ScanRunId,
    tool: Tool,
) -> Result<RunReport, ReportError> {
    let run = store
        .scan_run(boundary, scan_run_id)
        .await?
        .ok_or_else(|| ReportError::NotFound(scan_run_id.clone()))?;
    if run.status != ScanStatus::Completed {
        return Err(ReportError::NotCompleted(scan_run_id.clone(), run.status));
    }
    let finished_at = run
        .finished_at
        .ok_or_else(|| ReportError::Invalid("completed run has no finished_at".to_owned()))?;
    let expected_manifest_sha = run.run_manifest_sha256.ok_or_else(|| {
        ReportError::Invalid("completed run has no run_manifest_sha256".to_owned())
    })?;

    // Load sealed run manifest and verify its hash matches the run record.
    let manifest_key = format!("scan:{scan_run_id}:run-manifest");
    let manifest_bytes =
        load_evidence_blob(store, boundary, &run.engagement, &manifest_key).await?;
    let mut manifest_mismatch = false;
    let run_manifest = match manifest_bytes {
        Some(bytes) if sha256(&bytes) == expected_manifest_sha => bytes,
        _ => {
            manifest_mismatch = true;
            Vec::new()
        }
    };
    let subject = if !run_manifest.is_empty() {
        value_from_slice_strict(&run_manifest)
            .ok()
            .and_then(|v| v["subject"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "project".to_owned())
    } else {
        "project".to_owned()
    };

    // Enrich component metadata from raw-output when it has not been purged.
    let raw_key = format!("scan:{scan_run_id}:raw-output");
    let raw_meta = load_evidence_blob(store, boundary, &run.engagement, &raw_key)
        .await?
        .map(|bytes| parse_raw_component_meta(&bytes))
        .unwrap_or_default();

    let stored_components = store.components(boundary, scan_run_id).await?;
    let stored_edges = store.component_edges(boundary, scan_run_id).await?;
    let stored_coverage = store.coverage(boundary, scan_run_id).await?;
    let stored_matches = store.matches(boundary, scan_run_id).await?;
    let stored_findings = store.findings(boundary, &run.engagement).await?;
    let stored_ranking = store
        .ranking(boundary, scan_run_id)
        .await?
        .ok_or_else(|| ReportError::Invalid("completed run has no ranking".to_owned()))?;

    let mut ecosystems = BTreeSet::new();
    let mut purl_locations: BTreeMap<Purl, Vec<String>> = BTreeMap::new();
    let mut export_components = Vec::with_capacity(stored_components.len());
    for component in &stored_components {
        ecosystems.insert(component.purl.ecosystem());
        purl_locations.insert(component.purl.clone(), component.source_paths.clone());
        let (origin, checksums, checksum_withheld) = match raw_meta.get(&component.purl) {
            Some(meta) => (meta.origin, meta.checksums.clone(), meta.checksum_withheld),
            None => (
                Origin::Registry,
                parse_checksums(component.checksum.as_deref()),
                false,
            ),
        };
        export_components.push(ExportComponent {
            purl: component.purl.clone(),
            origin,
            checksums,
            checksum_withheld,
            source_paths: component.source_paths.clone(),
        });
    }
    let export_edges: Vec<ExportDependency> = stored_edges
        .into_iter()
        .map(|e| ExportDependency {
            parent: e.parent,
            child: e.child,
        })
        .collect();

    // Coverage disclosure.
    let mut gaps = Vec::new();
    let mut exclusions = Vec::new();
    for entry in stored_coverage {
        let item = ExportCoverageEntry {
            subject: entry.subject,
            reason: entry.reason,
        };
        if entry.status == coverage::EXCLUDED {
            exclusions.push(item);
        } else {
            gaps.push(item);
        }
    }
    if manifest_mismatch {
        gaps.push(ExportCoverageEntry {
            subject: scan_run_id.to_string(),
            reason: reasons::RUN_MANIFEST_MISMATCH.to_owned(),
        });
    }
    let status = if manifest_mismatch
        || run.coverage_status == Some(CoverageStatus::Partial)
        || !gaps.is_empty()
    {
        ExportCoverageStatus::Partial
    } else {
        ExportCoverageStatus::Complete
    };
    let cat_cov = catalogue::coverage(store, boundary)
        .await
        .map_err(|e| ReportError::Invalid(e.to_string()))?;
    let catalogue_versions = store.catalogue_versions(boundary).await?;
    let catalogues: Vec<CatalogueAge> = ecosystems
        .into_iter()
        .map(|ecosystem| {
            let detail = cat_cov.osv.get(&ecosystem);
            CatalogueAge {
                ecosystem,
                as_of: detail.map(|d| d.as_of.clone()),
                source_state: detail.map(|d| d.source_state.as_str().to_owned()),
                latest_status: detail.map(|d| d.latest_status.as_str().to_owned()),
                quarantined: detail.map_or(0, |d| d.quarantined),
                unattached: detail.map_or(0, |d| d.unattached),
            }
        })
        .collect();
    let coverage = Coverage {
        status,
        dimensions: vec![DimensionCoverage {
            dimension: coverage::SCA.to_owned(),
            status,
            gaps,
            exclusions,
        }],
        catalogues,
    };

    // Ranking policy.
    let ordering_val = value_from_slice_strict(stored_ranking.ordering_coverage_jcs.as_bytes())
        .map_err(|e| ReportError::Invalid(format!("ordering_coverage: {e}")))?;
    let ordering_reasons: Vec<String> = ordering_val["reasons"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let ordering = if ordering_val["status"].as_str() == Some("complete") {
        ExportCoverageStatus::Complete
    } else {
        ExportCoverageStatus::Partial
    };
    let policy = RankingPolicy {
        id: stored_ranking.policy_id,
        version: stored_ranking.policy_version,
        sha256: stored_ranking.policy_sha256,
        ordering,
        ordering_reasons,
    };

    // Findings (affected from `finding` + `ranking`; undecided review items from `vuln_match`).
    let finding_by_key: BTreeMap<&str, &corro_store::FindingRecord> = stored_findings
        .iter()
        .map(|f| (f.dedup_key.as_str(), f))
        .collect();
    let rank_by_finding: BTreeMap<&FindingId, &corro_store::RankingItem> = stored_ranking
        .items
        .iter()
        .map(|item| (&item.finding, item))
        .collect();

    let mut export_findings = Vec::with_capacity(stored_matches.len());
    let mut confirmed_count: u64 = 0;
    for m in stored_matches {
        let locations = purl_locations.get(&m.purl).cloned().unwrap_or_default();
        match m.status {
            MatchStatus::Affected => {
                confirmed_count += 1;
                let record = finding_by_key.get(m.dedup_key.as_str()).ok_or_else(|| {
                    ReportError::Invalid(format!("missing finding for match {}", m.dedup_key))
                })?;
                let rank_item = rank_by_finding.get(&record.id).ok_or_else(|| {
                    ReportError::Invalid(format!("missing rank for finding {}", record.id))
                })?;
                let explanation = value_from_slice_strict(rank_item.explanation_jcs.as_bytes())
                    .map_err(|e| ReportError::Invalid(format!("rank explanation: {e}")))?;
                let (severity, cvss) = parse_cvss_from_explanation(&explanation);
                export_findings.push(ExportFinding {
                    id: record.id.clone(),
                    dedup_key: m.dedup_key,
                    advisory: m.winner_id,
                    withheld_aliases: m.withheld_aliases,
                    component: m.purl,
                    status: ExportMatchStatus::Affected,
                    severity,
                    cvss,
                    locations,
                    rank: Some(Rank {
                        position: rank_item.position,
                        tier: rank_item.tier,
                        explanation,
                    }),
                });
            }
            MatchStatus::Undecided => {
                let id = FindingId::derive(&json!({
                    "dedup_key": m.dedup_key,
                    "engagement": run.engagement,
                }))
                .map_err(|e| ReportError::Invalid(e.to_string()))?;
                export_findings.push(ExportFinding {
                    id,
                    dedup_key: m.dedup_key,
                    advisory: m.winner_id,
                    withheld_aliases: m.withheld_aliases,
                    component: m.purl,
                    status: ExportMatchStatus::Undecided,
                    severity: Severity::None,
                    cvss: None,
                    locations,
                    rank: None,
                });
            }
        }
    }

    let sbom = Sbom {
        tool: tool.clone(),
        subject: subject.clone(),
        run: scan_run_id.clone(),
        admitted_at: run.admitted_at,
        serial_seed: run_manifest,
        components: export_components,
        dependencies: export_edges,
    };
    let findings = FindingsReport {
        tool: tool.clone(),
        engagement: run.engagement.clone(),
        run: scan_run_id.clone(),
        policy,
        coverage: coverage.clone(),
        findings: export_findings,
    };
    let manifest_sha: Digest32 = expected_manifest_sha;
    let summary = ScanSummary {
        tool,
        engagement: run.engagement.clone(),
        run: scan_run_id.clone(),
        subject: subject.clone(),
        admitted_at: run.admitted_at,
        finished_at,
        run_manifest_sha256: manifest_sha,
        components: stored_components.len() as u64,
        findings: confirmed_count,
        coverage,
        gate: None,
    };

    Ok(RunReport {
        engagement: run.engagement,
        scan_run: scan_run_id.clone(),
        subject,
        sbom,
        findings,
        summary,
        catalogue_versions,
    })
}
