//! Canonical JSON documents (`corro.findings/v1`, `corro.scan/v1`, `corro.coverage/v1`).
//!
//! Each document is JCS with a `schema` member naming its schema. Findings are
//! written in rank order, then unranked findings by dedup key.

use corro_model::{ScanRunId, to_canonical_value_bytes};
use serde_json::{Value, json};

use crate::input::{
    Coverage, CoverageEntry, CoverageStatus, Finding, FindingsReport, GateResult, RankingPolicy,
    ScanSummary, Tool,
};
use crate::{ExportError, sorted, validate_relative_path, validate_subject};

/// Schema of a findings report.
pub const FINDINGS_SCHEMA: &str = "corro.findings/v1";
/// Schema of a scan summary.
pub const SCAN_SCHEMA: &str = "corro.scan/v1";
/// Schema of a coverage disclosure.
pub const COVERAGE_SCHEMA: &str = "corro.coverage/v1";

/// Finding kind of every P0 finding.
pub const DEPENDENCY_KIND: &str = "dependency";

fn entries(list: &[CoverageEntry]) -> Vec<Value> {
    sorted(list)
        .iter()
        .map(|entry| json!({"subject": entry.subject, "reason": entry.reason}))
        .collect()
}

/// The coverage object embedded in every document. Validates consistency and rejects duplicates
/// so input order never changes output and contradictory claims fail closed (m13).
pub fn coverage_value(coverage: &Coverage) -> Result<Value, ExportError> {
    let mut dimensions = coverage.dimensions.clone();
    dimensions.sort_by(|a, b| a.dimension.cmp(&b.dimension));
    for pair in dimensions.windows(2) {
        if pair[0].dimension == pair[1].dimension {
            return Err(ExportError::DuplicateDimension(pair[0].dimension.clone()));
        }
    }
    for d in &dimensions {
        if d.status == CoverageStatus::Complete && !d.gaps.is_empty() {
            return Err(ExportError::InconsistentCoverage(format!(
                "dimension {} is complete but lists {} gap(s)",
                d.dimension,
                d.gaps.len()
            )));
        }
        if coverage.status == CoverageStatus::Complete
            && (d.status == CoverageStatus::Partial || !d.gaps.is_empty())
        {
            return Err(ExportError::InconsistentCoverage(format!(
                "overall coverage is complete but dimension {} is partial",
                d.dimension
            )));
        }
    }
    let mut catalogues = coverage.catalogues.clone();
    catalogues.sort_by_key(|c| c.ecosystem);
    for pair in catalogues.windows(2) {
        if pair[0].ecosystem == pair[1].ecosystem {
            return Err(ExportError::DuplicateCatalogue(
                pair[0].ecosystem.purl_type(),
            ));
        }
    }
    Ok(json!({
        "status": coverage.status.as_str(),
        "dimensions": dimensions.iter().map(|d| json!({
            "dimension": d.dimension,
            "status": d.status.as_str(),
            "gaps": entries(&d.gaps),
            "exclusions": entries(&d.exclusions),
        })).collect::<Vec<_>>(),
        "catalogues": catalogues.iter().map(|c| json!({
            "ecosystem": c.ecosystem.purl_type(),
            "as_of": c.as_of,
            "source_state": c.source_state,
            "latest_status": c.latest_status,
            "quarantined": c.quarantined,
            "unattached": c.unattached,
        })).collect::<Vec<_>>(),
    }))
}

pub(crate) fn tool_value(tool: &Tool) -> Value {
    json!({"name": tool.name, "version": tool.version})
}

pub(crate) fn policy_value(policy: &RankingPolicy) -> Value {
    json!({
        "id": policy.id,
        "version": policy.version,
        "sha256": policy.sha256.to_string(),
        "ordering_coverage": {
            "status": policy.ordering.as_str(),
            "reasons": policy.ordering_reasons,
        },
    })
}

/// Findings in report order: ranked by position, then unranked by dedup key.
pub(crate) fn ordered(findings: &[Finding]) -> Vec<&Finding> {
    let mut out: Vec<&Finding> = findings.iter().collect();
    out.sort_by(|a, b| {
        let key = |f: &Finding| (f.rank.is_none(), f.rank.as_ref().map_or(0, |r| r.position));
        key(a)
            .cmp(&key(b))
            .then_with(|| a.dedup_key.as_bytes().cmp(b.dedup_key.as_bytes()))
    });
    out
}

fn finding_value(finding: &Finding) -> Value {
    let rank = finding.rank.as_ref();
    json!({
        "id": finding.id,
        "kind": DEPENDENCY_KIND,
        "dedup_key": finding.dedup_key,
        "advisory": finding.advisory,
        "withheld_aliases": sorted(&finding.withheld_aliases),
        "purl": finding.component.as_str(),
        "status": finding.status.as_str(),
        "severity": finding.severity,
        "cvss": finding.cvss.map(|score| score.tenths()),
        "locations": sorted(&finding.locations),
        "position": rank.map(|r| r.position),
        "tier": rank.map(|r| r.tier),
        "rank_explanation": rank.map(|r| r.explanation.clone()),
    })
}

/// Writes a findings report (`corro.findings/v1`).
pub fn findings(report: &FindingsReport) -> Result<Vec<u8>, ExportError> {
    for finding in &report.findings {
        for location in &finding.locations {
            validate_relative_path("locations", location)?;
        }
    }
    let document = json!({
        "schema": FINDINGS_SCHEMA,
        "tool": tool_value(&report.tool),
        "engagement": report.engagement,
        "run": report.run,
        "ranking_policy": policy_value(&report.policy),
        "coverage": coverage_value(&report.coverage)?,
        "findings": ordered(&report.findings).into_iter().map(finding_value).collect::<Vec<_>>(),
    });
    Ok(to_canonical_value_bytes(&document)?)
}

fn gate_value(gate: &GateResult) -> Value {
    json!({
        "fail_at": gate.fail_at.as_str(),
        "strict_coverage": gate.strict_coverage,
        "over_threshold": gate.over_threshold,
        "review_items": gate.review_items,
        "result": gate.outcome.as_str(),
        "exit_code": gate.outcome.exit_code(),
    })
}

/// Writes a scan summary (`corro.scan/v1`). The summary of `gate ci` carries the gate
/// result in `gate`; a plain scan writes `"gate": null`.
pub fn scan(summary: &ScanSummary) -> Result<Vec<u8>, ExportError> {
    validate_subject(&summary.subject)?;
    let document = json!({
        "schema": SCAN_SCHEMA,
        "tool": tool_value(&summary.tool),
        "engagement": summary.engagement,
        "run": summary.run,
        "subject": summary.subject,
        "admitted_at": summary.admitted_at,
        "finished_at": summary.finished_at,
        "run_manifest_sha256": summary.run_manifest_sha256.to_string(),
        "components": summary.components,
        "findings": summary.findings,
        "coverage": coverage_value(&summary.coverage)?,
        "gate": summary.gate.as_ref().map(gate_value),
    });
    Ok(to_canonical_value_bytes(&document)?)
}

/// Writes the coverage disclosure of a run (`corro.coverage/v1`).
pub fn coverage(run: &ScanRunId, coverage: &Coverage) -> Result<Vec<u8>, ExportError> {
    let mut document = coverage_value(coverage)?;
    if let Value::Object(members) = &mut document {
        members.insert("schema".into(), json!(COVERAGE_SCHEMA));
        members.insert("run".into(), json!(run));
    }
    Ok(to_canonical_value_bytes(&document)?)
}
