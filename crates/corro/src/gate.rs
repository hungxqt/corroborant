//! Gate evaluation honoring decision 0001 §5, decision 0002 §7 and decision 0003 §8.

use std::collections::BTreeSet;

use corro_export::{GateOutcome, GateResult};
use corro_model::risk_order::coverage_reasons;
use corro_model::{FindingId, Severity};
use corro_pipeline::RunReport;

use crate::exit::Exit;

/// Conditions applied by a gate policy.
///
/// The P0 `--fail-at` threshold reads severity bands only, so `requires_kev`
/// and `requires_epss` are `false` for it (decision 0002 §7). Any policy or
/// condition that reads KEV membership or an EPSS score sets the corresponding
/// flag, which prevents exit 0 while that catalogue was never imported, even
/// when `strict_coverage` is `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateCondition {
    /// Threshold severity band.
    pub fail_at: Severity,
    /// Fail on incomplete coverage or undecided review items.
    pub strict_coverage: bool,
    /// The gate policy depends on KEV membership.
    pub requires_kev: bool,
    /// The gate policy depends on EPSS scores.
    pub requires_epss: bool,
}

/// Evaluates `condition` against `report`.
pub fn evaluate_gate(condition: &GateCondition, report: &RunReport) -> GateResult {
    evaluate_gate_with_suppressions(condition, report, &BTreeSet::new())
}

/// Evaluates `condition` against `report` while honoring active keep-and-flag
/// suppressions (`INV-32`). Suppressed findings are excluded ONLY from the
/// exit-code-4 threshold decision; `report.findings` remains completely intact.
/// Informational `SbomQualityScore` is never consulted and never blocks CI.
pub fn evaluate_gate_with_suppressions(
    condition: &GateCondition,
    report: &RunReport,
    active_suppressed_ids: &BTreeSet<FindingId>,
) -> GateResult {
    let unsuppressed: Vec<_> = if active_suppressed_ids.is_empty() {
        report.findings.findings.clone()
    } else {
        report
            .findings
            .findings
            .iter()
            .filter(|f| !active_suppressed_ids.contains(&f.id))
            .cloned()
            .collect()
    };
    let mut result = GateResult::evaluate(
        condition.fail_at,
        condition.strict_coverage,
        &unsuppressed,
        report.summary.coverage.status,
    );
    if result.outcome == GateOutcome::Pass {
        let reasons = &report.findings.policy.ordering_reasons;
        let missing_kev = reasons
            .iter()
            .any(|r| r == coverage_reasons::KEV_NOT_IMPORTED);
        let missing_epss = reasons
            .iter()
            .any(|r| r == coverage_reasons::EPSS_NOT_IMPORTED);
        if (condition.requires_kev && missing_kev) || (condition.requires_epss && missing_epss) {
            result.outcome = GateOutcome::IncompleteCoverage;
        }
    }
    result
}

/// Maps a [`GateOutcome`] to its stable CLI [`Exit`] code.
pub const fn exit_for_outcome(outcome: GateOutcome) -> Exit {
    match outcome {
        GateOutcome::Pass => Exit::Success,
        GateOutcome::IncompleteCoverage => Exit::IncompleteCoverage,
        GateOutcome::FindingsOverThreshold => Exit::FindingsOverThreshold,
    }
}

#[cfg(test)]
mod tests {
    use corro_export::{
        Coverage, CoverageStatus, DimensionCoverage, Finding, FindingsReport, MatchStatus,
        RankingPolicy, Sbom, ScanSummary, Tool,
    };
    use corro_model::{Digest32, EngagementId, FindingId, Purl, ScanRunId, UtcTimestamp};
    use corro_store::CatalogueVersions;
    use serde_json::json;

    use super::*;

    fn sample_report(ordering_reasons: &[&str], findings: Vec<Finding>) -> RunReport {
        let engagement = EngagementId::derive(&json!({"e": 1})).unwrap();
        let run = ScanRunId::derive(&json!({"r": 1})).unwrap();
        let tool = Tool {
            name: "corro".to_owned(),
            version: "0.0.0".to_owned(),
        };
        let coverage = Coverage {
            status: CoverageStatus::Complete,
            dimensions: vec![DimensionCoverage {
                dimension: "sca".to_owned(),
                status: CoverageStatus::Complete,
                gaps: Vec::new(),
                exclusions: Vec::new(),
            }],
            catalogues: Vec::new(),
        };
        let ordering = if ordering_reasons.is_empty() {
            CoverageStatus::Complete
        } else {
            CoverageStatus::Partial
        };
        let policy = RankingPolicy {
            id: "corro.risk-order".to_owned(),
            version: 1,
            sha256: Digest32::from_bytes([0; 32]),
            ordering,
            ordering_reasons: ordering_reasons.iter().map(|s| (*s).to_owned()).collect(),
        };
        RunReport {
            engagement: engagement.clone(),
            scan_run: run.clone(),
            subject: "app".to_owned(),
            sbom: Sbom {
                tool: tool.clone(),
                subject: "app".to_owned(),
                run: run.clone(),
                admitted_at: UtcTimestamp::EPOCH,
                serial_seed: Vec::new(),
                components: Vec::new(),
                dependencies: Vec::new(),
            },
            findings: FindingsReport {
                tool: tool.clone(),
                engagement: engagement.clone(),
                run: run.clone(),
                policy,
                coverage: coverage.clone(),
                findings,
            },
            summary: ScanSummary {
                tool,
                engagement,
                run,
                subject: "app".to_owned(),
                admitted_at: UtcTimestamp::EPOCH,
                finished_at: UtcTimestamp::EPOCH,
                run_manifest_sha256: Digest32::from_bytes([0; 32]),
                components: 0,
                findings: 0,
                coverage,
                gate: None,
            },
            catalogue_versions: CatalogueVersions::default(),
        }
    }

    #[test]
    fn missing_kev_or_epss_blocks_exit_0_for_dependent_policy_without_strict() {
        let report_no_kev = sample_report(&[coverage_reasons::KEV_NOT_IMPORTED], Vec::new());
        let kev_policy = GateCondition {
            fail_at: Severity::High,
            strict_coverage: false,
            requires_kev: true,
            requires_epss: false,
        };
        let res = evaluate_gate(&kev_policy, &report_no_kev);
        assert_eq!(res.outcome, GateOutcome::IncompleteCoverage);
        assert_eq!(exit_for_outcome(res.outcome), Exit::IncompleteCoverage);

        // Severity-only threshold does not depend on KEV.
        let sev_only = GateCondition {
            fail_at: Severity::High,
            strict_coverage: false,
            requires_kev: false,
            requires_epss: false,
        };
        assert_eq!(
            evaluate_gate(&sev_only, &report_no_kev).outcome,
            GateOutcome::Pass
        );

        // Missing EPSS blocks EPSS-dependent policy even without strict coverage.
        let report_no_epss = sample_report(&[coverage_reasons::EPSS_NOT_IMPORTED], Vec::new());
        let epss_policy = GateCondition {
            fail_at: Severity::High,
            strict_coverage: false,
            requires_kev: false,
            requires_epss: true,
        };
        assert_eq!(
            evaluate_gate(&epss_policy, &report_no_epss).outcome,
            GateOutcome::IncompleteCoverage
        );

        // Findings over threshold still take precedence (exit 4) over missing KEV (exit 3).
        let finding = Finding {
            id: FindingId::derive(&json!({"f": 1})).unwrap(),
            dedup_key: "dependency:CVE-1:pkg:cargo/x@1.0.0".to_owned(),
            advisory: "CVE-1".to_owned(),
            withheld_aliases: Vec::new(),
            component: Purl::parse("pkg:cargo/x@1.0.0").unwrap(),
            status: MatchStatus::Affected,
            severity: Severity::Critical,
            cvss: None,
            locations: vec!["Cargo.lock".to_owned()],
            rank: None,
        };
        let report_with_finding =
            sample_report(&[coverage_reasons::KEV_NOT_IMPORTED], vec![finding]);
        assert_eq!(
            evaluate_gate(&kev_policy, &report_with_finding).outcome,
            GateOutcome::FindingsOverThreshold
        );

        // Keep-and-flag suppression exempts CI exit 4 while preserving the finding (INV-32).
        let suppressed_id = report_with_finding.findings.findings[0].id.clone();
        let mut active_suppressions = BTreeSet::new();
        active_suppressions.insert(suppressed_id);
        assert_eq!(
            evaluate_gate_with_suppressions(&sev_only, &report_with_finding, &active_suppressions)
                .outcome,
            GateOutcome::Pass
        );
        assert_eq!(report_with_finding.findings.findings.len(), 1);
    }
}
