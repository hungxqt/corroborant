//! Human-readable table formatting for `findings list` and `gate ci` (plan §2.9).
//!
//! Every table always shows the coverage status, gap count, every gap entry,
//! and ordering coverage when partial.

use corro_export::{GateResult, MatchStatus};
use corro_pipeline::RunReport;

/// Formats a run's findings (and optional gate result) as a plain-text table.
pub fn render_findings(report: &RunReport, gate: Option<&GateResult>) -> String {
    let mut out = String::new();
    let mut items: Vec<_> = report.findings.findings.iter().collect();
    items.sort_by(|a, b| {
        let key = |f: &&corro_export::Finding| {
            (f.rank.is_none(), f.rank.as_ref().map_or(0, |r| r.position))
        };
        key(a)
            .cmp(&key(b))
            .then_with(|| a.dedup_key.as_bytes().cmp(b.dedup_key.as_bytes()))
    });

    if items.is_empty() {
        out.push_str("No findings.\n");
    } else {
        out.push_str("POS\tTIER\tSEVERITY\tSTATUS\tADVISORY\tCOMPONENT\tLOCATIONS\tREASON\n");
        for finding in items {
            let (pos, tier, reason) = match &finding.rank {
                Some(rank) => {
                    let rule = rank.explanation["tier_rule"].as_str().unwrap_or("-");
                    (
                        rank.position.to_string(),
                        rank.tier.to_string(),
                        rule.to_owned(),
                    )
                }
                None => (
                    "-".to_owned(),
                    "-".to_owned(),
                    "range-unevaluable (review)".to_owned(),
                ),
            };
            let advisory = if finding.withheld_aliases.is_empty() {
                finding.advisory.clone()
            } else {
                format!(
                    "{} ({})",
                    finding.advisory,
                    finding.withheld_aliases.join(",")
                )
            };
            let locations = if finding.locations.is_empty() {
                "-".to_owned()
            } else {
                finding.locations.join(",")
            };
            let severity = match finding.status {
                MatchStatus::Affected => finding.severity.as_str(),
                MatchStatus::Undecided => "none",
            };
            out.push_str(&format!(
                "{pos}\t{tier}\t{severity}\t{}\t{advisory}\t{}\t{locations}\t{reason}\n",
                finding.status.as_str(),
                finding.component.as_str(),
            ));
        }
    }

    let gap_count: usize = report
        .summary
        .coverage
        .dimensions
        .iter()
        .map(|d| d.gaps.len())
        .sum();
    let excl_count: usize = report
        .summary
        .coverage
        .dimensions
        .iter()
        .map(|d| d.exclusions.len())
        .sum();
    out.push_str(&format!(
        "coverage: {} ({gap_count} gap(s), {excl_count} exclusion(s))\n",
        report.summary.coverage.status.as_str(),
    ));
    for dim in &report.summary.coverage.dimensions {
        for gap in &dim.gaps {
            out.push_str(&format!(
                "  gap [{}]: {} {}\n",
                dim.dimension, gap.reason, gap.subject
            ));
        }
    }
    if !report.findings.policy.ordering_reasons.is_empty() {
        out.push_str(&format!(
            "ordering_coverage: {} ({})\n",
            report.findings.policy.ordering.as_str(),
            report.findings.policy.ordering_reasons.join(", "),
        ));
    }
    if let Some(gate) = gate {
        out.push_str(&format!(
            "gate: {} (fail_at={}, strict_coverage={}, over_threshold={}, review_items={}, exit={})\n",
            gate.outcome.as_str(),
            gate.fail_at.as_str(),
            gate.strict_coverage,
            gate.over_threshold,
            gate.review_items,
            gate.outcome.exit_code(),
        ));
    }
    out
}
