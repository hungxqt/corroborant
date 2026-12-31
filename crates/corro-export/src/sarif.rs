//! SARIF 2.1.0.
//!
//! One run per report. Each advisory is a rule; each finding is a result whose
//! locations are the lockfiles that declare the component, relative to
//! `%SRCROOT%` (the scanned directory, whose absolute path is never written).
//! `run.properties.coverage` carries the coverage disclosure and
//! `result.properties.rank_explanation` the risk-order explanation.
//!
//! Levels follow the severity band: critical and high are `error`, medium is
//! `warning`, low and none are `note`. An undecided match is a result of kind
//! `review` with level `none`, as SARIF requires for kinds other than `fail`.

use std::collections::BTreeMap;

use corro_model::{Severity, to_canonical_value_bytes};
use serde_json::{Map, Value, json};

use crate::input::{Finding, FindingsReport, MatchStatus};
use crate::json::{coverage_value, ordered, policy_value};
use crate::{ExportError, sorted, validate_relative_path};

/// The SARIF 2.1.0 schema URI written into `$schema`.
pub const SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
/// The base URI id of the scanned directory.
pub const SRCROOT: &str = "%SRCROOT%";
/// Partial fingerprint key carrying the finding's dedup key.
pub const FINGERPRINT_KEY: &str = "corroborantDedupKey/v1";

/// The SARIF level of a severity band.
pub const fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::None => "note",
    }
}

/// Percent-encodes a relative `/`-separated path as a URI reference.
pub fn path_uri(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn message(finding: &Finding) -> String {
    let purl = finding.component.as_str();
    let advisory = &finding.advisory;
    let mut text = match finding.status {
        MatchStatus::Affected => format!("{purl} is affected by {advisory}"),
        MatchStatus::Undecided => format!(
            "{purl} may be affected by {advisory}; its affected ranges could not be evaluated"
        ),
    };
    let aliases = sorted(&finding.withheld_aliases);
    if !aliases.is_empty() {
        text.push_str(&format!(" (also known as {})", aliases.join(", ")));
    }
    text.push_str(&format!(" [severity {}].", finding.severity));
    text
}

fn result(finding: &Finding, rule_index: usize) -> Value {
    let mut out = Map::new();
    out.insert("ruleId".into(), json!(finding.advisory));
    out.insert("ruleIndex".into(), json!(rule_index));
    match finding.status {
        MatchStatus::Affected => {
            out.insert("kind".into(), json!("fail"));
            out.insert("level".into(), json!(level(finding.severity)));
        }
        MatchStatus::Undecided => {
            out.insert("kind".into(), json!("review"));
            out.insert("level".into(), json!("none"));
        }
    }
    out.insert("message".into(), json!({"text": message(finding)}));
    let locations: Vec<Value> = sorted(&finding.locations)
        .iter()
        .map(|path| {
            json!({"physicalLocation": {"artifactLocation": {
                "uri": path_uri(path),
                "uriBaseId": SRCROOT,
            }}})
        })
        .collect();
    if !locations.is_empty() {
        out.insert("locations".into(), Value::Array(locations));
    }
    out.insert(
        "partialFingerprints".into(),
        json!({ FINGERPRINT_KEY: finding.dedup_key }),
    );
    let rank = finding.rank.as_ref();
    out.insert(
        "properties".into(),
        json!({
            "finding_id": finding.id,
            "dedup_key": finding.dedup_key,
            "purl": finding.component.as_str(),
            "status": finding.status.as_str(),
            "severity": finding.severity,
            "cvss": finding.cvss.map(|score| score.tenths()),
            "withheld_aliases": sorted(&finding.withheld_aliases),
            "position": rank.map(|r| r.position),
            "tier": rank.map(|r| r.tier),
            "rank_explanation": rank.map(|r| r.explanation.clone()),
        }),
    );
    Value::Object(out)
}

/// Writes `report` as a SARIF 2.1.0 log.
pub fn render(report: &FindingsReport) -> Result<Vec<u8>, ExportError> {
    let findings = ordered(&report.findings);
    for finding in &findings {
        for location in &finding.locations {
            validate_relative_path("locations", location)?;
        }
    }
    let rule_ids: BTreeMap<&str, usize> = sorted(
        &findings
            .iter()
            .map(|f| f.advisory.as_str())
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .enumerate()
    .map(|(index, id)| (id, index))
    .collect();
    let rules: Vec<Value> = rule_ids
        .keys()
        .map(|id| json!({"id": id, "shortDescription": {"text": format!("Vulnerable dependency: {id}")}}))
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| result(f, rule_ids.get(f.advisory.as_str()).copied().unwrap_or(0)))
        .collect();
    let document = json!({
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": report.tool.name,
                "version": report.tool.version,
                "rules": rules,
            }},
            "originalUriBaseIds": {
                SRCROOT: {"description": {"text": "The scanned directory."}},
            },
            "results": results,
            "properties": {
                "engagement": report.engagement,
                "run": report.run,
                "ranking_policy": policy_value(&report.policy),
                "coverage": coverage_value(&report.coverage)?,
            },
        }],
    });
    Ok(to_canonical_value_bytes(&document)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_percent_encoded() {
        assert_eq!(path_uri("app/Cargo.lock"), "app/Cargo.lock");
        assert_eq!(path_uri("my app/#1/ü.txt"), "my%20app/%231/%C3%BC.txt");
    }

    #[test]
    fn levels_follow_the_severity_band() {
        let levels: Vec<&str> = Severity::ALL.into_iter().map(level).collect();
        assert_eq!(levels, ["error", "error", "warning", "note", "note"]);
    }
}
