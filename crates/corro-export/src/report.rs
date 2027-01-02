//! Deterministic safe-template report renderer (`P1.8`, `INV-53`, `INV-54`, `INV-99`).
//!
//! Renders HTML (strictly escaped against XSS), Markdown, and canonical JSON
//! strictly from persisted records. Makes zero AI calls and includes only
//! publishable findings and exhibits verified locally.

use corro_model::{UtcTimestamp, to_canonical_value_bytes};
use serde_json::json;

/// Report output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportDocFormat {
    /// Auto-escaped self-contained HTML report.
    Html,
    /// Deterministic Markdown report.
    Markdown,
    /// Canonical JSON report (`corro.report/v1`).
    Json,
}

impl ReportDocFormat {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }

    /// Parses a format string.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "html" => Some(Self::Html),
            "md" | "markdown" => Some(Self::Markdown),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// One publishable finding row passed into the deterministic renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFindingRow {
    /// Stable finding ID.
    pub id: String,
    /// Deduplication key.
    pub dedup_key: String,
    /// Finding kind.
    pub kind: String,
    /// Triage status (`confirmed` or `remediated`).
    pub status: String,
    /// Priority score (`1..=100`).
    pub priority_score: u8,
    /// Approving human principal ID.
    pub confirmed_by: String,
}

/// One locally verified sealed exhibit row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportExhibitRow {
    /// Evidence sequence number.
    pub seq: u64,
    /// Content SHA-256 hex digest.
    pub content_sha256: String,
    /// Content MIME type.
    pub content_type: String,
    /// Producer name.
    pub producer: String,
}

/// Complete deterministic input for report rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderReportInput {
    /// Engagement identifier.
    pub engagement_id: String,
    /// Locale tag (e.g. `en-US`, `vi-VN`).
    pub locale: String,
    /// Fixed UTC offset (`+00:00`, `+07:00`, `-05:00`).
    pub tz_offset: String,
    /// Fixed render timestamp.
    pub generated_at: UtcTimestamp,
    /// Coverage status (`complete` or `partial`).
    pub coverage_status: String,
    /// Publishable findings (sorted internally).
    pub findings: Vec<ReportFindingRow>,
    /// Verified sealed exhibits (sorted internally).
    pub exhibits: Vec<ReportExhibitRow>,
}

/// Strictly escapes HTML special characters (`& < > " '`).
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats `utc` using a fixed offset `±HH:MM` deterministically (no host TZ).
pub fn format_with_fixed_offset(utc: UtcTimestamp, tz_offset: &str) -> String {
    let offset_secs = parse_offset_seconds(tz_offset).unwrap_or(0);
    let shifted = utc
        .checked_add_seconds(offset_secs)
        .unwrap_or(utc)
        .to_string();
    let core = shifted.get(..19).unwrap_or(&shifted);
    let suffix = if offset_secs == 0 { "Z" } else { tz_offset };
    format!("{core}{suffix}")
}

fn parse_offset_seconds(offset: &str) -> Option<i64> {
    if offset == "Z" || offset == "+00:00" || offset == "-00:00" {
        return Some(0);
    }
    let bytes = offset.as_bytes();
    if bytes.len() != 6 || bytes[3] != b':' {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1_i64,
        b'-' => -1_i64,
        _ => return None,
    };
    let hours: i64 = offset[1..3].parse().ok()?;
    let mins: i64 = offset[4..6].parse().ok()?;
    if hours > 23 || mins > 59 {
        return None;
    }
    Some(sign * (hours * 3_600 + mins * 60))
}

fn localized_title(locale: &str) -> &'static str {
    if locale.to_ascii_lowercase().starts_with("vi") {
        "Báo cáo Bảo mật Corroborant"
    } else {
        "Corroborant Security Report"
    }
}

/// Renders a deterministic report byte vector in `format` (`INV-53`, `INV-99`).
pub fn render_report(
    format: ReportDocFormat,
    input: &RenderReportInput,
) -> Result<Vec<u8>, crate::ExportError> {
    let mut findings = input.findings.clone();
    findings.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut exhibits = input.exhibits.clone();
    exhibits.sort_by_key(|e| e.seq);

    let title = localized_title(&input.locale);
    let ts_text = format_with_fixed_offset(input.generated_at, &input.tz_offset);

    match format {
        ReportDocFormat::Json => {
            let finding_values: Vec<_> = findings
                .iter()
                .map(|f| {
                    json!({
                        "id": f.id,
                        "dedup_key": f.dedup_key,
                        "kind": f.kind,
                        "status": f.status,
                        "priority_score": f.priority_score,
                        "confirmed_by": f.confirmed_by,
                    })
                })
                .collect();
            let exhibit_values: Vec<_> = exhibits
                .iter()
                .map(|e| {
                    json!({
                        "seq": e.seq,
                        "content_sha256": e.content_sha256,
                        "content_type": e.content_type,
                        "producer": e.producer,
                    })
                })
                .collect();
            let doc = json!({
                "schema": "corro.report/v1",
                "title": title,
                "locale": input.locale,
                "tz_offset": input.tz_offset,
                "generated_at": ts_text,
                "engagement_id": input.engagement_id,
                "coverage_status": input.coverage_status,
                "ai_generated": false,
                "findings": finding_values,
                "exhibits": exhibit_values,
            });
            Ok(to_canonical_value_bytes(&doc)?)
        }
        ReportDocFormat::Markdown => {
            let mut s = format!(
                "# {title}\n\n- Engagement: `{}`\n- Generated: `{ts_text}` ({})\n- Coverage: `{}`\n- AI Generated: `false`\n\n## Findings ({})\n\n",
                input.engagement_id,
                input.locale,
                input.coverage_status,
                findings.len()
            );
            for f in &findings {
                s.push_str(&format!(
                    "- **{}** (priority {}, status `{}`): `{}` — confirmed by `{}`\n",
                    f.id, f.priority_score, f.status, f.dedup_key, f.confirmed_by
                ));
            }
            s.push_str(&format!("\n## Verified Exhibits ({})\n\n", exhibits.len()));
            for e in &exhibits {
                s.push_str(&format!(
                    "- seq {}: `{}` ({}, `{}`)\n",
                    e.seq, e.content_sha256, e.content_type, e.producer
                ));
            }
            Ok(s.into_bytes())
        }
        ReportDocFormat::Html => {
            let mut s = format!(
                "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><dl><dt>Engagement</dt><dd>{}</dd><dt>Generated</dt><dd>{}</dd><dt>Coverage</dt><dd>{}</dd><dt>AI Generated</dt><dd>false</dd></dl><h2>Findings ({})</h2><table><thead><tr><th>ID</th><th>Priority</th><th>Status</th><th>Key</th><th>Confirmed By</th></tr></thead><tbody>",
                escape_html(&input.locale),
                escape_html(title),
                escape_html(title),
                escape_html(&input.engagement_id),
                escape_html(&ts_text),
                escape_html(&input.coverage_status),
                findings.len(),
            );
            for f in &findings {
                s.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(&f.id),
                    f.priority_score,
                    escape_html(&f.status),
                    escape_html(&f.dedup_key),
                    escape_html(&f.confirmed_by),
                ));
            }
            s.push_str(&format!(
                "</tbody></table><h2>Verified Exhibits ({})</h2><ul>",
                exhibits.len()
            ));
            for e in &exhibits {
                s.push_str(&format!(
                    "<li>seq {}: {} ({}, {})</li>",
                    e.seq,
                    escape_html(&e.content_sha256),
                    escape_html(&e.content_type),
                    escape_html(&e.producer),
                ));
            }
            s.push_str("</ul></body></html>\n");
            Ok(s.into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_is_byte_identical_localized_and_html_escaped() {
        let input = RenderReportInput {
            engagement_id: "eng-00000000000000000000000000000000".to_owned(),
            locale: "vi-VN".to_owned(),
            tz_offset: "+07:00".to_owned(),
            generated_at: UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap(),
            coverage_status: "complete".to_owned(),
            findings: vec![ReportFindingRow {
                id: "fnd-1".to_owned(),
                dedup_key: "<script>alert(1)</script>".to_owned(),
                kind: "dependency".to_owned(),
                status: "confirmed".to_owned(),
                priority_score: 90,
                confirmed_by: "prn-human".to_owned(),
            }],
            exhibits: vec![ReportExhibitRow {
                seq: 1,
                content_sha256: "sha256:aa".to_owned(),
                content_type: "application/json".to_owned(),
                producer: "sca".to_owned(),
            }],
        };
        let a = render_report(ReportDocFormat::Html, &input).unwrap();
        let b = render_report(ReportDocFormat::Html, &input).unwrap();
        assert_eq!(a, b);
        let html = String::from_utf8(a).unwrap();
        assert!(html.contains("Báo cáo Bảo mật Corroborant"));
        assert!(html.contains("2027-01-01T07:00:00+07:00"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
