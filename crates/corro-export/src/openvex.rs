//! OpenVEX 0.2.0 deterministic JSON-LD export (`P2.1`, `C4`, `C12`).

use corro_model::{UtcTimestamp, to_canonical_value_bytes};
use serde_json::json;

/// OpenVEX document context URI.
pub const OPENVEX_CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// OpenVEX vulnerability status (`INV-100`: never emits `not_affected` without justification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexStatus {
    /// Confirmed affected.
    Affected,
    /// Under investigation (conservative default for incomplete evidence).
    UnderInvestigation,
    /// Fixed in a verified comparable-coverage re-test.
    Fixed,
    /// Not affected — requires an explicit non-empty justification code.
    NotAffected,
}

impl VexStatus {
    /// Official OpenVEX status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Affected => "affected",
            Self::UnderInvestigation => "under_investigation",
            Self::Fixed => "fixed",
            Self::NotAffected => "not_affected",
        }
    }
}

/// One OpenVEX statement row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexStatement {
    /// Vulnerability identifier (e.g. `CVE-2026-0001`).
    pub vulnerability_id: String,
    /// Product PURLs covered by this statement.
    pub products: Vec<String>,
    /// Status.
    pub status: VexStatus,
    /// Justification code (mandatory when `status == VexStatus::NotAffected`).
    pub justification: Option<String>,
    /// Concise impact statement.
    pub impact_statement: Option<String>,
}

/// Renders a canonical deterministic OpenVEX 0.2.0 document.
pub fn export_openvex(
    doc_id: &str,
    author: &str,
    timestamp: UtcTimestamp,
    statements: &[VexStatement],
) -> Result<Vec<u8>, crate::ExportError> {
    let mut sorted = statements.to_vec();
    sorted.sort_by(|a, b| a.vulnerability_id.cmp(&b.vulnerability_id));
    let mut out_stmts = Vec::with_capacity(sorted.len());
    for s in sorted {
        if s.status == VexStatus::NotAffected
            && s.justification
                .as_deref()
                .is_none_or(|j| j.trim().is_empty())
        {
            return Err(crate::ExportError::InconsistentCoverage(
                "OpenVEX not_affected statement requires explicit justification".to_owned(),
            ));
        }
        let mut products = s.products;
        products.sort();
        products.dedup();
        let mut obj = serde_json::Map::new();
        obj.insert(
            "vulnerability".to_owned(),
            json!({ "name": s.vulnerability_id }),
        );
        obj.insert("products".to_owned(), json!(products));
        obj.insert("status".to_owned(), json!(s.status.as_str()));
        if let Some(j) = s.justification {
            obj.insert("justification".to_owned(), json!(j));
        }
        if let Some(imp) = s.impact_statement {
            obj.insert("impact_statement".to_owned(), json!(imp));
        }
        out_stmts.push(serde_json::Value::Object(obj));
    }
    let doc = json!({
        "@context": OPENVEX_CONTEXT,
        "@id": doc_id,
        "author": author,
        "timestamp": timestamp.to_string(),
        "version": 1,
        "statements": out_stmts,
    });
    Ok(to_canonical_value_bytes(&doc)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openvex_exports_deterministically_and_requires_not_affected_justification() {
        let ts = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
        let missing = export_openvex(
            "urn:corro:vex:1",
            "corro",
            ts,
            &[VexStatement {
                vulnerability_id: "CVE-2026-1".to_owned(),
                products: vec!["pkg:cargo/foo@1.0.0".to_owned()],
                status: VexStatus::NotAffected,
                justification: None,
                impact_statement: None,
            }],
        );
        assert!(missing.is_err());

        let bytes = export_openvex(
            "urn:corro:vex:1",
            "corro",
            ts,
            &[VexStatement {
                vulnerability_id: "CVE-2026-1".to_owned(),
                products: vec!["pkg:cargo/foo@1.0.0".to_owned()],
                status: VexStatus::UnderInvestigation,
                justification: None,
                impact_statement: None,
            }],
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(OPENVEX_CONTEXT));
        assert!(text.contains("\"under_investigation\""));
    }
}
