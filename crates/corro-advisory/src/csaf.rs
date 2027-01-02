//! CSAF 2.0 advisory document parser, union/alias normalization, and
//! conservative signed-retraction verification (`P2.1`, `C4`, `INV-18..INV-23`).

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Normalized CSAF 2.0 advisory entry extracted without network access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsafAdvisory {
    /// Tracking identifier (e.g. `CSAF-2026-0001`).
    pub tracking_id: String,
    /// Document status (`final`, `interim`, `draft`, `retracted`).
    pub status: String,
    /// Monotonic revision version string.
    pub version: String,
    /// Known aliases (CVEs / GHSAs), sorted and deduplicated.
    pub aliases: Vec<String>,
    /// Affected package PURLs collected across product tree + vulnerabilities (`INV-18`).
    pub affected_purls: Vec<String>,
    /// Whether this document explicitly signals a retraction (`INV-19`).
    pub retracted: bool,
}

/// Errors parsing CSAF documents.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CsafError {
    /// Malformed JSON payload.
    #[error("invalid CSAF JSON: {0}")]
    Json(String),
    /// Missing required CSAF 2.0 document tracking fields.
    #[error("missing required CSAF field: {0}")]
    MissingField(&'static str),
}

fn collect_purls(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            if let Some(p) = map.get("purl").and_then(Value::as_str)
                && p.starts_with("pkg:")
            {
                out.insert(p.to_owned());
            }
            for v in map.values() {
                collect_purls(v, out);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_purls(v, out);
            }
        }
        _ => {}
    }
}

/// Parses a CSAF 2.0 JSON document into normalized [`CsafAdvisory`] records.
/// Never infers retraction from missing entries or partial sync (`INV-19`).
pub fn parse_csaf_document(bytes: &[u8]) -> Result<Vec<CsafAdvisory>, CsafError> {
    let root: Value = serde_json::from_slice(bytes).map_err(|e| CsafError::Json(e.to_string()))?;
    let doc = root
        .get("document")
        .ok_or(CsafError::MissingField("document"))?;
    let tracking = doc
        .get("tracking")
        .ok_or(CsafError::MissingField("document.tracking"))?;
    let tracking_id = tracking
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(CsafError::MissingField("document.tracking.id"))?
        .to_owned();
    let status = tracking
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("final")
        .to_ascii_lowercase();
    let version = tracking
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("1")
        .to_owned();

    let mut global_purls = BTreeSet::new();
    if let Some(tree) = root.get("product_tree") {
        collect_purls(tree, &mut global_purls);
    }

    let vulns = root
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if vulns.is_empty() {
        return Ok(vec![CsafAdvisory {
            tracking_id,
            retracted: status == "retracted",
            status,
            version,
            aliases: Vec::new(),
            affected_purls: global_purls.into_iter().collect(),
        }]);
    }

    let mut out = Vec::with_capacity(vulns.len());
    for v in vulns {
        let mut aliases = BTreeSet::new();
        if let Some(cve) = v.get("cve").and_then(Value::as_str) {
            aliases.insert(cve.to_owned());
        }
        if let Some(ids) = v.get("ids").and_then(Value::as_array) {
            for item in ids {
                if let Some(txt) = item.get("text").and_then(Value::as_str) {
                    aliases.insert(txt.to_owned());
                }
            }
        }
        let mut purls = global_purls.clone();
        collect_purls(&v, &mut purls);
        let id = v
            .get("cve")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| tracking_id.clone());
        out.push(CsafAdvisory {
            tracking_id: id,
            retracted: status == "retracted",
            status: status.clone(),
            version: version.clone(),
            aliases: aliases.into_iter().collect(),
            affected_purls: purls.into_iter().collect(),
        });
    }
    Ok(out)
}

/// Verifies a signed retraction envelope strictly (`INV-19`).
/// Retractions missing a valid Ed25519 signature over `(source_id, advisory_id, revision, reason)`
/// or belonging to a mismatched namespace are rejected.
pub fn verify_signed_retraction(
    expected_source: &str,
    source_id: &str,
    advisory_id: &str,
    revision: &str,
    reason: &str,
    public_key: &[u8; 32],
    signature: &[u8],
) -> bool {
    if expected_source != source_id || advisory_id.trim().is_empty() || reason.trim().is_empty() {
        return false;
    }
    let Ok(sig_arr): Result<[u8; 64], _> = signature.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let msg = format!("CORRO-RETRACT-V1\n{source_id}\n{advisory_id}\n{revision}\n{reason}");
    vk.verify(msg.as_bytes(), &sig).is_ok()
}

/// Computes the union of affected PURLs across multiple advisory revisions (`INV-18`).
pub fn union_affected_purls(advisories: &[CsafAdvisory]) -> Vec<String> {
    let mut all = BTreeSet::new();
    for a in advisories {
        for p in &a.affected_purls {
            all.insert(p.clone());
        }
    }
    all.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    #[test]
    fn parses_csaf_unions_purls_and_enforces_signed_retraction() {
        let doc = br#"{
            "document": {
                "category": "csaf_vex",
                "tracking": { "id": "CSAF-2026-1", "status": "final", "version": "2" }
            },
            "product_tree": {
                "branches": [{ "product": { "product_identification_helper": { "purl": "pkg:cargo/demo@1.0.0" } } }]
            },
            "vulnerabilities": [{
                "cve": "CVE-2026-9999",
                "ids": [{ "system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc" }]
            }]
        }"#;
        let parsed = parse_csaf_document(doc).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].tracking_id, "CVE-2026-9999");
        assert!(!parsed[0].retracted);
        assert!(
            parsed[0]
                .aliases
                .contains(&"GHSA-aaaa-bbbb-cccc".to_owned())
        );
        assert_eq!(parsed[0].affected_purls, vec!["pkg:cargo/demo@1.0.0"]);

        let sk = SigningKey::from_bytes(&[7_u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let msg = "CORRO-RETRACT-V1\ncsaf-vendor\nCVE-2026-9999\n3\nwithdrawn upstream";
        let sig = sk.sign(msg.as_bytes()).to_bytes();
        assert!(verify_signed_retraction(
            "csaf-vendor",
            "csaf-vendor",
            "CVE-2026-9999",
            "3",
            "withdrawn upstream",
            &pk,
            &sig
        ));
        assert!(!verify_signed_retraction(
            "other-vendor",
            "csaf-vendor",
            "CVE-2026-9999",
            "3",
            "withdrawn upstream",
            &pk,
            &sig
        ));
    }
}
