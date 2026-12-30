//! SPDX 2.3 JSON.
//!
//! Layout:
//!
//! - the document describes one root package, the scanned project, which
//!   depends on every component that no other component depends on;
//! - component packages are numbered `SPDXRef-Package-<n>` in Package-URL
//!   order and carry the Package-URL as a `PACKAGE-MANAGER` external reference;
//! - `created` is the admission time of the run, to the second, in the form
//!   `YYYY-MM-DDThh:mm:ssZ` that SPDX requires;
//! - `documentNamespace` is `urn:uuid:` with the run's SBOM serial UUID;
//! - checksums SPDX cannot name (Go `h1`) are left out; the download location
//!   is `NOASSERTION`, because P0 does not resolve it.

use std::collections::{BTreeMap, BTreeSet};

use corro_model::{UtcTimestamp, to_canonical_value_bytes};
use serde_json::{Map, Value, json};

use crate::input::{Component, HashAlgorithm, Sbom};
use crate::{ExportError, normalise, serial};

/// SPDX identifier of the document.
pub const DOCUMENT_ID: &str = "SPDXRef-DOCUMENT";
/// SPDX identifier of the scanned project.
pub const ROOT_ID: &str = "SPDXRef-Root";

const NOASSERTION: &str = "NOASSERTION";

const fn checksum_algorithm(algorithm: HashAlgorithm) -> Option<&'static str> {
    match algorithm {
        HashAlgorithm::Md5 => Some("MD5"),
        HashAlgorithm::Sha1 => Some("SHA1"),
        HashAlgorithm::Sha256 => Some("SHA256"),
        HashAlgorithm::Sha384 => Some("SHA384"),
        HashAlgorithm::Sha512 => Some("SHA512"),
        HashAlgorithm::GoH1 => None,
    }
}

/// `YYYY-MM-DDThh:mm:ssZ`: the canonical text without the fractional seconds.
fn spdx_time(at: UtcTimestamp) -> String {
    let text = at.to_string();
    format!("{}Z", text.get(..19).unwrap_or(&text))
}

fn package(id: &str, component: &Component) -> Value {
    let purl = &component.purl;
    let mut out = Map::new();
    out.insert("SPDXID".into(), json!(id));
    out.insert("name".into(), json!(purl.package_name()));
    if let Some(version) = purl.version() {
        out.insert("versionInfo".into(), json!(version));
    }
    out.insert("downloadLocation".into(), json!(NOASSERTION));
    out.insert("filesAnalyzed".into(), json!(false));
    out.insert("primaryPackagePurpose".into(), json!("LIBRARY"));
    let checksums: Vec<Value> = component
        .checksums
        .iter()
        .filter_map(|checksum| {
            checksum_algorithm(checksum.algorithm)
                .map(|alg| json!({"algorithm": alg, "checksumValue": checksum.value}))
        })
        .collect();
    if !checksums.is_empty() {
        out.insert("checksums".into(), Value::Array(checksums));
    }
    out.insert(
        "externalRefs".into(),
        json!([{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl.as_str(),
        }]),
    );
    Value::Object(out)
}

fn relationship(from: &str, kind: &str, to: &str) -> Value {
    json!({"spdxElementId": from, "relationshipType": kind, "relatedSpdxElement": to})
}

/// Writes `sbom` as SPDX 2.3 JSON.
pub fn render(sbom: &Sbom) -> Result<Vec<u8>, ExportError> {
    let (components, dependencies) = normalise(sbom)?;
    let ids: BTreeMap<&str, String> = components
        .iter()
        .zip(1_usize..)
        .map(|(c, n)| (c.purl.as_str(), format!("SPDXRef-Package-{n}")))
        .collect();
    let mut packages = vec![json!({
        "SPDXID": ROOT_ID,
        "name": sbom.subject,
        "downloadLocation": NOASSERTION,
        "filesAnalyzed": false,
        "primaryPackagePurpose": "APPLICATION",
    })];
    for component in &components {
        if let Some(id) = ids.get(component.purl.as_str()) {
            packages.push(package(id, component));
        }
    }
    let children: BTreeSet<&str> = dependencies.iter().map(|e| e.child.as_str()).collect();
    let mut relationships = vec![relationship(DOCUMENT_ID, "DESCRIBES", ROOT_ID)];
    for component in &components {
        if !children.contains(component.purl.as_str())
            && let Some(id) = ids.get(component.purl.as_str())
        {
            relationships.push(relationship(ROOT_ID, "DEPENDS_ON", id));
        }
    }
    for edge in &dependencies {
        if let (Some(parent), Some(child)) =
            (ids.get(edge.parent.as_str()), ids.get(edge.child.as_str()))
        {
            relationships.push(relationship(parent, "DEPENDS_ON", child));
        }
    }
    let document = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": DOCUMENT_ID,
        "name": sbom.subject,
        "documentNamespace": format!("urn:uuid:{}", serial::uuid(&sbom.run_manifest)),
        "creationInfo": {
            "created": spdx_time(sbom.admitted_at),
            "creators": [format!("Tool: {}-{}", sbom.tool.name, sbom.tool.version)],
        },
        "packages": packages,
        "relationships": relationships,
    });
    Ok(to_canonical_value_bytes(&document)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_drops_the_fraction() {
        let at = UtcTimestamp::parse_canonical("2027-01-04T09:30:00.123456Z").unwrap();
        assert_eq!(spdx_time(at), "2027-01-04T09:30:00Z");
    }
}
