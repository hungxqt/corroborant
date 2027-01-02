//! SPDX 3.0.1 JSON-LD export (`P1.5`, `C3`, deterministic canonical JSON).

use std::collections::{BTreeMap, BTreeSet};

use corro_model::{UtcTimestamp, to_canonical_value_bytes};
use serde_json::{Map, Value, json};

use crate::input::{Component, HashAlgorithm, Sbom};
use crate::{ExportError, normalise, serial};

/// Official SPDX 3.0.1 JSON-LD context IRI.
pub const SPDX_301_CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
/// SPDX 3.0.1 spec version string.
pub const SPDX_301_SPEC_VERSION: &str = "3.0.1";

const fn spdx3_hash_alg(algorithm: HashAlgorithm) -> Option<&'static str> {
    match algorithm {
        HashAlgorithm::Md5 => Some("md5"),
        HashAlgorithm::Sha1 => Some("sha1"),
        HashAlgorithm::Sha256 => Some("sha256"),
        HashAlgorithm::Sha384 => Some("sha384"),
        HashAlgorithm::Sha512 => Some("sha512"),
        HashAlgorithm::GoH1 => None,
    }
}

fn spdx_time(at: UtcTimestamp) -> String {
    let text = at.to_string();
    format!("{}Z", text.get(..19).unwrap_or(&text))
}

fn package_node(spdx_id: &str, component: &Component, creation_info_ref: &str) -> Value {
    let mut node = Map::new();
    node.insert("type".into(), json!("software_Package"));
    node.insert("spdxId".into(), json!(spdx_id));
    node.insert("creationInfo".into(), json!(creation_info_ref));
    node.insert("name".into(), json!(component.purl.package_name()));
    if let Some(version) = component.purl.version() {
        node.insert("software_packageVersion".into(), json!(version));
    }
    node.insert("software_packageUrl".into(), json!(component.purl.as_str()));
    node.insert("software_primaryPurpose".into(), json!("library"));
    let verified_using: Vec<Value> = component
        .checksums
        .iter()
        .filter_map(|c| {
            spdx3_hash_alg(c.algorithm).map(|alg| {
                json!({
                    "type": "Hash",
                    "algorithm": alg,
                    "hashValue": c.value,
                })
            })
        })
        .collect();
    if !verified_using.is_empty() {
        node.insert("verifiedUsing".into(), Value::Array(verified_using));
    }
    Value::Object(node)
}

/// Renders `sbom` as canonical SPDX 3.0.1 JSON-LD bytes.
pub fn render(sbom: &Sbom) -> Result<Vec<u8>, ExportError> {
    let (components, dependencies) = normalise(sbom)?;
    let serial_uuid = serial::uuid(&sbom.serial_seed);
    let ns = format!("urn:spdx:corro:{serial_uuid}");
    let creation_info_id = "_:creationinfo";
    let doc_id = format!("{ns}/document");
    let root_id = format!("{ns}/package/root");
    let tool_id = format!("{ns}/tool/{}", sbom.tool.name);
    let created = spdx_time(sbom.admitted_at);

    let mut graph = vec![
        json!({
            "@id": creation_info_id,
            "type": "CreationInfo",
            "specVersion": SPDX_301_SPEC_VERSION,
            "created": created,
            "createdBy": [tool_id],
            "createdUsing": [tool_id],
        }),
        json!({
            "type": "Tool",
            "spdxId": tool_id,
            "creationInfo": creation_info_id,
            "name": format!("{}/{}", sbom.tool.name, sbom.tool.version),
        }),
        json!({
            "type": "software_Package",
            "spdxId": root_id,
            "creationInfo": creation_info_id,
            "name": sbom.subject,
            "software_primaryPurpose": "application",
        }),
    ];

    let ids: BTreeMap<&str, String> = components
        .iter()
        .zip(1_usize..)
        .map(|(c, n)| (c.purl.as_str(), format!("{ns}/package/{n}")))
        .collect();

    for c in &components {
        if let Some(spdx_id) = ids.get(c.purl.as_str()) {
            graph.push(package_node(spdx_id, c, creation_info_id));
        }
    }

    let mut has_parent: BTreeSet<&str> = BTreeSet::new();
    let mut dep_map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for edge in &dependencies {
        if let (Some(from), Some(to)) =
            (ids.get(edge.parent.as_str()), ids.get(edge.child.as_str()))
        {
            has_parent.insert(edge.child.as_str());
            dep_map
                .entry(from.as_str())
                .or_default()
                .insert(to.as_str());
        }
    }

    let mut root_elements: Vec<String> = vec![root_id.clone()];
    for c in &components {
        if let Some(id) = ids.get(c.purl.as_str()) {
            root_elements.push(id.clone());
            if !has_parent.contains(c.purl.as_str()) {
                dep_map
                    .entry(root_id.as_str())
                    .or_default()
                    .insert(id.as_str());
            }
        }
    }

    for (idx, (from, tos)) in dep_map.into_iter().enumerate() {
        let rel_idx = idx + 1;
        let to_vec: Vec<&str> = tos.into_iter().collect();
        graph.push(json!({
            "type": "Relationship",
            "spdxId": format!("{ns}/relationship/{rel_idx}"),
            "creationInfo": creation_info_id,
            "from": from,
            "to": to_vec,
            "relationshipType": "dependsOn",
        }));
    }

    graph.push(json!({
        "type": "SpdxDocument",
        "spdxId": doc_id,
        "creationInfo": creation_info_id,
        "name": sbom.subject,
        "rootElement": root_elements,
    }));

    let doc = json!({
        "@context": SPDX_301_CONTEXT,
        "@graph": graph,
    });
    Ok(to_canonical_value_bytes(&doc)?)
}

#[cfg(test)]
mod tests {
    use corro_model::{Ecosystem, Purl, ScanRunId};

    use super::*;
    use crate::input::{Checksum, Dependency, HashAlgorithm, Origin, Tool};

    fn sample_sbom() -> Sbom {
        Sbom {
            subject: "sample-app".to_owned(),
            run: ScanRunId::parse("run-00000000000000000000000000000000").unwrap(),
            serial_seed: b"seed".to_vec(),
            admitted_at: UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap(),
            tool: Tool {
                name: "corro".to_owned(),
                version: "0.1.0-alpha.1".to_owned(),
            },
            components: vec![
                Component {
                    purl: Purl::new(Ecosystem::Cargo, "serde", Some("1.0.0")).unwrap(),
                    origin: Origin::Registry,
                    checksums: vec![Checksum {
                        algorithm: HashAlgorithm::Sha256,
                        value: "aa".repeat(32),
                    }],
                    checksum_withheld: false,
                    source_paths: vec!["Cargo.lock".to_owned()],
                },
                Component {
                    purl: Purl::new(Ecosystem::Cargo, "itoa", Some("1.0.0")).unwrap(),
                    origin: Origin::Registry,
                    checksums: vec![],
                    checksum_withheld: false,
                    source_paths: vec!["Cargo.lock".to_owned()],
                },
            ],
            dependencies: vec![Dependency {
                parent: Purl::new(Ecosystem::Cargo, "serde", Some("1.0.0")).unwrap(),
                child: Purl::new(Ecosystem::Cargo, "itoa", Some("1.0.0")).unwrap(),
            }],
        }
    }

    #[test]
    fn spdx301_renders_deterministically_with_context_and_graph() {
        let s1 = sample_sbom();
        let mut s2 = sample_sbom();
        s2.components.reverse();
        let a = render(&s1).unwrap();
        let b = render(&s2).unwrap();
        assert_eq!(a, b);
        let parsed: Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(parsed["@context"], SPDX_301_CONTEXT);
        let graph = parsed["@graph"].as_array().unwrap();
        assert!(graph.iter().any(|n| n["type"] == "SpdxDocument"));
        assert!(
            graph
                .iter()
                .any(|n| n["type"] == "software_Package" && n["name"] == "serde")
        );
        assert!(
            graph
                .iter()
                .any(|n| n["type"] == "Relationship" && n["relationshipType"] == "dependsOn")
        );
    }
}
