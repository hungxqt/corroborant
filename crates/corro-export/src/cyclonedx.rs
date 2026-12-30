//! CycloneDX 1.7 and 1.6 JSON.
//!
//! Layout:
//!
//! - `metadata.timestamp` is the admission time of the run;
//! - `metadata.component` is the scanned project, which depends on every
//!   component that no other component depends on;
//! - each component has `bom-ref` = `purl` = its canonical Package-URL;
//! - Go `h1` checksums, which are not hex digests, go into a property;
//! - every component appears in `dependencies`, with an empty `dependsOn`
//!   when it has no dependencies, as the specification asks.

use std::collections::{BTreeMap, BTreeSet};

use corro_model::to_canonical_value_bytes;
use serde_json::{Map, Value, json};

use crate::input::{Component, HashAlgorithm, Sbom};
use crate::{ExportError, normalise, serial};

/// `bom-ref` of the scanned project.
pub const SUBJECT_REF: &str = "corroborant:subject";

/// Property names used in CycloneDX documents.
pub mod properties {
    /// The scan run identifier (metadata).
    pub const SCAN_RUN: &str = "corroborant:scan-run";
    /// Where the component's content comes from.
    pub const ORIGIN: &str = "corroborant:origin";
    /// A lockfile that declares the component.
    pub const SOURCE_PATH: &str = "corroborant:source-path";
    /// Lockfiles disagreed on the checksum, so none is reported (INV-17).
    pub const CHECKSUM_WITHHELD: &str = "corroborant:checksum-withheld";
    /// A Go module `h1` checksum.
    pub const GO_H1: &str = "corroborant:go-h1";
}

/// CycloneDX specification versions written in P0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecVersion {
    /// CycloneDX 1.7 (the default).
    V1_7,
    /// CycloneDX 1.6.
    V1_6,
}

impl SpecVersion {
    /// The `specVersion` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_7 => "1.7",
            Self::V1_6 => "1.6",
        }
    }
}

const fn hash_alg(algorithm: HashAlgorithm) -> Option<&'static str> {
    match algorithm {
        HashAlgorithm::Md5 => Some("MD5"),
        HashAlgorithm::Sha1 => Some("SHA-1"),
        HashAlgorithm::Sha256 => Some("SHA-256"),
        HashAlgorithm::Sha384 => Some("SHA-384"),
        HashAlgorithm::Sha512 => Some("SHA-512"),
        HashAlgorithm::GoH1 => None,
    }
}

fn property(name: &str, value: &str) -> Value {
    json!({"name": name, "value": value})
}

fn component(component: &Component) -> Value {
    let purl = &component.purl;
    let mut out = Map::new();
    out.insert("type".into(), json!("library"));
    out.insert("bom-ref".into(), json!(purl.as_str()));
    if let Some(namespace) = purl.namespace() {
        out.insert("group".into(), json!(namespace));
    }
    out.insert("name".into(), json!(purl.name()));
    if let Some(version) = purl.version() {
        out.insert("version".into(), json!(version));
    }
    out.insert("purl".into(), json!(purl.as_str()));
    let mut hashes = Vec::new();
    let mut props = vec![property(properties::ORIGIN, component.origin.code())];
    for checksum in &component.checksums {
        match hash_alg(checksum.algorithm) {
            Some(alg) => hashes.push(json!({"alg": alg, "content": checksum.value})),
            None => props.push(property(
                properties::GO_H1,
                &format!("h1:{}", checksum.value),
            )),
        }
    }
    if component.checksum_withheld {
        props.push(property(properties::CHECKSUM_WITHHELD, "true"));
    }
    for path in &component.source_paths {
        props.push(property(properties::SOURCE_PATH, path));
    }
    if !hashes.is_empty() {
        out.insert("hashes".into(), Value::Array(hashes));
    }
    out.insert("properties".into(), Value::Array(props));
    Value::Object(out)
}

/// Writes `sbom` as CycloneDX JSON of the given version.
pub fn render(sbom: &Sbom, version: SpecVersion) -> Result<Vec<u8>, ExportError> {
    let (components, dependencies) = normalise(sbom)?;
    let mut depends_on: BTreeMap<&str, BTreeSet<&str>> = components
        .iter()
        .map(|c| (c.purl.as_str(), BTreeSet::new()))
        .collect();
    let mut children: BTreeSet<&str> = BTreeSet::new();
    for edge in &dependencies {
        children.insert(edge.child.as_str());
        if let Some(set) = depends_on.get_mut(edge.parent.as_str()) {
            set.insert(edge.child.as_str());
        }
    }
    let roots: Vec<&str> = components
        .iter()
        .map(|c| c.purl.as_str())
        .filter(|purl| !children.contains(purl))
        .collect();
    let mut graph = vec![json!({"ref": SUBJECT_REF, "dependsOn": roots})];
    graph.extend(
        depends_on
            .iter()
            .map(|(purl, set)| json!({"ref": purl, "dependsOn": set.iter().collect::<Vec<_>>()})),
    );
    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": version.as_str(),
        "serialNumber": serial::serial_number(&sbom.run_manifest),
        "version": 1,
        "metadata": {
            "timestamp": sbom.admitted_at.to_string(),
            "tools": {"components": [{
                "type": "application",
                "name": sbom.tool.name,
                "version": sbom.tool.version,
            }]},
            "component": {"type": "application", "bom-ref": SUBJECT_REF, "name": sbom.subject},
            "properties": [property(properties::SCAN_RUN, sbom.run.as_str())],
        },
        "components": components.iter().map(component).collect::<Vec<_>>(),
        "dependencies": graph,
    });
    Ok(to_canonical_value_bytes(&document)?)
}
