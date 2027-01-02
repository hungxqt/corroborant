//! `cargo xtask sbom-bundle --out <dir>`: deterministic workspace runtime SBOM
//! generator producing CycloneDX 1.7 and SPDX 2.3 JSON covering:
//! - All 3 product binaries (`corro`, `corro-server`, `corro-agent`)
//! - Both WASM plugins (`corro-engine-sca`, `corro-engine-static`)
//! - Resolved runtime Rust crates reachable via normal/build edges (excluding `xtask` & dev-only crates)
//! - Non-dev `web/` npm runtime dependencies from `web/package-lock.json`
//!
//! Zero network access and zero wall-clock timestamps; outputs are byte-deterministic
//! for identical `Cargo.lock`, `Cargo.toml`, and `web/package-lock.json`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::dist::PRODUCTS;
use crate::plugins::hex;
use crate::trust_verify::REQUIRED_PLUGINS;

/// Deterministic package metadata extracted from Cargo or npm lockfiles.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ComponentRecord {
    /// Package name.
    pub name: String,
    /// Resolved version string.
    pub version: String,
    /// Ecosystem (`cargo` or `npm`).
    pub ecosystem: String,
    /// Package URL (purl).
    pub purl: String,
    /// SPDX license expression when declared.
    pub license: Option<String>,
    /// Component type (`application` or `library`).
    pub kind: String,
}

fn deterministic_uuid(seed_hex: &str) -> String {
    let b = &seed_hex[..32];
    format!(
        "{}-{}-5{}-a{}-{}",
        &b[0..8],
        &b[8..12],
        &b[13..16],
        &b[17..20],
        &b[20..32]
    )
}

fn spdx_id(prefix: &str, name: &str, version: &str, idx: usize) -> String {
    let clean: String = format!("{name}-{version}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("SPDXRef-{prefix}-{idx}-{clean}")
}

/// Collects product/plugin roots and all runtime Rust crates via `cargo metadata` JSON.
pub fn collect_cargo_runtime_components(metadata: &Value) -> Result<Vec<ComponentRecord>, String> {
    let pkgs = metadata
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("cargo metadata missing packages array")?;
    let mut pkg_by_id: BTreeMap<&str, &Value> = BTreeMap::new();
    let mut roots: Vec<&str> = Vec::new();
    let root_names: BTreeSet<&str> = PRODUCTS
        .iter()
        .copied()
        .chain(REQUIRED_PLUGINS.iter().copied())
        .collect();

    for p in pkgs {
        let Some(id) = p.get("id").and_then(Value::as_str) else {
            continue;
        };
        pkg_by_id.insert(id, p);
        if let Some(name) = p.get("name").and_then(Value::as_str)
            && root_names.contains(name)
        {
            roots.push(id);
        }
    }

    let nodes = metadata
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
        .ok_or("cargo metadata missing resolve.nodes (do not pass --no-deps)")?;
    let mut deps_by_id: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in nodes {
        let Some(id) = node.get("id").and_then(Value::as_str) else {
            continue;
        };
        let mut children = Vec::new();
        if let Some(deps) = node.get("deps").and_then(Value::as_array) {
            for d in deps {
                let Some(child_id) = d.get("pkg").and_then(Value::as_str) else {
                    continue;
                };
                let is_runtime = d
                    .get("dep_kinds")
                    .and_then(Value::as_array)
                    .map(|kinds| {
                        kinds.iter().any(|dk| {
                            matches!(dk.get("kind").and_then(Value::as_str), None | Some("build"))
                        })
                    })
                    .unwrap_or(true);
                if is_runtime {
                    children.push(child_id);
                }
            }
        }
        deps_by_id.insert(id, children);
    }

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    roots.sort();
    for r in roots {
        if visited.insert(r) {
            queue.push_back(r);
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(children) = deps_by_id.get(cur) {
            for &child in children {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }

    let mut out = BTreeSet::new();
    for id in visited {
        let Some(p) = pkg_by_id.get(id) else {
            continue;
        };
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(version) = p.get("version").and_then(Value::as_str) else {
            continue;
        };
        if name == "xtask" {
            continue;
        }
        let kind = if PRODUCTS.contains(&name) || REQUIRED_PLUGINS.contains(&name) {
            "application"
        } else {
            "library"
        };
        let license = p.get("license").and_then(Value::as_str).map(str::to_owned);
        out.insert(ComponentRecord {
            name: name.to_owned(),
            version: version.to_owned(),
            ecosystem: "cargo".to_owned(),
            purl: format!("pkg:cargo/{name}@{version}"),
            license,
            kind: kind.to_owned(),
        });
    }
    Ok(out.into_iter().collect())
}

/// Collects non-dev runtime npm dependencies from `web/package-lock.json` (`lockfileVersion >= 2`).
pub fn collect_web_runtime_components(
    package_lock: &Value,
) -> Result<Vec<ComponentRecord>, String> {
    let packages = package_lock
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("web/package-lock.json missing packages map")?;
    let mut out = BTreeSet::new();
    for (key, entry) in packages {
        if key.is_empty() {
            continue;
        }
        if entry.get("dev").and_then(Value::as_bool) == Some(true)
            || entry.get("devOptional").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let Some(version) = entry.get("version").and_then(Value::as_str) else {
            continue;
        };
        let name = if let Some(n) = entry.get("name").and_then(Value::as_str) {
            n.to_owned()
        } else if let Some(idx) = key.rfind("node_modules/") {
            key[idx + "node_modules/".len()..].to_owned()
        } else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let purl_name = name.replace('@', "%40");
        let license = entry
            .get("license")
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.insert(ComponentRecord {
            name,
            version: version.to_owned(),
            ecosystem: "npm".to_owned(),
            purl: format!("pkg:npm/{purl_name}@{version}"),
            license,
            kind: "library".to_owned(),
        });
    }
    Ok(out.into_iter().collect())
}

/// Builds deterministic CycloneDX 1.7 and SPDX 2.3 JSON documents from resolved records.
pub fn render_sboms(
    workspace_version: &str,
    cargo_components: &[ComponentRecord],
    web_components: &[ComponentRecord],
) -> (Value, Value) {
    let mut all: Vec<ComponentRecord> =
        Vec::with_capacity(cargo_components.len() + web_components.len());
    all.extend_from_slice(cargo_components);
    all.extend_from_slice(web_components);
    all.sort();
    all.dedup();

    let mut hasher = Sha256::new();
    hasher.update(b"corroborant-sbom-v1\n");
    hasher.update(workspace_version.as_bytes());
    hasher.update(b"\n");
    for c in &all {
        hasher.update(c.purl.as_bytes());
        hasher.update(b"\n");
    }
    let digest_hex = hex(&hasher.finalize());
    let serial_uuid = deterministic_uuid(&digest_hex);

    let cdx_components: Vec<Value> = all
        .iter()
        .map(|c| {
            let mut obj = serde_json::Map::new();
            obj.insert("type".to_owned(), Value::String(c.kind.clone()));
            obj.insert("bom-ref".to_owned(), Value::String(c.purl.clone()));
            obj.insert("name".to_owned(), Value::String(c.name.clone()));
            obj.insert("version".to_owned(), Value::String(c.version.clone()));
            obj.insert("purl".to_owned(), Value::String(c.purl.clone()));
            if let Some(lic) = &c.license {
                obj.insert("licenses".to_owned(), json!([{ "expression": lic }]));
            }
            obj.insert(
                "properties".to_owned(),
                json!([{ "name": "corro:ecosystem", "value": c.ecosystem }]),
            );
            Value::Object(obj)
        })
        .collect();

    let cdx = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": format!("urn:uuid:{serial_uuid}"),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "corroborant",
                "version": workspace_version,
                "purl": format!("pkg:generic/corroborant@{workspace_version}")
            }
        },
        "components": cdx_components,
    });

    let root_spdx = "SPDXRef-DOCUMENT";
    let pkg_spdx = "SPDXRef-Product-corroborant";
    let mut spdx_packages = vec![json!({
        "SPDXID": pkg_spdx,
        "name": "corroborant",
        "versionInfo": workspace_version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "licenseConcluded": "Apache-2.0",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": format!("pkg:generic/corroborant@{workspace_version}")
        }]
    })];
    let mut relationships = vec![json!({
        "spdxElementId": root_spdx,
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": pkg_spdx
    })];
    for (idx, c) in all.iter().enumerate() {
        let id = spdx_id(&c.ecosystem, &c.name, &c.version, idx);
        spdx_packages.push(json!({
            "SPDXID": id,
            "name": c.name,
            "versionInfo": c.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": c.license.as_deref().unwrap_or("NOASSERTION"),
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": c.purl
            }]
        }));
        relationships.push(json!({
            "spdxElementId": pkg_spdx,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": id
        }));
    }

    let spdx = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": root_spdx,
        "name": format!("corroborant-{workspace_version}"),
        "documentNamespace": format!("https://github.com/hungxqt/corroborant/spdx/{workspace_version}/{serial_uuid}"),
        "creationInfo": {
            "created": "1970-01-01T00:00:00Z",
            "creators": ["Tool: corro-xtask-sbom-bundle"]
        },
        "packages": spdx_packages,
        "relationships": relationships,
    });

    (cdx, spdx)
}

/// Generates `corroborant-workspace.{cdx,spdx}.json` under `out_dir`.
pub fn generate_bundle(root: &Path, out_dir: &Path) -> Result<(PathBuf, PathBuf, usize), String> {
    let ws_ver = crate::migrations::workspace_version(root)?;
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .map_err(|e| format!("failed invoking cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let meta: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid cargo metadata JSON: {e}"))?;
    let cargo_components = collect_cargo_runtime_components(&meta)?;

    let lock_path = root.join("web/package-lock.json");
    let web_components = if lock_path.is_file() {
        let bytes = fs::read(&lock_path)
            .map_err(|e| format!("cannot read {}: {e}", lock_path.display()))?;
        let lock_val: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid web/package-lock.json: {e}"))?;
        collect_web_runtime_components(&lock_val)?
    } else {
        return Err(format!("missing {}", lock_path.display()));
    };

    let (cdx, spdx) = render_sboms(&ws_ver, &cargo_components, &web_components);
    let total = cdx["components"].as_array().map_or(0, Vec::len);
    fs::create_dir_all(out_dir).map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;
    let cdx_path = out_dir.join("corroborant-workspace.cdx.json");
    let spdx_path = out_dir.join("corroborant-workspace.spdx.json");
    fs::write(
        &cdx_path,
        serde_json::to_string_pretty(&cdx).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write {}: {e}", cdx_path.display()))?;
    fs::write(
        &spdx_path,
        serde_json::to_string_pretty(&spdx).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write {}: {e}", spdx_path.display()))?;
    Ok((cdx_path, spdx_path, total))
}

/// CLI entrypoint for `cargo xtask sbom-bundle --out <dir>`.
pub fn run_cli(root: &Path, args: &[&str]) -> Result<String, String> {
    let out_dir = match args {
        ["--out", dir] => Path::new(dir),
        _ => return Err("usage: cargo xtask sbom-bundle --out <dir>".to_owned()),
    };
    let (cdx, spdx, total) = generate_bundle(root, out_dir)?;
    Ok(format!(
        "sbom-bundle: wrote {} and {} ({total} runtime components)",
        cdx.display(),
        spdx.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_dev_deps_and_includes_products_plugins_and_web_runtime() {
        let meta = json!({
            "packages": [
                {"id": "p1", "name": "corro", "version": "0.1.0", "license": "Apache-2.0"},
                {"id": "p2", "name": "corro-server", "version": "0.1.0", "license": "Apache-2.0"},
                {"id": "p3", "name": "corro-agent", "version": "0.1.0", "license": "Apache-2.0"},
                {"id": "p4", "name": "corro-engine-sca", "version": "0.1.0", "license": "MIT OR Apache-2.0"},
                {"id": "p5", "name": "corro-engine-static", "version": "0.1.0", "license": "MIT OR Apache-2.0"},
                {"id": "p6", "name": "axum", "version": "0.8.9", "license": "MIT"},
                {"id": "p7", "name": "proptest", "version": "1.12.0", "license": "MIT"}
            ],
            "resolve": {
                "nodes": [
                    {"id": "p1", "deps": [{"pkg": "p7", "dep_kinds": [{"kind": "dev"}]}]},
                    {"id": "p2", "deps": [{"pkg": "p6", "dep_kinds": [{"kind": null}]}]},
                    {"id": "p3", "deps": []},
                    {"id": "p4", "deps": []},
                    {"id": "p5", "deps": []},
                    {"id": "p6", "deps": []},
                    {"id": "p7", "deps": []}
                ]
            }
        });
        let cargo = collect_cargo_runtime_components(&meta).unwrap();
        let names: BTreeSet<&str> = cargo.iter().map(|c| c.name.as_str()).collect();
        for req in [
            "corro",
            "corro-server",
            "corro-agent",
            "corro-engine-sca",
            "corro-engine-static",
            "axum",
        ] {
            assert!(names.contains(req), "missing {req}: {names:?}");
        }
        assert!(!names.contains("proptest"), "dev-only dep leaked into SBOM");

        let lock = json!({
            "packages": {
                "": {"name": "corroborant-web", "version": "0.1.0"},
                "node_modules/react": {"version": "19.0.0", "license": "MIT"},
                "node_modules/vite": {"version": "6.2.0", "dev": true, "license": "MIT"}
            }
        });
        let web = collect_web_runtime_components(&lock).unwrap();
        assert_eq!(web.len(), 1);
        assert_eq!(web[0].name, "react");

        let (cdx1, spdx1) = render_sboms("0.1.0", &cargo, &web);
        let (cdx2, spdx2) = render_sboms("0.1.0", &cargo, &web);
        assert_eq!(cdx1, cdx2);
        assert_eq!(spdx1, spdx2);
        assert_eq!(cdx1["bomFormat"], "CycloneDX");
        assert_eq!(spdx1["spdxVersion"], "SPDX-2.3");
    }
}
