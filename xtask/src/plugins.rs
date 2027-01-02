//! `cargo xtask build-plugins [--dev-key]`: builds the first-party analyzer component, checks it
//! against the `corroborant:sca` WIT contract and writes a plugin bundle:
//!
//! ```text
//! <target>/plugins/corro-engine-sca/component.wasm
//! <target>/plugins/corro-engine-sca/manifest.json   JCS, corro.plugin-manifest/v1
//! <target>/plugins/corro-engine-sca/manifest.sig    JCS, corro.plugin-signatures/v1 (--dev-key)
//! ```
//!
//! Release bundles are signed offline on a hardware token (decision 0002), so without
//! `--dev-key` the bundle is written unsigned and the digest to sign is printed. With
//! `--dev-key` the bundle is signed with a development key kept in `<target>/dev-keys/`, which
//! also receives a one-entry trusted-key list for that key. A development key is never trusted
//! by a release configuration.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// The plugin bundle's name and the crate it is built from.
pub const PLUGIN_NAME: &str = "corro-engine-sca";
/// The WIT contract the analyzer implements.
pub const CONTRACT: &str = "corroborant:sca@0.1.0";
/// The tool family the analyzer belongs to (INV-7).
pub const TOOL_FAMILY: &str = "sca";
/// Schema of `manifest.json`.
pub const MANIFEST_SCHEMA: &str = "corro.plugin-manifest/v1";
/// Schema of `manifest.sig`.
pub const SIGNATURES_SCHEMA: &str = "corro.plugin-signatures/v1";
/// Schema of a trusted-key list.
pub const TRUSTED_KEYS_SCHEMA: &str = "corro.trusted-keys/v1";
/// Hash domain of the signed manifest digest.
pub const MANIFEST_DOMAIN: &str = "corro.plugin-manifest.v1";
/// Hash domain of the signed default retention policy digest (decision 0002).
pub const RETENTION_POLICY_DOMAIN: &str = "corro.retention-policy.v1";

/// Supported plugin contracts built and signed by `cargo xtask build-plugins`.
#[derive(Debug, Clone, Copy)]
struct PluginSpec {
    package: &'static str,
    wasm_filename: &'static str,
    contract: &'static str,
    tool_family: &'static str,
    types_import: &'static str,
    world_header: &'static str,
    wit_dir: &'static str,
}

const PLUGINS: &[PluginSpec] = &[
    PluginSpec {
        package: PLUGIN_NAME,
        wasm_filename: "corro_engine_sca.wasm",
        contract: CONTRACT,
        tool_family: TOOL_FAMILY,
        types_import: "corroborant:sca/types@0.1.0",
        world_header: "world sca-analyzer {",
        wit_dir: "crates/corro-plugin-sdk/wit",
    },
    PluginSpec {
        package: STATIC_PLUGIN_NAME,
        wasm_filename: "corro_engine_static.wasm",
        contract: STATIC_CONTRACT,
        tool_family: STATIC_TOOL_FAMILY,
        types_import: "corroborant:static-analysis/types@0.1.0",
        world_header: "world static-analyzer {",
        wit_dir: "crates/corro-plugin-sdk/wit-static",
    },
];

/// The first-party static analyzer bundle name and crate (P1.5).
pub const STATIC_PLUGIN_NAME: &str = "corro-engine-static";
/// The WIT contract the static analyzer implements.
pub const STATIC_CONTRACT: &str = "corroborant:static-analysis@0.1.0";
/// The tool family of static analyzers.
pub const STATIC_TOOL_FAMILY: &str = "static";

/// The fields of `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Bundle name.
    pub name: String,
    /// Plugin version.
    pub version: String,
    /// WIT contract string.
    pub contract: String,
    /// Tool family string.
    pub tool_family: String,
    /// SHA-256 of `component.wasm`, lowercase hex.
    pub component_sha256: String,
}

impl Manifest {
    /// The canonical (RFC 8785) encoding. Every value is a plain ASCII string, so the keys are
    /// written in sorted order without whitespace.
    pub fn to_canonical_json(&self) -> Result<String, String> {
        let fields = [
            (
                "component_sha256",
                format!("sha256:{}", self.component_sha256),
            ),
            ("contract", self.contract.clone()),
            ("name", self.name.clone()),
            ("schema", MANIFEST_SCHEMA.to_owned()),
            ("tool_family", self.tool_family.clone()),
            ("version", self.version.clone()),
        ];
        let mut json = String::from("{");
        for (index, (key, value)) in fields.iter().enumerate() {
            if index > 0 {
                json.push(',');
            }
            let _ = write!(json, "\"{key}\":{}", plain_string(value)?);
        }
        json.push('}');
        Ok(json)
    }
}

/// A JSON string for printable ASCII without `"` or `\`, which needs no escaping in RFC 8785.
fn plain_string(value: &str) -> Result<String, String> {
    if value
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
    {
        Ok(format!("\"{value}\""))
    } else {
        Err(format!(
            "manifest value {value:?} is not plain printable ASCII"
        ))
    }
}

/// `SHA-256("CORRO-H1" || u16_be(len(domain)) || domain || u64_be(len(payload)) || payload)`.
pub fn framed_sha256(domain: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"CORRO-H1");
    hasher.update((domain.len() as u16).to_be_bytes());
    hasher.update(domain.as_bytes());
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Lowercase or uppercase hex of exactly `N` bytes, surrounding whitespace ignored.
pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.trim();
    if text.len() != N * 2 {
        return None;
    }
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

/// `manifest.sig`: one signature per key over the framed manifest digest.
pub fn signatures_json(manifest_json: &[u8], keys: &[&SigningKey]) -> String {
    let digest = framed_sha256(MANIFEST_DOMAIN, manifest_json);
    let mut entries: Vec<(String, String)> = keys
        .iter()
        .map(|key| {
            (
                hex(&key.verifying_key().to_bytes()),
                hex(&key.sign(&digest).to_bytes()),
            )
        })
        .collect();
    entries.sort();
    let list: Vec<String> = entries
        .iter()
        .map(|(key, signature)| {
            format!("{{\"public_key\":\"{key}\",\"signature\":\"{signature}\"}}")
        })
        .collect();
    format!(
        "{{\"schema\":\"{SIGNATURES_SCHEMA}\",\"signatures\":[{}]}}",
        list.join(",")
    )
}

/// A trusted-key list with one genesis entry holding `public_keys`.
pub fn genesis_trusted_keys_json(public_keys: &[[u8; 32]]) -> String {
    let mut keys: Vec<String> = public_keys
        .iter()
        .map(|key| format!("\"{}\"", hex(key)))
        .collect();
    keys.sort();
    format!(
        "{{\"lists\":[{{\"keys\":[{}],\"sequence\":1}}],\"schema\":\"{TRUSTED_KEYS_SCHEMA}\"}}",
        keys.join(",")
    )
}

/// Checks the WIT that `wasm-tools component wit` prints for a component against the contract.
///
/// The component must export exactly the contract's `analyze` function, declare the contract's
/// `types` interface unchanged, and import nothing beyond that interface and the WASI
/// interfaces the Rust standard library links (`wasi:io`, `wasi:clocks`, `wasi:cli`,
/// `wasi:random`). Documentation comments and indentation are ignored.
pub fn check_component_wit(component_wit: &str, contract_wit: &str) -> Result<(), Vec<String>> {
    check_component_wit_for(
        component_wit,
        contract_wit,
        "corroborant:sca/types@0.1.0",
        "world sca-analyzer {",
    )
}

pub fn check_component_wit_for(
    component_wit: &str,
    contract_wit: &str,
    types_import: &str,
    world_header: &str,
) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let allowed_wasi = ["wasi:io/", "wasi:clocks/", "wasi:cli/", "wasi:random/"];
    let lines = significant_lines(component_wit);

    let world: Vec<&str> = block(&lines, "world root {").unwrap_or_default();
    if world.is_empty() {
        problems.push("the component has no `world root` block".to_owned());
    }
    let mut exports = Vec::new();
    for line in &world {
        if let Some(import) = line.strip_prefix("import ") {
            let name = import.trim_end_matches(';');
            let allowed = name == types_import || allowed_wasi.iter().any(|p| name.starts_with(p));
            if !allowed {
                problems.push(format!("the component imports `{name}`"));
            }
        } else if line.starts_with("export ") {
            exports.push(*line);
        }
    }

    let contract = significant_lines(contract_wit);
    let contract_world = block(&contract, world_header).unwrap_or_default();
    let expected_exports: Vec<&str> = contract_world
        .iter()
        .copied()
        .filter(|line| line.starts_with("export "))
        .collect();
    if expected_exports.is_empty() {
        problems.push("the contract WIT has no export".to_owned());
    }
    if exports != expected_exports {
        problems.push(format!(
            "the component exports {exports:?}, the contract {expected_exports:?}"
        ));
    }

    let component_types = block(&lines, "interface types {");
    let contract_types = block(&contract, "interface types {");
    match (component_types, contract_types) {
        (Some(found), Some(expected)) if found == expected => {}
        (Some(_), Some(_)) => {
            problems.push("the component's `types` interface differs from the contract".to_owned());
        }
        _ => problems.push("a `types` interface is missing".to_owned()),
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Trimmed lines without blank lines and `///` or `//` comments.
fn significant_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect()
}

/// The lines strictly inside the first block that opens with `header`.
fn block<'a>(lines: &[&'a str], header: &str) -> Option<Vec<&'a str>> {
    let start = lines.iter().position(|line| *line == header)?;
    let mut depth = 1usize;
    let mut inside = Vec::new();
    for line in &lines[start + 1..] {
        if line.ends_with('{') {
            depth += 1;
        }
        if *line == "}" {
            depth -= 1;
            if depth == 0 {
                return Some(inside);
            }
        }
        inside.push(*line);
    }
    None
}

/// Command-line options.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Sign with the development key.
    pub dev_key: bool,
}

/// Runs the task from the workspace root.
pub fn run(root: &Path, options: Options) -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target_dir = target_directory(&cargo, root)?;
    fs::create_dir_all(&target_dir)
        .map_err(|error| format!("cannot create {}: {error}", target_dir.display()))?;
    let target_dir = crate::dist::plain_absolute(&target_dir)?;

    let version = workspace_version(root)?;
    let home = crate::dist::cargo_home().and_then(|home| crate::dist::plain_absolute(&home).ok());
    let abs_root = crate::dist::plain_absolute(root)?;
    for spec in PLUGINS {
        let mut build = Command::new(&cargo);
        build
            .current_dir(root)
            .args([
                "build",
                "--package",
                spec.package,
                "--target",
                "wasm32-wasip2",
                "--release",
                "--locked",
            ])
            .env_remove("RUSTFLAGS");
        for (name, value) in
            crate::dist::reproducible_env(&abs_root, &target_dir, home.as_deref(), "wasm32-wasip2")
        {
            build.env(name, value);
        }
        let status = build
            .status()
            .map_err(|error| format!("cannot run cargo: {error}"))?;
        if !status.success() {
            return Err(format!(
                "building {} for wasm32-wasip2 failed",
                spec.package
            ));
        }
        let component_path = target_dir
            .join("wasm32-wasip2/release")
            .join(spec.wasm_filename);

        let component_wit = wasm_tools_wit(&component_path)?;
        let contract_wit = wasm_tools_wit(&root.join(spec.wit_dir))?;
        check_component_wit_for(
            &component_wit,
            &contract_wit,
            spec.types_import,
            spec.world_header,
        )
        .map_err(|problems| {
            format!(
                "the component {} does not match {}:\n  {}",
                spec.package,
                spec.contract,
                problems.join("\n  ")
            )
        })?;

        let component = fs::read(&component_path)
            .map_err(|error| format!("cannot read {}: {error}", component_path.display()))?;
        let manifest = Manifest {
            name: spec.package.to_owned(),
            version: version.clone(),
            contract: spec.contract.to_owned(),
            tool_family: spec.tool_family.to_owned(),
            component_sha256: hex(&Sha256::digest(&component)),
        };
        let manifest_json = manifest.to_canonical_json()?;

        let bundle = target_dir.join("plugins").join(spec.package);
        fs::create_dir_all(&bundle)
            .map_err(|error| format!("cannot create {}: {error}", bundle.display()))?;
        write(&bundle.join("component.wasm"), &component)?;
        write(&bundle.join("manifest.json"), manifest_json.as_bytes())?;
        let signature_path = bundle.join("manifest.sig");

        if options.dev_key {
            let keys = target_dir.join("dev-keys");
            let key = dev_key(&keys)?;
            write(
                &signature_path,
                signatures_json(manifest_json.as_bytes(), &[&key]).as_bytes(),
            )?;
            println!(
                "build-plugins: signed {} with the development key in {}",
                spec.package,
                keys.display()
            );
        } else {
            if signature_path.exists() {
                fs::remove_file(&signature_path).map_err(|error| {
                    format!(
                        "cannot remove a stale {}: {error}",
                        signature_path.display()
                    )
                })?;
            }
            let digest = framed_sha256(MANIFEST_DOMAIN, manifest_json.as_bytes());
            println!(
                "build-plugins: {} unsigned; sign the {MANIFEST_DOMAIN} digest {} offline with the release key",
                spec.package,
                hex(&digest)
            );
        }
        println!(
            "build-plugins: {} (component sha256:{})",
            bundle.display(),
            manifest.component_sha256
        );
    }
    Ok(())
}

/// Cargo's target directory for the workspace at `root`.
pub fn target_directory(cargo: &std::ffi::OsStr, root: &Path) -> Result<PathBuf, String> {
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err("cargo metadata failed".to_owned());
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo metadata printed invalid JSON: {error}"))?;
    metadata
        .get("target_directory")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| "cargo metadata has no target_directory".to_owned())
}

fn wasm_tools_wit(path: &Path) -> Result<String, String> {
    let output = Command::new("wasm-tools")
        .arg("component")
        .arg("wit")
        .arg(path)
        .output()
        .map_err(|error| {
            format!("cannot run wasm-tools ({error}); install it with `cargo install --locked wasm-tools --version 1.264.0`")
        })?;
    if !output.status.success() {
        return Err(format!(
            "wasm-tools component wit {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "wasm-tools printed non-UTF-8 text".to_owned())
}

fn workspace_version(root: &Path) -> Result<String, String> {
    let text = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|error| format!("cannot read Cargo.toml: {error}"))?;
    let table: toml::Table = text
        .parse()
        .map_err(|error| format!("Cargo.toml: {error}"))?;
    table
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "Cargo.toml has no workspace.package.version".to_owned())
}

/// Loads the development key from `dir`, creating it (and its trusted-key list) on first use.
fn dev_key(dir: &Path) -> Result<SigningKey, String> {
    let secret_path = dir.join("plugin-dev.key");
    let key = match fs::read_to_string(&secret_path) {
        Ok(text) => SigningKey::from_bytes(
            &unhex::<32>(&text)
                .ok_or_else(|| format!("{} is not a hex key", secret_path.display()))?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|error| format!("no randomness: {error}"))?;
            let key = SigningKey::from_bytes(&seed);
            write_secret(&secret_path, hex(&seed).as_bytes())?;
            key
        }
        Err(error) => return Err(format!("cannot read {}: {error}", secret_path.display())),
    };
    let public = key.verifying_key().to_bytes();
    write(&dir.join("plugin-dev.pub"), hex(&public).as_bytes())?;
    write(
        &dir.join("trusted-keys.json"),
        genesis_trusted_keys_json(&[public]).as_bytes(),
    )?;
    Ok(key)
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Prints the framed SHA-256 digest of a file for offline ed25519 signing under `domain`.
pub fn offline_digest(domain: &str, path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(hex(&framed_sha256(domain, &bytes)))
}

/// Writes a secret readable by the owner only (on Unix; other systems keep their defaults).
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    std::io::Write::write_all(&mut file, bytes)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTRACT_WIT: &str = "package corroborant:sca@0.1.0;\n\n/// Docs.\ninterface types {\n  /// A file.\n  record input-file {\n    path: string,\n  }\n}\n/// World docs.\nworld sca-analyzer {\n  use types.{input-file};\n  export analyze: func(files: list<input-file>) -> result<string, string>;\n}\n";

    fn component_wit(extra_import: &str, export: &str, field: &str) -> String {
        format!(
            "package root:component;\n\nworld root {{\n  import corroborant:sca/types@0.1.0;\n  import wasi:io/poll@0.2.12;\n  import wasi:cli/stderr@0.2.12;\n{extra_import}  use corroborant:sca/types@0.1.0.{{input-file}};\n\n  {export}\n}}\npackage corroborant:sca@0.1.0 {{\n  interface types {{\n    record input-file {{\n      {field},\n    }}\n  }}\n}}\n\npackage wasi:io@0.2.12 {{\n  interface poll {{\n    resource pollable {{\n      block: func();\n    }}\n  }}\n}}\n"
        )
    }

    const EXPORT: &str = "export analyze: func(files: list<input-file>) -> result<string, string>;";

    #[test]
    fn a_matching_component_passes() {
        assert_eq!(
            check_component_wit(&component_wit("", EXPORT, "path: string"), CONTRACT_WIT),
            Ok(())
        );
    }

    #[test]
    fn filesystem_or_socket_imports_fail() {
        let wit = component_wit(
            "  import wasi:filesystem/types@0.2.12;\n  import wasi:sockets/tcp@0.2.12;\n",
            EXPORT,
            "path: string",
        );
        let problems = check_component_wit(&wit, CONTRACT_WIT).expect_err("must fail");
        assert_eq!(problems.len(), 2, "{problems:?}");
    }

    #[test]
    fn a_changed_type_or_export_fails() {
        assert!(
            check_component_wit(&component_wit("", EXPORT, "path: u32"), CONTRACT_WIT).is_err()
        );
        let other = "export analyze: func(files: list<input-file>) -> string;";
        assert!(
            check_component_wit(&component_wit("", other, "path: string"), CONTRACT_WIT).is_err()
        );
    }

    #[test]
    fn the_manifest_is_canonical_json() {
        let manifest = Manifest {
            name: "corro-engine-sca".to_owned(),
            version: "0.1.0".to_owned(),
            contract: CONTRACT.to_owned(),
            tool_family: TOOL_FAMILY.to_owned(),
            component_sha256: "ab".repeat(32),
        };
        assert_eq!(
            manifest.to_canonical_json(),
            Ok(format!(
                "{{\"component_sha256\":\"sha256:{}\",\"contract\":\"corroborant:sca@0.1.0\",\"name\":\"corro-engine-sca\",\"schema\":\"corro.plugin-manifest/v1\",\"tool_family\":\"sca\",\"version\":\"0.1.0\"}}",
                "ab".repeat(32)
            ))
        );
        let bad = Manifest {
            version: "1\"0".to_owned(),
            ..manifest
        };
        assert!(bad.to_canonical_json().is_err());
    }

    #[test]
    fn framed_hash_matches_the_frame_layout() {
        // Recomputed by hand: magic, u16 length, domain, u64 length, payload.
        let mut framed = b"CORRO-H1".to_vec();
        framed.extend_from_slice(&[0, 3]);
        framed.extend_from_slice(b"a.b");
        framed.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2]);
        framed.extend_from_slice(b"xy");
        let expected: [u8; 32] = Sha256::digest(&framed).into();
        assert_eq!(framed_sha256("a.b", b"xy"), expected);
    }

    #[test]
    fn signatures_verify_with_the_public_key() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let manifest = br#"{"name":"x"}"#;
        let json = signatures_json(manifest, &[&key]);
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let entry = &value["signatures"][0];
        let public = unhex::<32>(entry["public_key"].as_str().expect("key")).expect("hex");
        let signature = unhex::<64>(entry["signature"].as_str().expect("sig")).expect("hex");
        let verifying = VerifyingKey::from_bytes(&public).expect("key");
        let digest = framed_sha256(MANIFEST_DOMAIN, manifest);
        assert!(
            verifying
                .verify(&digest, &Signature::from_bytes(&signature))
                .is_ok()
        );
        assert_eq!(value["schema"], SIGNATURES_SCHEMA);
    }
}
