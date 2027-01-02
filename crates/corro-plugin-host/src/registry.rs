//! Signed plugin bundles: `plugins/<name>/{component.wasm, manifest.json, manifest.sig}`.
//!
//! A bundle is accepted only when (in this order):
//!
//! 1. every trusted key has signed the framed SHA-256 of `manifest.json` under
//!    `corro.plugin-manifest.v1` (`manifest.sig`, `corro.plugin-signatures/v1`);
//! 2. `manifest.json` is canonical JSON with exactly the `corro.plugin-manifest/v1` fields;
//! 3. `component_sha256` is the SHA-256 of `component.wasm`;
//! 4. the contract is `corroborant:sca@0.1.0` and the tool family `sca`.
//!
//! Failures of 1 and 3 are `plugin-signature-invalid`; failures of 2 and 4 are
//! `plugin-contract-mismatch`. Anything that cannot be read counts as unsigned.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use corro_model::canon;
use corro_model::hash::{Digest32, domains, framed_sha256, sha256};
use corro_plugin_sdk::SCA_CONTRACT_VERSION;
use serde_json::Value;

use crate::trust::{self, TrustedKeys};

/// Schema of `manifest.json`.
pub const MANIFEST_SCHEMA: &str = "corro.plugin-manifest/v1";
/// Schema of `manifest.sig`.
pub const SIGNATURES_SCHEMA: &str = "corro.plugin-signatures/v1";
/// The tool family of SCA analyzers (INV-7).
pub const SCA_TOOL_FAMILY: &str = "sca";
/// The tool family of static, secret, and IaC analyzers (P1.5).
pub const STATIC_TOOL_FAMILY: &str = "static";
/// Largest `manifest.json` or `manifest.sig` read.
pub const MAX_MANIFEST_BYTES: u64 = 64 << 10;
/// Largest `component.wasm` read.
pub const MAX_COMPONENT_BYTES: u64 = 64 << 20;

/// The SCA plugin contract.
pub fn sca_contract() -> String {
    format!("corroborant:sca@{SCA_CONTRACT_VERSION}")
}

/// The static-analysis plugin contract (P1.5).
pub fn static_contract() -> String {
    format!(
        "corroborant:static-analysis@{}",
        corro_plugin_sdk::STATIC_CONTRACT_VERSION
    )
}

/// Why a bundle was refused. Codes match the stable refusal codes of the plugin step.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// The bundle is not signed by every trusted key, or its component does not match the
    /// signed manifest.
    #[error("plugin bundle `{bundle}`: signature invalid ({detail})")]
    SignatureInvalid {
        /// Bundle directory name.
        bundle: String,
        /// What failed.
        detail: &'static str,
    },
    /// The signed manifest does not describe a plugin for this contract.
    #[error("plugin bundle `{bundle}`: contract mismatch ({detail})")]
    ContractMismatch {
        /// Bundle directory name.
        bundle: String,
        /// What differs.
        detail: String,
    },
}

impl RegistryError {
    /// Stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::SignatureInvalid { .. } => "plugin-signature-invalid",
            Self::ContractMismatch { .. } => "plugin-contract-mismatch",
        }
    }
}

/// A bundle that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPlugin {
    /// Plugin name (equal to the bundle directory name).
    pub name: String,
    /// Plugin version.
    pub version: String,
    /// WIT contract.
    pub contract: String,
    /// Tool family.
    pub tool_family: String,
    /// SHA-256 of the component.
    pub component_sha256: Digest32,
    /// The component bytes that were hashed.
    pub component: Vec<u8>,
}

/// Verifies one bundle held in memory. `bundle` names it in errors.
pub fn verify_bundle_bytes(
    bundle: &str,
    manifest: &[u8],
    signatures: &[u8],
    component: Vec<u8>,
    trusted: &TrustedKeys,
) -> Result<VerifiedPlugin, RegistryError> {
    let unsigned = |detail| RegistryError::SignatureInvalid {
        bundle: bundle.to_owned(),
        detail,
    };
    let mismatch = |detail: String| RegistryError::ContractMismatch {
        bundle: bundle.to_owned(),
        detail,
    };

    // 1. Signatures over the exact manifest bytes.
    let signatures: Value =
        serde_json::from_slice(signatures).map_err(|_| unsigned("manifest.sig is not JSON"))?;
    let fields = trust::exact_object(&signatures, &["schema", "signatures"])
        .map_err(|_| unsigned("manifest.sig has unexpected fields"))?;
    if fields.get("schema").and_then(Value::as_str) != Some(SIGNATURES_SCHEMA) {
        return Err(unsigned("manifest.sig has an unknown schema"));
    }
    let entries = fields
        .get("signatures")
        .and_then(trust::parse_signatures)
        .ok_or_else(|| unsigned("manifest.sig has malformed signatures"))?;
    let digest = framed_sha256(domains::PLUGIN_MANIFEST, manifest);
    if !trusted.all_signed(&digest, &entries) {
        return Err(unsigned("not signed by every trusted key"));
    }

    // 2. The signed manifest is canonical and complete.
    let value = canon::value_from_slice_strict(manifest)
        .map_err(|error| mismatch(format!("manifest.json is not canonical JSON: {error}")))?;
    let fields = trust::exact_object(
        &value,
        &[
            "component_sha256",
            "contract",
            "name",
            "schema",
            "tool_family",
            "version",
        ],
    )
    .map_err(|_| mismatch("manifest.json does not have exactly the v1 fields".to_owned()))?;
    let text = |name: &str| fields.get(name).and_then(Value::as_str).unwrap_or_default();
    if text("schema") != MANIFEST_SCHEMA {
        return Err(mismatch(format!("schema is not {MANIFEST_SCHEMA}")));
    }

    // 3. The component is the one the manifest names.
    let actual = sha256(&component);
    if text("component_sha256") != actual.to_string() {
        return Err(unsigned("component.wasm does not match component_sha256"));
    }

    // 4. The contract and tool family.
    let sca = sca_contract();
    let static_c = static_contract();
    let (contract, tool_family) = match (text("contract"), text("tool_family")) {
        (c, f) if c == sca && f == SCA_TOOL_FAMILY => (sca, SCA_TOOL_FAMILY),
        (c, f) if c == static_c && f == STATIC_TOOL_FAMILY => (static_c, STATIC_TOOL_FAMILY),
        (c, f) => {
            return Err(mismatch(format!(
                "unsupported (contract={c:?}, tool_family={f:?})"
            )));
        }
    };
    if text("name") != bundle {
        return Err(mismatch(
            "manifest name differs from the bundle directory".to_owned(),
        ));
    }
    if text("version").is_empty() {
        return Err(mismatch("version is empty".to_owned()));
    }
    Ok(VerifiedPlugin {
        name: text("name").to_owned(),
        version: text("version").to_owned(),
        contract,
        tool_family: tool_family.to_owned(),
        component_sha256: actual,
        component,
    })
}

/// Verifies the bundle in `dir`; its directory name is the expected plugin name.
pub fn verify_bundle(dir: &Path, trusted: &TrustedKeys) -> Result<VerifiedPlugin, RegistryError> {
    let bundle = dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    let unreadable = |detail| RegistryError::SignatureInvalid {
        bundle: bundle.clone(),
        detail,
    };
    let manifest = read_bounded(&dir.join("manifest.json"), MAX_MANIFEST_BYTES)
        .ok_or_else(|| unreadable("manifest.json is missing, unreadable or too large"))?;
    let signatures = read_bounded(&dir.join("manifest.sig"), MAX_MANIFEST_BYTES)
        .ok_or_else(|| unreadable("manifest.sig is missing, unreadable or too large"))?;
    let component = read_bounded(&dir.join("component.wasm"), MAX_COMPONENT_BYTES)
        .ok_or_else(|| unreadable("component.wasm is missing, unreadable or too large"))?;
    verify_bundle_bytes(&bundle, &manifest, &signatures, component, trusted)
}

fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// Every verified bundle under a plugins directory, by name.
#[derive(Debug, Clone, Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, VerifiedPlugin>,
}

impl PluginRegistry {
    /// Verifies every bundle directory under `root`. One bad bundle fails the whole load, so a
    /// tampered plugin is never skipped silently.
    pub fn load(root: &Path, trusted: &TrustedKeys) -> Result<Self, RegistryError> {
        let unreadable = || RegistryError::SignatureInvalid {
            bundle: root.display().to_string(),
            detail: "the plugins directory cannot be read",
        };
        let mut dirs: Vec<_> = fs::read_dir(root)
            .map_err(|_| unreadable())?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<_, _>>()
            .map_err(|_| unreadable())?;
        dirs.retain(|path| path.is_dir());
        dirs.sort();
        let mut plugins = BTreeMap::new();
        for dir in dirs {
            let plugin = verify_bundle(&dir, trusted)?;
            plugins.insert(plugin.name.clone(), plugin);
        }
        Ok(Self { plugins })
    }

    /// The plugin with this name.
    pub fn get(&self, name: &str) -> Option<&VerifiedPlugin> {
        self.plugins.get(name)
    }

    /// Plugins in name order.
    pub fn plugins(&self) -> impl Iterator<Item = &VerifiedPlugin> {
        self.plugins.values()
    }
}

#[cfg(test)]
mod tests {
    use corro_model::hash::to_hex;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;

    const COMPONENT: &[u8] = b"\0asm component bytes";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn trusted(seeds: &[u8]) -> TrustedKeys {
        let keys: Vec<[u8; 32]> = seeds
            .iter()
            .map(|&s| key(s).verifying_key().to_bytes())
            .collect();
        TrustedKeys::from_keys(&keys).expect("valid keys")
    }

    fn manifest_with(field: &str, value: &str) -> Vec<u8> {
        let mut manifest = json!({
            "component_sha256": sha256(COMPONENT).to_string(),
            "contract": "corroborant:sca@0.1.0",
            "name": "corro-engine-sca",
            "schema": MANIFEST_SCHEMA,
            "tool_family": "sca",
            "version": "0.1.0",
        });
        manifest[field] = json!(value);
        canon::to_canonical_value_bytes(&manifest).expect("canonical")
    }

    fn manifest() -> Vec<u8> {
        manifest_with("version", "0.1.0")
    }

    fn signatures(manifest: &[u8], seeds: &[u8]) -> Vec<u8> {
        let digest = framed_sha256(domains::PLUGIN_MANIFEST, manifest);
        let entries: Vec<Value> = seeds
            .iter()
            .map(|&seed| {
                json!({
                    "public_key": to_hex(&key(seed).verifying_key().to_bytes()),
                    "signature": to_hex(&key(seed).sign(digest.as_bytes()).to_bytes()),
                })
            })
            .collect();
        serde_json::to_vec(&json!({ "schema": SIGNATURES_SCHEMA, "signatures": entries }))
            .expect("json")
    }

    fn verify(
        manifest: &[u8],
        signatures: &[u8],
        component: &[u8],
        trust: &TrustedKeys,
    ) -> Result<VerifiedPlugin, &'static str> {
        verify_bundle_bytes(
            "corro-engine-sca",
            manifest,
            signatures,
            component.to_vec(),
            trust,
        )
        .map_err(|error| error.code())
    }

    #[test]
    fn a_signed_bundle_verifies() {
        let manifest = manifest();
        let plugin = verify(
            &manifest,
            &signatures(&manifest, &[1]),
            COMPONENT,
            &trusted(&[1]),
        )
        .expect("valid");
        assert_eq!(plugin.name, "corro-engine-sca");
        assert_eq!(plugin.contract, "corroborant:sca@0.1.0");
        assert_eq!(plugin.component_sha256, sha256(COMPONENT));
    }

    #[test]
    fn a_key_missing_from_the_trusted_list_is_refused() {
        let manifest = manifest();
        assert_eq!(
            verify(
                &manifest,
                &signatures(&manifest, &[2]),
                COMPONENT,
                &trusted(&[1])
            ),
            Err("plugin-signature-invalid")
        );
    }

    #[test]
    fn tampering_with_the_manifest_or_the_component_is_refused() {
        let manifest = manifest();
        let signed = signatures(&manifest, &[1]);
        let mut altered = manifest.clone();
        altered[10] ^= 1;
        assert_eq!(
            verify(&altered, &signed, COMPONENT, &trusted(&[1])),
            Err("plugin-signature-invalid")
        );
        assert_eq!(
            verify(&manifest, &signed, b"\0asm other bytes", &trusted(&[1])),
            Err("plugin-signature-invalid")
        );
        let mut bad_signature: Value = serde_json::from_slice(&signed).expect("json");
        bad_signature["signatures"][0]["signature"] = json!("00".repeat(64));
        let bad_signature = serde_json::to_vec(&bad_signature).expect("json");
        assert_eq!(
            verify(&manifest, &bad_signature, COMPONENT, &trusted(&[1])),
            Err("plugin-signature-invalid")
        );
        assert_eq!(
            verify(&manifest, b"{}", COMPONENT, &trusted(&[1])),
            Err("plugin-signature-invalid")
        );
    }

    #[test]
    fn two_trusted_keys_need_both_signatures() {
        let manifest = manifest();
        let both = trusted(&[1, 2]);
        assert_eq!(
            verify(&manifest, &signatures(&manifest, &[1]), COMPONENT, &both),
            Err("plugin-signature-invalid")
        );
        assert_eq!(
            verify(&manifest, &signatures(&manifest, &[1, 1]), COMPONENT, &both),
            Err("plugin-signature-invalid")
        );
        assert!(verify(&manifest, &signatures(&manifest, &[2, 1]), COMPONENT, &both).is_ok());
    }

    #[test]
    fn a_signed_manifest_for_another_contract_is_a_mismatch() {
        for (field, value) in [
            ("contract", "corroborant:sca@0.2.0"),
            ("tool_family", "dast"),
            ("schema", "corro.plugin-manifest/v2"),
            ("name", "someone-else"),
        ] {
            let manifest = manifest_with(field, value);
            assert_eq!(
                verify(
                    &manifest,
                    &signatures(&manifest, &[1]),
                    COMPONENT,
                    &trusted(&[1])
                ),
                Err("plugin-contract-mismatch"),
                "{field}"
            );
        }
        // Signed, but not canonical.
        let spaced = b"{ \"name\": \"corro-engine-sca\" }".to_vec();
        assert_eq!(
            verify(
                &spaced,
                &signatures(&spaced, &[1]),
                COMPONENT,
                &trusted(&[1])
            ),
            Err("plugin-contract-mismatch")
        );
    }

    #[test]
    fn the_registry_loads_bundles_from_disk_and_fails_closed() {
        let root = tempfile::tempdir().expect("temp dir");
        let bundle = root.path().join("corro-engine-sca");
        fs::create_dir(&bundle).expect("bundle dir");
        let manifest = manifest();
        fs::write(bundle.join("manifest.json"), &manifest).expect("write");
        fs::write(bundle.join("manifest.sig"), signatures(&manifest, &[1])).expect("write");
        fs::write(bundle.join("component.wasm"), COMPONENT).expect("write");
        let registry = PluginRegistry::load(root.path(), &trusted(&[1])).expect("loads");
        assert_eq!(
            registry.get("corro-engine-sca").map(|p| p.version.as_str()),
            Some("0.1.0")
        );

        fs::remove_file(bundle.join("manifest.sig")).expect("remove");
        let error = PluginRegistry::load(root.path(), &trusted(&[1])).expect_err("unsigned");
        assert_eq!(error.code(), "plugin-signature-invalid");
        assert!(PluginRegistry::load(&root.path().join("missing"), &trusted(&[1])).is_err());
    }

    #[test]
    fn registry_refuses_existing_manifest_sig_with_invalid_signature() {
        let root = tempfile::tempdir().expect("temp dir");
        let bundle = root.path().join("corro-engine-sca");
        fs::create_dir(&bundle).expect("bundle dir");
        let manifest = manifest();
        fs::write(bundle.join("manifest.json"), &manifest).expect("write manifest");
        fs::write(bundle.join("component.wasm"), COMPONENT).expect("write component");

        // Syntactically valid corro.plugin-signatures/v1 with an all-zero Ed25519 signature.
        let valid_sig = signatures(&manifest, &[1]);
        let mut zero_sig: Value = serde_json::from_slice(&valid_sig).expect("json");
        zero_sig["signatures"][0]["signature"] = json!("00".repeat(64));
        fs::write(
            bundle.join("manifest.sig"),
            serde_json::to_vec(&zero_sig).expect("serialize"),
        )
        .expect("write zero sig");
        let err = PluginRegistry::load(root.path(), &trusted(&[1])).expect_err("zero sig refused");
        assert_eq!(err.code(), "plugin-signature-invalid");

        // Flipped single byte inside the Ed25519 signature hex.
        let mut flipped: Value = serde_json::from_slice(&valid_sig).expect("json");
        let orig = flipped["signatures"][0]["signature"]
            .as_str()
            .expect("sig str")
            .to_owned();
        let replacement = if orig.starts_with('0') { "1" } else { "0" };
        flipped["signatures"][0]["signature"] = json!(format!("{replacement}{}", &orig[1..]));
        fs::write(
            bundle.join("manifest.sig"),
            serde_json::to_vec(&flipped).expect("serialize"),
        )
        .expect("write flipped sig");
        let err =
            PluginRegistry::load(root.path(), &trusted(&[1])).expect_err("flipped sig refused");
        assert_eq!(err.code(), "plugin-signature-invalid");
    }
}
