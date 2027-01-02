//! `cargo xtask release-check --tag <tag>`: fail-closed pre-release & release gate (ADR 0009).
//!
//! Unifies SemVer channel classification across `alpha`, `beta`, `rc`, and `stable` using the
//! `semver` crate and `arch/release-channel-vectors.json`:
//! - `alpha` / `beta`: preview signing (`--dev-key`) allowed only when no production trust root
//!   is enrolled; populated trust roots must still verify.
//! - `rc` / `stable`: FAIL CLOSED unless `release/trusted-keys.json` contains a valid non-empty
//!   hardware-token key chain, offline `manifest.sig` files exist for both `corro-engine-sca` and
//!   `corro-engine-static`, retention policy signatures exist when a retention policy is shipped
//!   or required, and `--dev-key` is forbidden.
//!
//! Preflight presence checks are explicitly distinguished from cryptographic verification
//! (`--verify-crypto` invokes `crate::trust_verify::verify_all`).

use std::fmt;
use std::fs;
use std::path::Path;

use semver::Version;
use serde_json::{Value, json};

use crate::plugins::TRUSTED_KEYS_SCHEMA;
use crate::trust_verify::{REQUIRED_PLUGINS, verify_all, verify_trusted_keys_chain};

/// Supported release channels per ADR 0009.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseChannel {
    /// Early preview (`vX.Y.Z-alpha.N`).
    Alpha,
    /// Feature preview (`vX.Y.Z-beta.N`).
    Beta,
    /// Release Candidate (`vX.Y.Z-rc.N`): enforces full production signing policy.
    Rc,
    /// Production release (`vX.Y.Z[+build]`): enforces full production signing policy.
    Stable,
}

impl ReleaseChannel {
    /// Canonical lowercase name shared with `scripts/ci/release_policy.py`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alpha => "alpha",
            Self::Beta => "beta",
            Self::Rc => "rc",
            Self::Stable => "stable",
        }
    }

    /// True for `alpha`, `beta`, and `rc`.
    pub const fn is_prerelease(self) -> bool {
        !matches!(self, Self::Stable)
    }

    /// True only when ephemeral preview signing (`--dev-key`) is permitted by ADR 0009.
    pub const fn allows_preview_signing(self) -> bool {
        matches!(self, Self::Alpha | Self::Beta)
    }

    /// True for `rc` and `stable`.
    pub const fn requires_production_signing(self) -> bool {
        !self.allows_preview_signing()
    }
}

/// Structured refusal with an explicit machine-readable category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Stable category code (e.g., `empty-trust-root`, `version-mismatch`).
    pub category: &'static str,
    /// Human-readable explanation.
    pub message: String,
}

impl Refusal {
    fn new(category: &'static str, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.category, self.message)
    }
}

/// Parsed release tag metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseClassification {
    /// Original tag string (`v...`).
    pub tag: String,
    /// Version without leading `v`.
    pub version: String,
    /// Classified channel.
    pub channel: ReleaseChannel,
}

impl ReleaseClassification {
    /// JSON payload matching `scripts/ci/release_policy.py classify`.
    pub fn to_json(&self) -> String {
        json!({
            "tag": self.tag,
            "version": self.version,
            "channel": self.channel.as_str(),
            "is_prerelease": self.channel.is_prerelease(),
            "allows_preview_signing": self.channel.allows_preview_signing(),
            "requires_production_signing": self.channel.requires_production_signing(),
        })
        .to_string()
    }
}

/// Options controlling `release-check`.
#[derive(Debug, Clone, Default)]
pub struct CheckOptions<'a> {
    /// Whether the caller intends to use `--dev-key` / ephemeral preview signing.
    pub dev_key: bool,
    /// Optional plugin directory override for cryptographic verification.
    pub plugins_dir: Option<&'a Path>,
    /// Optional retention policy file override.
    pub retention_policy: Option<&'a Path>,
    /// Optional retention policy signature override.
    pub retention_sig: Option<&'a Path>,
    /// Perform full Ed25519 signature & component digest verification via `trust_verify`.
    pub verify_crypto: bool,
    /// Require a retention policy and signature to be present even if none exists in `release/`.
    pub require_retention: bool,
}

/// Strict SemVer tag parser enforcing ADR 0009 channel rules.
pub fn classify_release_tag(tag: &str) -> Result<ReleaseClassification, Refusal> {
    if tag.is_empty() {
        return Err(Refusal::new("invalid-release-tag", "release tag is empty"));
    }
    let Some(rest) = tag.strip_prefix('v') else {
        return Err(Refusal::new(
            "invalid-release-tag",
            format!("invalid release tag {tag:?}; expected leading 'v'"),
        ));
    };
    let parsed = Version::parse(rest).map_err(|e| {
        Refusal::new(
            "invalid-release-tag",
            format!("invalid SemVer release tag {tag:?}: {e}"),
        )
    })?;
    let channel = if parsed.pre.is_empty() {
        // Build metadata (e.g. `v0.1.0+build-1`) never turns a stable release into a pre-release.
        ReleaseChannel::Stable
    } else {
        let mut parts = parsed.pre.as_str().split('.');
        let (Some(name), Some(num), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Refusal::new(
                "unknown-release-channel",
                format!(
                    "unsupported prerelease identifier in tag {tag:?}; expected <alpha|beta|rc>.<N>"
                ),
            ));
        };
        let valid_num = !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
            && (num == "0" || !num.starts_with('0'));
        if !valid_num {
            return Err(Refusal::new(
                "invalid-release-tag",
                format!("invalid numeric prerelease identifier {num:?} in tag {tag:?}"),
            ));
        }
        match name {
            "alpha" => ReleaseChannel::Alpha,
            "beta" => ReleaseChannel::Beta,
            "rc" => ReleaseChannel::Rc,
            other => {
                return Err(Refusal::new(
                    "unknown-release-channel",
                    format!("unknown release channel {other:?} in tag {tag:?}"),
                ));
            }
        }
    };
    Ok(ReleaseClassification {
        tag: tag.to_owned(),
        version: rest.to_owned(),
        channel,
    })
}

fn classify_crypto_error(msg: &str) -> &'static str {
    if msg.contains("component.wasm SHA-256 does not match")
        || msg.contains("manifest name mismatch")
    {
        "component-mismatch"
    } else if msg.contains("manifest schema mismatch") || msg.contains("invalid manifest") {
        "invalid-plugin-manifest"
    } else if msg.contains("retention policy:") {
        "invalid-retention-signature"
    } else if msg.contains("missing plugin artifact")
        || msg.contains("missing plugin manifest")
        || msg.contains("missing plugin signature")
    {
        "missing-plugin-artifact"
    } else if msg.contains("trusted-keys") {
        "invalid-trust-root-chain"
    } else {
        "invalid-signature"
    }
}

/// Evaluates release readiness for `tag` against `root/release/`.
pub fn check_with_options(
    root: &Path,
    tag: &str,
    opts: &CheckOptions<'_>,
) -> Result<String, Vec<Refusal>> {
    let info = classify_release_tag(tag).map_err(|e| vec![e])?;

    let cargo_toml = root.join("Cargo.toml");
    if !cargo_toml.is_file() {
        return Err(vec![Refusal::new(
            "missing-cargo-toml",
            format!("missing {}", cargo_toml.display()),
        )]);
    }
    let ws_ver = crate::migrations::workspace_version(root)
        .map_err(|e| vec![Refusal::new("invalid-cargo-toml", e)])?;
    if info.version != ws_ver {
        return Err(vec![Refusal::new(
            "version-mismatch",
            format!(
                "release tag version {:?} does not match Cargo.toml workspace.package.version {ws_ver:?}",
                info.version
            ),
        )]);
    }

    if opts.dev_key && info.channel.requires_production_signing() {
        return Err(vec![Refusal::new(
            "dev-key-forbidden",
            format!(
                "channel '{}' forbids development/ephemeral signing keys for tag {tag}",
                info.channel.as_str()
            ),
        )]);
    }

    let tk_path = root.join("release/trusted-keys.json");
    let tk_bytes = fs::read(&tk_path).map_err(|e| {
        vec![Refusal::new(
            "missing-trust-root",
            format!("missing {}: {e}", tk_path.display()),
        )]
    })?;
    let tk_val: Value = serde_json::from_slice(&tk_bytes).map_err(|e| {
        vec![Refusal::new(
            "invalid-trust-root",
            format!("invalid {}: {e}", tk_path.display()),
        )]
    })?;
    let tk_obj = tk_val.as_object().ok_or_else(|| {
        vec![Refusal::new(
            "invalid-trust-root-schema",
            format!("{} must be a JSON object", tk_path.display()),
        )]
    })?;
    if tk_obj.len() != 2
        || tk_obj.get("schema").and_then(Value::as_str) != Some(TRUSTED_KEYS_SCHEMA)
    {
        return Err(vec![Refusal::new(
            "invalid-trust-root-schema",
            format!(
                "{} must have exact fields schema={TRUSTED_KEYS_SCHEMA} and lists",
                tk_path.display()
            ),
        )]);
    }
    let lists = tk_obj
        .get("lists")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            vec![Refusal::new(
                "invalid-trust-root-schema",
                format!("{} lists field must be a JSON array", tk_path.display()),
            )]
        })?;

    let default_plugins_dir = root.join("release/plugins");
    let plugins_dir = opts.plugins_dir.unwrap_or(&default_plugins_dir);
    let default_ret_pol = root.join("release/retention/default.policy");
    let default_ret_sig = root.join("release/retention/default.policy.sig");
    let explicit_ret = match (opts.retention_policy, opts.retention_sig) {
        (Some(p), Some(s)) => Some((p, s)),
        (Some(_), None) => {
            return Err(vec![Refusal::new(
                "missing-retention-signature",
                "--retention-policy requires --retention-sig",
            )]);
        }
        (None, Some(_)) => {
            return Err(vec![Refusal::new(
                "missing-retention-policy",
                "--retention-sig requires --retention-policy",
            )]);
        }
        (None, None) => None,
    };

    if info.channel.allows_preview_signing() {
        if lists.is_empty() {
            return Ok(format!(
                "release-check: preview {} release {tag} OK WITH NOTICE (release/trusted-keys.json has lists=[]; RC and stable remain BLOCKED)",
                info.channel.as_str()
            ));
        }
        verify_trusted_keys_chain(&tk_bytes)
            .map_err(|e| vec![Refusal::new("invalid-trust-root-chain", e)])?;
        if opts.verify_crypto {
            verify_all(&tk_path, plugins_dir, explicit_ret)
                .map_err(|e| vec![Refusal::new(classify_crypto_error(&e), e)])?;
            return Ok(format!(
                "release-check: preview {} release {tag} OK (populated trust root and cryptographic signatures verified)",
                info.channel.as_str()
            ));
        }
        return Ok(format!(
            "release-check: preview {} release {tag} OK (populated trust-root chain verified; signature verification skipped in preflight mode)",
            info.channel.as_str()
        ));
    }

    let mut errors = Vec::new();
    let chain_ok = if lists.is_empty() {
        errors.push(Refusal::new(
            "empty-trust-root",
            format!(
                "{} release blocked: release/trusted-keys.json has empty lists (enroll hardware-token key sequence 1)",
                info.channel.as_str()
            ),
        ));
        false
    } else if let Err(e) = verify_trusted_keys_chain(&tk_bytes) {
        errors.push(Refusal::new(
            "invalid-trust-root-chain",
            format!("{} release blocked: {e}", info.channel.as_str()),
        ));
        false
    } else {
        true
    };

    for plugin in REQUIRED_PLUGINS {
        let sig = plugins_dir.join(plugin).join("manifest.sig");
        if !sig.is_file() {
            errors.push(Refusal::new(
                "missing-plugin-signature",
                format!(
                    "{} release blocked: missing offline-signed {}",
                    info.channel.as_str(),
                    sig.display()
                ),
            ));
        }
    }

    let retention_pair = if let Some((p, s)) = explicit_ret {
        if !p.is_file() {
            errors.push(Refusal::new(
                "missing-retention-policy",
                format!("missing retention policy {}", p.display()),
            ));
        }
        if !s.is_file() {
            errors.push(Refusal::new(
                "missing-retention-signature",
                format!(
                    "{} release blocked: missing offline-signed {}",
                    info.channel.as_str(),
                    s.display()
                ),
            ));
        }
        Some((p, s))
    } else if default_ret_pol.is_file() || opts.require_retention {
        if !default_ret_pol.is_file() {
            errors.push(Refusal::new(
                "missing-retention-policy",
                format!(
                    "{} release blocked: missing retention policy {}",
                    info.channel.as_str(),
                    default_ret_pol.display()
                ),
            ));
        }
        if !default_ret_sig.is_file() {
            errors.push(Refusal::new(
                "missing-retention-signature",
                format!(
                    "{} release blocked: missing offline-signed {}",
                    info.channel.as_str(),
                    default_ret_sig.display()
                ),
            ));
        }
        Some((default_ret_pol.as_path(), default_ret_sig.as_path()))
    } else {
        None
    };

    if errors.is_empty() && opts.verify_crypto && chain_ok {
        verify_all(&tk_path, plugins_dir, retention_pair)
            .map_err(|e| vec![Refusal::new(classify_crypto_error(&e), e)])?;
        return Ok(format!(
            "release-check: {} tag {tag} passed full trust-root, plugin, and cryptographic verification",
            info.channel.as_str()
        ));
    }

    if errors.is_empty() {
        Ok(format!(
            "release-check: {} tag {tag} passed preflight presence checks (run trust-verify or --verify-crypto before publish)",
            info.channel.as_str()
        ))
    } else {
        Err(errors)
    }
}

/// Evaluates release readiness with default preflight options.
pub fn check(root: &Path, tag: &str) -> Result<String, Vec<String>> {
    check_with_options(root, tag, &CheckOptions::default())
        .map_err(|errs| errs.into_iter().map(|e| e.to_string()).collect())
}

/// CLI entrypoint for `cargo xtask release-check`.
pub fn run_cli(root: &Path, args: &[&str]) -> Result<String, Vec<String>> {
    let mut tag: Option<&str> = None;
    let mut dev_key = false;
    let mut verify_crypto = false;
    let mut require_retention = false;
    let mut plugins_dir: Option<&str> = None;
    let mut retention_policy: Option<&str> = None;
    let mut retention_sig: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--tag" => {
                tag = Some(
                    iter.next()
                        .ok_or_else(|| vec!["--tag needs a value".to_owned()])?,
                )
            }
            "--dev-key" => dev_key = true,
            "--verify-crypto" => verify_crypto = true,
            "--require-retention" => require_retention = true,
            "--plugins-dir" => {
                plugins_dir = Some(
                    iter.next()
                        .ok_or_else(|| vec!["--plugins-dir needs a path".to_owned()])?,
                );
            }
            "--retention-policy" => {
                retention_policy = Some(
                    iter.next()
                        .ok_or_else(|| vec!["--retention-policy needs a path".to_owned()])?,
                );
            }
            "--retention-sig" => {
                retention_sig = Some(
                    iter.next()
                        .ok_or_else(|| vec!["--retention-sig needs a path".to_owned()])?,
                );
            }
            other => {
                return Err(vec![format!(
                    "unknown option {other:?}; usage: cargo xtask release-check --tag <vX.Y.Z[-(alpha|beta|rc).N]> [--dev-key] [--verify-crypto] [--require-retention] [--plugins-dir <dir>] [--retention-policy <path> --retention-sig <path>]"
                )]);
            }
        }
    }
    let Some(tag) = tag else {
        return Err(vec![
            "usage: cargo xtask release-check --tag <vX.Y.Z[-(alpha|beta|rc).N]>".to_owned(),
        ]);
    };
    let opts = CheckOptions {
        dev_key,
        plugins_dir: plugins_dir.map(Path::new),
        retention_policy: retention_policy.map(Path::new),
        retention_sig: retention_sig.map(Path::new),
        verify_crypto,
        require_retention,
    };
    check_with_options(root, tag, &opts)
        .map_err(|errs| errs.into_iter().map(|e| e.to_string()).collect())
}

/// CLI entrypoint for `cargo xtask release-classify --tag <tag>`.
pub fn run_classify_cli(args: &[&str]) -> Result<String, String> {
    match args {
        ["--tag", tag] => classify_release_tag(tag)
            .map(|info| info.to_json())
            .map_err(|e| e.to_string()),
        _ => {
            Err("usage: cargo xtask release-classify --tag <vX.Y.Z[-(alpha|beta|rc).N]>".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::plugins::{
        MANIFEST_DOMAIN, Manifest, PLUGIN_NAME, RETENTION_POLICY_DOMAIN, STATIC_PLUGIN_NAME,
        framed_sha256, genesis_trusted_keys_json, hex, signatures_json,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_fixture(label: &str, ws_version: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "corro-relcheck-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("release")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            format!("[workspace.package]\nversion = \"{ws_version}\"\n"),
        )
        .unwrap();
        root
    }

    fn write_empty_trust_root(root: &Path) {
        fs::write(
            root.join("release/trusted-keys.json"),
            r#"{"lists":[],"schema":"corro.trusted-keys/v1"}"#,
        )
        .unwrap();
    }

    fn write_signed_fixture(root: &Path, version: &str, key: &SigningKey, include_retention: bool) {
        let tk = genesis_trusted_keys_json(&[key.verifying_key().to_bytes()]);
        fs::write(root.join("release/trusted-keys.json"), tk).unwrap();
        for (name, contract, family) in [
            (PLUGIN_NAME, "corroborant:sca@0.1.0", "sca"),
            (
                STATIC_PLUGIN_NAME,
                "corroborant:static-analysis@0.1.0",
                "static",
            ),
        ] {
            let pdir = root.join("release/plugins").join(name);
            fs::create_dir_all(&pdir).unwrap();
            let wasm = format!("fake-wasm-{name}-{version}").into_bytes();
            let sha = hex(&Sha256::digest(&wasm));
            let manifest = Manifest {
                name: name.to_owned(),
                version: version.to_owned(),
                contract: contract.to_owned(),
                tool_family: family.to_owned(),
                component_sha256: sha,
            }
            .to_canonical_json()
            .unwrap();
            let sig = signatures_json(manifest.as_bytes(), &[key]);
            fs::write(pdir.join("component.wasm"), wasm).unwrap();
            fs::write(pdir.join("manifest.json"), manifest).unwrap();
            fs::write(pdir.join("manifest.sig"), sig).unwrap();
        }
        if include_retention {
            let rdir = root.join("release/retention");
            fs::create_dir_all(&rdir).unwrap();
            let policy = br#"{"schema":"corro.retention/v1","days":365}"#;
            let digest = framed_sha256(RETENTION_POLICY_DOMAIN, policy);
            let sig = json!({
                "schema": "corro.plugin-signatures/v1",
                "signatures": [{
                    "public_key": hex(&key.verifying_key().to_bytes()),
                    "signature": hex(&key.sign(&digest).to_bytes()),
                }]
            });
            fs::write(rdir.join("default.policy"), policy).unwrap();
            fs::write(
                rdir.join("default.policy.sig"),
                serde_json::to_vec(&sig).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn shared_release_channel_vectors_match_contract() {
        let vectors_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("arch/release-channel-vectors.json");
        let doc: Value = serde_json::from_slice(&fs::read(vectors_path).unwrap()).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let tag = v["tag"].as_str().unwrap();
            let expected_valid = v["valid"].as_bool().unwrap();
            match classify_release_tag(tag) {
                Ok(info) => {
                    assert!(expected_valid, "expected invalid for {tag:?}");
                    assert_eq!(info.version, v["version"].as_str().unwrap(), "{tag}");
                    assert_eq!(
                        info.channel.as_str(),
                        v["channel"].as_str().unwrap(),
                        "{tag}"
                    );
                    assert_eq!(
                        info.channel.is_prerelease(),
                        v["is_prerelease"].as_bool().unwrap(),
                        "{tag}"
                    );
                    assert_eq!(
                        info.channel.allows_preview_signing(),
                        v["allows_preview_signing"].as_bool().unwrap(),
                        "{tag}"
                    );
                    assert_eq!(
                        info.channel.requires_production_signing(),
                        v["requires_production_signing"].as_bool().unwrap(),
                        "{tag}"
                    );
                }
                Err(e) => {
                    assert!(!expected_valid, "expected valid for {tag:?}, got {e}");
                }
            }
        }
        // Sanity check unused import warning avoidance: verify domain constant is reachable.
        assert_eq!(MANIFEST_DOMAIN, "corro.plugin-manifest.v1");
    }

    #[test]
    fn isolated_fixtures_cover_all_refusal_and_success_categories() {
        let k1 = SigningKey::from_bytes(&[7u8; 32]);
        let k2 = SigningKey::from_bytes(&[9u8; 32]);

        // 1. Missing Cargo.toml fails closed.
        let r = temp_fixture("no-cargo", "0.1.0");
        fs::remove_file(r.join("Cargo.toml")).unwrap();
        write_empty_trust_root(&r);
        assert_eq!(
            check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err()[0].category,
            "missing-cargo-toml"
        );
        let _ = fs::remove_dir_all(&r);

        // 2. Invalid Cargo.toml fails closed.
        let r = temp_fixture("bad-cargo", "0.1.0");
        fs::write(r.join("Cargo.toml"), "not = [toml").unwrap();
        write_empty_trust_root(&r);
        assert_eq!(
            check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err()[0].category,
            "invalid-cargo-toml"
        );
        let _ = fs::remove_dir_all(&r);

        // 3. Version mismatch is independent of signing failure.
        let r = temp_fixture("mismatch", "0.1.0-alpha.2");
        write_empty_trust_root(&r);
        let errs = check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].category, "version-mismatch");
        let _ = fs::remove_dir_all(&r);

        // 4. Stable with matching version & empty trust root fails closed with empty + both plugin sigs.
        let r = temp_fixture("stable-empty", "0.1.0");
        write_empty_trust_root(&r);
        let errs = check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err();
        let cats: Vec<_> = errs.iter().map(|e| e.category).collect();
        assert!(cats.contains(&"empty-trust-root"), "{errs:?}");
        assert_eq!(
            cats.iter()
                .filter(|&&c| c == "missing-plugin-signature")
                .count(),
            2
        );
        let _ = fs::remove_dir_all(&r);

        // 5. Missing trust root.
        let r = temp_fixture("missing-tk", "0.1.0");
        assert_eq!(
            check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err()[0].category,
            "missing-trust-root"
        );
        let _ = fs::remove_dir_all(&r);

        // 6. Invalid trust root JSON / schema.
        let r = temp_fixture("bad-tk", "0.1.0");
        fs::write(r.join("release/trusted-keys.json"), "{bad").unwrap();
        assert_eq!(
            check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err()[0].category,
            "invalid-trust-root"
        );
        fs::write(
            r.join("release/trusted-keys.json"),
            r#"{"schema":"wrong/v1","lists":[]}"#,
        )
        .unwrap();
        assert_eq!(
            check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err()[0].category,
            "invalid-trust-root-schema"
        );
        let _ = fs::remove_dir_all(&r);

        // 7. Missing SCA signature only.
        let r = temp_fixture("no-sca", "0.1.0");
        write_signed_fixture(&r, "0.1.0", &k1, false);
        fs::remove_file(r.join("release/plugins/corro-engine-sca/manifest.sig")).unwrap();
        let errs = check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].category, "missing-plugin-signature");
        assert!(errs[0].message.contains("corro-engine-sca"));
        let _ = fs::remove_dir_all(&r);

        // 8. Missing static signature only.
        let r = temp_fixture("no-static", "0.1.0");
        write_signed_fixture(&r, "0.1.0", &k1, false);
        fs::remove_file(r.join("release/plugins/corro-engine-static/manifest.sig")).unwrap();
        let errs = check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].category, "missing-plugin-signature");
        assert!(errs[0].message.contains("corro-engine-static"));
        let _ = fs::remove_dir_all(&r);

        // 9. Signature exists but invalid (signed by untrusted key k2).
        let r = temp_fixture("bad-sig", "0.1.0");
        write_signed_fixture(&r, "0.1.0", &k1, false);
        let m_bytes = fs::read(r.join("release/plugins/corro-engine-sca/manifest.json")).unwrap();
        fs::write(
            r.join("release/plugins/corro-engine-sca/manifest.sig"),
            signatures_json(&m_bytes, &[&k2]),
        )
        .unwrap();
        let opts = CheckOptions {
            verify_crypto: true,
            ..Default::default()
        };
        assert_eq!(
            check_with_options(&r, "v0.1.0", &opts).unwrap_err()[0].category,
            "invalid-signature"
        );
        let _ = fs::remove_dir_all(&r);

        // 10. Component bytes mismatch manifest digest.
        let r = temp_fixture("bad-comp", "0.1.0");
        write_signed_fixture(&r, "0.1.0", &k1, false);
        fs::write(
            r.join("release/plugins/corro-engine-static/component.wasm"),
            b"tampered",
        )
        .unwrap();
        let opts = CheckOptions {
            verify_crypto: true,
            ..Default::default()
        };
        assert_eq!(
            check_with_options(&r, "v0.1.0", &opts).unwrap_err()[0].category,
            "component-mismatch"
        );
        let _ = fs::remove_dir_all(&r);

        // 11. Missing retention signature when policy shipped.
        let r = temp_fixture("no-ret-sig", "0.1.0");
        write_signed_fixture(&r, "0.1.0", &k1, true);
        fs::remove_file(r.join("release/retention/default.policy.sig")).unwrap();
        assert_eq!(
            check_with_options(&r, "v0.1.0", &CheckOptions::default()).unwrap_err()[0].category,
            "missing-retention-signature"
        );
        let _ = fs::remove_dir_all(&r);

        // 12. Invalid retention signature.
        let r = temp_fixture("bad-ret-sig", "0.1.0");
        write_signed_fixture(&r, "0.1.0", &k1, true);
        let policy = fs::read(r.join("release/retention/default.policy")).unwrap();
        let digest = framed_sha256(RETENTION_POLICY_DOMAIN, &policy);
        let bad_sig = json!({
            "schema": "corro.plugin-signatures/v1",
            "signatures": [{
                "public_key": hex(&k2.verifying_key().to_bytes()),
                "signature": hex(&k2.sign(&digest).to_bytes()),
            }]
        });
        fs::write(
            r.join("release/retention/default.policy.sig"),
            serde_json::to_vec(&bad_sig).unwrap(),
        )
        .unwrap();
        let opts = CheckOptions {
            verify_crypto: true,
            ..Default::default()
        };
        assert_eq!(
            check_with_options(&r, "v0.1.0", &opts).unwrap_err()[0].category,
            "invalid-retention-signature"
        );
        let _ = fs::remove_dir_all(&r);

        // 13. Dev key forbidden in RC and stable; RC fails closed on empty trust root.
        let r = temp_fixture("rc-dev", "0.1.0-rc.1");
        write_empty_trust_root(&r);
        let dev_opts = CheckOptions {
            dev_key: true,
            ..Default::default()
        };
        assert_eq!(
            check_with_options(&r, "v0.1.0-rc.1", &dev_opts).unwrap_err()[0].category,
            "dev-key-forbidden"
        );
        assert_eq!(
            check_with_options(&r, "v0.1.0-rc.1", &CheckOptions::default()).unwrap_err()[0]
                .category,
            "empty-trust-root"
        );
        let _ = fs::remove_dir_all(&r);

        // 14. Build metadata with hyphen (`v0.1.0+build-1`) is STABLE, not preview!
        let r = temp_fixture("meta-stable", "0.1.0+build-1");
        write_empty_trust_root(&r);
        assert_eq!(
            check_with_options(&r, "v0.1.0+build-1", &dev_opts).unwrap_err()[0].category,
            "dev-key-forbidden"
        );
        assert_eq!(
            check_with_options(&r, "v0.1.0+build-1", &CheckOptions::default()).unwrap_err()[0]
                .category,
            "empty-trust-root"
        );
        let _ = fs::remove_dir_all(&r);

        // 15. Valid alpha/beta preview releases with empty trust root succeed with explicit notice.
        for (tag, ver) in [
            ("v0.1.0-alpha.3", "0.1.0-alpha.3"),
            ("v0.1.0-beta.1", "0.1.0-beta.1"),
        ] {
            let r = temp_fixture("preview-ok", ver);
            write_empty_trust_root(&r);
            let msg = check_with_options(&r, tag, &dev_opts).expect("preview allowed");
            assert!(msg.contains("BLOCKED"), "{msg}");
            let _ = fs::remove_dir_all(&r);
        }

        // 16. Valid production-style RC and stable fixtures pass full crypto verification.
        for (tag, ver) in [("v0.1.0-rc.1", "0.1.0-rc.1"), ("v0.1.0", "0.1.0")] {
            let r = temp_fixture("prod-ok", ver);
            write_signed_fixture(&r, ver, &k1, true);
            let opts = CheckOptions {
                verify_crypto: true,
                require_retention: true,
                ..Default::default()
            };
            let msg = check_with_options(&r, tag, &opts).expect("valid signed fixture must pass");
            assert!(msg.contains("full trust-root"), "{msg}");
            let _ = fs::remove_dir_all(&r);
        }
    }
}
