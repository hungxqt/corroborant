//! `cargo xtask release-check --tag <tag>`: fail-closed pre-release gate (`M8`).
//!
//! Stable tags (`vX.Y.Z`, no `-` suffix) FAIL CLOSED (exit 1) unless
//! `release/trusted-keys.json` contains a valid non-empty hardware-token key
//! chain AND offline `manifest.sig` files exist for BOTH `corro-engine-sca` and
//! `corro-engine-static`. Pre-release tags (`vX.Y.Z-alpha.N`) pass with an
//! explicit notice if the trust root schema is well-formed (or valid when populated).

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::plugins::TRUSTED_KEYS_SCHEMA;
use crate::trust_verify::{REQUIRED_PLUGINS, verify_trusted_keys_chain};

fn is_valid_semver_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let core_pre = rest.split('+').next().unwrap_or("");
    let (core, pre) = match core_pre.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (core_pre, None),
    };
    let mut parts = core.split('.');
    let ok_num = |s: &str| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    let ok_core = matches!((parts.next(), parts.next(), parts.next(), parts.next()), (Some(a), Some(b), Some(c), None) if ok_num(a) && ok_num(b) && ok_num(c));
    let ok_pre = match pre {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.split('.').all(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
    };
    ok_core && ok_pre
}

/// Evaluates release readiness for `tag` against `root/release/`.
pub fn check(root: &Path, tag: &str) -> Result<String, Vec<String>> {
    if !is_valid_semver_tag(tag) {
        return Err(vec![format!(
            "invalid release tag {tag:?}; expected vMAJOR.MINOR.PATCH[-prerelease]"
        )]);
    }
    let cargo_toml = root.join("Cargo.toml");
    if cargo_toml.is_file() {
        let ver_res = crate::migrations::workspace_version(root);
        if let Ok(ws_ver) = ver_res {
            let tag_ver = &tag[1..];
            if tag_ver != ws_ver {
                // Only fail closed when Cargo.toml exists and specifies a conflicting version.
                return Err(vec![format!(
                    "release tag version {tag_ver:?} does not match Cargo.toml workspace.package.version {ws_ver:?}"
                )]);
            }
        }
    }
    let is_prerelease = tag.contains('-');
    let tk_path = root.join("release/trusted-keys.json");
    let tk_bytes = match fs::read(&tk_path) {
        Ok(b) => b,
        Err(e) => return Err(vec![format!("missing {}: {e}", tk_path.display())]),
    };
    let tk_val: Value = match serde_json::from_slice(&tk_bytes) {
        Ok(v) => v,
        Err(e) => return Err(vec![format!("invalid {}: {e}", tk_path.display())]),
    };
    if tk_val.get("schema").and_then(Value::as_str) != Some(TRUSTED_KEYS_SCHEMA) {
        return Err(vec![format!(
            "{} schema must be {TRUSTED_KEYS_SCHEMA}",
            tk_path.display()
        )]);
    }
    let lists_len = tk_val
        .get("lists")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    if is_prerelease {
        if lists_len > 0 {
            if let Err(e) = verify_trusted_keys_chain(&tk_bytes) {
                return Err(vec![e]);
            }
            return Ok(format!(
                "release-check: pre-release {tag} OK (populated trusted-keys.json verified)"
            ));
        }
        return Ok(format!(
            "release-check: pre-release {tag} OK WITH NOTICE (release/trusted-keys.json has lists=[]; stable release remains BLOCKED)"
        ));
    }

    let mut errors = Vec::new();
    if lists_len == 0 {
        errors.push(
            "stable release blocked: release/trusted-keys.json has empty lists (enroll hardware-token key sequence 1)"
                .to_owned(),
        );
    } else if let Err(e) = verify_trusted_keys_chain(&tk_bytes) {
        errors.push(format!("stable release blocked: {e}"));
    }
    for plugin in REQUIRED_PLUGINS {
        let sig = root
            .join("release/plugins")
            .join(plugin)
            .join("manifest.sig");
        if !sig.is_file() {
            errors.push(format!(
                "stable release blocked: missing offline-signed {}",
                sig.display()
            ));
        }
    }
    if errors.is_empty() {
        Ok(format!(
            "release-check: stable tag {tag} passed offline trust-root and signature presence checks"
        ))
    } else {
        Err(errors)
    }
}

/// CLI entrypoint for `cargo xtask release-check --tag <tag>`.
pub fn run_cli(root: &Path, args: &[&str]) -> Result<String, Vec<String>> {
    match args {
        ["--tag", tag] => check(root, tag),
        _ => Err(vec![
            "usage: cargo xtask release-check --tag <vX.Y.Z[-pre]>".to_owned(),
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_tag_fails_closed_on_empty_trust_root_while_prerelease_warns() {
        let root = std::env::temp_dir().join(format!("corro-xtask-rel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("release")).unwrap();
        fs::write(
            root.join("release/trusted-keys.json"),
            r#"{"lists":[],"schema":"corro.trusted-keys/v1"}"#,
        )
        .unwrap();
        let stable = check(&root, "v0.1.0").expect_err("stable must fail closed");
        assert!(stable.len() >= 3, "{stable:?}");
        let pre = check(&root, "v0.1.0-alpha.1").expect("prerelease allowed with notice");
        assert!(pre.contains("BLOCKED"), "{pre}");
        assert!(check(&root, "not-a-tag").is_err());
        assert!(check(&root, "v01.2.3").is_err());
        fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.1.0-alpha.1\"\n",
        )
        .unwrap();
        assert!(
            check(&root, "v0.2.0")
                .expect_err("mismatch must fail")
                .iter()
                .any(|e| e.contains("does not match"))
        );
        let _ = fs::remove_dir_all(&root);
    }
}
