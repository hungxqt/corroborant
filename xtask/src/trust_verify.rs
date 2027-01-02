//! `cargo xtask trust-verify`: offline cryptographic verification of
//! `corro.trusted-keys/v1` rotation chains, plugin bundles (`corro-engine-sca`
//! and `corro-engine-static`), and optional default retention policy signatures
//! (`M8`, decision `0002`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::plugins::{
    MANIFEST_DOMAIN, MANIFEST_SCHEMA, PLUGIN_NAME, RETENTION_POLICY_DOMAIN, SIGNATURES_SCHEMA,
    STATIC_PLUGIN_NAME, TRUSTED_KEYS_SCHEMA, framed_sha256, hex, unhex,
};

/// Both first-party WASM analyzer plugins required in a complete release bundle.
pub const REQUIRED_PLUGINS: &[&str] = &[PLUGIN_NAME, STATIC_PLUGIN_NAME];

/// Canonical RFC 8785 subset encoder for `serde_json::Value` (UTF-16 key ordering).
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

fn encode_value(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                return Err(
                    "non-integer JSON number not permitted in canonical encoding".to_owned(),
                );
            }
        }
        Value::String(s) => encode_string(s, out),
        Value::Array(arr) => {
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode_string(k, out);
                out.push(b':');
                encode_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn encode_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br"\\"),
            '\x08' => out.extend_from_slice(br"\b"),
            '\x0c' => out.extend_from_slice(br"\f"),
            '\n' => out.extend_from_slice(br"\n"),
            '\r' => out.extend_from_slice(br"\r"),
            '\t' => out.extend_from_slice(br"\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn verify_key(bytes: &[u8; 32]) -> Result<VerifyingKey, String> {
    VerifyingKey::from_bytes(bytes)
        .ok()
        .filter(|k| !k.is_weak())
        .ok_or_else(|| "invalid or weak Ed25519 public key".to_owned())
}

type SigEntry = ([u8; 32], [u8; 64]);
type KeyListState = (u64, [u8; 32], BTreeMap<[u8; 32], VerifyingKey>);

fn parse_sig_entries(value: &Value) -> Result<Vec<SigEntry>, String> {
    let arr = value
        .as_array()
        .ok_or("signatures field is not a JSON array")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or("signature entry is not an object")?;
        if obj.len() != 2 {
            return Err("signature entry must contain only public_key and signature".to_owned());
        }
        let pk = obj
            .get("public_key")
            .and_then(Value::as_str)
            .and_then(unhex::<32>)
            .ok_or("invalid signature public_key hex")?;
        let sig = obj
            .get("signature")
            .and_then(Value::as_str)
            .and_then(unhex::<64>)
            .ok_or("invalid signature hex")?;
        out.push((pk, sig));
    }
    Ok(out)
}

fn all_signed(
    keys: &BTreeMap<[u8; 32], VerifyingKey>,
    digest: &[u8; 32],
    sigs: &[SigEntry],
) -> bool {
    let valid: BTreeSet<&[u8; 32]> = sigs
        .iter()
        .filter(|(pk, sig)| {
            keys.get(pk).is_some_and(|vk| {
                vk.verify_strict(digest, &Signature::from_bytes(sig))
                    .is_ok()
            })
        })
        .map(|(pk, _)| pk)
        .collect();
    !keys.is_empty() && keys.keys().all(|k| valid.contains(k))
}

/// Verifies a `corro.trusted-keys/v1` rotation chain and returns the active public keys.
pub fn verify_trusted_keys_chain(doc: &[u8]) -> Result<BTreeMap<[u8; 32], VerifyingKey>, String> {
    let val: Value =
        serde_json::from_slice(doc).map_err(|e| format!("trusted-keys is not valid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or("trusted-keys must be a JSON object")?;
    if obj.len() != 2 || obj.get("schema").and_then(Value::as_str) != Some(TRUSTED_KEYS_SCHEMA) {
        return Err(format!(
            "trusted-keys must have exact schema {TRUSTED_KEYS_SCHEMA} and lists field"
        ));
    }
    let lists = obj
        .get("lists")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty())
        .ok_or("trusted-keys lists must be a non-empty array")?;

    let mut prev: Option<KeyListState> = None;
    for entry in lists {
        let e = entry.as_object().ok_or("list entry is not an object")?;
        if let Some(unknown) = e
            .keys()
            .find(|k| !matches!(k.as_str(), "keys" | "previous" | "sequence" | "signatures"))
        {
            return Err(format!("unknown trusted-keys entry field `{unknown}`"));
        }
        let seq = e
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or("entry missing integer sequence")?;
        let key_strs: Vec<String> = e
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("entry missing keys array")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or("entry key is not a string")?;
        if key_strs.is_empty() || !key_strs.windows(2).all(|w| w[0] < w[1]) {
            return Err(format!(
                "entry {seq} keys must be non-empty, sorted, unique"
            ));
        }
        let mut keys = BTreeMap::new();
        for ks in &key_strs {
            let pk = unhex::<32>(ks).ok_or("entry key is not 64 hex digits")?;
            keys.insert(pk, verify_key(&pk)?);
        }
        let previous = match e.get("previous") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(|s| s.strip_prefix("sha256:"))
                    .and_then(unhex::<32>)
                    .ok_or("entry previous must be sha256:<64-hex>")?,
            ),
        };
        let sigs = match e.get("signatures") {
            None => Vec::new(),
            Some(v) => parse_sig_entries(v)?,
        };
        let mut signed_obj = serde_json::Map::new();
        signed_obj.insert(
            "keys".to_owned(),
            Value::Array(key_strs.into_iter().map(Value::String).collect()),
        );
        if let Some(p) = &previous {
            signed_obj.insert(
                "previous".to_owned(),
                Value::String(format!("sha256:{}", hex(p))),
            );
        }
        signed_obj.insert("sequence".to_owned(), Value::from(seq));
        let canon = canonical_json(&Value::Object(signed_obj))?;
        let hash = framed_sha256("corro.trusted-keys.v1", &canon);
        match &prev {
            None => {
                if seq != 1 || previous.is_some() || !sigs.is_empty() {
                    return Err(
                        "genesis entry must have sequence 1, no previous, no signatures".to_owned(),
                    );
                }
            }
            Some((prev_seq, prev_hash, prev_keys)) => {
                if seq != prev_seq + 1 || previous.as_ref() != Some(prev_hash) {
                    return Err(format!("broken trusted-keys chain at sequence {seq}"));
                }
                if !all_signed(prev_keys, &hash, &sigs) {
                    return Err(format!(
                        "trusted-keys entry {seq} lacks required signature quorum from entry {prev_seq}"
                    ));
                }
            }
        }
        prev = Some((seq, hash, keys));
    }
    prev.map(|(_, _, k)| k)
        .ok_or_else(|| "trusted-keys lists is empty".to_owned())
}

/// Verifies a `corro.plugin-signatures/v1` file over `framed_sha256(domain, payload)`.
pub fn verify_signature_envelope(
    keys: &BTreeMap<[u8; 32], VerifyingKey>,
    domain: &str,
    payload: &[u8],
    sig_json: &[u8],
) -> Result<(), String> {
    let val: Value = serde_json::from_slice(sig_json)
        .map_err(|e| format!("signature file invalid JSON: {e}"))?;
    let obj = val.as_object().ok_or("signature file must be an object")?;
    if obj.len() != 2 || obj.get("schema").and_then(Value::as_str) != Some(SIGNATURES_SCHEMA) {
        return Err(format!("signature file schema must be {SIGNATURES_SCHEMA}"));
    }
    let sigs = parse_sig_entries(obj.get("signatures").ok_or("missing signatures array")?)?;
    let digest = framed_sha256(domain, payload);
    if !all_signed(keys, &digest, &sigs) {
        return Err(format!(
            "signature quorum verification failed under domain {domain}"
        ));
    }
    Ok(())
}

/// Verifies `trusted-keys.json` plus BOTH required plugin bundles (and optional retention policy).
pub fn verify_all(
    trusted_keys_path: &Path,
    plugins_dir: &Path,
    retention_policy: Option<(&Path, &Path)>,
) -> Result<usize, String> {
    let tk_bytes = fs::read(trusted_keys_path)
        .map_err(|e| format!("cannot read {}: {e}", trusted_keys_path.display()))?;
    let active_keys = verify_trusted_keys_chain(&tk_bytes)?;
    for plugin in REQUIRED_PLUGINS {
        let dir = plugins_dir.join(plugin);
        let wasm_path = dir.join("component.wasm");
        let manifest_path = dir.join("manifest.json");
        let sig_path = dir.join("manifest.sig");
        let wasm = fs::read(&wasm_path)
            .map_err(|e| format!("missing plugin artifact {}: {e}", wasm_path.display()))?;
        let manifest_bytes = fs::read(&manifest_path)
            .map_err(|e| format!("missing plugin manifest {}: {e}", manifest_path.display()))?;
        let sig_bytes = fs::read(&sig_path)
            .map_err(|e| format!("missing plugin signature {}: {e}", sig_path.display()))?;
        let m_val: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| format!("invalid manifest {}: {e}", manifest_path.display()))?;
        if m_val.get("schema").and_then(Value::as_str) != Some(MANIFEST_SCHEMA) {
            return Err(format!("{plugin}: manifest schema mismatch"));
        }
        if m_val.get("name").and_then(Value::as_str) != Some(*plugin) {
            return Err(format!("{plugin}: manifest name mismatch"));
        }
        let expected_sha = format!("sha256:{}", hex(&Sha256::digest(&wasm)));
        if m_val.get("component_sha256").and_then(Value::as_str) != Some(expected_sha.as_str()) {
            return Err(format!(
                "{plugin}: component.wasm SHA-256 does not match manifest.json"
            ));
        }
        verify_signature_envelope(&active_keys, MANIFEST_DOMAIN, &manifest_bytes, &sig_bytes)
            .map_err(|e| format!("{plugin}: {e}"))?;
    }
    if let Some((pol_path, sig_path)) = retention_policy {
        let pol =
            fs::read(pol_path).map_err(|e| format!("cannot read {}: {e}", pol_path.display()))?;
        let sig =
            fs::read(sig_path).map_err(|e| format!("cannot read {}: {e}", sig_path.display()))?;
        verify_signature_envelope(&active_keys, RETENTION_POLICY_DOMAIN, &pol, &sig)
            .map_err(|e| format!("retention policy: {e}"))?;
    }
    Ok(active_keys.len())
}

/// CLI entrypoint for `cargo xtask trust-verify`.
pub fn run_cli(args: &[&str]) -> Result<usize, String> {
    let mut trusted_keys: Option<&str> = None;
    let mut plugins_dir: Option<&str> = None;
    let mut retention_policy: Option<&str> = None;
    let mut retention_sig: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--trusted-keys" => {
                trusted_keys = Some(iter.next().ok_or("--trusted-keys needs path")?)
            }
            "--plugins-dir" => plugins_dir = Some(iter.next().ok_or("--plugins-dir needs path")?),
            "--retention-policy" => {
                retention_policy = Some(iter.next().ok_or("--retention-policy needs path")?);
            }
            "--retention-sig" => {
                retention_sig = Some(iter.next().ok_or("--retention-sig needs path")?);
            }
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    let tk = trusted_keys.ok_or("--trusted-keys <path> is required")?;
    let pd = plugins_dir.ok_or("--plugins-dir <path> is required")?;
    let ret = match (retention_policy, retention_sig) {
        (Some(p), Some(s)) => Some((Path::new(p), Path::new(s))),
        (None, None) => None,
        _ => {
            return Err(
                "--retention-policy and --retention-sig must be provided together".to_owned(),
            );
        }
    };
    verify_all(Path::new(tk), Path::new(pd), ret)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;
    use crate::plugins::{genesis_trusted_keys_json, signatures_json};

    #[test]
    fn verifies_rotation_chain_and_rejects_missing_quorum_or_tamper() {
        let k1 = SigningKey::from_bytes(&[1u8; 32]);
        let k2 = SigningKey::from_bytes(&[2u8; 32]);
        let mut keys1 = vec![hex(&k1.verifying_key().to_bytes())];
        keys1.sort();
        let e1_canon = canonical_json(&json!({"keys": keys1, "sequence": 1})).unwrap();
        let e1_hash = framed_sha256("corro.trusted-keys.v1", &e1_canon);
        let mut keys2 = vec![
            hex(&k1.verifying_key().to_bytes()),
            hex(&k2.verifying_key().to_bytes()),
        ];
        keys2.sort();
        let prev_str = format!("sha256:{}", hex(&e1_hash));
        let e2_canon =
            canonical_json(&json!({"keys": keys2, "previous": prev_str, "sequence": 2})).unwrap();
        let e2_hash = framed_sha256("corro.trusted-keys.v1", &e2_canon);
        let sig1 = hex(&k1.sign(&e2_hash).to_bytes());
        let doc = json!({
            "schema": TRUSTED_KEYS_SCHEMA,
            "lists": [
                { "sequence": 1, "keys": keys1 },
                {
                    "sequence": 2,
                    "previous": prev_str,
                    "keys": keys2,
                    "signatures": [{ "public_key": hex(&k1.verifying_key().to_bytes()), "signature": sig1 }]
                }
            ]
        });
        let active = verify_trusted_keys_chain(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(active.len(), 2);

        // Missing signature fails closed.
        let mut bad = doc.clone();
        bad["lists"][1]["signatures"] = json!([]);
        assert!(verify_trusted_keys_chain(&serde_json::to_vec(&bad).unwrap()).is_err());

        // Single-key genesis + tampered manifest signature fails closed.
        let genesis = genesis_trusted_keys_json(&[k1.verifying_key().to_bytes()]);
        let active1 = verify_trusted_keys_chain(genesis.as_bytes()).unwrap();
        let sig = signatures_json(br#"{"ok":true}"#, &[&k1]);
        assert!(
            verify_signature_envelope(&active1, MANIFEST_DOMAIN, br#"{"ok":true}"#, sig.as_bytes())
                .is_ok()
        );
        assert!(
            verify_signature_envelope(
                &active1,
                MANIFEST_DOMAIN,
                br#"{"ok":false}"#,
                sig.as_bytes()
            )
            .is_err()
        );
    }
}
