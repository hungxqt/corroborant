//! The keys trusted to sign plugin bundles (decision 0002).
//!
//! A trusted-key list is a `corro.trusted-keys/v1` document: a chain of entries
//! `{sequence, keys, previous, signatures}`. The first entry (sequence 1) is the root of trust.
//! Every later entry names the hash of the entry before it and carries a signature from every
//! key of that entry over its own hash, so a rotation is signed by the keys it replaces. The
//! last entry is the current list. An artifact is trusted only when every key of the current
//! list has signed it: one key while the project has one maintainer, both once two are listed.
//!
//! The hash of an entry is the framed SHA-256 under `corro.trusted-keys.v1` of the canonical
//! JSON of `{keys, previous, sequence}` (`previous` absent in the first entry).

use std::collections::{BTreeMap, BTreeSet};

use corro_model::canon;
use corro_model::hash::{Digest32, domains, framed_sha256};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};

/// Schema of a trusted-key list document.
pub const TRUSTED_KEYS_SCHEMA: &str = "corro.trusted-keys/v1";

/// Largest trusted-key list document read.
pub const MAX_TRUSTED_KEYS_BYTES: usize = 1 << 20;

/// Why a trusted-key list was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TrustError {
    /// The document is not a well-formed `corro.trusted-keys/v1` list.
    #[error("trusted-key list is malformed: {0}")]
    Malformed(String),
    /// A rotation is not signed by every key of the list it replaces.
    #[error("trusted-key list entry {sequence} is not signed by every key of entry {previous}")]
    RotationNotSigned {
        /// The rotated entry.
        sequence: u64,
        /// The entry it replaces.
        previous: u64,
    },
    /// An entry does not name the hash of the entry before it.
    #[error("trusted-key list entry {0} does not follow the entry before it")]
    BrokenChain(u64),
    /// The chain does not contain the list the caller trusted before.
    #[error("trusted-key list does not extend the previously trusted list {0}")]
    AnchorMissing(Digest32),
}

/// One signature: the signing key and its ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureEntry {
    pub(crate) public_key: [u8; 32],
    pub(crate) signature: [u8; 64],
}

/// Keys that sign plugin bundles, all of which must sign.
#[derive(Debug, Clone)]
pub struct TrustedKeys {
    keys: BTreeMap<[u8; 32], VerifyingKey>,
    list_hash: Option<Digest32>,
}

impl TrustedKeys {
    /// A flat set of keys, as a development configuration lists them. Every key must sign.
    pub fn from_keys(keys: &[[u8; 32]]) -> Result<Self, TrustError> {
        if keys.is_empty() {
            return Err(TrustError::Malformed("no keys".to_owned()));
        }
        let mut parsed = BTreeMap::new();
        for key in keys {
            let verifying = verifying_key(key)?;
            if parsed.insert(*key, verifying).is_some() {
                return Err(TrustError::Malformed("a key is listed twice".to_owned()));
            }
        }
        Ok(Self {
            keys: parsed,
            list_hash: None,
        })
    }

    /// Verifies a `corro.trusted-keys/v1` chain and returns its last entry.
    ///
    /// With `anchor`, the chain must contain the entry with that hash, so a replacement list
    /// always extends the one trusted before it. Without an anchor the first entry is trusted
    /// as shipped (the copy in the repository).
    pub fn from_chain(document: &[u8], anchor: Option<&Digest32>) -> Result<Self, TrustError> {
        if document.len() > MAX_TRUSTED_KEYS_BYTES {
            return Err(TrustError::Malformed("document is too large".to_owned()));
        }
        let value: Value = serde_json::from_slice(document)
            .map_err(|_| TrustError::Malformed("not JSON".to_owned()))?;
        let fields = exact_object(&value, &["lists", "schema"])?;
        if fields.get("schema").and_then(Value::as_str) != Some(TRUSTED_KEYS_SCHEMA) {
            return Err(TrustError::Malformed(format!(
                "schema is not {TRUSTED_KEYS_SCHEMA}"
            )));
        }
        let entries = fields
            .get("lists")
            .and_then(Value::as_array)
            .filter(|lists| !lists.is_empty())
            .ok_or_else(|| TrustError::Malformed("`lists` is not a non-empty array".to_owned()))?;

        let mut previous: Option<(u64, Digest32, BTreeMap<[u8; 32], VerifyingKey>)> = None;
        let mut anchor_seen = false;
        for entry in entries {
            let parsed = Entry::parse(entry)?;
            let hash = parsed.hash()?;
            match &previous {
                None => {
                    if parsed.sequence != 1
                        || parsed.previous.is_some()
                        || !parsed.signatures.is_empty()
                    {
                        return Err(TrustError::Malformed(
                            "the first entry must have sequence 1, no `previous` and no signatures"
                                .to_owned(),
                        ));
                    }
                }
                Some((sequence, previous_hash, previous_keys)) => {
                    if parsed.sequence != sequence + 1
                        || parsed.previous.as_ref() != Some(previous_hash)
                    {
                        return Err(TrustError::BrokenChain(parsed.sequence));
                    }
                    if !all_signed(previous_keys, &hash, &parsed.signatures) {
                        return Err(TrustError::RotationNotSigned {
                            sequence: parsed.sequence,
                            previous: *sequence,
                        });
                    }
                }
            }
            anchor_seen |= anchor.is_some_and(|anchor| *anchor == hash);
            previous = Some((parsed.sequence, hash, parsed.keys));
        }
        if let Some(anchor) = anchor.filter(|_| !anchor_seen) {
            return Err(TrustError::AnchorMissing(*anchor));
        }
        let (_, hash, keys) =
            previous.ok_or_else(|| TrustError::Malformed("`lists` is empty".to_owned()))?;
        Ok(Self {
            keys,
            list_hash: Some(hash),
        })
    }

    /// Hash of the current list entry, when the keys came from a chain. A caller keeps it as the
    /// anchor for the next replacement document.
    pub fn list_hash(&self) -> Option<&Digest32> {
        self.list_hash.as_ref()
    }

    /// The current public keys.
    pub fn public_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.keys.keys()
    }

    /// True when every current key has a valid signature over `digest` among `signatures`.
    pub(crate) fn all_signed(&self, digest: &Digest32, signatures: &[SignatureEntry]) -> bool {
        all_signed(&self.keys, digest, signatures)
    }
}

fn all_signed(
    keys: &BTreeMap<[u8; 32], VerifyingKey>,
    digest: &Digest32,
    signatures: &[SignatureEntry],
) -> bool {
    let signed: BTreeSet<&[u8; 32]> = signatures
        .iter()
        .filter(|entry| {
            keys.get(&entry.public_key).is_some_and(|key| {
                key.verify_strict(digest.as_bytes(), &Signature::from_bytes(&entry.signature))
                    .is_ok()
            })
        })
        .map(|entry| &entry.public_key)
        .collect();
    !keys.is_empty() && keys.keys().all(|key| signed.contains(key))
}

struct Entry {
    sequence: u64,
    keys: BTreeMap<[u8; 32], VerifyingKey>,
    key_text: Vec<String>,
    previous: Option<Digest32>,
    signatures: Vec<SignatureEntry>,
}

impl Entry {
    fn parse(value: &Value) -> Result<Self, TrustError> {
        let fields = value
            .as_object()
            .ok_or_else(|| TrustError::Malformed("an entry is not an object".to_owned()))?;
        if let Some(unknown) = fields.keys().find(|key| {
            !matches!(
                key.as_str(),
                "keys" | "previous" | "sequence" | "signatures"
            )
        }) {
            return Err(TrustError::Malformed(format!(
                "unknown entry field `{unknown}`"
            )));
        }
        let sequence = fields
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                TrustError::Malformed("an entry has no integer `sequence`".to_owned())
            })?;
        let key_text: Vec<String> = fields
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| TrustError::Malformed(format!("entry {sequence} has no `keys` array")))?
            .iter()
            .map(|key| key.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| {
                TrustError::Malformed(format!("entry {sequence} has a key that is not a string"))
            })?;
        if key_text.is_empty() || !key_text.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(TrustError::Malformed(format!(
                "entry {sequence} must list at least one key, sorted and unique"
            )));
        }
        let mut keys = BTreeMap::new();
        for text in &key_text {
            let bytes = unhex::<32>(text).ok_or_else(|| {
                TrustError::Malformed(format!(
                    "entry {sequence} has a key that is not 64 hex digits"
                ))
            })?;
            keys.insert(bytes, verifying_key(&bytes)?);
        }
        let previous = match fields.get("previous") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(|text| text.strip_prefix("sha256:"))
                    .and_then(unhex::<32>)
                    .map(Digest32::from_bytes)
                    .ok_or_else(|| {
                        TrustError::Malformed(format!(
                            "entry {sequence} has a malformed `previous`"
                        ))
                    })?,
            ),
        };
        let signatures = match fields.get("signatures") {
            None => Vec::new(),
            Some(value) => parse_signatures(value).ok_or_else(|| {
                TrustError::Malformed(format!("entry {sequence} has malformed signatures"))
            })?,
        };
        Ok(Self {
            sequence,
            keys,
            key_text,
            previous,
            signatures,
        })
    }

    fn hash(&self) -> Result<Digest32, TrustError> {
        let mut signed = Map::new();
        signed.insert(
            "keys".to_owned(),
            Value::Array(self.key_text.iter().cloned().map(Value::String).collect()),
        );
        if let Some(previous) = &self.previous {
            signed.insert("previous".to_owned(), Value::String(previous.to_string()));
        }
        signed.insert("sequence".to_owned(), Value::from(self.sequence));
        let bytes = canon::to_canonical_value_bytes(&Value::Object(signed))
            .map_err(|error| TrustError::Malformed(error.to_string()))?;
        Ok(framed_sha256(domains::TRUSTED_KEYS, &bytes))
    }
}

/// The hash a rotation entry `{keys, previous, sequence}` is signed under.
pub fn entry_hash(
    sequence: u64,
    keys: &[[u8; 32]],
    previous: Option<&Digest32>,
) -> Result<Digest32, TrustError> {
    let mut key_text: Vec<String> = keys
        .iter()
        .map(|key| corro_model::hash::to_hex(key))
        .collect();
    key_text.sort();
    Entry {
        sequence,
        keys: BTreeMap::new(),
        key_text,
        previous: previous.copied(),
        signatures: Vec::new(),
    }
    .hash()
}

fn verifying_key(bytes: &[u8; 32]) -> Result<VerifyingKey, TrustError> {
    VerifyingKey::from_bytes(bytes)
        .ok()
        .filter(|key| !key.is_weak())
        .ok_or_else(|| TrustError::Malformed("a key is not a valid ed25519 public key".to_owned()))
}

/// `[{public_key, signature}]` with hex values and no other fields.
pub(crate) fn parse_signatures(value: &Value) -> Option<Vec<SignatureEntry>> {
    value
        .as_array()?
        .iter()
        .map(|entry| {
            let fields = entry.as_object()?;
            if fields.len() != 2 {
                return None;
            }
            Some(SignatureEntry {
                public_key: unhex::<32>(fields.get("public_key")?.as_str()?)?,
                signature: unhex::<64>(fields.get("signature")?.as_str()?)?,
            })
        })
        .collect()
}

/// An object with exactly the given member names.
pub(crate) fn exact_object<'a>(
    value: &'a Value,
    names: &[&str],
) -> Result<&'a Map<String, Value>, TrustError> {
    let fields = value
        .as_object()
        .ok_or_else(|| TrustError::Malformed("not a JSON object".to_owned()))?;
    let found: BTreeSet<&str> = fields.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = names.iter().copied().collect();
    if found != expected {
        return Err(TrustError::Malformed(format!(
            "expected exactly the fields {names:?}"
        )));
    }
    Ok(fields)
}

/// Lowercase or uppercase hex of exactly `N` bytes.
pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(seed: u8) -> [u8; 32] {
        key(seed).verifying_key().to_bytes()
    }

    fn hex(bytes: &[u8]) -> String {
        corro_model::hash::to_hex(bytes)
    }

    /// Builds a chain; each rotation is signed by the given seeds.
    fn chain(lists: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut entries = Vec::new();
        let mut previous: Option<Digest32> = None;
        for (sequence, (keys, signers)) in lists.iter().enumerate() {
            let sequence = sequence as u64 + 1;
            let publics: Vec<[u8; 32]> = keys.iter().map(|&seed| public(seed)).collect();
            let hash = entry_hash(sequence, &publics, previous.as_ref()).expect("hash");
            let mut key_text: Vec<String> = publics.iter().map(|k| hex(k)).collect();
            key_text.sort();
            let mut entry = json!({ "keys": key_text, "sequence": sequence });
            if let Some(previous) = &previous {
                entry["previous"] = json!(previous.to_string());
                let signatures: Vec<Value> = signers
                    .iter()
                    .map(|&seed| {
                        json!({
                            "public_key": hex(&public(seed)),
                            "signature": hex(&key(seed).sign(hash.as_bytes()).to_bytes()),
                        })
                    })
                    .collect();
                entry["signatures"] = json!(signatures);
            }
            entries.push(entry);
            previous = Some(hash);
        }
        serde_json::to_vec(&json!({ "schema": TRUSTED_KEYS_SCHEMA, "lists": entries }))
            .expect("json")
    }

    fn current(trusted: &TrustedKeys) -> Vec<[u8; 32]> {
        trusted.public_keys().copied().collect()
    }

    #[test]
    fn a_valid_rotation_chain_yields_the_last_list() {
        // One maintainer key, then a second maintainer joins, then both rotate to a new pair.
        let document = chain(&[(&[1], &[]), (&[1, 2], &[1]), (&[3, 4], &[1, 2])]);
        let trusted = TrustedKeys::from_chain(&document, None).expect("valid chain");
        let mut expected = vec![public(3), public(4)];
        expected.sort();
        assert_eq!(current(&trusted), expected);

        let genesis = entry_hash(1, &[public(1)], None).expect("hash");
        assert!(TrustedKeys::from_chain(&document, Some(&genesis)).is_ok());
        let last = *trusted.list_hash().expect("chain hash");
        assert!(TrustedKeys::from_chain(&document, Some(&last)).is_ok());
    }

    #[test]
    fn a_rotation_not_signed_by_the_previous_key_is_rejected() {
        let document = chain(&[(&[1], &[]), (&[2], &[2])]);
        assert_eq!(
            TrustedKeys::from_chain(&document, None).map(|_| ()),
            Err(TrustError::RotationNotSigned {
                sequence: 2,
                previous: 1
            })
        );
    }

    #[test]
    fn a_two_key_list_needs_both_signatures_to_rotate() {
        let document = chain(&[(&[1], &[]), (&[1, 2], &[1]), (&[3], &[2])]);
        assert_eq!(
            TrustedKeys::from_chain(&document, None).map(|_| ()),
            Err(TrustError::RotationNotSigned {
                sequence: 3,
                previous: 2
            })
        );
        // The same signature twice does not count as two signers.
        let document = chain(&[(&[1], &[]), (&[1, 2], &[1]), (&[3], &[1, 1])]);
        assert!(TrustedKeys::from_chain(&document, None).is_err());
    }

    #[test]
    fn a_chain_that_does_not_extend_the_anchor_is_rejected() {
        let document = chain(&[(&[5], &[]), (&[6], &[5])]);
        let other = entry_hash(1, &[public(1)], None).expect("hash");
        assert_eq!(
            TrustedKeys::from_chain(&document, Some(&other)).map(|_| ()),
            Err(TrustError::AnchorMissing(other))
        );
    }

    #[test]
    fn broken_links_and_malformed_documents_are_rejected() {
        let mut value: Value =
            serde_json::from_slice(&chain(&[(&[1], &[]), (&[2], &[1])])).expect("json");
        value["lists"][1]["sequence"] = json!(3);
        let document = serde_json::to_vec(&value).expect("json");
        assert_eq!(
            TrustedKeys::from_chain(&document, None).map(|_| ()),
            Err(TrustError::BrokenChain(3))
        );
        for bad in [
            &br#"{"schema":"corro.trusted-keys/v1","lists":[]}"#[..],
            br#"{"schema":"other","lists":[{"keys":["00"],"sequence":1}]}"#,
            br#"{"schema":"corro.trusted-keys/v1","lists":[{"keys":[],"sequence":1}]}"#,
            br#"not json"#,
        ] {
            assert!(matches!(
                TrustedKeys::from_chain(bad, None),
                Err(TrustError::Malformed(_))
            ));
        }
        assert!(TrustedKeys::from_keys(&[]).is_err());
        assert!(TrustedKeys::from_keys(&[public(1), public(1)]).is_err());
    }
}
