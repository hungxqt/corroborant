//! Checksum notations used by lockfiles, normalised to [`Checksum`].

use corro_plugin_sdk::{Checksum, HashAlgorithm};

/// The checksum text is not well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// Digest length in bytes, for the algorithms with a fixed-size digest.
const fn digest_len(algorithm: HashAlgorithm) -> usize {
    match algorithm {
        HashAlgorithm::Md5 => 16,
        HashAlgorithm::Sha1 => 20,
        HashAlgorithm::Sha256 | HashAlgorithm::GoH1 => 32,
        HashAlgorithm::Sha384 => 48,
        HashAlgorithm::Sha512 => 64,
    }
}

fn algorithm_named(name: &str) -> Option<HashAlgorithm> {
    match name {
        "md5" => Some(HashAlgorithm::Md5),
        "sha1" => Some(HashAlgorithm::Sha1),
        "sha256" => Some(HashAlgorithm::Sha256),
        "sha384" => Some(HashAlgorithm::Sha384),
        "sha512" => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

/// A bare hex digest of the given algorithm (`Cargo.lock` writes SHA-256 this way).
pub(crate) fn hex(algorithm: HashAlgorithm, text: &str) -> Result<Checksum, Malformed> {
    let valid =
        text.len() == digest_len(algorithm) * 2 && text.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(Malformed);
    }
    Ok(Checksum {
        algorithm,
        value: text.to_ascii_lowercase(),
    })
}

/// `<algorithm>:<hex>`, as Python lockfiles and `--hash` options write it.
///
/// `Ok(None)` means the algorithm is not one the analyzer reports.
pub(crate) fn prefixed_hex(text: &str) -> Result<Option<Checksum>, Malformed> {
    let (name, digest) = text.trim().split_once(':').ok_or(Malformed)?;
    match algorithm_named(&name.to_ascii_lowercase()) {
        Some(algorithm) => hex(algorithm, digest).map(Some),
        None => Ok(None),
    }
}

/// A Subresource Integrity value (`sha512-<base64>`, possibly several separated by spaces),
/// as npm writes `integrity`. Unknown algorithms are skipped.
pub(crate) fn sri(text: &str) -> Result<Vec<Checksum>, Malformed> {
    let mut checksums = Vec::new();
    for token in text.split_ascii_whitespace() {
        let (name, rest) = token.split_once('-').ok_or(Malformed)?;
        // SRI allows options after `?`; they never change the digest.
        let encoded = rest.split_once('?').map_or(rest, |(digest, _)| digest);
        let Some(algorithm) = algorithm_named(name) else {
            continue;
        };
        if algorithm == HashAlgorithm::Md5 {
            continue;
        }
        let bytes = base64_decode(encoded)?;
        if bytes.len() != digest_len(algorithm) {
            return Err(Malformed);
        }
        checksums.push(Checksum {
            algorithm,
            value: to_hex(&bytes),
        });
    }
    Ok(checksums)
}

/// A `go.sum` hash. `Ok(None)` means a hash version other than `h1`.
pub(crate) fn go_sum(text: &str) -> Result<Option<Checksum>, Malformed> {
    let (version, encoded) = text.split_once(':').ok_or(Malformed)?;
    if version != "h1" {
        let known_shape = version.len() >= 2
            && version.starts_with('h')
            && version[1..].bytes().all(|b| b.is_ascii_digit());
        return if known_shape {
            Ok(None)
        } else {
            Err(Malformed)
        };
    }
    let bytes = base64_decode(encoded)?;
    if bytes.len() != digest_len(HashAlgorithm::GoH1) {
        return Err(Malformed);
    }
    Ok(Some(Checksum {
        algorithm: HashAlgorithm::GoH1,
        value: encoded.to_owned(),
    }))
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// Standard base64 (RFC 4648 §4) with mandatory padding.
fn base64_decode(text: &str) -> Result<Vec<u8>, Malformed> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(Malformed);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let (quads, _) = bytes.as_chunks::<4>();
    let last = quads.len() - 1;
    for (index, quad) in quads.iter().enumerate() {
        let padding = quad.iter().rev().take_while(|&&b| b == b'=').count();
        if padding > 2 || (padding > 0 && index != last) {
            return Err(Malformed);
        }
        let mut word = 0u32;
        for &byte in &quad[..4 - padding] {
            word = (word << 6) | value(byte).ok_or(Malformed)?;
        }
        word <<= 6 * padding as u32;
        let [_, b0, b1, b2] = word.to_be_bytes();
        out.push(b0);
        if padding < 2 {
            out.push(b1);
        }
        if padding < 1 {
            out.push(b2);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_known_vectors() {
        assert_eq!(base64_decode("Zm9vYmFy"), Ok(b"foobar".to_vec()));
        assert_eq!(base64_decode("Zm9vYg=="), Ok(b"foob".to_vec()));
        assert_eq!(base64_decode("Zm9vYmE="), Ok(b"fooba".to_vec()));
        assert_eq!(base64_decode("Zm9v=mE="), Err(Malformed));
        assert_eq!(base64_decode("Zm9"), Err(Malformed));
        assert_eq!(base64_decode(""), Err(Malformed));
        assert_eq!(base64_decode("Zm9v\n"), Err(Malformed));
    }

    #[test]
    fn sri_becomes_lowercase_hex() {
        // SHA-1 of the empty string.
        let checksums = sri("sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk= unknown-abc").expect("valid");
        assert_eq!(
            checksums,
            vec![Checksum {
                algorithm: HashAlgorithm::Sha1,
                value: "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_owned(),
            }]
        );
        assert_eq!(sri("sha1-2jmj7l5r"), Err(Malformed));
        assert_eq!(sri("not an integrity"), Err(Malformed));
    }

    #[test]
    fn prefixed_hex_checks_the_digest_length() {
        let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            prefixed_hex(&format!("sha256:{}", digest.to_ascii_uppercase())),
            Ok(Some(Checksum {
                algorithm: HashAlgorithm::Sha256,
                value: digest.to_owned(),
            }))
        );
        assert_eq!(prefixed_hex("sha256:abc"), Err(Malformed));
        assert_eq!(prefixed_hex("blake2b:abc"), Ok(None));
        assert_eq!(prefixed_hex("no-colon"), Err(Malformed));
    }

    #[test]
    fn go_sum_hashes_keep_their_base64_text() {
        let text = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert_eq!(
            go_sum(text),
            Ok(Some(Checksum {
                algorithm: HashAlgorithm::GoH1,
                value: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned(),
            }))
        );
        assert_eq!(go_sum("h2:whatever"), Ok(None));
        assert_eq!(go_sum("h1:short="), Err(Malformed));
        assert_eq!(go_sum("x1:abc"), Err(Malformed));
    }
}
