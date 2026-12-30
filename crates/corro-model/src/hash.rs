//! Domain-separated, length-prefixed SHA-256 owned by Corroborant.
//!
//! Frame (integers big-endian):
//! `"CORRO-H1"` (8 bytes) || u16 domain length || domain (ASCII) ||
//! u64 payload length || payload.

use std::fmt;

use sha2::{Digest, Sha256};

/// Magic prefix of every framed hash input.
pub const FRAME_MAGIC: &[u8; 8] = b"CORRO-H1";

/// A 32-byte SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    /// Wraps raw digest bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hexadecimal form (64 characters).
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.to_hex())
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest32({self})")
    }
}

/// Lowercase hexadecimal encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Errors for invalid hash domains.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashDomainError {
    /// The domain is empty or longer than 128 bytes.
    #[error("hash domain must be 1..=128 bytes")]
    Length,
    /// The domain does not match `[a-z][a-z0-9.-]*`.
    #[error("hash domain must match [a-z][a-z0-9.-]*")]
    Charset,
}

/// A validated hash domain such as `corro.evidence.link.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashDomain(&'static str);

impl HashDomain {
    /// Validates a domain string.
    pub fn new(domain: &'static str) -> Result<Self, HashDomainError> {
        let bytes = domain.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 {
            return Err(HashDomainError::Length);
        }
        let first_is_letter = bytes[0].is_ascii_lowercase();
        let rest_is_valid = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-');
        if first_is_letter && rest_is_valid {
            Ok(Self(domain))
        } else {
            Err(HashDomainError::Charset)
        }
    }

    /// Builds a registry constant; `domains::ALL` is validated by a unit test.
    pub(crate) const fn trusted(domain: &'static str) -> Self {
        Self(domain)
    }

    /// The domain text.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// Registry of every hash domain used by Corroborant (one place, R-16).
pub mod domains {
    use super::HashDomain;

    /// Test vectors only.
    pub const TEST: HashDomain = HashDomain::trusted("corro.test.v1");
    /// Boundary identifiers.
    pub const ID_BOUNDARY: HashDomain = HashDomain::trusted("corro.id.boundary.v1");
    /// Principal identifiers.
    pub const ID_PRINCIPAL: HashDomain = HashDomain::trusted("corro.id.principal.v1");
    /// Engagement identifiers.
    pub const ID_ENGAGEMENT: HashDomain = HashDomain::trusted("corro.id.engagement.v1");
    /// Scan-run identifiers.
    pub const ID_SCAN_RUN: HashDomain = HashDomain::trusted("corro.id.scan-run.v1");
    /// Job identifiers.
    pub const ID_JOB: HashDomain = HashDomain::trusted("corro.id.job.v1");
    /// Advisory sync-run identifiers.
    pub const ID_SYNC_RUN: HashDomain = HashDomain::trusted("corro.id.sync-run.v1");
    /// Finding identifiers.
    pub const ID_FINDING: HashDomain = HashDomain::trusted("corro.id.finding.v1");
    /// Genesis predecessor of an engagement's evidence chain.
    pub const EVIDENCE_GENESIS: HashDomain = HashDomain::trusted("corro.evidence.genesis.v1");
    /// Evidence chain links.
    pub const EVIDENCE_LINK: HashDomain = HashDomain::trusted("corro.evidence.link.v1");
    /// Signed evidence checkpoints.
    pub const EVIDENCE_CHECKPOINT: HashDomain = HashDomain::trusted("corro.evidence.checkpoint.v1");
    /// Audit chain links.
    pub const AUDIT_LINK: HashDomain = HashDomain::trusted("corro.audit.link.v1");
    /// SBOM serial numbers.
    pub const SBOM_SERIAL: HashDomain = HashDomain::trusted("corro.sbom.serial.v1");
    /// Signed plugin manifests.
    pub const PLUGIN_MANIFEST: HashDomain = HashDomain::trusted("corro.plugin-manifest.v1");
    /// Signed retention policies.
    pub const RETENTION_POLICY: HashDomain = HashDomain::trusted("corro.retention-policy.v1");

    /// Every registered domain.
    pub const ALL: &[HashDomain] = &[
        TEST,
        ID_BOUNDARY,
        ID_PRINCIPAL,
        ID_ENGAGEMENT,
        ID_SCAN_RUN,
        ID_JOB,
        ID_SYNC_RUN,
        ID_FINDING,
        EVIDENCE_GENESIS,
        EVIDENCE_LINK,
        EVIDENCE_CHECKPOINT,
        AUDIT_LINK,
        SBOM_SERIAL,
        PLUGIN_MANIFEST,
        RETENTION_POLICY,
    ];
}

/// Plain SHA-256 of raw bytes (artifact content digests).
pub fn sha256(bytes: &[u8]) -> Digest32 {
    let output = Sha256::digest(bytes);
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&output[..]);
    Digest32(digest)
}

/// SHA-256 over the Corroborant frame for `domain` and `payload`.
pub fn framed_sha256(domain: HashDomain, payload: &[u8]) -> Digest32 {
    let name = domain.as_str().as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(FRAME_MAGIC);
    hasher.update((name.len() as u16).to_be_bytes());
    hasher.update(name);
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    let output = hasher.finalize();
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&output[..]);
    Digest32(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_sha256_matches_the_fips_180_vector() {
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn framed_hash_matches_the_golden_vectors() {
        assert_eq!(
            framed_sha256(domains::TEST, br#"{"a":1}"#).to_hex(),
            "76f5a39f2b8f2dca557893a236642b6a0278de6de5a26c88b51bd6f3b02f807a"
        );
        assert_eq!(
            framed_sha256(domains::TEST, b"").to_hex(),
            "d3c14e0472179b081ecb9ef0ecea73191ed166059ca178b23af3cfe180077993"
        );
    }

    #[test]
    fn domains_separate_identical_payloads() {
        assert_ne!(
            framed_sha256(domains::ID_BOUNDARY, b"x"),
            framed_sha256(domains::ID_ENGAGEMENT, b"x")
        );
    }

    #[test]
    fn every_registered_domain_is_valid_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for domain in domains::ALL {
            assert_eq!(HashDomain::new(domain.as_str()), Ok(*domain));
            assert!(
                seen.insert(domain.as_str()),
                "duplicate {}",
                domain.as_str()
            );
        }
    }

    #[test]
    fn invalid_domains_are_rejected() {
        assert_eq!(HashDomain::new(""), Err(HashDomainError::Length));
        assert_eq!(HashDomain::new("Corro.x"), Err(HashDomainError::Charset));
        assert_eq!(HashDomain::new("1corro"), Err(HashDomainError::Charset));
    }

    #[test]
    fn display_carries_the_algorithm_prefix() {
        let digest = Digest32::from_bytes([0_u8; 32]);
        assert_eq!(digest.to_string(), format!("sha256:{}", "0".repeat(64)));
    }
}
