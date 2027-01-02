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

/// Error for digest text that is not `<algorithm>:<64 lowercase hex>`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed digest {0:?}")]
pub struct DigestParseError(pub String);

fn parse_prefixed_hex(prefix: &str, text: &str) -> Result<[u8; 32], DigestParseError> {
    let fail = || DigestParseError(text.to_owned());
    let hex = text
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(fail)?;
    from_hex_32(hex).ok_or_else(fail)
}

/// Decodes 64 lowercase hexadecimal characters.
pub fn from_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0_u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (index, pair) in pairs.iter().enumerate() {
        out[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

impl Digest32 {
    /// Parses the display form `sha256:<64 lowercase hex>`.
    pub fn parse(text: &str) -> Result<Self, DigestParseError> {
        parse_prefixed_hex("sha256", text).map(Self)
    }
}

impl serde::Serialize for Digest32 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Digest32 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A 32-byte BLAKE3 digest: the internal content-addressing key of the blob
/// store. This crate only carries it; backends and the kernel compute it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3Digest([u8; 32]);

impl Blake3Digest {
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

    /// Parses the display form `blake3:<64 lowercase hex>`.
    pub fn parse(text: &str) -> Result<Self, DigestParseError> {
        parse_prefixed_hex("blake3", text).map(Self)
    }
}

impl fmt::Display for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "blake3:{}", self.to_hex())
    }
}

impl fmt::Debug for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3Digest({self})")
    }
}

impl serde::Serialize for Blake3Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Blake3Digest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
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
    /// Finding comment identifiers.
    pub const ID_FINDING_COMMENT: HashDomain = HashDomain::trusted("corro.id.finding-comment.v1");
    /// Finding re-test identifiers.
    pub const ID_FINDING_RETEST: HashDomain = HashDomain::trusted("corro.id.finding-retest.v1");
    /// Claim identifiers.
    pub const ID_CLAIM: HashDomain = HashDomain::trusted("corro.id.claim.v1");
    /// OIDC identity link identifiers.
    pub const ID_OIDC_LINK: HashDomain = HashDomain::trusted("corro.id.oidc-link.v1");
    /// Signed sync event identifiers.
    pub const ID_SYNC_EVENT: HashDomain = HashDomain::trusted("corro.id.sync-event.v1");
    /// Long-lived project identifiers (P1.5).
    pub const ID_PROJECT: HashDomain = HashDomain::trusted("corro.id.project.v1");
    /// Immutable project snapshot identifiers (P1.5).
    pub const ID_PROJECT_SNAPSHOT: HashDomain = HashDomain::trusted("corro.id.project-snapshot.v1");
    /// Quality profile identifiers (P1.5).
    pub const ID_QUALITY_PROFILE: HashDomain = HashDomain::trusted("corro.id.quality-profile.v1");
    /// Finding suppression identifiers (P1.5).
    pub const ID_SUPPRESSION: HashDomain = HashDomain::trusted("corro.id.suppression.v1");
    /// Reachability verdict identifiers (P1.6).
    pub const ID_REACHABILITY_VERDICT: HashDomain =
        HashDomain::trusted("corro.id.reachability-verdict.v1");
    /// Rendered report identifiers (P1.8).
    pub const ID_REPORT: HashDomain = HashDomain::trusted("corro.id.report.v1");
    /// Governed risk-acceptance identifiers (P1.8).
    pub const ID_RISK_ACCEPTANCE: HashDomain = HashDomain::trusted("corro.id.risk-acceptance.v1");
    /// Advisory retraction identifiers (P2.1).
    pub const ID_ADVISORY_RETRACTION: HashDomain =
        HashDomain::trusted("corro.id.advisory-retraction.v1");
    /// Advisory hit identifiers (P2.1).
    pub const ID_ADVISORY_HIT: HashDomain = HashDomain::trusted("corro.id.advisory-hit.v1");
    /// Re-test campaign identifiers (P2.2).
    pub const ID_CAMPAIGN: HashDomain = HashDomain::trusted("corro.id.campaign.v1");
    /// Campaign snapshot identifiers (P2.2).
    pub const ID_CAMPAIGN_SNAPSHOT: HashDomain =
        HashDomain::trusted("corro.id.campaign-snapshot.v1");
    /// Campaign delta identifiers (P2.2).
    pub const ID_CAMPAIGN_DELTA: HashDomain = HashDomain::trusted("corro.id.campaign-delta.v1");
    /// Campaign sign-off identifiers (P2.2).
    pub const ID_CAMPAIGN_SIGNOFF: HashDomain = HashDomain::trusted("corro.id.campaign-signoff.v1");
    /// Finding mention identifiers (P2.3).
    pub const ID_MENTION: HashDomain = HashDomain::trusted("corro.id.mention.v1");
    /// Outbox event identifiers (P2.3).
    pub const ID_OUTBOX_EVENT: HashDomain = HashDomain::trusted("corro.id.outbox-event.v1");
    /// Publish destination identifiers (P2.3).
    pub const ID_PUBLISH_DEST: HashDomain = HashDomain::trusted("corro.id.publish-dest.v1");
    /// Remote-write journal identifiers (P2.3).
    pub const ID_REMOTE_WRITE: HashDomain = HashDomain::trusted("corro.id.remote-write.v1");
    /// Governance policy entry identifiers (P3.1).
    pub const ID_GOV_POLICY: HashDomain = HashDomain::trusted("corro.id.gov-policy.v1");
    /// Legal template identifiers (P3.1).
    pub const ID_LEGAL_TEMPLATE: HashDomain = HashDomain::trusted("corro.id.legal-template.v1");
    /// Legal sign-off identifiers (P3.1).
    pub const ID_LEGAL_SIGNOFF: HashDomain = HashDomain::trusted("corro.id.legal-signoff.v1");
    /// Clearance record identifiers (P3.1).
    pub const ID_CLEARANCE: HashDomain = HashDomain::trusted("corro.id.clearance.v1");
    /// Governance proposal identifiers (P3.1).
    pub const ID_GOV_PROPOSAL: HashDomain = HashDomain::trusted("corro.id.gov-proposal.v1");
    /// Governance approval identifiers (P3.1).
    pub const ID_GOV_APPROVAL: HashDomain = HashDomain::trusted("corro.id.gov-approval.v1");
    /// Halt event identifiers (P3.1, R-7).
    pub const ID_HALT_EVENT: HashDomain = HashDomain::trusted("corro.id.halt-event.v1");
    /// Resume authorization identifiers (P3.1, R-7).
    pub const ID_RESUME_AUTH: HashDomain = HashDomain::trusted("corro.id.resume-auth.v1");
    /// Simulation run identifiers (P3.2, R-18).
    pub const ID_SIM_RUN: HashDomain = HashDomain::trusted("corro.id.sim-run.v1");
    /// Simulation event identifiers (P3.2, R-18).
    pub const ID_SIM_EVENT: HashDomain = HashDomain::trusted("corro.id.sim-event.v1");
    /// Fleet agent identifiers (P4.1, INV-75).
    pub const ID_AGENT: HashDomain = HashDomain::trusted("corro.id.agent.v1");
    /// Agent enrollment token identifiers (P4.1, INV-75).
    pub const ID_ENROLL_TOKEN: HashDomain = HashDomain::trusted("corro.id.enroll-token.v1");
    /// Agent certificate revocation identifiers (P4.1, INV-75).
    pub const ID_CERT_REVOCATION: HashDomain = HashDomain::trusted("corro.id.cert-revocation.v1");
    /// Agent signed telemetry identifiers (P4.1, INV-76).
    pub const ID_AGENT_TELEMETRY: HashDomain = HashDomain::trusted("corro.id.agent-telemetry.v1");
    /// Signed update manifest identifiers (P4.1, INV-77).
    pub const ID_UPDATE_MANIFEST: HashDomain = HashDomain::trusted("corro.id.update-manifest.v1");
    /// Canary rollout plan identifiers (P4.1, INV-77).
    pub const ID_ROLLOUT_PLAN: HashDomain = HashDomain::trusted("corro.id.rollout-plan.v1");
    /// Detection identifiers (P4.2, INV-78).
    pub const ID_DETECTION: HashDomain = HashDomain::trusted("corro.id.detection.v1");
    /// Incident projection identifiers (P4.2, C18).
    pub const ID_INCIDENT: HashDomain = HashDomain::trusted("corro.id.incident.v1");
    /// Incident event identifiers (P4.2, C18).
    pub const ID_INCIDENT_EVENT: HashDomain = HashDomain::trusted("corro.id.incident-event.v1");
    /// Response operation identifiers (P4.3, C19).
    pub const ID_RESPONSE_OP: HashDomain = HashDomain::trusted("corro.id.response-op.v1");
    /// Response journal step identifiers (P4.3, INV-82).
    pub const ID_RESPONSE_JOURNAL: HashDomain = HashDomain::trusted("corro.id.response-journal.v1");
    /// Response halt fence identifiers (P4.3, INV-83).
    pub const ID_RESPONSE_HALT: HashDomain = HashDomain::trusted("corro.id.response-halt.v1");
    /// Cloud posture snapshot identifiers (P4.4, C20).
    pub const ID_CLOUD_SNAPSHOT: HashDomain = HashDomain::trusted("corro.id.cloud-snapshot.v1");
    /// Cloud posture result identifiers (P4.4, INV-84).
    pub const ID_CLOUD_POSTURE: HashDomain = HashDomain::trusted("corro.id.cloud-posture.v1");
    /// Projection erasure record identifiers (P4.5, INV-92).
    pub const ID_ERASURE: HashDomain = HashDomain::trusted("corro.id.erasure.v1");
    /// Data export job identifiers (P4.5, C24).
    pub const ID_DATA_EXPORT: HashDomain = HashDomain::trusted("corro.id.data-export.v1");
    /// Whole-chain tombstone identifiers (P4.5, INV-104).
    pub const ID_CHAIN_TOMBSTONE: HashDomain = HashDomain::trusted("corro.id.chain-tombstone.v1");
    /// Signed expiry checkpoint identifiers (P4.5, INV-104).
    pub const ID_EXPIRY_CHECKPOINT: HashDomain =
        HashDomain::trusted("corro.id.expiry-checkpoint.v1");
    /// Signed agent canonical telemetry envelopes (P4.1, INV-76).
    pub const AGENT_TELEMETRY: HashDomain = HashDomain::trusted("corro.agent.telemetry.v1");
    /// Signed agent update manifests (P4.1, INV-77).
    pub const AGENT_UPDATE: HashDomain = HashDomain::trusted("corro.agent.update.v1");
    /// Signed whole-chain expiry tombstones (P4.5, INV-104).
    pub const CHAIN_TOMBSTONE: HashDomain = HashDomain::trusted("corro.chain.tombstone.v1");
    /// Signed whole-chain expiry checkpoints (P4.5, INV-104).
    pub const EXPIRY_CHECKPOINT: HashDomain =
        HashDomain::trusted("corro.chain.expiry-checkpoint.v1");
    /// Redacted secret fingerprints (INV-31, P1.5).
    pub const SECRET_FINGERPRINT: HashDomain = HashDomain::trusted("corro.secret.fingerprint.v1");
    /// Multi-producer canonical run manifests (INV-59, P1.8).
    pub const RUN_MANIFEST: HashDomain = HashDomain::trusted("corro.run-manifest.v1");
    /// Genesis predecessor of a boundary's sync event chain.
    pub const SYNC_GENESIS: HashDomain = HashDomain::trusted("corro.sync.genesis.v1");
    /// Signed sync event envelope hashes.
    pub const SYNC_EVENT: HashDomain = HashDomain::trusted("corro.sync.event.v1");
    /// Genesis predecessor of an engagement's evidence chain.
    pub const EVIDENCE_GENESIS: HashDomain = HashDomain::trusted("corro.evidence.genesis.v1");
    /// Evidence chain links.
    pub const EVIDENCE_LINK: HashDomain = HashDomain::trusted("corro.evidence.link.v1");
    /// Signed evidence checkpoints.
    pub const EVIDENCE_CHECKPOINT: HashDomain = HashDomain::trusted("corro.evidence.checkpoint.v1");
    /// Signed exported evidence anchors.
    pub const EVIDENCE_ANCHOR: HashDomain = HashDomain::trusted("corro.evidence-anchor.v1");
    /// Audit chain links.
    pub const AUDIT_LINK: HashDomain = HashDomain::trusted("corro.audit.link.v1");
    /// Genesis predecessor of a boundary's audit chain.
    pub const AUDIT_GENESIS: HashDomain = HashDomain::trusted("corro.audit.genesis.v1");
    /// SBOM serial numbers.
    pub const SBOM_SERIAL: HashDomain = HashDomain::trusted("corro.sbom.serial.v1");
    /// Signed plugin manifests.
    pub const PLUGIN_MANIFEST: HashDomain = HashDomain::trusted("corro.plugin-manifest.v1");
    /// Entries of the trusted plugin-signing key list and their rotation signatures.
    pub const TRUSTED_KEYS: HashDomain = HashDomain::trusted("corro.trusted-keys.v1");
    /// Signed retention policies.
    pub const RETENTION_POLICY: HashDomain = HashDomain::trusted("corro.retention-policy.v1");
    /// Signed advisory retraction envelopes (`P2.1`, `INV-19`).
    pub const ADVISORY_RETRACTION: HashDomain = HashDomain::trusted("corro.advisory.retraction.v1");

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
        ID_FINDING_COMMENT,
        ID_FINDING_RETEST,
        ID_CLAIM,
        ID_OIDC_LINK,
        ID_SYNC_EVENT,
        ID_PROJECT,
        ID_PROJECT_SNAPSHOT,
        ID_QUALITY_PROFILE,
        ID_SUPPRESSION,
        ID_REACHABILITY_VERDICT,
        ID_REPORT,
        ID_RISK_ACCEPTANCE,
        ID_ADVISORY_RETRACTION,
        ID_ADVISORY_HIT,
        ID_CAMPAIGN,
        ID_CAMPAIGN_SNAPSHOT,
        ID_CAMPAIGN_DELTA,
        ID_CAMPAIGN_SIGNOFF,
        ID_MENTION,
        ID_OUTBOX_EVENT,
        ID_PUBLISH_DEST,
        ID_REMOTE_WRITE,
        ID_GOV_POLICY,
        ID_LEGAL_TEMPLATE,
        ID_LEGAL_SIGNOFF,
        ID_CLEARANCE,
        ID_GOV_PROPOSAL,
        ID_GOV_APPROVAL,
        ID_HALT_EVENT,
        ID_RESUME_AUTH,
        ID_SIM_RUN,
        ID_SIM_EVENT,
        ID_AGENT,
        ID_ENROLL_TOKEN,
        ID_CERT_REVOCATION,
        ID_AGENT_TELEMETRY,
        ID_UPDATE_MANIFEST,
        ID_ROLLOUT_PLAN,
        ID_DETECTION,
        ID_INCIDENT,
        ID_INCIDENT_EVENT,
        ID_RESPONSE_OP,
        ID_RESPONSE_JOURNAL,
        ID_RESPONSE_HALT,
        ID_CLOUD_SNAPSHOT,
        ID_CLOUD_POSTURE,
        ID_ERASURE,
        ID_DATA_EXPORT,
        ID_CHAIN_TOMBSTONE,
        ID_EXPIRY_CHECKPOINT,
        AGENT_TELEMETRY,
        AGENT_UPDATE,
        CHAIN_TOMBSTONE,
        EXPIRY_CHECKPOINT,
        SECRET_FINGERPRINT,
        RUN_MANIFEST,
        SYNC_GENESIS,
        SYNC_EVENT,
        EVIDENCE_GENESIS,
        EVIDENCE_LINK,
        EVIDENCE_CHECKPOINT,
        EVIDENCE_ANCHOR,
        AUDIT_LINK,
        AUDIT_GENESIS,
        SBOM_SERIAL,
        PLUGIN_MANIFEST,
        TRUSTED_KEYS,
        RETENTION_POLICY,
        ADVISORY_RETRACTION,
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
