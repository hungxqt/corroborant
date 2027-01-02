//! Evidence custody (INV-46 to INV-50, INV-92, INV-104, R-11).
//!
//! - [`seal`] checks that the engagement exists (INV-46), appends content
//!   idempotently by key (INV-50), and re-chains only on evidence-head
//!   conflicts up to [`MAX_SEAL_ATTEMPTS`] times, never with an empty
//!   predecessor when the head cannot be read.
//! - [`verify`] re-hashes the chain and the content of its blobs, by default
//!   after the latest valid signed checkpoint (skipping untrusted or
//!   badly-signed checkpoints and reporting why they were skipped). A trusted
//!   checkpoint whose link is missing or changed is reported as
//!   [`EvidenceBreak::CheckpointMismatch`] instead of being discarded.
//!   Undecodable evidence or blob rows are reported as
//!   [`EvidenceBreak::Undecodable`]. Exported anchors are authenticated against
//!   [`domains::EVIDENCE_ANCHOR`] over the whole anchor body and checked for
//!   signer trust before use. Purged blobs verify intact only for purgeable
//!   classes past the P0 floor with a matching verified `retention.purge` audit
//!   entry.
//! - [`verify_and_record`] appends `evidence.tamper_detected` best-effort when
//!   a break is found (INV-47); [`read_verified_blob`] verifies a single link
//!   and blob even when it lies at or before a checkpoint.
//! - [`checkpoint`] and [`anchor`] verify the signing key belongs to `actor`,
//!   run a **full** [`verify_and_record`] before signing (INV-49), and record
//!   the signer in audit details.
//! - [`purge_content`] fails closed on legal-hold checks (INV-92), caller floor
//!   checks, retention classes and the P0 floor (INV-104).
//!
//! Note on hashing in async runtimes (M4 m6): `corro-kernel` is runtime-agnostic
//! (`tokio` is forbidden by `arch/layering.toml`). Callers that ingest large
//! blobs on an async executor may call [`hash_content`] inside a blocking task
//! or run `seal`/`verify` on a blocking thread above their size threshold.

use std::collections::{BTreeMap, BTreeSet};

use corro_model::hash::{domains, to_hex};
use corro_model::{
    AuditLink, AuditOutcome, Blake3Digest, BoundaryId, CanonDuration, ChainHead, Digest32,
    EngagementId, EvidenceDraft, EvidenceLink, PrincipalId, RetentionClass, UtcTimestamp,
    from_slice_strict, sha256, to_canonical_bytes,
};
use corro_store::{
    Blob, BlobWrite, EvidenceCheckpoint, Role, Store, StoreError, StoreResult, UnitOfWork, Write,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::identity::{OperatorKey, verify as verify_signature};

/// Attempts before a seal gives up under head contention.
pub const MAX_SEAL_ATTEMPTS: usize = 8;

/// Links read per page while verifying.
pub const PAGE: u32 = 1_000;

/// Fixed local retention floor in P0 (30 days) for `raw-output` and
/// `operational-log` content (plan §3.1).
pub const P0_FIXED_FLOOR_SECONDS: i64 = 30 * 86_400;

/// Audit action recorded by [`seal`].
pub const EVIDENCE_SEAL: &str = "evidence.seal";

/// Audit action recorded by [`checkpoint`].
pub const EVIDENCE_CHECKPOINT_ACTION: &str = "evidence.checkpoint";

/// Audit action recorded by [`anchor`].
pub const EVIDENCE_ANCHOR_ACTION: &str = "evidence.anchor";

/// Audit action carrying the evidence head after a scan.
pub const SCAN_COMPLETED: &str = "scan.completed";

/// Audit action recorded when verification finds the chain broken.
pub const TAMPER_DETECTED: &str = "evidence.tamper_detected";

/// Audit action recorded by [`purge_content`].
pub const RETENTION_PURGE: &str = "retention.purge";

/// Computes `(sha256, blake3)` for artifact bytes.
///
/// Exposed as a pure helper so async runtimes can run it off the executor
/// thread for large blobs (`corro-kernel` cannot depend on `tokio`).
pub fn hash_content(bytes: &[u8]) -> (Digest32, Blake3Digest) {
    let sha = sha256(bytes);
    let b3 = Blake3Digest::from_bytes(*blake3::hash(bytes).as_bytes());
    (sha, b3)
}

/// The storage calls sealing needs; every [`Store`] provides them.
pub trait EvidenceStore: Send + Sync {
    /// Whether `engagement` exists in `boundary`.
    fn engagement_exists(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// See [`Store::evidence_head`].
    fn head(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<ChainHead>>> + Send;
    /// See [`Store::evidence_link_by_key`].
    fn by_key(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        key: &str,
    ) -> impl Future<Output = StoreResult<Option<EvidenceLink>>> + Send;
    /// See [`Store::commit`].
    fn commit_seal(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: corro_model::AuditDraft,
    ) -> impl Future<Output = StoreResult<corro_store::CommitReceipt>> + Send;
}

impl<S: Store> EvidenceStore for S {
    async fn engagement_exists(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<bool> {
        Ok(self.get_engagement(boundary, engagement).await?.is_some())
    }

    fn head(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<ChainHead>>> + Send {
        self.evidence_head(boundary, engagement)
    }

    fn by_key(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        key: &str,
    ) -> impl Future<Output = StoreResult<Option<EvidenceLink>>> + Send {
        self.evidence_link_by_key(boundary, engagement, key)
    }

    fn commit_seal(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: corro_model::AuditDraft,
    ) -> impl Future<Output = StoreResult<corro_store::CommitReceipt>> + Send {
        self.commit(boundary, work, audit)
    }
}

/// Content to seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRequest {
    /// The engagement whose chain receives the link.
    pub engagement: EngagementId,
    /// The content (stored as a blob; never the target's files themselves).
    pub content: Vec<u8>,
    /// Media type.
    pub content_type: String,
    /// Producer name and version.
    pub producer: String,
    /// Retention class of the content.
    pub retention_class: RetentionClass,
    /// Idempotency key: the same key and content return the existing link.
    pub idempotency_key: String,
}

/// Seal failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The engagement does not exist in this boundary (INV-46).
    #[error("unknown engagement {0}")]
    UnknownEngagement(EngagementId),
    /// The key was already used for different content (INV-50).
    #[error("idempotency key {0:?} was already sealed with different content")]
    IdempotencyConflict(String),
    /// Other writers kept moving the evidence head.
    #[error(
        "evidence head kept changing after {MAX_SEAL_ATTEMPTS} attempts (expected {expected}, found {found})"
    )]
    Contention {
        /// What the last attempt expected.
        expected: String,
        /// What the store found on the last attempt.
        found: String,
    },
    /// The link could not be built.
    #[error("evidence link: {0}")]
    Link(String),
    /// The store failed (including reading the head; the seal never guesses it).
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn is_head_conflict(entity: &str) -> bool {
    entity.starts_with("evidence chain")
}

/// Seals `request` into the engagement's chain.
pub async fn seal<S: EvidenceStore>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    request: &SealRequest,
    now: UtcTimestamp,
) -> Result<EvidenceLink, SealError> {
    if !store
        .engagement_exists(boundary, &request.engagement)
        .await?
    {
        return Err(SealError::UnknownEngagement(request.engagement.clone()));
    }
    let (content_sha256, content_blake3) = hash_content(&request.content);
    let existing_for_key = |found: Option<EvidenceLink>| match found {
        Some(link) if link.content_sha256 == content_sha256 => Ok(Some(link)),
        Some(_) => Err(SealError::IdempotencyConflict(
            request.idempotency_key.clone(),
        )),
        None => Ok(None),
    };
    if let Some(link) = existing_for_key(
        store
            .by_key(boundary, &request.engagement, &request.idempotency_key)
            .await?,
    )? {
        return Ok(link);
    }
    let draft = EvidenceDraft {
        content_sha256,
        content_blake3,
        content_type: request.content_type.clone(),
        size: request.content.len() as u64,
        captured_at: now,
        producer: request.producer.clone(),
        retention_class: request.retention_class,
        idempotency_key: request.idempotency_key.clone(),
    };
    let mut last_conflict = None;
    for _ in 0..MAX_SEAL_ATTEMPTS {
        // A failed head read fails the seal: never chain onto a guessed predecessor.
        let head = store.head(boundary, &request.engagement).await?;
        let link = EvidenceLink::build(boundary, &request.engagement, head.as_ref(), draft.clone())
            .map_err(|e| SealError::Link(e.to_string()))?;
        let work = UnitOfWork::new()
            .with(Write::PutBlob(BlobWrite {
                blake3: content_blake3,
                sha256: content_sha256,
                bytes: request.content.clone(),
                retention_class: request.retention_class,
                created_at: now,
            }))
            .with(Write::AppendEvidence {
                expected_head: head,
                link: link.clone(),
            });
        let audit = AuditBuilder::new(
            actor,
            EVIDENCE_SEAL,
            request.engagement.as_str(),
            AuditOutcome::Recorded,
            now,
        )
        .detail("seq", link.seq)
        .detail("link_hash", link.link_hash.to_string())
        .detail("content_sha256", content_sha256.to_string())
        .detail("content_type", request.content_type.as_str())
        .detail("idempotency_key", request.idempotency_key.as_str())
        .build();
        match store.commit_seal(boundary, work, audit).await {
            Ok(_) => return Ok(link),
            // The store recognises the key before it compares heads (INV-50).
            Err(StoreError::AlreadySealed(existing)) => return Ok(*existing),
            Err(StoreError::IdempotencyConflict { .. }) => {
                return Err(SealError::IdempotencyConflict(
                    request.idempotency_key.clone(),
                ));
            }
            Err(StoreError::Conflict {
                entity,
                expected,
                found,
            }) if is_head_conflict(&entity) => {
                // Another writer moved the head, or sealed this key concurrently.
                if let Some(link) = existing_for_key(
                    store
                        .by_key(boundary, &request.engagement, &request.idempotency_key)
                        .await?,
                )? {
                    return Ok(link);
                }
                last_conflict = Some((expected, found));
            }
            Err(other) => return Err(other.into()),
        }
    }
    let (expected, found) = last_conflict.unwrap_or_default();
    Err(SealError::Contention { expected, found })
}

/// How a chain is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceBreak {
    /// A link's stored hash does not match its fields.
    LinkHashMismatch,
    /// A link does not point at its predecessor (or the genesis).
    PredecessorMismatch,
    /// A sequence number is missing.
    Gap,
    /// A blob's content does not match the link's digests.
    ContentMismatch,
    /// A blob is missing and was not purged by retention.
    ContentMissing,
    /// A blob has NULL content without a valid retention class, floor and
    /// verified `retention.purge` audit entry.
    PurgeUnauthorised,
    /// An evidence, checkpoint, blob or audit row could not be decoded.
    Undecodable,
    /// A trusted checkpoint's link is missing or carries a different hash.
    CheckpointMismatch,
    /// An exported anchor's head is no longer in the chain (tail truncated).
    AnchorMissing,
    /// A head recorded in the audit chain is no longer in the evidence chain.
    AuditHeadMissing,
    /// An audit entry claiming to carry an evidence head is malformed.
    AuditHeadInvalid,
    /// An audit link read while checking evidence failed hash or chain verification.
    AuditChainBroken,
}

impl EvidenceBreak {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinkHashMismatch => "link-hash-mismatch",
            Self::PredecessorMismatch => "predecessor-mismatch",
            Self::Gap => "gap",
            Self::ContentMismatch => "content-mismatch",
            Self::ContentMissing => "content-missing",
            Self::PurgeUnauthorised => "purge-unauthorised",
            Self::Undecodable => "undecodable",
            Self::CheckpointMismatch => "checkpoint-mismatch",
            Self::AnchorMissing => "anchor-missing",
            Self::AuditHeadMissing => "audit-head-missing",
            Self::AuditHeadInvalid => "audit-head-invalid",
            Self::AuditChainBroken => "audit-chain-broken",
        }
    }
}

/// Why a stored checkpoint was skipped during selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRejection {
    /// Sequence number of the skipped checkpoint.
    pub seq: u64,
    /// Stable reason code (`malformed-signer`, `bad-signature`, `untrusted-signer`).
    pub reason: &'static str,
}

/// How verification started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStart {
    /// From the genesis (requested, or no valid checkpoint).
    Full,
    /// After a valid signed checkpoint at this sequence number.
    Checkpoint(u64),
}

/// Result of verifying an evidence chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceCheck {
    /// Where verification started.
    pub start: VerifyStart,
    /// Links re-hashed.
    pub checked: u64,
    /// Links whose content was legitimately purged by retention (hash kept).
    pub purged: u64,
    /// The chain head.
    pub head: Option<ChainHead>,
    /// Newer checkpoints skipped because they were malformed, badly signed or untrusted.
    pub rejected_checkpoints: Vec<CheckpointRejection>,
    /// The first break, if any.
    pub broken: Option<(u64, EvidenceBreak)>,
}

impl EvidenceCheck {
    /// Whether the chain is intact.
    pub fn intact(&self) -> bool {
        self.broken.is_none()
    }
}

/// Verification options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Re-hash from the genesis even when a valid checkpoint exists.
    pub full: bool,
    /// An exported anchor that must authenticate and still be in the chain.
    pub anchor: Option<Anchor>,
}

/// Verification and verified-read errors (distinct from a broken chain).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The anchor belongs to a different engagement.
    #[error("anchor is for engagement {found}, expected {expected}")]
    AnchorWrongEngagement {
        /// Requested engagement.
        expected: EngagementId,
        /// Engagement named in the anchor.
        found: EngagementId,
    },
    /// The anchor schema, hex encoding or ed25519 signature is invalid.
    #[error("invalid anchor: {0}")]
    AnchorInvalid(&'static str),
    /// The anchor's signer is not an enrolled, unrevoked credential of the boundary.
    #[error("untrusted anchor signer {0}")]
    AnchorUntrustedSigner(String),
    /// The chain or requested blob is not intact (used by [`read_verified_blob`]).
    #[error("evidence chain is not intact at seq {seq} ({kind})")]
    NotIntact {
        /// Where it breaks.
        seq: u64,
        /// Break kind.
        kind: &'static str,
    },
    /// A non-integrity store error occurred.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A link and its verified content returned by [`read_verified_blob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlob {
    /// The verified evidence link.
    pub link: EvidenceLink,
    /// Verified bytes; `None` only when legitimately purged by retention.
    pub content: Option<Vec<u8>>,
}

/// The payload signed by checkpoints.
fn checkpoint_payload(engagement: &EngagementId, head: &ChainHead) -> Result<Vec<u8>, StoreError> {
    to_canonical_bytes(&json!({
        "engagement": engagement,
        "seq": head.seq,
        "link_hash": head.link_hash,
    }))
    .map_err(|e| StoreError::Integrity(e.to_string()))
}

/// The whole-body payload signed by exported anchors under [`domains::EVIDENCE_ANCHOR`].
fn anchor_payload(
    schema: &str,
    engagement: &EngagementId,
    head: &ChainHead,
    signed_at: UtcTimestamp,
) -> Result<Vec<u8>, StoreError> {
    to_canonical_bytes(&json!({
        "schema": schema,
        "engagement": engagement,
        "seq": head.seq,
        "link_hash": head.link_hash,
        "signed_at": signed_at,
    }))
    .map_err(|e| StoreError::Integrity(e.to_string()))
}

/// Text form of a signer's public key in checkpoints and anchors.
fn signer_text(key: &OperatorKey) -> String {
    format!("ed25519:{}", to_hex(&key.public_key()))
}

fn signer_key(text: &str) -> Option<[u8; 32]> {
    corro_model::hash::from_hex_32(text.strip_prefix("ed25519:")?)
}

/// Whether a signer key is an enrolled, unrevoked credential of the boundary.
async fn trusted_signer<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    public_key: &[u8; 32],
) -> StoreResult<bool> {
    Ok(store
        .credential(boundary, &sha256(public_key))
        .await?
        .is_some_and(|credential| credential.revoked_at.is_none()))
}

/// Whether a signing key is an enrolled, unrevoked credential belonging to `actor`.
async fn trusted_signer_for_actor<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    key: &OperatorKey,
    actor: &PrincipalId,
) -> StoreResult<bool> {
    Ok(store
        .credential(boundary, &key.fingerprint())
        .await?
        .is_some_and(|credential| {
            credential.revoked_at.is_none() && credential.principal == *actor
        }))
}

async fn find_undecodable_link<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    from_seq: u64,
) -> u64 {
    let mut seq = from_seq;
    for _ in 0..PAGE {
        match store.evidence_links(boundary, engagement, seq, 1).await {
            Ok(page) if !page.is_empty() => seq += 1,
            Ok(_) => break,
            Err(StoreError::Integrity(_)) => return seq,
            Err(_) => break,
        }
    }
    from_seq
}

async fn link_at<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    seq: u64,
) -> StoreResult<Option<EvidenceLink>> {
    Ok(store
        .evidence_links(boundary, engagement, seq, 1)
        .await?
        .into_iter()
        .find(|link| link.seq == seq))
}

enum CheckpointSelection {
    Valid(ChainHead, Vec<CheckpointRejection>),
    None(Vec<CheckpointRejection>),
    Broken(u64, EvidenceBreak, Vec<CheckpointRejection>),
}

/// Selects the newest trusted checkpoint; untrusted or badly-signed newer
/// checkpoints are skipped and recorded, whereas a trusted checkpoint whose
/// link is missing, undecodable or changed fails as a break (M1, m2).
async fn select_checkpoint<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> Result<CheckpointSelection, StoreError> {
    let checkpoints = match store.evidence_checkpoints(boundary, engagement).await {
        Ok(rows) => rows,
        Err(StoreError::Integrity(_)) => {
            return Ok(CheckpointSelection::Broken(
                1,
                EvidenceBreak::Undecodable,
                Vec::new(),
            ));
        }
        Err(other) => return Err(other),
    };
    let mut rejected = Vec::new();
    for checkpoint in checkpoints {
        let head = ChainHead {
            seq: checkpoint.seq,
            link_hash: checkpoint.link_hash,
        };
        let Some(public_key) = signer_key(&checkpoint.signer_fp) else {
            rejected.push(CheckpointRejection {
                seq: checkpoint.seq,
                reason: "malformed-signer",
            });
            continue;
        };
        let payload = checkpoint_payload(engagement, &head)?;
        if !verify_signature(
            &public_key,
            domains::EVIDENCE_CHECKPOINT,
            &payload,
            &checkpoint.signature,
        ) {
            rejected.push(CheckpointRejection {
                seq: checkpoint.seq,
                reason: "bad-signature",
            });
            continue;
        }
        if !trusted_signer(store, boundary, &public_key).await? {
            rejected.push(CheckpointRejection {
                seq: checkpoint.seq,
                reason: "untrusted-signer",
            });
            continue;
        }
        match link_at(store, boundary, engagement, head.seq).await {
            Err(StoreError::Integrity(_)) => {
                return Ok(CheckpointSelection::Broken(
                    head.seq,
                    EvidenceBreak::Undecodable,
                    rejected,
                ));
            }
            Err(other) => return Err(other),
            Ok(Some(link))
                if link.link_hash == head.link_hash
                    && link.compute_hash().ok() == Some(head.link_hash) =>
            {
                return Ok(CheckpointSelection::Valid(head, rejected));
            }
            Ok(_) => {
                return Ok(CheckpointSelection::Broken(
                    head.seq,
                    EvidenceBreak::CheckpointMismatch,
                    rejected,
                ));
            }
        }
    }
    Ok(CheckpointSelection::None(rejected))
}

fn is_fixed_floor_purgeable(class: RetentionClass) -> bool {
    matches!(
        class,
        RetentionClass::RawOutput | RetentionClass::OperationalLog
    )
}

const RETENTION_POLICY_SCHEMA: &str = "corro.retention-policy/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRetentionRule {
    class: RetentionClass,
    duration: CanonDuration,
    reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRetentionPolicy {
    schema: String,
    boundary: BoundaryId,
    rules: Vec<StoredRetentionRule>,
    issued_at: UtcTimestamp,
    expires_at: Option<UtcTimestamp>,
    signer: String,
    signature: String,
}

#[derive(Serialize)]
struct RetentionPolicyPayload<'a> {
    schema: &'a str,
    boundary: &'a BoundaryId,
    rules: &'a [StoredRetentionRule],
    issued_at: UtcTimestamp,
    expires_at: Option<UtcTimestamp>,
    signer: &'a str,
}

/// Computes the effective retention duration (in seconds) for a purgeable class
/// by taking the minimum of the 30-day default floor and any valid, signed
/// Administrator retention policy in `boundary`.
///
/// Always fails closed to [`P0_FIXED_FLOOR_SECONDS`] when no valid policy
/// applies or when a policy row is corrupted, expired, revoked or unauthorized.
/// Custody content is never shortened or purged in P0.
async fn effective_floor_seconds<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    class: RetentionClass,
    at: UtcTimestamp,
    historical: bool,
) -> StoreResult<i64> {
    let mut effective = P0_FIXED_FLOOR_SECONDS;
    if !is_fixed_floor_purgeable(class) {
        return Ok(effective);
    }
    let policies = store.retention_policies(boundary).await?;
    for record in policies {
        if historical && record.loaded_at > at {
            continue;
        }
        if sha256(record.policy_jcs.as_bytes()) != record.sha256 {
            continue;
        }
        let Ok(policy) = from_slice_strict::<StoredRetentionPolicy>(record.policy_jcs.as_bytes())
        else {
            continue;
        };
        if policy.schema != RETENTION_POLICY_SCHEMA || policy.boundary != *boundary {
            continue;
        }
        if policy.rules.is_empty() {
            continue;
        }
        if let Some(expires_at) = policy.expires_at
            && at > expires_at
        {
            continue;
        }
        let mut rules_ok = true;
        let mut prev: Option<RetentionClass> = None;
        for rule in &policy.rules {
            if rule.class == RetentionClass::Custody
                || rule.duration.seconds() == 0
                || rule.reason.trim().is_empty()
                || prev.is_some_and(|p| rule.class <= p)
            {
                rules_ok = false;
                break;
            }
            prev = Some(rule.class);
        }
        if !rules_ok {
            continue;
        }
        let Some(public_key) = signer_key(&policy.signer) else {
            continue;
        };
        let Some(signature) = decode_hex_64(&policy.signature) else {
            continue;
        };
        let Ok(payload) = to_canonical_bytes(&RetentionPolicyPayload {
            schema: &policy.schema,
            boundary: &policy.boundary,
            rules: &policy.rules,
            issued_at: policy.issued_at,
            expires_at: policy.expires_at,
            signer: &policy.signer,
        }) else {
            continue;
        };
        if !verify_signature(&public_key, domains::RETENTION_POLICY, &payload, &signature) {
            continue;
        }
        let Some(credential) = store.credential(boundary, &sha256(&public_key)).await? else {
            continue;
        };
        let cred_valid = if historical {
            credential.revoked_at.is_none_or(|rev| rev > at)
        } else {
            credential.revoked_at.is_none()
        };
        if !cred_valid {
            continue;
        }
        let roles = store.role_bindings(boundary, &credential.principal).await?;
        if !roles.contains(&Role::Administrator) {
            continue;
        }
        for rule in policy.rules {
            if rule.class == class
                && let Ok(secs) = i64::try_from(rule.duration.seconds())
                && secs >= 1
                && secs < effective
            {
                effective = secs;
            }
        }
    }
    Ok(effective)
}

fn floor_ends_at_seconds(
    blake3: &Blake3Digest,
    class: RetentionClass,
    created_at: UtcTimestamp,
    duration_seconds: i64,
) -> Result<UtcTimestamp, PurgeError> {
    if !is_fixed_floor_purgeable(class) {
        return Err(PurgeError::NotPurgeable(*blake3, class));
    }
    created_at
        .checked_add_seconds(duration_seconds)
        .map_err(|e| StoreError::Integrity(format!("retention floor overflow: {e}")).into())
}

async fn load_verified_purges<S: Store>(
    store: &S,
    boundary: &BoundaryId,
) -> StoreResult<BTreeSet<(String, UtcTimestamp)>> {
    let mut purges = BTreeSet::new();
    for entry in store
        .audit_links_by_action(boundary, RETENTION_PURGE)
        .await?
    {
        if entry.boundary == *boundary
            && entry.outcome == AuditOutcome::Recorded
            && entry.compute_hash().ok() == Some(entry.link_hash)
        {
            purges.insert((entry.subject, entry.at));
        }
    }
    Ok(purges)
}

/// Checks whether a stored blob with `content = None` matches a legitimate P0
/// retention purge (class, floor, and matching verified `retention.purge` audit
/// entry at the exact purge timestamp).
async fn verify_purged_blob<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    link: &EvidenceLink,
    blob: &Blob,
    purge_cache: &mut Option<BTreeSet<(String, UtcTimestamp)>>,
) -> StoreResult<Option<EvidenceBreak>> {
    let Some(purged_at) = blob.purged_at else {
        return Ok(Some(EvidenceBreak::PurgeUnauthorised));
    };
    if !is_fixed_floor_purgeable(blob.retention_class)
        || !is_fixed_floor_purgeable(link.retention_class)
    {
        return Ok(Some(EvidenceBreak::PurgeUnauthorised));
    }
    let effective_seconds =
        effective_floor_seconds(store, boundary, blob.retention_class, purged_at, true).await?;
    let Ok(earliest) = blob.created_at.checked_add_seconds(effective_seconds) else {
        return Ok(Some(EvidenceBreak::PurgeUnauthorised));
    };
    if purged_at < earliest {
        return Ok(Some(EvidenceBreak::PurgeUnauthorised));
    }
    if purge_cache.is_none() {
        *purge_cache = Some(load_verified_purges(store, boundary).await?);
    }
    let recorded = purge_cache
        .as_ref()
        .is_some_and(|set| set.contains(&(link.content_blake3.to_string(), purged_at)));
    Ok((!recorded).then_some(EvidenceBreak::PurgeUnauthorised))
}

async fn check_link_blob<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    link: &EvidenceLink,
    purge_cache: &mut Option<BTreeSet<(String, UtcTimestamp)>>,
) -> StoreResult<(Option<EvidenceBreak>, Option<Vec<u8>>, bool)> {
    let blob = match store.get_blob(boundary, &link.content_blake3).await {
        Ok(blob) => blob,
        Err(StoreError::Integrity(_)) => {
            return Ok((Some(EvidenceBreak::Undecodable), None, false));
        }
        Err(other) => return Err(other),
    };
    let Some(blob) = blob else {
        return Ok((Some(EvidenceBreak::ContentMissing), None, false));
    };
    match blob.content {
        None => match verify_purged_blob(store, boundary, link, &blob, purge_cache).await {
            Ok(Some(kind)) => Ok((Some(kind), None, false)),
            Ok(None) => Ok((None, None, true)),
            Err(StoreError::Integrity(_)) => Ok((Some(EvidenceBreak::Undecodable), None, false)),
            Err(other) => Err(other),
        },
        Some(content) => {
            let (sha, b3) = hash_content(&content);
            let matches = sha == link.content_sha256
                && b3 == link.content_blake3
                && content.len() as u64 == link.size;
            if matches {
                Ok((None, Some(content), false))
            } else {
                Ok((Some(EvidenceBreak::ContentMismatch), None, false))
            }
        }
    }
}

enum ParsedAuditHead {
    None,
    Head {
        seq: u64,
        link_hash: Option<Digest32>,
    },
    Invalid,
}

fn parse_audit_head(entry: &AuditLink, engagement: &EngagementId) -> ParsedAuditHead {
    if entry.subject != engagement.as_str() {
        return ParsedAuditHead::None;
    }
    match entry.action.as_str() {
        SCAN_COMPLETED => {
            let head = &entry.details["evidence_head"];
            if head.is_null() {
                return ParsedAuditHead::None;
            }
            let Some(seq) = head["seq"].as_u64() else {
                return ParsedAuditHead::Invalid;
            };
            let Some(link_hash) = head["link_hash"]
                .as_str()
                .and_then(|text| Digest32::parse(text).ok())
            else {
                return ParsedAuditHead::Invalid;
            };
            ParsedAuditHead::Head {
                seq,
                link_hash: Some(link_hash),
            }
        }
        EVIDENCE_CHECKPOINT_ACTION | EVIDENCE_ANCHOR_ACTION => {
            let Some(seq) = entry.details["seq"].as_u64() else {
                return ParsedAuditHead::Invalid;
            };
            let Some(link_hash) = entry.details["link_hash"]
                .as_str()
                .and_then(|text| Digest32::parse(text).ok())
            else {
                return ParsedAuditHead::Invalid;
            };
            ParsedAuditHead::Head {
                seq,
                link_hash: Some(link_hash),
            }
        }
        EVIDENCE_SEAL => {
            let Some(seq) = entry.details["seq"].as_u64() else {
                return ParsedAuditHead::Invalid;
            };
            let link_hash = match entry.details.get("link_hash") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => match value.as_str().and_then(|text| Digest32::parse(text).ok()) {
                    Some(hash) => Some(hash),
                    None => return ParsedAuditHead::Invalid,
                },
            };
            ParsedAuditHead::Head { seq, link_hash }
        }
        _ => ParsedAuditHead::None,
    }
}

/// Heads recorded in audit entries (`scan.completed`, `evidence.seal`,
/// `evidence.checkpoint`, `evidence.anchor`) for `engagement`, scanning from
/// seq 1.
pub async fn audited_heads<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<ChainHead>> {
    let mut heads = Vec::new();
    let mut next = 1;
    loop {
        let page = store.audit_links(boundary, next, PAGE).await?;
        let Some(last) = page.last() else {
            break;
        };
        next = last.seq + 1;
        for entry in &page {
            if entry.compute_hash().ok() != Some(entry.link_hash) {
                return Err(StoreError::Integrity(format!(
                    "audit link {} hash mismatch",
                    entry.seq
                )));
            }
            if let ParsedAuditHead::Head {
                seq,
                link_hash: Some(link_hash),
            } = parse_audit_head(entry, engagement)
            {
                heads.push(ChainHead { seq, link_hash });
            }
        }
        if page.len() < PAGE as usize {
            break;
        }
    }
    Ok(heads)
}

async fn check_audit_heads<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    checkpoint: Option<ChainHead>,
    verified_hashes: &BTreeMap<u64, Digest32>,
) -> StoreResult<Option<(u64, EvidenceBreak)>> {
    let start_seq = match checkpoint {
        Some(head) => match store
            .checkpoint_audit_seq(boundary, engagement, head.seq, &head.link_hash)
            .await
        {
            Ok(Some(seq)) => seq,
            Ok(None) => 1,
            Err(StoreError::Integrity(_)) => return Ok(Some((1, EvidenceBreak::Undecodable))),
            Err(other) => return Err(other),
        },
        None => 1,
    };
    let mut next = start_seq;
    let mut expected_prev: Option<Digest32> = None;
    let mut expected_seq = start_seq;
    if start_seq == 1 {
        expected_prev = Some(
            corro_model::chain::audit_genesis(boundary)
                .map_err(|e| StoreError::Integrity(e.to_string()))?,
        );
    }
    loop {
        let page = match store.audit_links(boundary, next, PAGE).await {
            Ok(page) => page,
            Err(StoreError::Integrity(_)) => {
                return Ok(Some((expected_seq, EvidenceBreak::Undecodable)));
            }
            Err(other) => return Err(other),
        };
        let Some(last) = page.last() else {
            break;
        };
        let page_len = page.len();
        next = last.seq + 1;
        for entry in &page {
            let chain_ok = entry.boundary == *boundary
                && entry.seq == expected_seq
                && expected_prev.is_none_or(|prev| entry.prev == prev)
                && entry.compute_hash().ok() == Some(entry.link_hash);
            if !chain_ok {
                return Ok(Some((expected_seq, EvidenceBreak::AuditChainBroken)));
            }
            expected_prev = Some(entry.link_hash);
            expected_seq = entry.seq + 1;
            match parse_audit_head(entry, engagement) {
                ParsedAuditHead::None => {}
                ParsedAuditHead::Invalid => {
                    return Ok(Some((entry.seq, EvidenceBreak::AuditHeadInvalid)));
                }
                ParsedAuditHead::Head { seq, link_hash } => {
                    let present = if let Some(known) = verified_hashes.get(&seq) {
                        link_hash.is_none_or(|expected| *known == expected)
                    } else {
                        match link_at(store, boundary, engagement, seq).await {
                            Ok(Some(link)) => link_hash.is_none_or(|expected| {
                                link.link_hash == expected
                                    && link.compute_hash().ok() == Some(expected)
                            }),
                            Ok(None) => false,
                            Err(StoreError::Integrity(_)) => {
                                return Ok(Some((seq, EvidenceBreak::Undecodable)));
                            }
                            Err(other) => return Err(other),
                        }
                    };
                    if !present {
                        return Ok(Some((seq, EvidenceBreak::AuditHeadMissing)));
                    }
                }
            }
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    Ok(None)
}

async fn authenticate_anchor<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    anchor: &Anchor,
) -> Result<(), VerifyError> {
    if anchor.engagement != *engagement {
        return Err(VerifyError::AnchorWrongEngagement {
            expected: engagement.clone(),
            found: anchor.engagement.clone(),
        });
    }
    if !anchor.signature_valid() {
        return Err(VerifyError::AnchorInvalid(
            "schema, signature encoding, or ed25519 signature is invalid",
        ));
    }
    let Some(public_key) = signer_key(&anchor.signer) else {
        return Err(VerifyError::AnchorInvalid("malformed signer key"));
    };
    if !trusted_signer(store, boundary, &public_key).await? {
        return Err(VerifyError::AnchorUntrustedSigner(anchor.signer.clone()));
    }
    Ok(())
}

/// Verifies an engagement's chain and the content of its blobs.
pub async fn verify<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    options: &VerifyOptions,
) -> Result<EvidenceCheck, VerifyError> {
    if let Some(anchor) = &options.anchor {
        authenticate_anchor(store, boundary, engagement, anchor).await?;
    }
    let (checkpoint, rejected_checkpoints) = if options.full {
        (None, Vec::new())
    } else {
        match select_checkpoint(store, boundary, engagement).await? {
            CheckpointSelection::Valid(head, rejected) => (Some(head), rejected),
            CheckpointSelection::None(rejected) => (None, rejected),
            CheckpointSelection::Broken(seq, kind, rejected) => {
                return Ok(EvidenceCheck {
                    start: VerifyStart::Full,
                    checked: 0,
                    purged: 0,
                    head: None,
                    rejected_checkpoints: rejected,
                    broken: Some((seq, kind)),
                });
            }
        }
    };
    let (start, mut expected_seq, mut expected_prev) = match checkpoint {
        Some(head) => (
            VerifyStart::Checkpoint(head.seq),
            head.seq + 1,
            head.link_hash,
        ),
        None => (
            VerifyStart::Full,
            1,
            corro_model::chain::evidence_genesis(boundary, engagement)
                .map_err(|e| StoreError::Integrity(e.to_string()))?,
        ),
    };
    let mut check = EvidenceCheck {
        start,
        checked: 0,
        purged: 0,
        head: checkpoint,
        rejected_checkpoints,
        broken: None,
    };
    let mut verified_hashes = BTreeMap::new();
    if let Some(head) = checkpoint {
        verified_hashes.insert(head.seq, head.link_hash);
    }
    let mut purge_cache = None;
    'pages: loop {
        let page = match store
            .evidence_links(boundary, engagement, expected_seq, PAGE)
            .await
        {
            Ok(page) => page,
            Err(StoreError::Integrity(_)) => {
                let bad_seq =
                    find_undecodable_link(store, boundary, engagement, expected_seq).await;
                check.broken = Some((bad_seq, EvidenceBreak::Undecodable));
                break 'pages;
            }
            Err(other) => return Err(other.into()),
        };
        let page_len = page.len();
        for link in page {
            let kind = if link.seq != expected_seq {
                Some(EvidenceBreak::Gap)
            } else if link.prev != expected_prev {
                Some(EvidenceBreak::PredecessorMismatch)
            } else if link.compute_hash().ok() != Some(link.link_hash) {
                Some(EvidenceBreak::LinkHashMismatch)
            } else {
                let (blob_break, _, purged) =
                    check_link_blob(store, boundary, &link, &mut purge_cache).await?;
                if purged {
                    check.purged += 1;
                }
                blob_break
            };
            if let Some(kind) = kind {
                check.broken = Some((expected_seq, kind));
                break 'pages;
            }
            verified_hashes.insert(link.seq, link.link_hash);
            check.checked += 1;
            check.head = Some(link.head());
            expected_seq = link.seq + 1;
            expected_prev = link.link_hash;
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    // On `--full`, also reject truncation or a consistent rewrite that
    // contradicts a trusted checkpoint (M1).
    if check.broken.is_none() && options.full {
        match select_checkpoint(store, boundary, engagement).await? {
            CheckpointSelection::Valid(_, rejected) | CheckpointSelection::None(rejected) => {
                check.rejected_checkpoints = rejected;
            }
            CheckpointSelection::Broken(seq, kind, rejected) => {
                check.rejected_checkpoints = rejected;
                check.broken = Some((seq, kind));
            }
        }
    }
    if check.broken.is_none()
        && let Some(anchor) = &options.anchor
    {
        let present = if let Some(known) = verified_hashes.get(&anchor.seq) {
            *known == anchor.link_hash
        } else {
            match link_at(store, boundary, engagement, anchor.seq).await {
                Ok(Some(link)) => {
                    link.link_hash == anchor.link_hash
                        && link.compute_hash().ok() == Some(anchor.link_hash)
                }
                Ok(None) => false,
                Err(StoreError::Integrity(_)) => {
                    check.broken = Some((anchor.seq, EvidenceBreak::Undecodable));
                    return Ok(check);
                }
                Err(other) => return Err(other.into()),
            }
        };
        if !present {
            check.broken = Some((anchor.seq, EvidenceBreak::AnchorMissing));
        }
    }
    if check.broken.is_none() {
        check.broken =
            check_audit_heads(store, boundary, engagement, checkpoint, &verified_hashes).await?;
    }
    Ok(check)
}

/// Verifies the chain and records `evidence.tamper_detected` best-effort when
/// any break is found (INV-47, M3).
pub async fn verify_and_record<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    options: &VerifyOptions,
    now: UtcTimestamp,
) -> Result<EvidenceCheck, VerifyError> {
    let check = verify(store, boundary, engagement, options).await?;
    if check.broken.is_some() {
        let _ = record_tamper(store, boundary, actor, engagement, &check, now).await;
    }
    Ok(check)
}

/// Reads and verifies the link and blob at `seq`, even when `seq` lies at or
/// before a checkpoint (INV-47, M6). Returns `Ok(None)` when `seq` does not
/// exist; records `evidence.tamper_detected` best-effort on any break.
pub async fn read_verified_blob<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    seq: u64,
    options: &VerifyOptions,
    now: UtcTimestamp,
) -> Result<Option<VerifiedBlob>, VerifyError> {
    let check = verify_and_record(store, boundary, actor, engagement, options, now).await?;
    if let Some((break_seq, kind)) = check.broken {
        return Err(VerifyError::NotIntact {
            seq: break_seq,
            kind: kind.as_str(),
        });
    }
    let fail = |kind: EvidenceBreak| async move {
        let broken = EvidenceCheck {
            start: check.start,
            checked: check.checked,
            purged: check.purged,
            head: check.head,
            rejected_checkpoints: check.rejected_checkpoints,
            broken: Some((seq, kind)),
        };
        let _ = record_tamper(store, boundary, actor, engagement, &broken, now).await;
        VerifyError::NotIntact {
            seq,
            kind: kind.as_str(),
        }
    };
    let link = match link_at(store, boundary, engagement, seq).await {
        Ok(Some(link)) => link,
        Ok(None) if check.head.is_some_and(|head| seq >= 1 && seq <= head.seq) => {
            return Err(fail(EvidenceBreak::Gap).await);
        }
        Ok(None) => return Ok(None),
        Err(StoreError::Integrity(_)) => return Err(fail(EvidenceBreak::Undecodable).await),
        Err(other) => return Err(other.into()),
    };
    if link.compute_hash().ok() != Some(link.link_hash) {
        return Err(fail(EvidenceBreak::LinkHashMismatch).await);
    }
    let mut purge_cache = None;
    let (blob_break, content, _) =
        check_link_blob(store, boundary, &link, &mut purge_cache).await?;
    if let Some(kind) = blob_break {
        return Err(fail(kind).await);
    }
    Ok(Some(VerifiedBlob { link, content }))
}

/// Custody operations that refuse to sign a broken, empty or untrusted chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CustodyError {
    /// The signing key is not enrolled, is revoked, or does not belong to `actor`.
    #[error("signing key is not an active credential for actor {0}")]
    UntrustedSigner(PrincipalId),
    /// The chain is not intact.
    #[error("evidence chain is not intact at seq {seq} ({kind})")]
    NotIntact {
        /// Where it breaks.
        seq: u64,
        /// How.
        kind: &'static str,
    },
    /// The chain has no links.
    #[error("evidence chain is empty")]
    Empty,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

async fn intact_full_head<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    now: UtcTimestamp,
) -> Result<ChainHead, CustodyError> {
    // Full verification before signing (INV-49, B1), recording any break (M3).
    let check = verify_and_record(
        store,
        boundary,
        actor,
        engagement,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
        now,
    )
    .await
    .map_err(|error| match error {
        VerifyError::Store(store) => CustodyError::Store(store),
        VerifyError::NotIntact { seq, kind } => CustodyError::NotIntact { seq, kind },
        other => CustodyError::Store(StoreError::Integrity(other.to_string())),
    })?;
    if let Some((seq, kind)) = check.broken {
        return Err(CustodyError::NotIntact {
            seq,
            kind: kind.as_str(),
        });
    }
    check.head.ok_or(CustodyError::Empty)
}

/// Signs the intact, non-empty head as a checkpoint (INV-49) and audits it.
pub async fn checkpoint<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    key: &OperatorKey,
    now: UtcTimestamp,
) -> Result<EvidenceCheckpoint, CustodyError> {
    if !trusted_signer_for_actor(store, boundary, key, actor).await? {
        return Err(CustodyError::UntrustedSigner(actor.clone()));
    }
    let head = intact_full_head(store, boundary, actor, engagement, now).await?;
    let signer = signer_text(key);
    let signature = key.sign(
        domains::EVIDENCE_CHECKPOINT,
        &checkpoint_payload(engagement, &head)?,
    );
    let record = EvidenceCheckpoint {
        engagement: engagement.clone(),
        seq: head.seq,
        link_hash: head.link_hash,
        signer_fp: signer.clone(),
        signature: signature.to_vec(),
        created_at: now,
    };
    let audit = AuditBuilder::new(
        actor,
        EVIDENCE_CHECKPOINT_ACTION,
        engagement.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("seq", head.seq)
    .detail("link_hash", head.link_hash.to_string())
    .detail("signer", signer)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutEvidenceCheckpoint(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Schema of exported anchors.
pub const ANCHOR_SCHEMA: &str = "corro.evidence-anchor/v1";

/// A signed head exported outside the store (`corro evidence anchor --out`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// Always [`ANCHOR_SCHEMA`].
    pub schema: String,
    /// Engagement.
    pub engagement: EngagementId,
    /// Head sequence number.
    pub seq: u64,
    /// Head link hash.
    pub link_hash: Digest32,
    /// Signing time (included in the signed payload).
    pub signed_at: UtcTimestamp,
    /// Signer public key, `ed25519:<hex>`.
    pub signer: String,
    /// Signature, 128 lowercase hex digits.
    pub signature: String,
}

impl Anchor {
    /// The anchored head.
    pub fn head(&self) -> ChainHead {
        ChainHead {
            seq: self.seq,
            link_hash: self.link_hash,
        }
    }

    /// Canonical JSON of the anchor file.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, StoreError> {
        to_canonical_bytes(self).map_err(|e| StoreError::Integrity(e.to_string()))
    }

    /// Whether the schema, signature encoding and ed25519 signature over the
    /// whole anchor body verify under [`domains::EVIDENCE_ANCHOR`] (the
    /// signer's trust in the boundary is checked by [`verify`]).
    pub fn signature_valid(&self) -> bool {
        if self.schema != ANCHOR_SCHEMA {
            return false;
        }
        let Some(public_key) = signer_key(&self.signer) else {
            return false;
        };
        let Ok(payload) =
            anchor_payload(&self.schema, &self.engagement, &self.head(), self.signed_at)
        else {
            return false;
        };
        let Some(signature) = decode_hex_64(&self.signature) else {
            return false;
        };
        verify_signature(&public_key, domains::EVIDENCE_ANCHOR, &payload, &signature)
    }
}

/// Decodes exactly 128 lowercase hexadecimal digits into a 64-byte signature.
fn decode_hex_64(text: &str) -> Option<[u8; 64]> {
    let bytes = text.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0_u8; 64];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (index, pair) in pairs.iter().enumerate() {
        out[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// Exports a signed anchor of the intact, non-empty head.
pub async fn anchor<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    key: &OperatorKey,
    now: UtcTimestamp,
) -> Result<Anchor, CustodyError> {
    if !trusted_signer_for_actor(store, boundary, key, actor).await? {
        return Err(CustodyError::UntrustedSigner(actor.clone()));
    }
    let head = intact_full_head(store, boundary, actor, engagement, now).await?;
    let signer = signer_text(key);
    let payload = anchor_payload(ANCHOR_SCHEMA, engagement, &head, now)?;
    let signature = key.sign(domains::EVIDENCE_ANCHOR, &payload);
    let audit = AuditBuilder::new(
        actor,
        EVIDENCE_ANCHOR_ACTION,
        engagement.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("seq", head.seq)
    .detail("link_hash", head.link_hash.to_string())
    .detail("signer", signer.as_str())
    .build();
    store.append_audit(boundary, audit).await?;
    Ok(Anchor {
        schema: ANCHOR_SCHEMA.to_owned(),
        engagement: engagement.clone(),
        seq: head.seq,
        link_hash: head.link_hash,
        signed_at: now,
        signer,
        signature: to_hex(&signature),
    })
}

/// Records `evidence.tamper_detected` for a broken chain (INV-47); best-effort
/// callers still report the break when this write fails.
pub async fn record_tamper<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    check: &EvidenceCheck,
    now: UtcTimestamp,
) -> StoreResult<()> {
    let Some((seq, kind)) = check.broken else {
        return Ok(());
    };
    let audit = AuditBuilder::new(
        actor,
        TAMPER_DETECTED,
        engagement.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("seq", seq)
    .detail("kind", kind.as_str())
    .build();
    store.append_audit(boundary, audit).await.map(|_| ())
}

/// The `evidence_head` detail of a `scan.completed` audit entry.
pub fn head_detail(head: Option<&ChainHead>) -> serde_json::Value {
    match head {
        Some(head) => json!({"seq": head.seq, "link_hash": head.link_hash.to_string()}),
        None => serde_json::Value::Null,
    }
}

/// Outcome of checking legal holds before purging content (INV-92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegalHoldCheck {
    /// No active legal hold blocks deletion.
    Clear,
    /// An active legal hold blocks deletion.
    Held {
        /// Hold identifier.
        hold_id: String,
        /// Held subject description.
        subject: String,
    },
    /// The hold check could not complete; purge fails closed.
    Error(String),
}

/// Explicit caller-supplied checks required alongside the kernel's own store
/// checks before [`purge_content`] deletes blob bytes (INV-92, INV-104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeGuard {
    /// Caller's legal-hold check outcome; only [`LegalHoldCheck::Clear`] proceeds.
    pub legal_hold: LegalHoldCheck,
    /// Caller's retention-floor check outcome; only `Ok(())` proceeds.
    pub floor_check: Result<(), String>,
}

/// Refusals returned by [`purge_content`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PurgeError {
    /// The blob does not exist in this boundary.
    #[error("blob {0} not found")]
    NotFound(Blake3Digest),
    /// The blob or a referencing evidence link has a class not purgeable in P0.
    #[error("blob {0} has retention class {1}, which cannot be purged in P0")]
    NotPurgeable(Blake3Digest, RetentionClass),
    /// The P0 retention floor has not elapsed yet.
    #[error("blob {blake3} ({class}) has not reached its retention floor ({floor_ends_at})")]
    BeforeFloor {
        /// Blob digest.
        blake3: Blake3Digest,
        /// Effective retention class.
        class: RetentionClass,
        /// Earliest time purging is permitted.
        floor_ends_at: UtcTimestamp,
    },
    /// An active legal hold blocks deletion (INV-92).
    #[error("blob {blake3} is under legal hold {hold_id} ({subject})")]
    LegalHoldActive {
        /// Blob digest.
        blake3: Blake3Digest,
        /// Hold identifier.
        hold_id: String,
        /// Held subject.
        subject: String,
    },
    /// The legal-hold check failed; purge fails closed (INV-92).
    #[error("legal hold check failed for blob {blake3}: {detail}")]
    LegalHoldCheckFailed {
        /// Blob digest.
        blake3: Blake3Digest,
        /// Error detail.
        detail: String,
    },
    /// The caller's floor check refused the purge.
    #[error("purge floor check was not satisfied: {0}")]
    FloorCheckRefused(String),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Removes a blob's content by retention, keeping its hashes in the chain.
///
/// Fails closed unless `guard.legal_hold` is [`LegalHoldCheck::Clear`],
/// `guard.floor_check` is `Ok(())`, the blob and every referencing evidence
/// link carry a fixed-floor purgeable class (`raw-output` or
/// `operational-log`), the 30-day floor has elapsed at `now`, and no active
/// legal hold in the store covers the boundary, blob or any referencing
/// engagement (INV-92, INV-104).
pub async fn purge_content<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    blake3: &Blake3Digest,
    guard: &PurgeGuard,
    now: UtcTimestamp,
) -> Result<(), PurgeError> {
    match &guard.legal_hold {
        LegalHoldCheck::Clear => {}
        LegalHoldCheck::Held { hold_id, subject } => {
            return Err(PurgeError::LegalHoldActive {
                blake3: *blake3,
                hold_id: hold_id.clone(),
                subject: subject.clone(),
            });
        }
        LegalHoldCheck::Error(detail) => {
            return Err(PurgeError::LegalHoldCheckFailed {
                blake3: *blake3,
                detail: detail.clone(),
            });
        }
    }
    if let Err(detail) = &guard.floor_check {
        return Err(PurgeError::FloorCheckRefused(detail.clone()));
    }
    let blob = store
        .get_blob(boundary, blake3)
        .await?
        .ok_or(PurgeError::NotFound(*blake3))?;
    if !is_fixed_floor_purgeable(blob.retention_class) {
        return Err(PurgeError::NotPurgeable(*blake3, blob.retention_class));
    }
    let effective_seconds =
        effective_floor_seconds(store, boundary, blob.retention_class, now, false).await?;
    let floor = floor_ends_at_seconds(
        blake3,
        blob.retention_class,
        blob.created_at,
        effective_seconds,
    )?;
    if now < floor {
        return Err(PurgeError::BeforeFloor {
            blake3: *blake3,
            class: blob.retention_class,
            floor_ends_at: floor,
        });
    }
    let affected_links = store.evidence_links_for_blob(boundary, blake3).await?;
    let mut engagements = BTreeSet::new();
    for (engagement, seq) in &affected_links {
        if let Some(link) = link_at(store, boundary, engagement, *seq).await?
            && !is_fixed_floor_purgeable(link.retention_class)
        {
            return Err(PurgeError::NotPurgeable(*blake3, link.retention_class));
        }
        engagements.insert(engagement.as_str());
    }
    let blake3_text = blake3.to_string();
    for hold in store.legal_holds(boundary).await? {
        if hold.released_at.is_some() {
            continue;
        }
        let applies = hold.subject_kind == "all"
            || hold.subject_id == "*"
            || (hold.subject_kind == "boundary" && hold.subject_id == boundary.as_str())
            || (hold.subject_kind == "blob" && hold.subject_id == blake3_text)
            || (hold.subject_kind == "engagement"
                && engagements.contains(hold.subject_id.as_str()));
        if applies {
            return Err(PurgeError::LegalHoldActive {
                blake3: *blake3,
                hold_id: hold.id,
                subject: format!("{}:{}", hold.subject_kind, hold.subject_id),
            });
        }
    }
    if blob.purged_at.is_some() {
        return Ok(());
    }
    let affected_json: Vec<_> = affected_links
        .iter()
        .map(|(engagement, seq)| json!({"engagement": engagement, "seq": seq}))
        .collect();
    let audit = AuditBuilder::new(
        actor,
        RETENTION_PURGE,
        &blake3_text,
        AuditOutcome::Recorded,
        now,
    )
    .detail("retention_class", blob.retention_class.as_str())
    .detail("created_at", blob.created_at.to_string())
    .detail("affected_links", affected_json)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PurgeBlobContent {
                blake3: *blake3,
                at: now,
            }),
            audit,
        )
        .await?;
    Ok(())
}
