//! Evidence custody (INV-46 to INV-50, R-11).
//!
//! - [`seal`] appends content to an engagement's chain: idempotent by key
//!   (INV-50), re-chaining on head contention up to [`MAX_SEAL_ATTEMPTS`]
//!   times, never with an empty predecessor when the head cannot be read (INV-46).
//! - [`verify`] re-hashes the chain and the content of its blobs, by default
//!   from the latest valid signed checkpoint; an invalid or missing checkpoint
//!   falls back to a full check. Purged content is reported, not failed.
//! - [`checkpoint`] and [`anchor`] sign an intact, non-empty head (INV-49); an
//!   exported anchor and the heads recorded in `scan.completed` audit entries
//!   detect a truncated tail (INV-48).

use corro_model::hash::{domains, to_hex};
use corro_model::{
    AuditOutcome, Blake3Digest, BoundaryId, ChainHead, Digest32, EngagementId, EvidenceDraft,
    EvidenceLink, PrincipalId, RetentionClass, UtcTimestamp, sha256, to_canonical_bytes,
};
use corro_store::{
    BlobWrite, EvidenceCheckpoint, Store, StoreError, StoreResult, UnitOfWork, Write,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::identity::{OperatorKey, verify as verify_signature};

/// Attempts before a seal gives up under head contention.
pub const MAX_SEAL_ATTEMPTS: usize = 8;

/// Links read per page while verifying.
pub const PAGE: u32 = 1_000;

/// Audit action carrying the evidence head after a scan.
pub const SCAN_COMPLETED: &str = "scan.completed";

/// Audit action recorded when verification finds the chain broken.
pub const TAMPER_DETECTED: &str = "evidence.tamper_detected";

/// The storage calls evidence custody needs; every [`Store`] provides them.
pub trait EvidenceStore: Send + Sync {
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
    /// The key was already used for different content (INV-50).
    #[error("idempotency key {0:?} was already sealed with different content")]
    IdempotencyConflict(String),
    /// Other writers kept moving the head.
    #[error("evidence head kept changing after {MAX_SEAL_ATTEMPTS} attempts")]
    Contention,
    /// The link could not be built.
    #[error("evidence link: {0}")]
    Link(String),
    /// The store failed (including reading the head; the seal never guesses it).
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Seals `request` into the engagement's chain.
pub async fn seal<S: EvidenceStore>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    request: &SealRequest,
    now: UtcTimestamp,
) -> Result<EvidenceLink, SealError> {
    let content_sha256 = sha256(&request.content);
    let content_blake3 = Blake3Digest::from_bytes(*blake3::hash(&request.content).as_bytes());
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
            "evidence.seal",
            request.engagement.as_str(),
            AuditOutcome::Recorded,
            now,
        )
        .detail("seq", link.seq)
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
            Err(StoreError::Conflict { .. }) => {
                // Another writer moved the head, or sealed this key concurrently.
                if let Some(link) = existing_for_key(
                    store
                        .by_key(boundary, &request.engagement, &request.idempotency_key)
                        .await?,
                )? {
                    return Ok(link);
                }
            }
            Err(other) => return Err(other.into()),
        }
    }
    Err(SealError::Contention)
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
    /// An exported anchor's head is no longer in the chain (tail truncated).
    AnchorMissing,
    /// A head recorded in the audit chain is no longer in the evidence chain.
    AuditHeadMissing,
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
            Self::AnchorMissing => "anchor-missing",
            Self::AuditHeadMissing => "audit-head-missing",
        }
    }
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
    /// Links whose content was purged by retention (hash kept, content not re-hashed).
    pub purged: u64,
    /// The chain head.
    pub head: Option<ChainHead>,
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
    /// An exported anchor that must still be in the chain.
    pub anchor: Option<Anchor>,
}

/// The payload signed by checkpoints and anchors.
fn head_payload(engagement: &EngagementId, head: &ChainHead) -> Result<Vec<u8>, StoreError> {
    to_canonical_bytes(&json!({
        "engagement": engagement,
        "seq": head.seq,
        "link_hash": head.link_hash,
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

/// The latest checkpoint, if its signature is valid, its signer is trusted and
/// the link it names still carries the same hash.
async fn valid_checkpoint<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Option<ChainHead>> {
    let Some(checkpoint) = store
        .latest_evidence_checkpoint(boundary, engagement)
        .await?
    else {
        return Ok(None);
    };
    let head = ChainHead {
        seq: checkpoint.seq,
        link_hash: checkpoint.link_hash,
    };
    let Some(public_key) = signer_key(&checkpoint.signer_fp) else {
        return Ok(None);
    };
    let payload = head_payload(engagement, &head)?;
    if !verify_signature(
        &public_key,
        domains::EVIDENCE_CHECKPOINT,
        &payload,
        &checkpoint.signature,
    ) || !trusted_signer(store, boundary, &public_key).await?
    {
        return Ok(None);
    }
    let still_there = link_at(store, boundary, engagement, head.seq)
        .await?
        .is_some_and(|link| {
            link.link_hash == head.link_hash && link.compute_hash().ok() == Some(head.link_hash)
        });
    Ok(still_there.then_some(head))
}

/// Heads recorded in `scan.completed` audit entries for `engagement`.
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
        for link in &page {
            if link.action != SCAN_COMPLETED || link.subject != engagement.as_str() {
                continue;
            }
            let head = &link.details["evidence_head"];
            let seq = head["seq"].as_u64();
            let hash = head["link_hash"]
                .as_str()
                .and_then(|text| Digest32::parse(text).ok());
            if let (Some(seq), Some(link_hash)) = (seq, hash) {
                heads.push(ChainHead { seq, link_hash });
            }
        }
        if page.len() < PAGE as usize {
            break;
        }
    }
    Ok(heads)
}

/// Verifies an engagement's chain and the content of its blobs.
pub async fn verify<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    options: &VerifyOptions,
) -> StoreResult<EvidenceCheck> {
    let checkpoint = if options.full {
        None
    } else {
        valid_checkpoint(store, boundary, engagement).await?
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
        broken: None,
    };
    'pages: loop {
        let page = store
            .evidence_links(boundary, engagement, expected_seq, PAGE)
            .await?;
        let page_len = page.len();
        for link in page {
            let kind = if link.seq != expected_seq {
                Some(EvidenceBreak::Gap)
            } else if link.prev != expected_prev {
                Some(EvidenceBreak::PredecessorMismatch)
            } else if link.compute_hash().ok() != Some(link.link_hash) {
                Some(EvidenceBreak::LinkHashMismatch)
            } else {
                match store.get_blob(boundary, &link.content_blake3).await? {
                    None => Some(EvidenceBreak::ContentMissing),
                    Some(blob) => match blob.content {
                        None => {
                            check.purged += 1;
                            None
                        }
                        Some(content) => {
                            let matches = sha256(&content) == link.content_sha256
                                && *blake3::hash(&content).as_bytes()
                                    == *link.content_blake3.as_bytes()
                                && content.len() as u64 == link.size;
                            (!matches).then_some(EvidenceBreak::ContentMismatch)
                        }
                    },
                }
            };
            if let Some(kind) = kind {
                check.broken = Some((expected_seq, kind));
                break 'pages;
            }
            check.checked += 1;
            check.head = Some(link.head());
            expected_seq = link.seq + 1;
            expected_prev = link.link_hash;
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    if check.broken.is_none()
        && let Some(anchor) = &options.anchor
    {
        let present = anchor.engagement == *engagement
            && link_at(store, boundary, engagement, anchor.seq)
                .await?
                .is_some_and(|link| link.link_hash == anchor.link_hash);
        if !present {
            check.broken = Some((anchor.seq, EvidenceBreak::AnchorMissing));
        }
    }
    if check.broken.is_none() {
        for head in audited_heads(store, boundary, engagement).await? {
            let present = link_at(store, boundary, engagement, head.seq)
                .await?
                .is_some_and(|link| link.link_hash == head.link_hash);
            if !present {
                check.broken = Some((head.seq, EvidenceBreak::AuditHeadMissing));
                break;
            }
        }
    }
    Ok(check)
}

/// Custody operations that refuse to sign a broken or empty chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CustodyError {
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

async fn intact_head<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> Result<ChainHead, CustodyError> {
    let check = verify(store, boundary, engagement, &VerifyOptions::default()).await?;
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
    let head = intact_head(store, boundary, engagement).await?;
    let signature = key.sign(
        domains::EVIDENCE_CHECKPOINT,
        &head_payload(engagement, &head)?,
    );
    let record = EvidenceCheckpoint {
        engagement: engagement.clone(),
        seq: head.seq,
        link_hash: head.link_hash,
        signer_fp: signer_text(key),
        signature: signature.to_vec(),
        created_at: now,
    };
    let audit = AuditBuilder::new(
        actor,
        "evidence.checkpoint",
        engagement.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("seq", head.seq)
    .detail("link_hash", head.link_hash.to_string())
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
    /// Signing time.
    pub signed_at: UtcTimestamp,
    /// Signer public key, `ed25519:<hex>`.
    pub signer: String,
    /// Signature, hex.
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

    /// Whether the signature verifies (the signer's trust is checked separately).
    pub fn signature_valid(&self) -> bool {
        let Some(public_key) = signer_key(&self.signer) else {
            return false;
        };
        let Ok(payload) = head_payload(&self.engagement, &self.head()) else {
            return false;
        };
        let Some(signature) = decode_hex(&self.signature) else {
            return false;
        };
        self.schema == ANCHOR_SCHEMA
            && verify_signature(
                &public_key,
                domains::EVIDENCE_CHECKPOINT,
                &payload,
                &signature,
            )
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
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
    let head = intact_head(store, boundary, engagement).await?;
    let signature = key.sign(
        domains::EVIDENCE_CHECKPOINT,
        &head_payload(engagement, &head)?,
    );
    let audit = AuditBuilder::new(
        actor,
        "evidence.anchor",
        engagement.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("seq", head.seq)
    .detail("link_hash", head.link_hash.to_string())
    .build();
    store.append_audit(boundary, audit).await?;
    Ok(Anchor {
        schema: ANCHOR_SCHEMA.to_owned(),
        engagement: engagement.clone(),
        seq: head.seq,
        link_hash: head.link_hash,
        signed_at: now,
        signer: signer_text(key),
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

/// Removes a blob's content by retention, keeping its hashes in the chain.
pub async fn purge_content<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    blake3: &Blake3Digest,
    now: UtcTimestamp,
) -> StoreResult<()> {
    let audit = AuditBuilder::new(
        actor,
        "retention.purge",
        &blake3.to_string(),
        AuditOutcome::Recorded,
        now,
    )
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
        .await
        .map(|_| ())
}
