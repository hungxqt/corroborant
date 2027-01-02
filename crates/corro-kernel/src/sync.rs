//! Signed append-only synchronization verification and application (P1.4, INV-46, INV-50).

use corro_model::sync::{
    SYNC_SCHEMA_VERSION, SyncEventHashInput, SyncEventKind, compute_sync_event_hash,
    derive_sync_event_id, sync_genesis,
};
use corro_model::{
    AuditOutcome, BoundaryId, ChainHead, Digest32, PrincipalId, UtcTimestamp,
    value_from_slice_strict,
};
use corro_store::{Store, StoreError, SyncCursorRecord, SyncEventRecord, UnitOfWork, Write};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::identity::OperatorKey;

/// Errors raised while signing, verifying, or applying sync events.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    /// Caller presented an authorization token for the wrong operation.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected operation.
        expected: &'static str,
        /// Presented operation.
        found: &'static str,
    },
    /// Initial migration requires a completely empty target boundary chain.
    #[error("initial migration refused: target boundary already has {reason}")]
    BoundaryNotEmpty {
        /// Which chain was non-empty.
        reason: &'static str,
    },
    /// Unknown or malformed event kind/schema/payload.
    #[error("invalid sync event: {0}")]
    InvalidEvent(String),
    /// Event ID or hash did not match canonical recomputation.
    #[error("sync event integrity mismatch: {0}")]
    Integrity(String),
    /// Ed25519 signature verification failed or signer key is not enrolled/active.
    #[error("sync event signature invalid: {0}")]
    InvalidSignature(String),
    /// Sequence ordering or predecessor hash broke chain continuity.
    #[error("sync chain order violation: {0}")]
    ChainOrder(String),
    /// Store error (conflicts, unavailable, etc.).
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Result of applying a sync batch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SyncApplyResult {
    /// Number of newly applied events.
    pub applied: usize,
    /// Number of already-stored identical events skipped idempotently.
    pub skipped_duplicates: usize,
    /// Resulting contiguous sequence number on the boundary chain.
    pub last_seq: u64,
    /// Resulting event hash at `last_seq` (or genesis when `last_seq == 0`).
    pub last_event_hash: Digest32,
}

/// Signs a single sync event extending `prev_head` using `signer`.
pub fn sign_sync_event(
    boundary: &BoundaryId,
    prev_head: Option<&ChainHead>,
    kind: SyncEventKind,
    payload_value: &serde_json::Value,
    signer: &OperatorKey,
    created_at: UtcTimestamp,
    tsa_token_der: Option<Vec<u8>>,
) -> Result<SyncEventRecord, SyncError> {
    let seq = prev_head.map_or(1, |h| h.seq + 1);
    let prev_hash = match prev_head {
        Some(h) => h.link_hash,
        None => sync_genesis(boundary),
    };
    let payload_bytes = corro_model::to_canonical_value_bytes(payload_value)
        .map_err(|e| SyncError::InvalidEvent(e.to_string()))?;
    let payload_jcs =
        String::from_utf8(payload_bytes).map_err(|e| SyncError::InvalidEvent(e.to_string()))?;
    let event_id = derive_sync_event_id(boundary, seq, kind, payload_value)
        .map_err(|e| SyncError::InvalidEvent(e.to_string()))?;
    let signer_fp = signer.fingerprint().to_string();
    let event_hash = compute_sync_event_hash(&SyncEventHashInput {
        boundary,
        seq,
        event_id: &event_id,
        prev_hash: &prev_hash,
        schema_version: SYNC_SCHEMA_VERSION,
        kind,
        payload_value,
        signer_fp: &signer_fp,
        created_at,
    })
    .map_err(|e| SyncError::InvalidEvent(e.to_string()))?;
    let signature = signer.sign_raw(event_hash.as_bytes()).to_vec();
    Ok(SyncEventRecord {
        seq,
        event_id,
        prev_hash,
        event_hash,
        schema_version: SYNC_SCHEMA_VERSION,
        kind: kind.as_str().to_owned(),
        payload_jcs,
        signer_fp,
        signature,
        created_at,
        tsa_token_der,
    })
}

/// Cryptographically and structurally verifies a single sync event against `expected_prev`.
pub fn verify_sync_event(
    boundary: &BoundaryId,
    event: &SyncEventRecord,
    expected_seq: u64,
    expected_prev: &Digest32,
    signer_pubkey: &[u8; 32],
) -> Result<(), SyncError> {
    if event.schema_version != SYNC_SCHEMA_VERSION {
        return Err(SyncError::InvalidEvent(format!(
            "unsupported schema_version {}",
            event.schema_version
        )));
    }
    let kind = SyncEventKind::parse(&event.kind)
        .ok_or_else(|| SyncError::InvalidEvent(format!("unknown kind {:?}", event.kind)))?;
    let payload_value = value_from_slice_strict(event.payload_jcs.as_bytes())
        .map_err(|e| SyncError::InvalidEvent(format!("non-canonical payload: {e}")))?;
    if event.seq != expected_seq || event.prev_hash != *expected_prev {
        return Err(SyncError::ChainOrder(format!(
            "expected seq {expected_seq} prev {expected_prev}, got seq {} prev {}",
            event.seq, event.prev_hash
        )));
    }
    let expected_id = derive_sync_event_id(boundary, event.seq, kind, &payload_value)
        .map_err(|e| SyncError::InvalidEvent(e.to_string()))?;
    if event.event_id != expected_id {
        return Err(SyncError::Integrity(format!(
            "event_id {} does not match derived {expected_id}",
            event.event_id
        )));
    }
    let actual_fp = corro_model::sha256(signer_pubkey).to_string();
    if event.signer_fp != actual_fp {
        return Err(SyncError::InvalidSignature(
            "signer public key does not match event signer_fp".to_owned(),
        ));
    }
    let expected_hash = compute_sync_event_hash(&SyncEventHashInput {
        boundary,
        seq: event.seq,
        event_id: &event.event_id,
        prev_hash: &event.prev_hash,
        schema_version: event.schema_version,
        kind,
        payload_value: &payload_value,
        signer_fp: &event.signer_fp,
        created_at: event.created_at,
    })
    .map_err(|e| SyncError::InvalidEvent(e.to_string()))?;
    if event.event_hash != expected_hash {
        return Err(SyncError::Integrity(format!(
            "event_hash {} does not match computed {expected_hash}",
            event.event_hash
        )));
    }
    let sig_bytes: [u8; 64] = event
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| SyncError::InvalidSignature("signature must be 64 bytes".to_owned()))?;
    let verifying = VerifyingKey::from_bytes(signer_pubkey)
        .map_err(|_| SyncError::InvalidSignature("malformed Ed25519 public key".to_owned()))?;
    verifying
        .verify_strict(
            event.event_hash.as_bytes(),
            &Signature::from_bytes(&sig_bytes),
        )
        .map_err(|_| {
            SyncError::InvalidSignature("Ed25519 signature verification failed".to_owned())
        })
}

fn require_sync_push(auth: &Authorized) -> Result<(), SyncError> {
    if auth.operation() == Operation::SyncPush {
        Ok(())
    } else {
        Err(SyncError::WrongOperation {
            expected: Operation::SyncPush.name(),
            found: auth.operation().name(),
        })
    }
}

/// Allowed bootstrap/identity audit actions on an otherwise-empty boundary
/// before an initial local-to-server migration (`P1.4`).
const BOOTSTRAP_AUDIT_ACTIONS: &[&str] = &[
    "boundary.init",
    "aup.accept",
    "credentials.manage",
    "membership.manage",
    "oidc.manage",
];

/// Validates and atomically imports an initial local-to-server migration batch.
/// Refuses unless the boundary has zero sync events, zero engagements (and thus
/// zero evidence chains), an intact audit chain, and only bootstrap/identity
/// audit entries prior to the import.
pub async fn apply_initial_migration<S: Store>(
    store: &S,
    auth: &Authorized,
    peer_id: &str,
    events: &[SyncEventRecord],
    signer_pubkey: &[u8; 32],
    now: UtcTimestamp,
) -> Result<SyncApplyResult, SyncError> {
    require_sync_push(auth)?;
    let boundary = auth.boundary();
    if store.sync_head(boundary).await?.is_some() {
        return Err(SyncError::BoundaryNotEmpty {
            reason: "sync_event rows",
        });
    }
    if !store.list_engagements(boundary).await?.is_empty() {
        return Err(SyncError::BoundaryNotEmpty {
            reason: "engagement rows",
        });
    }
    let audit_check = crate::audit::verify_chain(store, boundary, None).await?;
    if !audit_check.intact() {
        return Err(SyncError::Integrity(
            "target boundary audit chain is not intact".to_owned(),
        ));
    }
    let mut from_seq = 1_u64;
    loop {
        let page = store.audit_links(boundary, from_seq, 1_000).await?;
        let Some(last) = page.last() else {
            break;
        };
        for link in &page {
            if !BOOTSTRAP_AUDIT_ACTIONS.contains(&link.action.as_str()) {
                return Err(SyncError::BoundaryNotEmpty {
                    reason: "non-bootstrap domain audit rows",
                });
            }
        }
        if page.len() < 1_000 {
            break;
        }
        from_seq = last.seq + 1;
    }
    apply_verified_batch(
        store,
        boundary,
        auth.principal(),
        peer_id,
        None,
        events,
        signer_pubkey,
        "sync.initial",
        now,
    )
    .await
}

/// Validates and atomically applies an incremental signed event batch.
/// Supports idempotent replay of already-stored identical events and rolls back
/// the entire transaction if any event fails validation or ordering.
pub async fn apply_incremental_batch<S: Store>(
    store: &S,
    auth: &Authorized,
    peer_id: &str,
    events: &[SyncEventRecord],
    signer_pubkey: &[u8; 32],
    now: UtcTimestamp,
) -> Result<SyncApplyResult, SyncError> {
    require_sync_push(auth)?;
    let boundary = auth.boundary();
    let head = store.sync_head(boundary).await?;
    apply_verified_batch(
        store,
        boundary,
        auth.principal(),
        peer_id,
        head,
        events,
        signer_pubkey,
        "sync.push",
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_verified_batch<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    peer_id: &str,
    initial_head: Option<ChainHead>,
    events: &[SyncEventRecord],
    signer_pubkey: &[u8; 32],
    action: &'static str,
    now: UtcTimestamp,
) -> Result<SyncApplyResult, SyncError> {
    if peer_id.trim().is_empty() {
        return Err(SyncError::InvalidEvent(
            "peer_id must not be empty".to_owned(),
        ));
    }
    let mut head = initial_head;
    let mut applied = 0_usize;
    let mut skipped_duplicates = 0_usize;
    let mut work = UnitOfWork::new();

    for event in events {
        let already = store
            .sync_events(boundary, event.seq, 1)
            .await?
            .into_iter()
            .next();
        if let Some(existing) = already
            && existing.event_id == event.event_id
        {
            if existing.event_hash == event.event_hash {
                // Re-verify signature & integrity before skipping idempotently.
                verify_sync_event(
                    boundary,
                    event,
                    existing.seq,
                    &existing.prev_hash,
                    signer_pubkey,
                )?;
                skipped_duplicates += 1;
                continue;
            }
            return Err(SyncError::Integrity(format!(
                "duplicate event_id {} has conflicting hash",
                event.event_id
            )));
        }

        let expected_seq = head.as_ref().map_or(1, |h| h.seq + 1);
        let expected_prev = head
            .as_ref()
            .map_or_else(|| sync_genesis(boundary), |h| h.link_hash);
        verify_sync_event(boundary, event, expected_seq, &expected_prev, signer_pubkey)?;

        let expected_head = head;
        head = Some(ChainHead {
            seq: event.seq,
            link_hash: event.event_hash,
        });
        work.push(Write::AppendSyncEvent {
            expected_head,
            event: event.clone(),
        });
        applied += 1;
    }

    let (last_seq, last_event_hash) = match &head {
        Some(h) => (h.seq, h.link_hash),
        None => (0, sync_genesis(boundary)),
    };
    if applied > 0 {
        work.push(Write::UpsertSyncCursor(SyncCursorRecord {
            peer_id: peer_id.to_owned(),
            last_seq,
            last_event_hash,
            updated_at: now,
        }));
        let audit = AuditBuilder::new(actor, action, boundary.as_str(), AuditOutcome::Allowed, now)
            .detail("peer_id", peer_id)
            .detail("applied", applied as u64)
            .detail("skipped_duplicates", skipped_duplicates as u64)
            .detail("last_seq", last_seq)
            .build();
        store.commit(boundary, work, audit).await?;
    }
    Ok(SyncApplyResult {
        applied,
        skipped_duplicates,
        last_seq,
        last_event_hash,
    })
}
