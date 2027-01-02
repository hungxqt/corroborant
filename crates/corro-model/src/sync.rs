//! Canonical signed synchronization event model (P1.4, INV-46, INV-50, INV-99).

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::canon::{CanonError, to_canonical_value_bytes};
use crate::hash::{Digest32, domains, framed_sha256};
use crate::id::{BoundaryId, IdError, SyncEventId};
use crate::time::UtcTimestamp;

/// Current synchronization envelope schema version.
pub const SYNC_SCHEMA_VERSION: u32 = 1;

/// Closed set of synchronized domain event kinds (P1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyncEventKind {
    /// Initial boundary metadata record.
    BoundaryInit,
    /// Engagement creation/update record.
    EngagementPut,
    /// Scan run metadata record.
    ScanRunRecord,
    /// Finding triage transition event.
    FindingTriage,
    /// Finding comment append event.
    FindingComment,
    /// Finding re-test record event.
    FindingRetest,
    /// Finding assignment change event.
    FindingAssign,
    /// Evidence link seal event.
    EvidenceLink,
    /// Audit chain link record.
    AuditLink,
}

impl SyncEventKind {
    /// All event kinds.
    pub const ALL: &'static [Self] = &[
        Self::BoundaryInit,
        Self::EngagementPut,
        Self::ScanRunRecord,
        Self::FindingTriage,
        Self::FindingComment,
        Self::FindingRetest,
        Self::FindingAssign,
        Self::EvidenceLink,
        Self::AuditLink,
    ];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BoundaryInit => "boundary-init",
            Self::EngagementPut => "engagement-put",
            Self::ScanRunRecord => "scan-run-record",
            Self::FindingTriage => "finding-triage",
            Self::FindingComment => "finding-comment",
            Self::FindingRetest => "finding-retest",
            Self::FindingAssign => "finding-assign",
            Self::EvidenceLink => "evidence-link",
            Self::AuditLink => "audit-link",
        }
    }

    /// Parses a kebab-case name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == text)
    }
}

/// Computes the genesis predecessor hash for a boundary's sync event chain.
pub fn sync_genesis(boundary: &BoundaryId) -> Digest32 {
    framed_sha256(domains::SYNC_GENESIS, boundary.as_str().as_bytes())
}

/// Derives the deterministic event ID for `(boundary, seq, kind, payload_jcs)`.
pub fn derive_sync_event_id(
    boundary: &BoundaryId,
    seq: u64,
    kind: SyncEventKind,
    payload_value: &serde_json::Value,
) -> Result<SyncEventId, IdError> {
    SyncEventId::derive(&json!({
        "boundary": boundary,
        "seq": seq,
        "kind": kind.as_str(),
        "payload": payload_value,
    }))
}

/// Inputs for [`compute_sync_event_hash`].
#[derive(Debug, Clone, Copy)]
pub struct SyncEventHashInput<'a> {
    /// Isolation boundary owning the sync event chain.
    pub boundary: &'a BoundaryId,
    /// Monotonic sequence number starting at 1.
    pub seq: u64,
    /// Deterministic identifier of the event.
    pub event_id: &'a SyncEventId,
    /// Predecessor event hash (or [`sync_genesis`] for sequence 1).
    pub prev_hash: &'a Digest32,
    /// Sync envelope schema version.
    pub schema_version: u32,
    /// Event kind.
    pub kind: SyncEventKind,
    /// Canonicalizable JSON payload value.
    pub payload_value: &'a serde_json::Value,
    /// Signer public-key SHA-256 fingerprint string.
    pub signer_fp: &'a str,
    /// Creation timestamp of the event.
    pub created_at: UtcTimestamp,
}

/// Computes the canonical framed SHA-256 hash of a sync event envelope.
pub fn compute_sync_event_hash(input: &SyncEventHashInput<'_>) -> Result<Digest32, CanonError> {
    let payload = to_canonical_value_bytes(&json!({
        "boundary": input.boundary,
        "seq": input.seq,
        "event_id": input.event_id,
        "prev_hash": input.prev_hash.to_string(),
        "schema_version": input.schema_version,
        "kind": input.kind.as_str(),
        "payload": input.payload_value,
        "signer_fp": input.signer_fp,
        "created_at": input.created_at.to_string(),
    }))?;
    Ok(framed_sha256(domains::SYNC_EVENT, &payload))
}
