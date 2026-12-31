//! Hash-chain links for the evidence chains (one per engagement) and the audit
//! chains (one per boundary, R-10).
//!
//! A link's hash is the framed SHA-256 of the canonical JSON of every field
//! except the hash itself. The first link of a chain points at a genesis value
//! derived from the chain's owner, so a chain never starts from an empty
//! predecessor (INV-46).

use serde::Serialize;
use serde_json::{Value, json};

use crate::canon::{CanonError, to_canonical_bytes};
use crate::hash::{Blake3Digest, Digest32, domains, framed_sha256};
use crate::id::{BoundaryId, EngagementId, PrincipalId};
use crate::retention::RetentionClass;
use crate::time::UtcTimestamp;

/// The newest link of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ChainHead {
    /// Sequence number, starting at 1.
    pub seq: u64,
    /// Hash of the link at `seq`.
    pub link_hash: Digest32,
}

/// Errors while building a link.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// A field could not be canonicalised.
    #[error(transparent)]
    Canon(#[from] CanonError),
    /// Audit details must be a JSON object.
    #[error("audit details must be a JSON object")]
    DetailsNotObject,
    /// The sequence number would leave the canonical integer range.
    #[error("chain sequence exhausted")]
    SequenceExhausted,
}

fn next_seq(previous: Option<&ChainHead>) -> Result<u64, ChainError> {
    match previous {
        None => Ok(1),
        Some(head) => head
            .seq
            .checked_add(1)
            .filter(|seq| i64::try_from(*seq).is_ok_and(|s| s <= crate::canon::MAX_SAFE_INTEGER))
            .ok_or(ChainError::SequenceExhausted),
    }
}

/// Outcome recorded in an audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditOutcome {
    /// The action was allowed and committed.
    Allowed,
    /// The action was refused.
    Refused,
    /// A fact was recorded; no decision was involved.
    Recorded,
}

impl AuditOutcome {
    /// Every outcome.
    pub const ALL: [Self; 3] = [Self::Allowed, Self::Refused, Self::Recorded];

    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Refused => "refused",
            Self::Recorded => "recorded",
        }
    }

    /// Parses a stable lowercase name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == text)
    }
}

impl Serialize for AuditOutcome {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// An audit entry to append; the store assigns its sequence and chain hash (INV-51).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDraft {
    /// The acting principal.
    pub actor: PrincipalId,
    /// Stable action name, for example `engagement.activate`.
    pub action: String,
    /// What the action applies to, for example an engagement id.
    pub subject: String,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Stable refusal code, when refused.
    pub reason: Option<String>,
    /// Structured details (a JSON object), already redacted by the caller.
    pub details: Value,
    /// Decision time.
    pub at: UtcTimestamp,
}

impl AuditDraft {
    /// A draft with no reason and empty details.
    pub fn new(
        actor: PrincipalId,
        action: impl Into<String>,
        subject: impl Into<String>,
        outcome: AuditOutcome,
        at: UtcTimestamp,
    ) -> Self {
        Self {
            actor,
            action: action.into(),
            subject: subject.into(),
            outcome,
            reason: None,
            details: Value::Object(serde_json::Map::new()),
            at,
        }
    }

    /// Sets the refusal code.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Sets the details object.
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

/// A link of a boundary's audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditLink {
    /// Boundary that owns the chain.
    pub boundary: BoundaryId,
    /// Sequence number, starting at 1.
    pub seq: u64,
    /// Hash of the previous link, or the boundary's audit genesis.
    pub prev: Digest32,
    /// Decision time.
    pub at: UtcTimestamp,
    /// The acting principal.
    pub actor: PrincipalId,
    /// Stable action name.
    pub action: String,
    /// What the action applies to.
    pub subject: String,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Stable refusal code, when refused.
    pub reason: Option<String>,
    /// Structured details (a JSON object).
    pub details: Value,
    /// Hash of every other field.
    pub link_hash: Digest32,
}

/// Predecessor of the first audit link of `boundary`.
pub fn audit_genesis(boundary: &BoundaryId) -> Result<Digest32, CanonError> {
    let key = to_canonical_bytes(&json!({ "boundary": boundary }))?;
    Ok(framed_sha256(domains::AUDIT_GENESIS, &key))
}

/// Recursively replaces values of sensitive keys in audit `details` with `[redacted]` (F15).
fn redact_details(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, entry) in map.iter_mut() {
                if crate::redact::is_sensitive_field(key) {
                    *entry = Value::String(crate::redact::REDACTED.to_owned());
                } else {
                    redact_details(entry);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_details(item);
            }
        }
        _ => {}
    }
}

impl AuditLink {
    /// Builds the successor of `previous` (or the first link) from `draft`.
    pub fn build(
        boundary: &BoundaryId,
        previous: Option<&ChainHead>,
        mut draft: AuditDraft,
    ) -> Result<Self, ChainError> {
        if !draft.details.is_object() {
            return Err(ChainError::DetailsNotObject);
        }
        redact_details(&mut draft.details);
        let seq = next_seq(previous)?;
        let prev = match previous {
            Some(head) => head.link_hash,
            None => audit_genesis(boundary)?,
        };
        let mut link = Self {
            boundary: boundary.clone(),
            seq,
            prev,
            at: draft.at,
            actor: draft.actor,
            action: draft.action,
            subject: draft.subject,
            outcome: draft.outcome,
            reason: draft.reason,
            details: draft.details,
            link_hash: Digest32::from_bytes([0; 32]),
        };
        link.link_hash = link.compute_hash()?;
        Ok(link)
    }

    /// Recomputes the hash from every field except `link_hash`.
    pub fn compute_hash(&self) -> Result<Digest32, CanonError> {
        let body = json!({
            "boundary": self.boundary,
            "seq": self.seq,
            "prev": self.prev,
            "at": self.at,
            "actor": self.actor,
            "action": self.action,
            "subject": self.subject,
            "outcome": self.outcome,
            "reason": self.reason,
            "details": self.details,
        });
        Ok(framed_sha256(
            domains::AUDIT_LINK,
            &to_canonical_bytes(&body)?,
        ))
    }

    /// This link as a chain head.
    pub fn head(&self) -> ChainHead {
        ChainHead {
            seq: self.seq,
            link_hash: self.link_hash,
        }
    }
}

/// The content of an evidence link, before the store chains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceDraft {
    /// Plain SHA-256 of the content.
    pub content_sha256: Digest32,
    /// BLAKE3 of the content (blob-store key).
    pub content_blake3: Blake3Digest,
    /// Media type, for example `application/vnd.cyclonedx+json`.
    pub content_type: String,
    /// Content length in bytes.
    pub size: u64,
    /// Capture time.
    pub captured_at: UtcTimestamp,
    /// Producer name and version.
    pub producer: String,
    /// Retention class of the content.
    pub retention_class: RetentionClass,
    /// Caller-chosen key that makes sealing idempotent (INV-50).
    pub idempotency_key: String,
}

/// A link of an engagement's evidence chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceLink {
    /// Boundary that owns the engagement.
    pub boundary: BoundaryId,
    /// Engagement that owns the chain.
    pub engagement: EngagementId,
    /// Sequence number, starting at 1.
    pub seq: u64,
    /// Hash of the previous link, or the engagement's evidence genesis.
    pub prev: Digest32,
    /// Plain SHA-256 of the content.
    pub content_sha256: Digest32,
    /// BLAKE3 of the content.
    pub content_blake3: Blake3Digest,
    /// Media type.
    pub content_type: String,
    /// Content length in bytes.
    pub size: u64,
    /// Capture time.
    pub captured_at: UtcTimestamp,
    /// Producer name and version.
    pub producer: String,
    /// Retention class of the content.
    pub retention_class: RetentionClass,
    /// Idempotency key.
    pub idempotency_key: String,
    /// Hash of every other field.
    pub link_hash: Digest32,
}

/// Predecessor of the first evidence link of `engagement`.
pub fn evidence_genesis(
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> Result<Digest32, CanonError> {
    let key = to_canonical_bytes(&json!({ "boundary": boundary, "engagement": engagement }))?;
    Ok(framed_sha256(domains::EVIDENCE_GENESIS, &key))
}

impl EvidenceLink {
    /// Builds the successor of `previous` (or the first link) from `draft`.
    pub fn build(
        boundary: &BoundaryId,
        engagement: &EngagementId,
        previous: Option<&ChainHead>,
        draft: EvidenceDraft,
    ) -> Result<Self, ChainError> {
        let seq = next_seq(previous)?;
        let prev = match previous {
            Some(head) => head.link_hash,
            None => evidence_genesis(boundary, engagement)?,
        };
        let mut link = Self {
            boundary: boundary.clone(),
            engagement: engagement.clone(),
            seq,
            prev,
            content_sha256: draft.content_sha256,
            content_blake3: draft.content_blake3,
            content_type: draft.content_type,
            size: draft.size,
            captured_at: draft.captured_at,
            producer: draft.producer,
            retention_class: draft.retention_class,
            idempotency_key: draft.idempotency_key,
            link_hash: Digest32::from_bytes([0; 32]),
        };
        link.link_hash = link.compute_hash()?;
        Ok(link)
    }

    /// Recomputes the hash from every field except `link_hash`.
    pub fn compute_hash(&self) -> Result<Digest32, CanonError> {
        let body = json!({
            "boundary": self.boundary,
            "engagement": self.engagement,
            "seq": self.seq,
            "prev": self.prev,
            "content_sha256": self.content_sha256,
            "content_blake3": self.content_blake3,
            "content_type": self.content_type,
            "size": self.size,
            "captured_at": self.captured_at,
            "producer": self.producer,
            "retention_class": self.retention_class,
            "idempotency_key": self.idempotency_key,
        });
        Ok(framed_sha256(
            domains::EVIDENCE_LINK,
            &to_canonical_bytes(&body)?,
        ))
    }

    /// The content of this link, as a draft.
    pub fn draft(&self) -> EvidenceDraft {
        EvidenceDraft {
            content_sha256: self.content_sha256,
            content_blake3: self.content_blake3,
            content_type: self.content_type.clone(),
            size: self.size,
            captured_at: self.captured_at,
            producer: self.producer.clone(),
            retention_class: self.retention_class,
            idempotency_key: self.idempotency_key.clone(),
        }
    }

    /// This link as a chain head.
    pub fn head(&self) -> ChainHead {
        ChainHead {
            seq: self.seq,
            link_hash: self.link_hash,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boundary() -> BoundaryId {
        BoundaryId::parse("bnd-00000000000000000000000000000000").unwrap()
    }

    fn engagement() -> EngagementId {
        EngagementId::parse("eng-00000000000000000000000000000000").unwrap()
    }

    fn actor() -> PrincipalId {
        PrincipalId::parse("prn-00000000000000000000000000000000").unwrap()
    }

    fn at() -> UtcTimestamp {
        UtcTimestamp::from_unix_micros(0).unwrap()
    }

    fn draft(key: &str) -> EvidenceDraft {
        EvidenceDraft {
            content_sha256: crate::hash::sha256(b"x"),
            content_blake3: Blake3Digest::from_bytes([7; 32]),
            content_type: "application/json".into(),
            size: 1,
            captured_at: at(),
            producer: "test/1".into(),
            retention_class: RetentionClass::RawOutput,
            idempotency_key: key.into(),
        }
    }

    #[test]
    fn audit_links_chain_from_the_boundary_genesis() {
        let first = AuditLink::build(
            &boundary(),
            None,
            AuditDraft::new(
                actor(),
                "boundary.init",
                "bnd",
                AuditOutcome::Recorded,
                at(),
            ),
        )
        .unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.prev, audit_genesis(&boundary()).unwrap());
        assert_eq!(first.compute_hash().unwrap(), first.link_hash);
        let second = AuditLink::build(
            &boundary(),
            Some(&first.head()),
            AuditDraft::new(actor(), "x", "y", AuditOutcome::Refused, at())
                .with_reason("scope-denied"),
        )
        .unwrap();
        assert_eq!(second.seq, 2);
        assert_eq!(second.prev, first.link_hash);
        let mut tampered = second.clone();
        tampered.reason = None;
        assert_ne!(tampered.compute_hash().unwrap(), second.link_hash);
    }

    #[test]
    fn audit_details_must_be_an_object_of_canonical_values() {
        let not_object = AuditDraft::new(actor(), "a", "s", AuditOutcome::Recorded, at())
            .with_details(json!([1]));
        assert_eq!(
            AuditLink::build(&boundary(), None, not_object),
            Err(ChainError::DetailsNotObject)
        );
        let float = AuditDraft::new(actor(), "a", "s", AuditOutcome::Recorded, at())
            .with_details(json!({"x": 1.5}));
        assert_eq!(
            AuditLink::build(&boundary(), None, float),
            Err(ChainError::Canon(CanonError::NonIntegerNumber))
        );
    }

    #[test]
    fn evidence_links_chain_from_the_engagement_genesis() {
        let first = EvidenceLink::build(&boundary(), &engagement(), None, draft("a")).unwrap();
        assert_eq!(
            first.prev,
            evidence_genesis(&boundary(), &engagement()).unwrap()
        );
        let second =
            EvidenceLink::build(&boundary(), &engagement(), Some(&first.head()), draft("b"))
                .unwrap();
        assert_eq!((second.seq, second.prev), (2, first.link_hash));
        assert_eq!(second.draft(), draft("b"));
        assert_ne!(
            evidence_genesis(&boundary(), &engagement()).unwrap(),
            audit_genesis(&boundary()).unwrap()
        );
    }
}
