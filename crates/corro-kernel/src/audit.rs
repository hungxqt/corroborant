//! Audit service (R-10, INV-51, INV-52): attributed entries with redacted
//! details, and chain verification from genesis or from a trusted head.

use corro_model::chain::audit_genesis;
use corro_model::redact::{REDACTED, is_sensitive_field, redact_url};
use corro_model::{
    AuditDraft, AuditLink, AuditOutcome, BoundaryId, ChainHead, PrincipalId, UtcTimestamp,
};
use corro_store::{Store, StoreError};
use serde_json::{Map, Value};

/// Links read per page while verifying.
pub const PAGE: u32 = 1_000;

/// Replaces sensitive fields and strips credentials from URL-like strings.
pub fn redact_details(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    let value = if is_sensitive_field(&key) {
                        Value::String(REDACTED.to_owned())
                    } else {
                        redact_details(value)
                    };
                    (key, value)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_details).collect()),
        Value::String(text) if text.contains("://") => Value::String(redact_url(&text)),
        other => other,
    }
}

/// Builds attributed audit entries; details pass through [`redact_details`].
#[derive(Debug, Clone)]
pub struct AuditBuilder {
    draft: AuditDraft,
    details: Map<String, Value>,
}

impl AuditBuilder {
    /// An entry by `actor` for `action` on `subject`.
    pub fn new(
        actor: &PrincipalId,
        action: &str,
        subject: &str,
        outcome: AuditOutcome,
        at: UtcTimestamp,
    ) -> Self {
        Self {
            draft: AuditDraft::new(actor.clone(), action, subject, outcome, at),
            details: Map::new(),
        }
    }

    /// Sets the refusal code.
    pub fn reason(mut self, code: &str) -> Self {
        self.draft.reason = Some(code.to_owned());
        self
    }

    /// Adds one detail.
    pub fn detail(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_owned(), value.into());
        self
    }

    /// The draft, with redacted details.
    pub fn build(self) -> AuditDraft {
        self.draft
            .with_details(redact_details(Value::Object(self.details)))
    }
}

/// How a chain is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakKind {
    /// A link's stored hash does not match its fields.
    HashMismatch,
    /// A link does not point at its predecessor (or the genesis).
    PredecessorMismatch,
    /// A sequence number is missing.
    Gap,
    /// A link names another boundary.
    ForeignLink,
    /// The trusted starting head is no longer in the chain.
    StartMissing,
}

impl BreakKind {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HashMismatch => "hash-mismatch",
            Self::PredecessorMismatch => "predecessor-mismatch",
            Self::Gap => "gap",
            Self::ForeignLink => "foreign-link",
            Self::StartMissing => "start-missing",
        }
    }
}

/// Result of verifying a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCheck {
    /// Links checked.
    pub checked: u64,
    /// The last intact head.
    pub head: Option<ChainHead>,
    /// The first break, if any.
    pub broken: Option<(u64, BreakKind)>,
}

impl ChainCheck {
    /// Whether no break was found.
    pub fn intact(&self) -> bool {
        self.broken.is_none()
    }
}

/// Incremental verifier: feed links in sequence order.
#[derive(Debug, Clone)]
pub struct AuditVerifier {
    boundary: BoundaryId,
    expected_seq: u64,
    expected_prev: corro_model::Digest32,
    check: ChainCheck,
}

impl AuditVerifier {
    /// Starts at the genesis (`start = None`) or after a trusted head.
    pub fn new(boundary: &BoundaryId, start: Option<ChainHead>) -> Result<Self, StoreError> {
        let (expected_seq, expected_prev) = match start {
            Some(head) => (head.seq + 1, head.link_hash),
            None => (
                1,
                audit_genesis(boundary).map_err(|e| StoreError::Integrity(e.to_string()))?,
            ),
        };
        Ok(Self {
            boundary: boundary.clone(),
            expected_seq,
            expected_prev,
            check: ChainCheck {
                checked: 0,
                head: start,
                broken: None,
            },
        })
    }

    /// Checks the next link; returns `false` once the chain is broken.
    pub fn push(&mut self, link: &AuditLink) -> bool {
        if self.check.broken.is_some() {
            return false;
        }
        let kind = if link.boundary != self.boundary {
            Some(BreakKind::ForeignLink)
        } else if link.seq != self.expected_seq {
            Some(BreakKind::Gap)
        } else if link.prev != self.expected_prev {
            Some(BreakKind::PredecessorMismatch)
        } else if link.compute_hash().ok() != Some(link.link_hash) {
            Some(BreakKind::HashMismatch)
        } else {
            None
        };
        if let Some(kind) = kind {
            self.check.broken = Some((self.expected_seq, kind));
            return false;
        }
        self.check.checked += 1;
        self.check.head = Some(link.head());
        self.expected_seq = link.seq + 1;
        self.expected_prev = link.link_hash;
        true
    }

    /// The result so far.
    pub fn finish(self) -> ChainCheck {
        self.check
    }
}

/// Verifies the boundary's audit chain from the genesis, or after `trusted`
/// (a head recorded earlier, for example in a checkpoint). The link at the
/// trusted head must still carry the same hash.
pub async fn verify_chain<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    trusted: Option<ChainHead>,
) -> Result<ChainCheck, StoreError> {
    if let Some(head) = trusted {
        let at_head = store.audit_links(boundary, head.seq, 1).await?;
        let same = at_head
            .first()
            .is_some_and(|link| link.seq == head.seq && link.link_hash == head.link_hash);
        if !same {
            return Ok(ChainCheck {
                checked: 0,
                head: None,
                broken: Some((head.seq, BreakKind::StartMissing)),
            });
        }
    }
    let mut verifier = AuditVerifier::new(boundary, trusted)?;
    let mut next = trusted.map_or(1, |head| head.seq + 1);
    loop {
        let page = store.audit_links(boundary, next, PAGE).await?;
        let Some(last) = page.last() else {
            break;
        };
        next = last.seq + 1;
        for link in &page {
            if !verifier.push(link) {
                return Ok(verifier.finish());
            }
        }
        if page.len() < PAGE as usize {
            break;
        }
    }
    Ok(verifier.finish())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn boundary() -> BoundaryId {
        BoundaryId::parse("bnd-00000000000000000000000000000000").unwrap()
    }

    fn actor() -> PrincipalId {
        PrincipalId::parse("prn-00000000000000000000000000000000").unwrap()
    }

    fn chain(n: u64) -> Vec<AuditLink> {
        let mut links: Vec<AuditLink> = Vec::new();
        for i in 0..n {
            let draft = AuditBuilder::new(
                &actor(),
                "x",
                "y",
                AuditOutcome::Recorded,
                UtcTimestamp::EPOCH,
            )
            .detail("i", i)
            .build();
            let head = links.last().map(AuditLink::head);
            links.push(AuditLink::build(&boundary(), head.as_ref(), draft).unwrap());
        }
        links
    }

    fn verify(links: &[AuditLink], start: Option<ChainHead>) -> ChainCheck {
        let mut verifier = AuditVerifier::new(&boundary(), start).unwrap();
        for link in links {
            verifier.push(link);
        }
        verifier.finish()
    }

    #[test]
    fn details_are_redacted() {
        let draft = AuditBuilder::new(
            &actor(),
            "vuln.sync",
            "osv",
            AuditOutcome::Allowed,
            UtcTimestamp::EPOCH,
        )
        .detail("url", "https://user:pw@example.com/feed?token=abc")
        .detail("api_token", "abc")
        .detail("nested", json!({"password": "pw", "count": 3}))
        .build();
        assert_eq!(
            draft.details,
            json!({
                "url": "https://example.com/feed",
                "api_token": "[redacted]",
                "nested": {"password": "[redacted]", "count": 3}
            })
        );
    }

    #[test]
    fn every_kind_of_tampering_is_detected() {
        let links = chain(5);
        assert!(verify(&links, None).intact());
        assert_eq!(verify(&links, None).checked, 5);

        let mut edited = links.clone();
        edited[2].action = "something-else".into();
        assert_eq!(
            verify(&edited, None).broken,
            Some((3, BreakKind::HashMismatch))
        );

        let mut rehashed = edited.clone();
        rehashed[2].link_hash = rehashed[2].compute_hash().unwrap();
        assert_eq!(
            verify(&rehashed, None).broken,
            Some((4, BreakKind::PredecessorMismatch))
        );

        let mut removed = links.clone();
        removed.remove(1);
        assert_eq!(verify(&removed, None).broken, Some((2, BreakKind::Gap)));

        let from_middle = verify(&links[3..], Some(links[2].head()));
        assert!(from_middle.intact());
        assert_eq!(from_middle.checked, 2);
        assert_eq!(from_middle.head, Some(links[4].head()));
    }
}
