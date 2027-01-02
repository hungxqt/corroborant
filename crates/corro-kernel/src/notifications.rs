//! Atomic comments, bounded human-only mentions, mandatory custody-break alerts,
//! and transactional outbox delivery (`P2.3`, `C21`, `INV-41`, `INV-85`, `INV-86`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use std::collections::BTreeSet;

use corro_model::{
    AuditOutcome, BoundaryId, CUSTODY_BREAK_EVENT_KIND, EVENT_SCHEMA_V1, EngagementId,
    FindingCommentId, FindingId, FindingMentionId, MAX_MENTIONS_PER_COMMENT, OutboxEventId,
    OutboxState, PrincipalId, UtcTimestamp, redact_text, sha256, to_canonical_value_bytes,
    validate_destination_url,
};
use corro_store::{
    FindingCommentRecord, FindingMentionRecord, NotificationRuleRecord, OutboxEventRecord,
    PrincipalKind, Store, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p2::{P2Error, require_op};
use crate::scheduler::LeaderFence;

/// Atomically commits a comment, bounded human-only mentions, and transactional outbox
/// events inside a single transaction (`INV-41`, `INV-85`, `P5-F31`).
pub async fn add_comment_with_mentions<S: Store>(
    store: &S,
    auth: &Authorized,
    finding: &FindingId,
    body: &str,
    mentions: &[PrincipalId],
    now: UtcTimestamp,
) -> Result<(FindingCommentRecord, Vec<FindingMentionRecord>), P2Error> {
    require_op(auth, Operation::FindingsComment)?;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(P2Error::Refused("empty-comment-body"));
    }
    if mentions.len() > MAX_MENTIONS_PER_COMMENT {
        return Err(P2Error::Refused("too-many-mentions"));
    }
    if store.finding(auth.boundary(), finding).await?.is_none() {
        return Err(P2Error::NotFound(format!("finding {finding}")));
    }
    // Preserve caller order while deduplicating repeated mentions so unique constraints never crash.
    let mut seen = BTreeSet::new();
    let mut unique_mentions = Vec::with_capacity(mentions.len());
    for mp in mentions {
        if seen.insert(mp.clone()) {
            unique_mentions.push(mp.clone());
        }
    }
    let principals = store.principals(auth.boundary()).await?;
    let memberships = store.memberships(auth.boundary()).await?;
    for mp in &unique_mentions {
        let Some(p) = principals.iter().find(|p| &p.id == mp) else {
            return Err(P2Error::Refused("unknown-mentioned-principal"));
        };
        if p.kind == PrincipalKind::Machine {
            return Err(P2Error::Refused("machine-principal-cannot-be-mentioned"));
        }
        let has_role = !store.role_bindings(auth.boundary(), mp).await?.is_empty();
        let removed = memberships
            .iter()
            .find(|m| &m.principal == mp)
            .is_some_and(|m| {
                m.removed_at.is_some() || m.status != corro_store::MembershipStatus::Active
            });
        if !has_role || removed {
            return Err(P2Error::Refused("mentioned-principal-not-active-member"));
        }
    }
    let clean_body = redact_text(trimmed);
    let comment_id = FindingCommentId::derive(&json!({
        "boundary": auth.boundary(),
        "finding": finding.as_str(),
        "author": auth.principal().as_str(),
        "body_sha256": sha256(clean_body.as_bytes()).to_string(),
        "at": now.to_string(),
    }))
    .map_err(|_| P2Error::Refused("invalid-comment-id"))?;
    let comment = FindingCommentRecord {
        id: comment_id.clone(),
        finding: finding.clone(),
        author: auth.principal().clone(),
        body: clean_body,
        created_at: now,
    };
    let mut work = UnitOfWork::new().with(Write::AddFindingComment(comment.clone()));
    let mut out_mentions = Vec::with_capacity(unique_mentions.len());
    for mp in unique_mentions {
        let mid = FindingMentionId::derive(&json!({
            "boundary": auth.boundary(),
            "comment": comment_id.as_str(),
            "principal": mp.as_str(),
        }))
        .map_err(|_| P2Error::Refused("invalid-mention-id"))?;
        let mention = FindingMentionRecord {
            id: mid.clone(),
            finding: finding.clone(),
            comment: comment_id.clone(),
            mentioned_principal: mp.clone(),
            created_at: now,
        };
        work.push(Write::PutFindingMention(mention.clone()));
        let idem = format!("mention:{}:{}", comment_id.as_str(), mp.as_str());
        let obx_id = OutboxEventId::derive(&json!({
            "boundary": auth.boundary(),
            "idempotency_key": idem,
        }))
        .map_err(|_| P2Error::Refused("invalid-outbox-id"))?;
        let payload_jcs = String::from_utf8(
            to_canonical_value_bytes(&json!({
                "schema": EVENT_SCHEMA_V1,
                "finding": finding.as_str(),
                "comment": comment_id.as_str(),
                "mentioned": mp.as_str(),
            }))
            .map_err(|_| P2Error::Refused("outbox-canonicalize-failed"))?,
        )
        .map_err(|_| P2Error::Refused("non-utf8-outbox"))?;
        work.push(Write::EnqueueOutboxEvent(OutboxEventRecord {
            id: obx_id,
            idempotency_key: idem,
            schema_version: 1,
            event_kind: "finding.mention".to_owned(),
            payload_jcs,
            mandatory_alert: false,
            state: OutboxState::Pending,
            attempts: 0,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        }));
        out_mentions.push(mention);
    }
    let audit = AuditBuilder::new(
        auth.principal(),
        "finding.comment-mention",
        finding.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail(
        "mention_count",
        u64::try_from(out_mentions.len()).unwrap_or(0),
    )
    .build();
    store.commit(auth.boundary(), work, audit).await?;
    Ok((comment, out_mentions))
}

/// Emits a mandatory un-mutable custody-break outbox alert (`INV-86`).
pub async fn emit_mandatory_custody_alert<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    engagement: &EngagementId,
    seq: u64,
    kind: &str,
    now: UtcTimestamp,
) -> Result<OutboxEventRecord, P2Error> {
    let idem = format!("custody-break:{}:{seq}:{kind}", engagement.as_str());
    let obx_id = OutboxEventId::derive(&json!({
        "boundary": boundary.as_str(),
        "idempotency_key": idem,
    }))
    .map_err(|_| P2Error::Refused("invalid-outbox-id"))?;
    let payload_jcs = String::from_utf8(
        to_canonical_value_bytes(&json!({
            "schema": EVENT_SCHEMA_V1,
            "engagement": engagement.as_str(),
            "seq": seq,
            "kind": kind,
        }))
        .map_err(|_| P2Error::Refused("outbox-canonicalize-failed"))?,
    )
    .map_err(|_| P2Error::Refused("non-utf8-outbox"))?;
    let event = OutboxEventRecord {
        id: obx_id,
        idempotency_key: idem,
        schema_version: 1,
        event_kind: CUSTODY_BREAK_EVENT_KIND.to_owned(),
        payload_jcs,
        // INV-86: ALWAYS mandatory, never muted or disabled.
        mandatory_alert: true,
        state: OutboxState::Pending,
        attempts: 0,
        next_attempt_at: now,
        last_error: None,
        created_at: now,
        delivered_at: None,
    };
    let audit = AuditBuilder::new(
        actor,
        "outbox.custody-alert",
        engagement.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("seq", seq)
    .detail("mandatory_alert", true)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::EnqueueOutboxEvent(event.clone())),
            audit,
        )
        .await?;
    Ok(event)
}

/// Creates or updates a notification routing rule; refuses muting `custody.break` (`INV-86`, `INV-88`).
pub async fn set_notification_rule<S: Store>(
    store: &S,
    auth: &Authorized,
    event_kind: &str,
    raw_channel_url: &str,
    enabled: bool,
    allow_loopback_http: bool,
    now: UtcTimestamp,
) -> Result<NotificationRuleRecord, P2Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let kind = event_kind.trim();
    if kind.is_empty() {
        return Err(P2Error::Refused("invalid-event-kind"));
    }
    if kind == CUSTODY_BREAK_EVENT_KIND && !enabled {
        return Err(P2Error::Refused("custody-break-alert-cannot-be-muted"));
    }
    let channel_url =
        validate_destination_url(raw_channel_url, allow_loopback_http).map_err(P2Error::Refused)?;
    let rule_hash =
        sha256(format!("{}:{kind}:{channel_url}", auth.boundary()).as_bytes()).to_string();
    let short = rule_hash.strip_prefix("sha256:").unwrap_or(&rule_hash);
    let id = format!("nrl-{}", &short[..32.min(short.len())]);
    let rec = NotificationRuleRecord {
        id: id.clone(),
        event_kind: kind.to_owned(),
        channel_url,
        enabled,
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "outbox.rule",
        &id,
        AuditOutcome::Allowed,
        now,
    )
    .detail("event_kind", kind)
    .detail("enabled", enabled)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutNotificationRule(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Delivery outcome recorded atomically under a leader lease fence (`INV-85`, `INV-105`).
#[derive(Debug, Clone, Copy)]
pub struct OutboxDeliveryUpdate<'a> {
    /// Outbox event identifier.
    pub event_id: &'a OutboxEventId,
    /// Resulting delivery state.
    pub state: OutboxState,
    /// Total attempt count.
    pub attempts: u32,
    /// Earliest next retry timestamp.
    pub next_attempt_at: UtcTimestamp,
    /// Optional redacted delivery error.
    pub last_error: Option<&'a str>,
}

/// Records an outbox delivery outcome under a verified leader lease fence (`INV-85`, `INV-105`).
pub async fn record_outbox_delivery<S: Store>(
    store: &S,
    auth: &Authorized,
    fence: LeaderFence<'_>,
    update: OutboxDeliveryUpdate<'_>,
    now: UtcTimestamp,
) -> Result<(), P2Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let delivered_at = (update.state == OutboxState::Delivered).then_some(now);
    let audit = AuditBuilder::new(
        auth.principal(),
        "outbox.deliver",
        update.event_id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("state", update.state.as_str())
    .detail("fencing_token", fence.fencing_token)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new()
                .with(Write::RequireLeaderFence {
                    lease_name: fence.lease_name.to_owned(),
                    holder_id: fence.holder_id.to_owned(),
                    fencing_token: fence.fencing_token,
                    now,
                })
                .with(Write::UpdateOutboxEventState {
                    id: update.event_id.clone(),
                    state: update.state,
                    attempts: update.attempts,
                    next_attempt_at: update.next_attempt_at,
                    last_error: update.last_error.map(redact_text),
                    delivered_at,
                }),
            audit,
        )
        .await?;
    Ok(())
}
