//! Canonical HTTPS publish destinations and durable remote-write journal (`P2.3`, `C22`, `INV-87..88`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{
    AuditOutcome, PublishDestinationId, RemoteWriteId, RemoteWriteState, UtcTimestamp, redact_text,
    sha256, to_canonical_value_bytes, validate_destination_url,
};
use corro_store::{PublishDestinationRecord, RemoteWriteJournalRecord, Store, UnitOfWork, Write};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p2::{P2Error, require_op};

/// Registers a reviewed canonical HTTPS publish destination (`INV-88`).
pub async fn register_publish_destination<S: Store>(
    store: &S,
    auth: &Authorized,
    name: &str,
    kind: &str,
    raw_url: &str,
    allow_loopback_http: bool,
    now: UtcTimestamp,
) -> Result<PublishDestinationRecord, P2Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let trimmed_name = name.trim();
    let trimmed_kind = kind.trim();
    if trimmed_name.is_empty() || trimmed_kind.is_empty() {
        return Err(P2Error::Refused("invalid-destination-spec"));
    }
    let endpoint_url =
        validate_destination_url(raw_url, allow_loopback_http).map_err(P2Error::Refused)?;
    let id = PublishDestinationId::derive(&json!({
        "boundary": auth.boundary(),
        "name": trimmed_name,
    }))
    .map_err(|_| P2Error::Refused("invalid-destination-id"))?;
    let record = PublishDestinationRecord {
        id: id.clone(),
        name: trimmed_name.to_owned(),
        kind: trimmed_kind.to_owned(),
        endpoint_url,
        enabled: true,
        created_by: auth.principal().clone(),
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "publish.destination",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("name", record.name.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutPublishDestination(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Queues a durable idempotent remote-write entry (`INV-87`, `INV-88`, `P5-F21`).
/// Requires `Operation::FindingsConfirm` (Reviewer / Administrator) — analysts cannot
/// publish directly to external destinations.
pub async fn queue_remote_write<S: Store>(
    store: &S,
    auth: &Authorized,
    destination: &PublishDestinationId,
    idempotency_key: &str,
    payload: &serde_json::Value,
    now: UtcTimestamp,
) -> Result<RemoteWriteJournalRecord, P2Error> {
    require_op(auth, Operation::FindingsConfirm)?;
    if idempotency_key.trim().is_empty() {
        return Err(P2Error::Refused("invalid-idempotency-key"));
    }
    let dest = store
        .publish_destinations(auth.boundary())
        .await?
        .into_iter()
        .find(|d| &d.id == destination)
        .ok_or_else(|| P2Error::NotFound(format!("publish destination {destination}")))?;
    if !dest.enabled {
        return Err(P2Error::Refused("publish-destination-disabled"));
    }
    let bytes =
        to_canonical_value_bytes(payload).map_err(|_| P2Error::Refused("canonicalize-failed"))?;
    let payload_sha256 = sha256(&bytes);
    let payload_jcs = String::from_utf8(bytes).map_err(|_| P2Error::Refused("non-utf8"))?;
    let id = RemoteWriteId::derive(&json!({
        "boundary": auth.boundary(),
        "idempotency_key": idempotency_key,
    }))
    .map_err(|_| P2Error::Refused("invalid-remote-write-id"))?;
    let row = RemoteWriteJournalRecord {
        id: id.clone(),
        destination: destination.clone(),
        idempotency_key: idempotency_key.to_owned(),
        payload_jcs,
        payload_sha256,
        state: RemoteWriteState::Queued,
        remote_ref: None,
        attempts: 0,
        last_error: None,
        updated_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "publish.queue",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("idempotency_key", idempotency_key)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutRemoteWrite(row.clone())),
            audit,
        )
        .await?;
    Ok(row)
}

/// Transitions a remote-write journal row safely (`INV-87`: never auto-resends `unknown`).
pub async fn transition_remote_write<S: Store>(
    store: &S,
    auth: &Authorized,
    id: &RemoteWriteId,
    next: RemoteWriteState,
    remote_ref: Option<&str>,
    error: Option<&str>,
    now: UtcTimestamp,
) -> Result<RemoteWriteJournalRecord, P2Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let current = store
        .remote_writes(auth.boundary())
        .await?
        .into_iter()
        .find(|r| &r.id == id)
        .ok_or_else(|| P2Error::NotFound(format!("remote_write {id}")))?;
    if !current.state.can_transition_to(next) {
        return Err(P2Error::Refused("illegal-remote-write-transition"));
    }
    let next_attempts = if next == RemoteWriteState::Sending {
        current.attempts.saturating_add(1)
    } else {
        current.attempts
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "publish.transition",
        id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("from", current.state.as_str())
    .detail("to", next.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpdateRemoteWriteState {
                id: id.clone(),
                state: next,
                remote_ref: remote_ref.map(ToOwned::to_owned),
                attempts: next_attempts,
                last_error: error.map(redact_text),
                updated_at: now,
            }),
            audit,
        )
        .await?;
    Ok(RemoteWriteJournalRecord {
        state: next,
        remote_ref: remote_ref.map(ToOwned::to_owned).or(current.remote_ref),
        attempts: next_attempts,
        last_error: error.map(redact_text),
        updated_at: now,
        ..current
    })
}
