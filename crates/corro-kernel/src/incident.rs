//! Runtime detection custody sealing, deterministic replayable correlation with
//! bounded burst limits and poison-pill DLQ isolation, and event-sourced incidents
//! (`P4.2`, `C18`, `INV-78..80`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use std::collections::BTreeMap;

use corro_model::{
    AgentId, AuditOutcome, BoundaryId, DEFAULT_CORRELATION_STORM_LIMIT, DetectionId, EngagementId,
    IncidentEventId, IncidentId, IncidentState, PrincipalId, SignalSeverity, UtcTimestamp,
    redact_text, sha256,
};
use corro_store::{
    CorrelationCheckpointRecord, CorrelationDlqRecord, DetectionRecord, IncidentEventRecord,
    IncidentProjectionRecord, Store, UnitOfWork, Write,
};
use serde_json::{Value, json};

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p4::{
    EvidenceSealSpec, P4Error, canonical_str, redact_json, require_op, seal_evidence_in_uow,
};

/// Parameters for [`ingest_detection`].
#[derive(Debug, Clone)]
pub struct IngestDetectionInput<'a> {
    /// Engagement owning the evidence chain.
    pub engagement_id: &'a EngagementId,
    /// Optional enrolled agent ID.
    pub agent_id: Option<&'a AgentId>,
    /// Idempotent source event identifier.
    pub source_event_id: &'a str,
    /// Detection kind (`process.anomaly`, `file.integrity`, `poison.malformed`, etc.).
    pub event_kind: &'a str,
    /// Severity level.
    pub severity: SignalSeverity,
    /// Raw JSON object payload (redacted prior to sealing and persistence).
    pub payload: Value,
    /// Original event occurrence timestamp.
    pub occurred_at: UtcTimestamp,
}

/// Redacts, seals into the engagement evidence chain (`INV-78`), and stores a detection idempotently.
pub async fn ingest_detection<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    input: IngestDetectionInput<'_>,
    now: UtcTimestamp,
) -> Result<DetectionRecord, P4Error> {
    let existing = store.detections(boundary, input.engagement_id).await?;
    if let Some(found) = existing
        .into_iter()
        .find(|d| d.source_event_id == input.source_event_id)
    {
        return Ok(found);
    }
    let redacted_payload = redact_json(&input.payload);
    let payload_jcs = canonical_str(&redacted_payload)?;
    let payload_sha256 = sha256(payload_jcs.as_bytes());
    let id = DetectionId::derive(&json!({
        "boundary": boundary,
        "engagement": input.engagement_id,
        "source_event_id": input.source_event_id,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let mut uow = UnitOfWork::new();
    let ev_seq = seal_evidence_in_uow(
        store,
        &mut uow,
        EvidenceSealSpec {
            boundary,
            engagement: input.engagement_id,
            producer: "corro-detection/1",
            idempotency_key: &format!("det:{id}"),
            canonical_payload: payload_jcs.as_bytes(),
            captured_at: now,
        },
    )
    .await?;
    let rec = DetectionRecord {
        id,
        engagement_id: input.engagement_id.clone(),
        agent_id: input.agent_id.cloned(),
        source_event_id: input.source_event_id.to_owned(),
        event_kind: input.event_kind.to_owned(),
        severity: input.severity,
        payload_jcs,
        payload_sha256,
        evidence_seq: ev_seq,
        occurred_at: input.occurred_at,
        received_at: now,
    };
    uow.push(Write::PutDetection(rec.clone()));
    let audit = AuditBuilder::new(
        actor,
        "detection.ingest",
        rec.id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .build();
    store.commit(boundary, uow, audit).await?;
    Ok(rec)
}

/// Summary returned by [`correlate_detections`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationSummary {
    /// Detections correlated in this pass.
    pub processed: u64,
    /// Poison-pill detections isolated into `correlation_dlq` without stalling queue.
    pub dead_lettered: u64,
    /// Remaining detections deferred due to `storm_limit`.
    pub deferred_storm: u64,
}

/// Deterministic, replayable, storm-bounded correlation with poison-pill isolation (`INV-79`, `INV-80`, `P5-F22`).
///
/// `storm_limit` is clamped strictly to `1..=DEFAULT_CORRELATION_STORM_LIMIT`.
/// New detections matching a `Closed` or `Recovered` incident automatically reopen it to
/// `UnderInvestigation` and increment `reopen_count`.
pub async fn correlate_detections<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement_id: &EngagementId,
    actor: &PrincipalId,
    storm_limit: usize,
    now: UtcTimestamp,
) -> Result<CorrelationSummary, P4Error> {
    let all = store.detections(boundary, engagement_id).await?;
    let checkpoint = store
        .correlation_checkpoint(boundary, engagement_id)
        .await?;
    let pending: Vec<_> = all
        .into_iter()
        .filter(|d| match &checkpoint {
            None => true,
            Some(cp) => {
                (d.received_at, d.id.as_str())
                    > (cp.last_received_at, cp.last_detection_id.as_str())
            }
        })
        .collect();
    let total_pending = pending.len();
    let limit = storm_limit.clamp(1, DEFAULT_CORRELATION_STORM_LIMIT);
    let batch: Vec<_> = pending.into_iter().take(limit).collect();
    let deferred_storm = u64::try_from(total_pending.saturating_sub(batch.len())).unwrap_or(0);

    let mut incidents_by_key: BTreeMap<String, IncidentProjectionRecord> = store
        .incidents(boundary, engagement_id)
        .await?
        .into_iter()
        .map(|i| (i.correlation_key.clone(), i))
        .collect();
    let mut next_seq_by_inc: BTreeMap<IncidentId, u64> = BTreeMap::new();
    for inc in incidents_by_key.values() {
        let evs = store.incident_events(boundary, &inc.id).await?;
        next_seq_by_inc.insert(inc.id.clone(), evs.last().map_or(1, |e| e.seq + 1));
    }

    let mut processed = checkpoint.as_ref().map_or(0, |c| c.processed_count);
    let mut dlq_count = checkpoint.as_ref().map_or(0, |c| c.dlq_count);
    let mut pass_processed = 0_u64;
    let mut pass_dlq = 0_u64;

    for det in batch {
        let last_cp_time = det.received_at;
        let last_cp_id = det.id.as_str().to_owned();
        let parsed: Result<Value, _> = serde_json::from_str(&det.payload_jcs);
        let correlation_key = match &parsed {
            Ok(v) if det.event_kind != "poison.malformed" => v
                .get("correlation_key")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned),
            _ => None,
        };
        let Some(corr_key) = correlation_key else {
            dlq_count += 1;
            pass_dlq += 1;
            let dlq = CorrelationDlqRecord {
                id: format!("dlq-{}", det.id.as_str()),
                engagement_id: engagement_id.clone(),
                detection_id: det.id.clone(),
                reason: if det.event_kind == "poison.malformed" {
                    "poison-pill-detection".to_owned()
                } else {
                    "missing-correlation-key".to_owned()
                },
                raw_sha256: det.payload_sha256,
                recorded_at: now,
            };
            let cp = CorrelationCheckpointRecord {
                id: format!("ccp-{engagement_id}"),
                engagement_id: engagement_id.clone(),
                last_received_at: last_cp_time,
                last_detection_id: last_cp_id.clone(),
                processed_count: processed,
                dlq_count,
                updated_at: now,
            };
            let uow = UnitOfWork::new()
                .with(Write::PutCorrelationDlq(dlq))
                .with(Write::UpsertCorrelationCheckpoint(cp));
            let audit = AuditBuilder::new(
                actor,
                "correlation.dlq",
                det.id.as_str(),
                AuditOutcome::Recorded,
                now,
            )
            .build();
            store.commit(boundary, uow, audit).await?;
            continue;
        };

        let mut uow = UnitOfWork::new();
        let inc = if let Some(existing) = incidents_by_key.get_mut(&corr_key) {
            let from_state = existing.state;
            let reopened = matches!(
                existing.state,
                IncidentState::Closed | IncidentState::Recovered
            );
            if reopened {
                existing.state = IncidentState::UnderInvestigation;
                existing.disposition = "reopened".to_owned();
                existing.reopen_count = existing.reopen_count.saturating_add(1);
            }
            existing.detection_count += 1;
            existing.version += 1;
            if det.severity > existing.risk {
                existing.risk = det.severity;
            }
            if det.occurred_at > existing.last_event_at {
                existing.last_event_at = det.occurred_at;
            }
            existing.updated_at = now;
            let seq = *next_seq_by_inc.get(&existing.id).unwrap_or(&1);
            next_seq_by_inc.insert(existing.id.clone(), seq + 1);
            let ev_id = IncidentEventId::derive(&json!({
                "incident": existing.id,
                "seq": seq,
            }))
            .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
            uow.push(Write::UpsertIncidentProjection(existing.clone()));
            uow.push(Write::PutIncidentEvent(IncidentEventRecord {
                id: ev_id,
                incident_id: existing.id.clone(),
                engagement_id: engagement_id.clone(),
                seq,
                event_kind: if reopened {
                    "reopen".to_owned()
                } else {
                    "correlate".to_owned()
                },
                from_state: Some(from_state),
                to_state: existing.state,
                detection_id: Some(det.id.clone()),
                actor_id: actor.clone(),
                detail_jcs: canonical_str(&json!({
                    "detection_id": det.id.as_str(),
                    "event_kind": det.event_kind,
                }))?,
                occurred_at: det.occurred_at,
            }));
            existing.clone()
        } else {
            let inc_id = IncidentId::derive(&json!({
                "boundary": boundary,
                "engagement": engagement_id,
                "correlation_key": corr_key,
            }))
            .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
            let proj = IncidentProjectionRecord {
                id: inc_id.clone(),
                engagement_id: engagement_id.clone(),
                correlation_key: corr_key.clone(),
                state: IncidentState::Reported,
                disposition: "open".to_owned(),
                risk: det.severity,
                reopen_count: 0,
                detection_count: 1,
                version: 1,
                first_seen_at: det.occurred_at,
                last_event_at: det.occurred_at,
                updated_at: now,
            };
            let ev_id = IncidentEventId::derive(&json!({
                "incident": inc_id,
                "seq": 1_u64,
            }))
            .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
            next_seq_by_inc.insert(inc_id.clone(), 2);
            uow.push(Write::UpsertIncidentProjection(proj.clone()));
            uow.push(Write::PutIncidentEvent(IncidentEventRecord {
                id: ev_id,
                incident_id: inc_id,
                engagement_id: engagement_id.clone(),
                seq: 1,
                event_kind: "create".to_owned(),
                from_state: None,
                to_state: IncidentState::Reported,
                detection_id: Some(det.id.clone()),
                actor_id: actor.clone(),
                detail_jcs: canonical_str(&json!({
                    "detection_id": det.id.as_str(),
                    "event_kind": det.event_kind,
                }))?,
                occurred_at: det.occurred_at,
            }));
            incidents_by_key.insert(corr_key, proj.clone());
            proj
        };

        processed += 1;
        pass_processed += 1;
        let cp = CorrelationCheckpointRecord {
            id: format!("ccp-{engagement_id}"),
            engagement_id: engagement_id.clone(),
            last_received_at: last_cp_time,
            last_detection_id: last_cp_id.clone(),
            processed_count: processed,
            dlq_count,
            updated_at: now,
        };
        uow.push(Write::UpsertCorrelationCheckpoint(cp));
        let audit = AuditBuilder::new(
            actor,
            "correlation.step",
            inc.id.as_str(),
            AuditOutcome::Recorded,
            now,
        )
        .build();
        store.commit(boundary, uow, audit).await?;
    }

    Ok(CorrelationSummary {
        processed: pass_processed,
        dead_lettered: pass_dlq,
        deferred_storm,
    })
}

/// Typed transition request for [`transition_incident`].
#[derive(Debug, Clone, Copy)]
pub struct IncidentTransition<'a> {
    /// Engagement owning the incident.
    pub engagement_id: &'a EngagementId,
    /// Target incident identifier.
    pub incident_id: &'a IncidentId,
    /// Next lifecycle state.
    pub next_state: IncidentState,
    /// Optional updated disposition label.
    pub disposition: Option<&'a str>,
    /// Redacted transition note.
    pub note: &'a str,
}

/// Transitions an event-sourced incident strictly along `IncidentState::can_transition_to`,
/// rejecting backdated events (`C18`).
pub async fn transition_incident<S: Store>(
    store: &S,
    auth: &Authorized,
    transition: IncidentTransition<'_>,
    occurred_at: UtcTimestamp,
) -> Result<IncidentProjectionRecord, P4Error> {
    require_op(auth, Operation::FindingsTriage)?;
    let list = store
        .incidents(auth.boundary(), transition.engagement_id)
        .await?;
    let Some(mut inc) = list.into_iter().find(|i| &i.id == transition.incident_id) else {
        return Err(P4Error::NotFound(format!(
            "incident {}",
            transition.incident_id
        )));
    };
    if occurred_at < inc.last_event_at {
        return Err(P4Error::Refused("backdated-incident-event"));
    }
    if !inc.state.can_transition_to(transition.next_state) {
        return Err(P4Error::Refused("invalid-incident-transition"));
    }
    let from = inc.state;
    if from.is_reopen(transition.next_state) {
        inc.reopen_count += 1;
    }
    inc.state = transition.next_state;
    if let Some(d) = transition.disposition {
        inc.disposition = d.to_owned();
    }
    inc.version += 1;
    inc.last_event_at = occurred_at;
    inc.updated_at = occurred_at;
    let evs = store
        .incident_events(auth.boundary(), transition.incident_id)
        .await?;
    let seq = evs.last().map_or(1, |e| e.seq + 1);
    let ev_id = IncidentEventId::derive(&json!({
        "incident": transition.incident_id,
        "seq": seq,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let ev = IncidentEventRecord {
        id: ev_id,
        incident_id: transition.incident_id.clone(),
        engagement_id: transition.engagement_id.clone(),
        seq,
        event_kind: if from.is_reopen(transition.next_state) {
            "reopen".to_owned()
        } else {
            "transition".to_owned()
        },
        from_state: Some(from),
        to_state: transition.next_state,
        detection_id: None,
        actor_id: auth.principal().clone(),
        detail_jcs: canonical_str(&json!({
            "note": redact_text(transition.note),
            "disposition": inc.disposition,
        }))?,
        occurred_at,
    };
    let uow = UnitOfWork::new()
        .with(Write::UpsertIncidentProjection(inc.clone()))
        .with(Write::PutIncidentEvent(ev));
    let audit = AuditBuilder::new(
        auth.principal(),
        "incident.transition",
        inc.id.as_str(),
        AuditOutcome::Allowed,
        occurred_at,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(inc)
}
