//! Phase P4 PostgreSQL read handlers (`0005_p4.sql`).

use corro_model::{
    AgentId, AgentStatus, AgentTelemetryId, BoundaryId, CertRevocationId, ChainKind,
    ChainTombstoneId, CloudCheckStatus, CloudCoverageStatus, CloudPostureId, CloudSnapshotId,
    DataExportId, DetectionId, Digest32, EngagementId, EnrollTokenId, ErasureId, ErasureState,
    ExpiryCheckpointId, IncidentEventId, IncidentId, IncidentState, PrincipalId,
    ResponseActionKind, ResponseBlastRadius, ResponseHaltId, ResponseJournalId, ResponseOpId,
    ResponseReversalKind, ResponseReversibility, ResponseState, RolloutPlanId, RolloutState,
    SignalSeverity, UpdateManifestId, UtcTimestamp,
};
use corro_store::{
    AgentCertRevocationRecord, AgentEnrollmentTokenRecord, AgentRecord, AgentTelemetryRecord,
    ChainTombstoneRecord, CloudPostureResultRecord, CloudSnapshotRecord,
    CorrelationCheckpointRecord, CorrelationDlqRecord, DataExportJobRecord, DetectionRecord,
    ErasureRecord, ExpiryCheckpointRecord, IncidentEventRecord, IncidentProjectionRecord,
    ResponseHaltFenceRecord, ResponseJournalRecord, ResponseOperationRecord, RolloutPlanRecord,
    StoreError, StoreResult, UpdateManifestRecord,
};
use sqlx::Row;
use sqlx::postgres::{PgConnection, PgRow};

use crate::codec::db_error;

fn integrity(msg: impl Into<String>) -> StoreError {
    StoreError::Integrity(msg.into())
}

fn ts(column: &str, value: &str) -> StoreResult<UtcTimestamp> {
    UtcTimestamp::parse_canonical(value).map_err(|e| integrity(format!("column {column}: {e}")))
}

fn digest(column: &str, value: &str) -> StoreResult<Digest32> {
    Digest32::parse(value).map_err(|e| integrity(format!("column {column}: {e}")))
}

fn u64_col(r: &PgRow, col: &str) -> StoreResult<u64> {
    let v: i64 = r.try_get(col).map_err(db_error)?;
    u64::try_from(v).map_err(|_| integrity(format!("negative {col}")))
}

fn u32_col(r: &PgRow, col: &str) -> StoreResult<u32> {
    let v: i64 = r.try_get(col).map_err(db_error)?;
    u32::try_from(v).map_err(|_| integrity(format!("invalid {col}")))
}

fn map_agent(r: PgRow) -> StoreResult<AgentRecord> {
    let id: String = r.try_get("id").map_err(db_error)?;
    let fp: String = r.try_get("cert_fingerprint").map_err(db_error)?;
    let st: String = r.try_get("status").map_err(db_error)?;
    let lh: String = r.try_get("last_heartbeat_at").map_err(db_error)?;
    let h: i64 = r.try_get("healthy").map_err(db_error)?;
    let ea: String = r.try_get("enrolled_at").map_err(db_error)?;
    let ra: Option<String> = r.try_get("revoked_at").map_err(db_error)?;
    Ok(AgentRecord {
        id: AgentId::parse(&id).map_err(|e| integrity(e.to_string()))?,
        agent_group: r.try_get("agent_group").map_err(db_error)?,
        version: r.try_get("version").map_err(db_error)?,
        cert_serial: r.try_get("cert_serial").map_err(db_error)?,
        cert_fingerprint: digest("agent_record.cert_fingerprint", &fp)?,
        public_key_hex: r.try_get("public_key_hex").map_err(db_error)?,
        status: AgentStatus::parse(&st).ok_or_else(|| integrity("bad agent status"))?,
        last_heartbeat_at: ts("agent_record.last_heartbeat_at", &lh)?,
        healthy: h != 0,
        health_reason: r.try_get("health_reason").map_err(db_error)?,
        enrolled_at: ts("agent_record.enrolled_at", &ea)?,
        revoked_at: ra
            .as_deref()
            .map(|s| ts("agent_record.revoked_at", s))
            .transpose()?,
    })
}

pub(crate) async fn agent_enrollment_token_by_hash(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    token_sha256: &Digest32,
) -> StoreResult<Option<AgentEnrollmentTokenRecord>> {
    let row = sqlx::query(
        "SELECT id, token_sha256, agent_group, expires_at, consumed_at, consumed_by_agent, \
         created_by, created_at FROM agent_enrollment_token \
         WHERE boundary_id = $1 AND token_sha256 = $2",
    )
    .bind(boundary.as_str())
    .bind(token_sha256.to_string())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(|r| {
        let id: String = r.try_get("id").map_err(db_error)?;
        let h: String = r.try_get("token_sha256").map_err(db_error)?;
        let ea: String = r.try_get("expires_at").map_err(db_error)?;
        let ca: Option<String> = r.try_get("consumed_at").map_err(db_error)?;
        let cba: Option<String> = r.try_get("consumed_by_agent").map_err(db_error)?;
        let cb: String = r.try_get("created_by").map_err(db_error)?;
        let crt: String = r.try_get("created_at").map_err(db_error)?;
        Ok(AgentEnrollmentTokenRecord {
            id: EnrollTokenId::parse(&id).map_err(|e| integrity(e.to_string()))?,
            token_sha256: digest("agent_enrollment_token.token_sha256", &h)?,
            agent_group: r.try_get("agent_group").map_err(db_error)?,
            expires_at: ts("agent_enrollment_token.expires_at", &ea)?,
            consumed_at: ca
                .as_deref()
                .map(|s| ts("agent_enrollment_token.consumed_at", s))
                .transpose()?,
            consumed_by_agent: cba
                .as_deref()
                .map(AgentId::parse)
                .transpose()
                .map_err(|e| integrity(e.to_string()))?,
            created_by: PrincipalId::parse(&cb).map_err(|e| integrity(e.to_string()))?,
            created_at: ts("agent_enrollment_token.created_at", &crt)?,
        })
    })
    .transpose()
}

pub(crate) async fn agents(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<AgentRecord>> {
    let rows = sqlx::query(
        "SELECT id, agent_group, version, cert_serial, cert_fingerprint, public_key_hex, status, \
         last_heartbeat_at, healthy, health_reason, enrolled_at, revoked_at \
         FROM agent_record WHERE boundary_id = $1 ORDER BY enrolled_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter().map(map_agent).collect()
}

pub(crate) async fn agent(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    id: &AgentId,
) -> StoreResult<Option<AgentRecord>> {
    let row = sqlx::query(
        "SELECT id, agent_group, version, cert_serial, cert_fingerprint, public_key_hex, status, \
         last_heartbeat_at, healthy, health_reason, enrolled_at, revoked_at \
         FROM agent_record WHERE boundary_id = $1 AND id = $2",
    )
    .bind(boundary.as_str())
    .bind(id.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(map_agent).transpose()
}

pub(crate) async fn agent_revocations(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<AgentCertRevocationRecord>> {
    let rows = sqlx::query(
        "SELECT id, agent_id, cert_serial, cert_fingerprint, reason, revoked_by, revoked_at \
         FROM agent_cert_revocation WHERE boundary_id = $1 ORDER BY revoked_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let aid: String = r.try_get("agent_id").map_err(db_error)?;
            let fp: String = r.try_get("cert_fingerprint").map_err(db_error)?;
            let rb: String = r.try_get("revoked_by").map_err(db_error)?;
            let ra: String = r.try_get("revoked_at").map_err(db_error)?;
            Ok(AgentCertRevocationRecord {
                id: CertRevocationId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                agent_id: AgentId::parse(&aid).map_err(|e| integrity(e.to_string()))?,
                cert_serial: r.try_get("cert_serial").map_err(db_error)?,
                cert_fingerprint: digest("agent_cert_revocation.cert_fingerprint", &fp)?,
                reason: r.try_get("reason").map_err(db_error)?,
                revoked_by: PrincipalId::parse(&rb).map_err(|e| integrity(e.to_string()))?,
                revoked_at: ts("agent_cert_revocation.revoked_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn agent_telemetry(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    agent_id: &AgentId,
) -> StoreResult<Vec<AgentTelemetryRecord>> {
    let rows = sqlx::query(
        "SELECT id, agent_id, seq, payload_jcs, payload_sha256, signature_hex, occurred_at, \
         received_at FROM agent_telemetry WHERE boundary_id = $1 AND agent_id = $2 ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(agent_id.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let aid: String = r.try_get("agent_id").map_err(db_error)?;
            let h: String = r.try_get("payload_sha256").map_err(db_error)?;
            let oa: String = r.try_get("occurred_at").map_err(db_error)?;
            let ra: String = r.try_get("received_at").map_err(db_error)?;
            Ok(AgentTelemetryRecord {
                id: AgentTelemetryId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                agent_id: AgentId::parse(&aid).map_err(|e| integrity(e.to_string()))?,
                seq: u64_col(&r, "seq")?,
                payload_jcs: r.try_get("payload_jcs").map_err(db_error)?,
                payload_sha256: digest("agent_telemetry.payload_sha256", &h)?,
                signature_hex: r.try_get("signature_hex").map_err(db_error)?,
                occurred_at: ts("agent_telemetry.occurred_at", &oa)?,
                received_at: ts("agent_telemetry.received_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn update_manifests(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<UpdateManifestRecord>> {
    let rows = sqlx::query(
        "SELECT id, version, key_id, previous_key_id, artifact_sha256, payload_jcs, \
         signature_hex, signer_pubkey_hex, created_at FROM update_manifest \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let ah: String = r.try_get("artifact_sha256").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(UpdateManifestRecord {
                id: UpdateManifestId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                version: r.try_get("version").map_err(db_error)?,
                key_id: r.try_get("key_id").map_err(db_error)?,
                previous_key_id: r.try_get("previous_key_id").map_err(db_error)?,
                artifact_sha256: digest("update_manifest.artifact_sha256", &ah)?,
                payload_jcs: r.try_get("payload_jcs").map_err(db_error)?,
                signature_hex: r.try_get("signature_hex").map_err(db_error)?,
                signer_pubkey_hex: r.try_get("signer_pubkey_hex").map_err(db_error)?,
                created_at: ts("update_manifest.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn rollout_plans(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<RolloutPlanRecord>> {
    let rows = sqlx::query(
        "SELECT id, target_version, version_floor, canary_groups_jcs, state, halt_reason, \
         created_by, created_at, updated_at FROM rollout_plan \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let cb: String = r.try_get("created_by").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            let ua: String = r.try_get("updated_at").map_err(db_error)?;
            Ok(RolloutPlanRecord {
                id: RolloutPlanId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                target_version: r.try_get("target_version").map_err(db_error)?,
                version_floor: r.try_get("version_floor").map_err(db_error)?,
                canary_groups_jcs: r.try_get("canary_groups_jcs").map_err(db_error)?,
                state: RolloutState::parse(&st).ok_or_else(|| integrity("bad rollout state"))?,
                halt_reason: r.try_get("halt_reason").map_err(db_error)?,
                created_by: PrincipalId::parse(&cb).map_err(|e| integrity(e.to_string()))?,
                created_at: ts("rollout_plan.created_at", &ca)?,
                updated_at: ts("rollout_plan.updated_at", &ua)?,
            })
        })
        .collect()
}

pub(crate) async fn detections(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<DetectionRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, agent_id, source_event_id, event_kind, severity, payload_jcs, \
         payload_sha256, evidence_seq, occurred_at, received_at FROM detection_record \
         WHERE boundary_id = $1 AND engagement_id = $2 ORDER BY received_at, id",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let aid: Option<String> = r.try_get("agent_id").map_err(db_error)?;
            let sev: String = r.try_get("severity").map_err(db_error)?;
            let ph: String = r.try_get("payload_sha256").map_err(db_error)?;
            let oa: String = r.try_get("occurred_at").map_err(db_error)?;
            let ra: String = r.try_get("received_at").map_err(db_error)?;
            Ok(DetectionRecord {
                id: DetectionId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                agent_id: aid
                    .as_deref()
                    .map(AgentId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                source_event_id: r.try_get("source_event_id").map_err(db_error)?,
                event_kind: r.try_get("event_kind").map_err(db_error)?,
                severity: SignalSeverity::parse(&sev).ok_or_else(|| integrity("bad severity"))?,
                payload_jcs: r.try_get("payload_jcs").map_err(db_error)?,
                payload_sha256: digest("detection_record.payload_sha256", &ph)?,
                evidence_seq: u64_col(&r, "evidence_seq")?,
                occurred_at: ts("detection_record.occurred_at", &oa)?,
                received_at: ts("detection_record.received_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn correlation_checkpoint(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Option<CorrelationCheckpointRecord>> {
    let row = sqlx::query(
        "SELECT id, engagement_id, last_received_at, last_detection_id, processed_count, \
         dlq_count, updated_at FROM correlation_checkpoint \
         WHERE boundary_id = $1 AND engagement_id = $2",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(|r| {
        let eid: String = r.try_get("engagement_id").map_err(db_error)?;
        let lr: String = r.try_get("last_received_at").map_err(db_error)?;
        let ua: String = r.try_get("updated_at").map_err(db_error)?;
        Ok(CorrelationCheckpointRecord {
            id: r.try_get("id").map_err(db_error)?,
            engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
            last_received_at: ts("correlation_checkpoint.last_received_at", &lr)?,
            last_detection_id: r.try_get("last_detection_id").map_err(db_error)?,
            processed_count: u64_col(&r, "processed_count")?,
            dlq_count: u64_col(&r, "dlq_count")?,
            updated_at: ts("correlation_checkpoint.updated_at", &ua)?,
        })
    })
    .transpose()
}

pub(crate) async fn correlation_dlq(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<CorrelationDlqRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, detection_id, reason, raw_sha256, recorded_at \
         FROM correlation_dlq WHERE boundary_id = $1 AND engagement_id = $2 ORDER BY recorded_at, id",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let did: String = r.try_get("detection_id").map_err(db_error)?;
            let rh: String = r.try_get("raw_sha256").map_err(db_error)?;
            let ra: String = r.try_get("recorded_at").map_err(db_error)?;
            Ok(CorrelationDlqRecord {
                id: r.try_get("id").map_err(db_error)?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                detection_id: DetectionId::parse(&did).map_err(|e| integrity(e.to_string()))?,
                reason: r.try_get("reason").map_err(db_error)?,
                raw_sha256: digest("correlation_dlq.raw_sha256", &rh)?,
                recorded_at: ts("correlation_dlq.recorded_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn incidents(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<IncidentProjectionRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, correlation_key, state, disposition, risk, reopen_count, \
         detection_count, version, first_seen_at, last_event_at, updated_at \
         FROM incident_projection WHERE boundary_id = $1 AND engagement_id = $2 ORDER BY first_seen_at, id",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let rk: String = r.try_get("risk").map_err(db_error)?;
            let fs: String = r.try_get("first_seen_at").map_err(db_error)?;
            let le: String = r.try_get("last_event_at").map_err(db_error)?;
            let ua: String = r.try_get("updated_at").map_err(db_error)?;
            Ok(IncidentProjectionRecord {
                id: IncidentId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                correlation_key: r.try_get("correlation_key").map_err(db_error)?,
                state: IncidentState::parse(&st).ok_or_else(|| integrity("bad incident state"))?,
                disposition: r.try_get("disposition").map_err(db_error)?,
                risk: SignalSeverity::parse(&rk).ok_or_else(|| integrity("bad risk"))?,
                reopen_count: u32_col(&r, "reopen_count")?,
                detection_count: u64_col(&r, "detection_count")?,
                version: u64_col(&r, "version")?,
                first_seen_at: ts("incident_projection.first_seen_at", &fs)?,
                last_event_at: ts("incident_projection.last_event_at", &le)?,
                updated_at: ts("incident_projection.updated_at", &ua)?,
            })
        })
        .collect()
}

pub(crate) async fn incident_events(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    incident: &IncidentId,
) -> StoreResult<Vec<IncidentEventRecord>> {
    let rows = sqlx::query(
        "SELECT id, incident_id, engagement_id, seq, event_kind, from_state, to_state, \
         detection_id, actor_id, detail_jcs, occurred_at FROM incident_event \
         WHERE boundary_id = $1 AND incident_id = $2 ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(incident.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let iid: String = r.try_get("incident_id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let fr: Option<String> = r.try_get("from_state").map_err(db_error)?;
            let to: String = r.try_get("to_state").map_err(db_error)?;
            let did: Option<String> = r.try_get("detection_id").map_err(db_error)?;
            let aid: String = r.try_get("actor_id").map_err(db_error)?;
            let oa: String = r.try_get("occurred_at").map_err(db_error)?;
            Ok(IncidentEventRecord {
                id: IncidentEventId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                incident_id: IncidentId::parse(&iid).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                seq: u64_col(&r, "seq")?,
                event_kind: r.try_get("event_kind").map_err(db_error)?,
                from_state: fr
                    .as_deref()
                    .map(|s| IncidentState::parse(s).ok_or_else(|| integrity("bad from_state")))
                    .transpose()?,
                to_state: IncidentState::parse(&to).ok_or_else(|| integrity("bad to_state"))?,
                detection_id: did
                    .as_deref()
                    .map(DetectionId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                actor_id: PrincipalId::parse(&aid).map_err(|e| integrity(e.to_string()))?,
                detail_jcs: r.try_get("detail_jcs").map_err(db_error)?,
                occurred_at: ts("incident_event.occurred_at", &oa)?,
            })
        })
        .collect()
}

pub(crate) async fn response_operations(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ResponseOperationRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, incident_id, action_kind, target_ref, reversal_kind, \
         reversal_jcs, blast_radius, reversibility, idempotency_key, state, halt_epoch_at_approve, \
         proposed_by, approved_by, applied_at, verified_at, verified_by, outcome_detail, \
         created_at, updated_at FROM response_operation \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let iid: Option<String> = r.try_get("incident_id").map_err(db_error)?;
            let ak: String = r.try_get("action_kind").map_err(db_error)?;
            let rk: String = r.try_get("reversal_kind").map_err(db_error)?;
            let br: String = r.try_get("blast_radius").map_err(db_error)?;
            let rv: String = r.try_get("reversibility").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let pb: String = r.try_get("proposed_by").map_err(db_error)?;
            let ab: Option<String> = r.try_get("approved_by").map_err(db_error)?;
            let aa: Option<String> = r.try_get("applied_at").map_err(db_error)?;
            let va: Option<String> = r.try_get("verified_at").map_err(db_error)?;
            let vb: Option<String> = r.try_get("verified_by").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            let ua: String = r.try_get("updated_at").map_err(db_error)?;
            Ok(ResponseOperationRecord {
                id: ResponseOpId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                incident_id: iid
                    .as_deref()
                    .map(IncidentId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                action_kind: ResponseActionKind::parse(&ak)
                    .ok_or_else(|| integrity("bad action_kind"))?,
                target_ref: r.try_get("target_ref").map_err(db_error)?,
                reversal_kind: ResponseReversalKind::parse(&rk)
                    .ok_or_else(|| integrity("bad reversal_kind"))?,
                reversal_jcs: r.try_get("reversal_jcs").map_err(db_error)?,
                blast_radius: ResponseBlastRadius::parse(&br)
                    .ok_or_else(|| integrity("bad blast_radius"))?,
                reversibility: ResponseReversibility::parse(&rv)
                    .ok_or_else(|| integrity("bad reversibility"))?,
                idempotency_key: r.try_get("idempotency_key").map_err(db_error)?,
                state: ResponseState::parse(&st).ok_or_else(|| integrity("bad response state"))?,
                halt_epoch_at_approve: u64_col(&r, "halt_epoch_at_approve")?,
                proposed_by: PrincipalId::parse(&pb).map_err(|e| integrity(e.to_string()))?,
                approved_by: ab
                    .as_deref()
                    .map(PrincipalId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                applied_at: aa
                    .as_deref()
                    .map(|s| ts("response_operation.applied_at", s))
                    .transpose()?,
                verified_at: va
                    .as_deref()
                    .map(|s| ts("response_operation.verified_at", s))
                    .transpose()?,
                verified_by: vb
                    .as_deref()
                    .map(PrincipalId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                outcome_detail: r.try_get("outcome_detail").map_err(db_error)?,
                created_at: ts("response_operation.created_at", &ca)?,
                updated_at: ts("response_operation.updated_at", &ua)?,
            })
        })
        .collect()
}

pub(crate) async fn response_journal(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    operation: &ResponseOpId,
) -> StoreResult<Vec<ResponseJournalRecord>> {
    let rows = sqlx::query(
        "SELECT id, operation_id, seq, step_kind, state, detail_jcs, actor_id, recorded_at \
         FROM response_journal WHERE boundary_id = $1 AND operation_id = $2 ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(operation.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let oid: String = r.try_get("operation_id").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let aid: String = r.try_get("actor_id").map_err(db_error)?;
            let ra: String = r.try_get("recorded_at").map_err(db_error)?;
            Ok(ResponseJournalRecord {
                id: ResponseJournalId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                operation_id: ResponseOpId::parse(&oid).map_err(|e| integrity(e.to_string()))?,
                seq: u64_col(&r, "seq")?,
                step_kind: r.try_get("step_kind").map_err(db_error)?,
                state: ResponseState::parse(&st).ok_or_else(|| integrity("bad journal state"))?,
                detail_jcs: r.try_get("detail_jcs").map_err(db_error)?,
                actor_id: PrincipalId::parse(&aid).map_err(|e| integrity(e.to_string()))?,
                recorded_at: ts("response_journal.recorded_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn response_halt_fences(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ResponseHaltFenceRecord>> {
    let rows = sqlx::query(
        "SELECT id, epoch, halted, reason, advanced_by, advanced_at \
         FROM response_halt_fence WHERE boundary_id = $1 ORDER BY epoch",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let h: i64 = r.try_get("halted").map_err(db_error)?;
            let ab: String = r.try_get("advanced_by").map_err(db_error)?;
            let aa: String = r.try_get("advanced_at").map_err(db_error)?;
            Ok(ResponseHaltFenceRecord {
                id: ResponseHaltId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                epoch: u64_col(&r, "epoch")?,
                halted: h != 0,
                reason: r.try_get("reason").map_err(db_error)?,
                advanced_by: PrincipalId::parse(&ab).map_err(|e| integrity(e.to_string()))?,
                advanced_at: ts("response_halt_fence.advanced_at", &aa)?,
            })
        })
        .collect()
}

pub(crate) async fn cloud_snapshots(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<CloudSnapshotRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, provider, operation_name, snapshot_sha256, coverage_status, \
         captured_at, imported_by, created_at FROM cloud_snapshot \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let sh: String = r.try_get("snapshot_sha256").map_err(db_error)?;
            let cs: String = r.try_get("coverage_status").map_err(db_error)?;
            let cap: String = r.try_get("captured_at").map_err(db_error)?;
            let ib: String = r.try_get("imported_by").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(CloudSnapshotRecord {
                id: CloudSnapshotId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                provider: r.try_get("provider").map_err(db_error)?,
                operation_name: r.try_get("operation_name").map_err(db_error)?,
                snapshot_sha256: digest("cloud_snapshot.snapshot_sha256", &sh)?,
                coverage_status: CloudCoverageStatus::parse(&cs)
                    .ok_or_else(|| integrity("bad coverage_status"))?,
                captured_at: ts("cloud_snapshot.captured_at", &cap)?,
                imported_by: PrincipalId::parse(&ib).map_err(|e| integrity(e.to_string()))?,
                created_at: ts("cloud_snapshot.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn cloud_posture_results(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    snapshot: &CloudSnapshotId,
) -> StoreResult<Vec<CloudPostureResultRecord>> {
    let rows = sqlx::query(
        "SELECT id, snapshot_id, engagement_id, rule_id, resource_ref, status, severity, \
         detail_jcs, recorded_at FROM cloud_posture_result \
         WHERE boundary_id = $1 AND snapshot_id = $2 ORDER BY rule_id, resource_ref",
    )
    .bind(boundary.as_str())
    .bind(snapshot.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let sid: String = r.try_get("snapshot_id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let st: String = r.try_get("status").map_err(db_error)?;
            let sv: String = r.try_get("severity").map_err(db_error)?;
            let ra: String = r.try_get("recorded_at").map_err(db_error)?;
            Ok(CloudPostureResultRecord {
                id: CloudPostureId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                snapshot_id: CloudSnapshotId::parse(&sid).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                rule_id: r.try_get("rule_id").map_err(db_error)?,
                resource_ref: r.try_get("resource_ref").map_err(db_error)?,
                status: CloudCheckStatus::parse(&st).ok_or_else(|| integrity("bad status"))?,
                severity: SignalSeverity::parse(&sv).ok_or_else(|| integrity("bad severity"))?,
                detail_jcs: r.try_get("detail_jcs").map_err(db_error)?,
                recorded_at: ts("cloud_posture_result.recorded_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn erasure_records(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ErasureRecord>> {
    let rows = sqlx::query(
        "SELECT id, subject_kind, subject_id, scope, state, rows_erased, attempts, last_error, \
         requested_by, requested_at, completed_at FROM erasure_record \
         WHERE boundary_id = $1 ORDER BY requested_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let rb: String = r.try_get("requested_by").map_err(db_error)?;
            let ra: String = r.try_get("requested_at").map_err(db_error)?;
            let ca: Option<String> = r.try_get("completed_at").map_err(db_error)?;
            Ok(ErasureRecord {
                id: ErasureId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                subject_kind: r.try_get("subject_kind").map_err(db_error)?,
                subject_id: r.try_get("subject_id").map_err(db_error)?,
                scope: r.try_get("scope").map_err(db_error)?,
                state: ErasureState::parse(&st).ok_or_else(|| integrity("bad erasure state"))?,
                rows_erased: u64_col(&r, "rows_erased")?,
                attempts: u32_col(&r, "attempts")?,
                last_error: r.try_get("last_error").map_err(db_error)?,
                requested_by: PrincipalId::parse(&rb).map_err(|e| integrity(e.to_string()))?,
                requested_at: ts("erasure_record.requested_at", &ra)?,
                completed_at: ca
                    .as_deref()
                    .map(|s| ts("erasure_record.completed_at", s))
                    .transpose()?,
            })
        })
        .collect()
}

pub(crate) async fn data_export_jobs(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<DataExportJobRecord>> {
    let rows = sqlx::query(
        "SELECT id, subject_kind, subject_id, export_sha256, row_count, requested_by, \
         requested_at FROM data_export_job WHERE boundary_id = $1 ORDER BY requested_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eh: String = r.try_get("export_sha256").map_err(db_error)?;
            let rb: String = r.try_get("requested_by").map_err(db_error)?;
            let ra: String = r.try_get("requested_at").map_err(db_error)?;
            Ok(DataExportJobRecord {
                id: DataExportId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                subject_kind: r.try_get("subject_kind").map_err(db_error)?,
                subject_id: r.try_get("subject_id").map_err(db_error)?,
                export_sha256: digest("data_export_job.export_sha256", &eh)?,
                row_count: u64_col(&r, "row_count")?,
                requested_by: PrincipalId::parse(&rb).map_err(|e| integrity(e.to_string()))?,
                requested_at: ts("data_export_job.requested_at", &ra)?,
            })
        })
        .collect()
}

pub(crate) async fn chain_tombstones(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ChainTombstoneRecord>> {
    let rows = sqlx::query(
        "SELECT id, chain_kind, engagement_id, expired_through_seq, tip_hash, cutoff_at, \
         signer_key_hex, signature_hex, created_at FROM chain_tombstone \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let ck: String = r.try_get("chain_kind").map_err(db_error)?;
            let eid: Option<String> = r.try_get("engagement_id").map_err(db_error)?;
            let th: String = r.try_get("tip_hash").map_err(db_error)?;
            let cut: String = r.try_get("cutoff_at").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(ChainTombstoneRecord {
                id: ChainTombstoneId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                chain_kind: ChainKind::parse(&ck).ok_or_else(|| integrity("bad chain_kind"))?,
                engagement_id: eid
                    .as_deref()
                    .map(EngagementId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                expired_through_seq: u64_col(&r, "expired_through_seq")?,
                tip_hash: digest("chain_tombstone.tip_hash", &th)?,
                cutoff_at: ts("chain_tombstone.cutoff_at", &cut)?,
                signer_key_hex: r.try_get("signer_key_hex").map_err(db_error)?,
                signature_hex: r.try_get("signature_hex").map_err(db_error)?,
                created_at: ts("chain_tombstone.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn expiry_checkpoints(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ExpiryCheckpointRecord>> {
    let rows = sqlx::query(
        "SELECT id, tombstone_id, chain_kind, engagement_id, checkpoint_seq, checkpoint_hash, \
         signer_key_hex, signature_hex, created_at FROM expiry_checkpoint \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let tid: String = r.try_get("tombstone_id").map_err(db_error)?;
            let ck: String = r.try_get("chain_kind").map_err(db_error)?;
            let eid: Option<String> = r.try_get("engagement_id").map_err(db_error)?;
            let ch: String = r.try_get("checkpoint_hash").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(ExpiryCheckpointRecord {
                id: ExpiryCheckpointId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                tombstone_id: ChainTombstoneId::parse(&tid)
                    .map_err(|e| integrity(e.to_string()))?,
                chain_kind: ChainKind::parse(&ck).ok_or_else(|| integrity("bad chain_kind"))?,
                engagement_id: eid
                    .as_deref()
                    .map(EngagementId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                checkpoint_seq: u64_col(&r, "checkpoint_seq")?,
                checkpoint_hash: digest("expiry_checkpoint.checkpoint_hash", &ch)?,
                signer_key_hex: r.try_get("signer_key_hex").map_err(db_error)?,
                signature_hex: r.try_get("signature_hex").map_err(db_error)?,
                created_at: ts("expiry_checkpoint.created_at", &ca)?,
            })
        })
        .collect()
}
