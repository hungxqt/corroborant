//! Phase P4 SQLite write handlers (`0005_p4.sql`).

use corro_model::BoundaryId;
use corro_store::{StoreError, StoreResult, Write};
use sqlx::sqlite::SqliteConnection;

use crate::codec::db_error;
use crate::write::require_jcs;

fn i64_of(v: u64, field: &str) -> StoreResult<i64> {
    i64::try_from(v).map_err(|_| StoreError::Rejected(format!("{field} overflow")))
}

pub(crate) async fn apply_p4(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    write: Write,
) -> StoreResult<()> {
    let b = boundary.as_str();
    match write {
        Write::PutAgentEnrollmentToken(t) => {
            sqlx::query(
                "INSERT INTO agent_enrollment_token (boundary_id, id, token_sha256, agent_group, \
                 expires_at, consumed_at, consumed_by_agent, created_by, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(t.id.as_str())
            .bind(t.token_sha256.to_string())
            .bind(t.agent_group.as_str())
            .bind(t.expires_at.to_string())
            .bind(t.consumed_at.map(|x| x.to_string()))
            .bind(t.consumed_by_agent.as_ref().map(|x| x.as_str()))
            .bind(t.created_by.as_str())
            .bind(t.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::ConsumeAgentEnrollmentToken { id, agent_id, at } => {
            let res = sqlx::query(
                "UPDATE agent_enrollment_token SET consumed_at = ?, consumed_by_agent = ? \
                 WHERE boundary_id = ? AND id = ? AND consumed_at IS NULL AND expires_at > ?",
            )
            .bind(at.to_string())
            .bind(agent_id.as_str())
            .bind(b)
            .bind(id.as_str())
            .bind(at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::Conflict {
                    entity: format!("enrollment token {id}"),
                    expected: "unconsumed and unexpired".to_owned(),
                    found: "consumed, expired, or missing".to_owned(),
                });
            }
        }
        Write::UpsertAgent(a) => {
            sqlx::query(
                "INSERT INTO agent_record (boundary_id, id, agent_group, version, cert_serial, \
                 cert_fingerprint, public_key_hex, status, last_heartbeat_at, healthy, \
                 health_reason, enrolled_at, revoked_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET \
                   agent_group = CASE WHEN agent_record.status = 'revoked' THEN agent_record.agent_group ELSE excluded.agent_group END, \
                   version = CASE WHEN agent_record.status = 'revoked' THEN agent_record.version ELSE excluded.version END, \
                   status = CASE WHEN agent_record.status = 'revoked' THEN 'revoked' ELSE excluded.status END, \
                   last_heartbeat_at = CASE WHEN agent_record.status = 'revoked' THEN agent_record.last_heartbeat_at ELSE excluded.last_heartbeat_at END, \
                   healthy = CASE WHEN agent_record.status = 'revoked' THEN agent_record.healthy ELSE excluded.healthy END, \
                   health_reason = CASE WHEN agent_record.status = 'revoked' THEN agent_record.health_reason ELSE excluded.health_reason END, \
                   revoked_at = COALESCE(agent_record.revoked_at, excluded.revoked_at)",
            )
            .bind(b)
            .bind(a.id.as_str())
            .bind(a.agent_group.as_str())
            .bind(a.version.as_str())
            .bind(a.cert_serial.as_str())
            .bind(a.cert_fingerprint.to_string())
            .bind(a.public_key_hex.as_str())
            .bind(a.status.as_str())
            .bind(a.last_heartbeat_at.to_string())
            .bind(i64::from(a.healthy))
            .bind(a.health_reason.as_deref())
            .bind(a.enrolled_at.to_string())
            .bind(a.revoked_at.map(|x| x.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::RevokeAgentCert(r) => {
            sqlx::query(
                "INSERT INTO agent_cert_revocation (boundary_id, id, agent_id, cert_serial, \
                 cert_fingerprint, reason, revoked_by, revoked_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(r.id.as_str())
            .bind(r.agent_id.as_str())
            .bind(r.cert_serial.as_str())
            .bind(r.cert_fingerprint.to_string())
            .bind(r.reason.as_str())
            .bind(r.revoked_by.as_str())
            .bind(r.revoked_at.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            let upd = sqlx::query(
                "UPDATE agent_record SET status = 'revoked', revoked_at = ? \
                 WHERE boundary_id = ? AND id = ?",
            )
            .bind(r.revoked_at.to_string())
            .bind(b)
            .bind(r.agent_id.as_str())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if upd.rows_affected() != 1 {
                return Err(StoreError::NotFound(format!("agent {}", r.agent_id)));
            }
        }
        Write::PutAgentTelemetry(t) => {
            require_jcs("agent_telemetry.payload_jcs", &t.payload_jcs)?;
            let max_seq: Option<i64> = sqlx::query_scalar(
                "SELECT MAX(seq) FROM agent_telemetry WHERE boundary_id = ? AND agent_id = ?",
            )
            .bind(b)
            .bind(t.agent_id.as_str())
            .fetch_one(&mut *conn)
            .await
            .map_err(db_error)?;
            let seq_i64 = i64_of(t.seq, "seq")?;
            if let Some(prev) = max_seq
                && seq_i64 <= prev
            {
                return Err(StoreError::Conflict {
                    entity: format!("agent telemetry {}", t.agent_id),
                    expected: format!(">{prev}"),
                    found: seq_i64.to_string(),
                });
            }
            sqlx::query(
                "INSERT INTO agent_telemetry (boundary_id, id, agent_id, seq, payload_jcs, \
                 payload_sha256, signature_hex, occurred_at, received_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(t.id.as_str())
            .bind(t.agent_id.as_str())
            .bind(seq_i64)
            .bind(t.payload_jcs.as_str())
            .bind(t.payload_sha256.to_string())
            .bind(t.signature_hex.as_str())
            .bind(t.occurred_at.to_string())
            .bind(t.received_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutUpdateManifest(m) => {
            require_jcs("update_manifest.payload_jcs", &m.payload_jcs)?;
            sqlx::query(
                "INSERT INTO update_manifest (boundary_id, id, version, key_id, previous_key_id, \
                 artifact_sha256, payload_jcs, signature_hex, signer_pubkey_hex, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(m.id.as_str())
            .bind(m.version.as_str())
            .bind(m.key_id.as_str())
            .bind(m.previous_key_id.as_deref())
            .bind(m.artifact_sha256.to_string())
            .bind(m.payload_jcs.as_str())
            .bind(m.signature_hex.as_str())
            .bind(m.signer_pubkey_hex.as_str())
            .bind(m.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertRolloutPlan(p) => {
            require_jcs("rollout_plan.canary_groups_jcs", &p.canary_groups_jcs)?;
            sqlx::query(
                "INSERT INTO rollout_plan (boundary_id, id, target_version, version_floor, \
                 canary_groups_jcs, state, halt_reason, created_by, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET \
                   version_floor = excluded.version_floor, \
                   canary_groups_jcs = excluded.canary_groups_jcs, \
                   state = excluded.state, \
                   halt_reason = excluded.halt_reason, \
                   updated_at = excluded.updated_at",
            )
            .bind(b)
            .bind(p.id.as_str())
            .bind(p.target_version.as_str())
            .bind(p.version_floor.as_str())
            .bind(p.canary_groups_jcs.as_str())
            .bind(p.state.as_str())
            .bind(p.halt_reason.as_deref())
            .bind(p.created_by.as_str())
            .bind(p.created_at.to_string())
            .bind(p.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutDetection(d) => {
            require_jcs("detection_record.payload_jcs", &d.payload_jcs)?;
            sqlx::query(
                "INSERT INTO detection_record (boundary_id, id, engagement_id, agent_id, \
                 source_event_id, event_kind, severity, payload_jcs, payload_sha256, \
                 evidence_seq, occurred_at, received_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, engagement_id, source_event_id) DO NOTHING",
            )
            .bind(b)
            .bind(d.id.as_str())
            .bind(d.engagement_id.as_str())
            .bind(d.agent_id.as_ref().map(|x| x.as_str()))
            .bind(d.source_event_id.as_str())
            .bind(d.event_kind.as_str())
            .bind(d.severity.as_str())
            .bind(d.payload_jcs.as_str())
            .bind(d.payload_sha256.to_string())
            .bind(i64_of(d.evidence_seq, "evidence_seq")?)
            .bind(d.occurred_at.to_string())
            .bind(d.received_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertCorrelationCheckpoint(c) => {
            sqlx::query(
                "INSERT INTO correlation_checkpoint (boundary_id, id, engagement_id, \
                 last_received_at, last_detection_id, processed_count, dlq_count, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, engagement_id) DO UPDATE SET \
                   last_received_at = excluded.last_received_at, \
                   last_detection_id = excluded.last_detection_id, \
                   processed_count = excluded.processed_count, \
                   dlq_count = excluded.dlq_count, \
                   updated_at = excluded.updated_at",
            )
            .bind(b)
            .bind(c.id.as_str())
            .bind(c.engagement_id.as_str())
            .bind(c.last_received_at.to_string())
            .bind(c.last_detection_id.as_str())
            .bind(i64_of(c.processed_count, "processed_count")?)
            .bind(i64_of(c.dlq_count, "dlq_count")?)
            .bind(c.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCorrelationDlq(d) => {
            sqlx::query(
                "INSERT INTO correlation_dlq (boundary_id, id, engagement_id, detection_id, \
                 reason, raw_sha256, recorded_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, detection_id) DO NOTHING",
            )
            .bind(b)
            .bind(d.id.as_str())
            .bind(d.engagement_id.as_str())
            .bind(d.detection_id.as_str())
            .bind(d.reason.as_str())
            .bind(d.raw_sha256.to_string())
            .bind(d.recorded_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertIncidentProjection(i) => {
            sqlx::query(
                "INSERT INTO incident_projection (boundary_id, id, engagement_id, \
                 correlation_key, state, disposition, risk, reopen_count, detection_count, \
                 version, first_seen_at, last_event_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET \
                   state = excluded.state, \
                   disposition = excluded.disposition, \
                   risk = excluded.risk, \
                   reopen_count = excluded.reopen_count, \
                   detection_count = excluded.detection_count, \
                   version = excluded.version, \
                   last_event_at = excluded.last_event_at, \
                   updated_at = excluded.updated_at",
            )
            .bind(b)
            .bind(i.id.as_str())
            .bind(i.engagement_id.as_str())
            .bind(i.correlation_key.as_str())
            .bind(i.state.as_str())
            .bind(i.disposition.as_str())
            .bind(i.risk.as_str())
            .bind(i64::from(i.reopen_count))
            .bind(i64_of(i.detection_count, "detection_count")?)
            .bind(i64_of(i.version, "version")?)
            .bind(i.first_seen_at.to_string())
            .bind(i.last_event_at.to_string())
            .bind(i.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutIncidentEvent(e) => {
            require_jcs("incident_event.detail_jcs", &e.detail_jcs)?;
            sqlx::query(
                "INSERT INTO incident_event (boundary_id, id, incident_id, engagement_id, seq, \
                 event_kind, from_state, to_state, detection_id, actor_id, detail_jcs, occurred_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(e.id.as_str())
            .bind(e.incident_id.as_str())
            .bind(e.engagement_id.as_str())
            .bind(i64_of(e.seq, "seq")?)
            .bind(e.event_kind.as_str())
            .bind(e.from_state.map(|s| s.as_str()))
            .bind(e.to_state.as_str())
            .bind(e.detection_id.as_ref().map(|x| x.as_str()))
            .bind(e.actor_id.as_str())
            .bind(e.detail_jcs.as_str())
            .bind(e.occurred_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertResponseOperation(op) => {
            require_jcs("response_operation.reversal_jcs", &op.reversal_jcs)?;
            sqlx::query(
                "INSERT INTO response_operation (boundary_id, id, engagement_id, incident_id, \
                 action_kind, target_ref, reversal_kind, reversal_jcs, blast_radius, reversibility, \
                 idempotency_key, state, halt_epoch_at_approve, proposed_by, approved_by, \
                 applied_at, verified_at, verified_by, outcome_detail, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET \
                   state = excluded.state, \
                   halt_epoch_at_approve = excluded.halt_epoch_at_approve, \
                   approved_by = excluded.approved_by, \
                   applied_at = excluded.applied_at, \
                   verified_at = excluded.verified_at, \
                   verified_by = excluded.verified_by, \
                   outcome_detail = excluded.outcome_detail, \
                   updated_at = excluded.updated_at",
            )
            .bind(b)
            .bind(op.id.as_str())
            .bind(op.engagement_id.as_str())
            .bind(op.incident_id.as_ref().map(|x| x.as_str()))
            .bind(op.action_kind.as_str())
            .bind(op.target_ref.as_str())
            .bind(op.reversal_kind.as_str())
            .bind(op.reversal_jcs.as_str())
            .bind(op.blast_radius.as_str())
            .bind(op.reversibility.as_str())
            .bind(op.idempotency_key.as_str())
            .bind(op.state.as_str())
            .bind(i64_of(op.halt_epoch_at_approve, "halt_epoch_at_approve")?)
            .bind(op.proposed_by.as_str())
            .bind(op.approved_by.as_ref().map(|x| x.as_str()))
            .bind(op.applied_at.map(|x| x.to_string()))
            .bind(op.verified_at.map(|x| x.to_string()))
            .bind(op.verified_by.as_ref().map(|x| x.as_str()))
            .bind(op.outcome_detail.as_deref())
            .bind(op.created_at.to_string())
            .bind(op.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutResponseJournal(j) => {
            require_jcs("response_journal.detail_jcs", &j.detail_jcs)?;
            sqlx::query(
                "INSERT INTO response_journal (boundary_id, id, operation_id, seq, step_kind, \
                 state, detail_jcs, actor_id, recorded_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(j.id.as_str())
            .bind(j.operation_id.as_str())
            .bind(i64_of(j.seq, "seq")?)
            .bind(j.step_kind.as_str())
            .bind(j.state.as_str())
            .bind(j.detail_jcs.as_str())
            .bind(j.actor_id.as_str())
            .bind(j.recorded_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutResponseHaltFence(h) => {
            sqlx::query(
                "INSERT INTO response_halt_fence (boundary_id, id, epoch, halted, reason, \
                 advanced_by, advanced_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(h.id.as_str())
            .bind(i64_of(h.epoch, "epoch")?)
            .bind(i64::from(h.halted))
            .bind(h.reason.as_str())
            .bind(h.advanced_by.as_str())
            .bind(h.advanced_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCloudSnapshot(s) => {
            sqlx::query(
                "INSERT INTO cloud_snapshot (boundary_id, id, engagement_id, provider, \
                 operation_name, snapshot_sha256, coverage_status, captured_at, imported_by, \
                 created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(s.id.as_str())
            .bind(s.engagement_id.as_str())
            .bind(s.provider.as_str())
            .bind(s.operation_name.as_str())
            .bind(s.snapshot_sha256.to_string())
            .bind(s.coverage_status.as_str())
            .bind(s.captured_at.to_string())
            .bind(s.imported_by.as_str())
            .bind(s.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCloudPostureResult(r) => {
            require_jcs("cloud_posture_result.detail_jcs", &r.detail_jcs)?;
            sqlx::query(
                "INSERT INTO cloud_posture_result (boundary_id, id, snapshot_id, engagement_id, \
                 rule_id, resource_ref, status, severity, detail_jcs, recorded_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, snapshot_id, rule_id, resource_ref) DO NOTHING",
            )
            .bind(b)
            .bind(r.id.as_str())
            .bind(r.snapshot_id.as_str())
            .bind(r.engagement_id.as_str())
            .bind(r.rule_id.as_str())
            .bind(r.resource_ref.as_str())
            .bind(r.status.as_str())
            .bind(r.severity.as_str())
            .bind(r.detail_jcs.as_str())
            .bind(r.recorded_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertErasureRecord(e) => {
            sqlx::query(
                "INSERT INTO erasure_record (boundary_id, id, subject_kind, subject_id, scope, \
                 state, rows_erased, attempts, last_error, requested_by, requested_at, completed_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET \
                   state = excluded.state, \
                   rows_erased = excluded.rows_erased, \
                   attempts = excluded.attempts, \
                   last_error = excluded.last_error, \
                   completed_at = excluded.completed_at",
            )
            .bind(b)
            .bind(e.id.as_str())
            .bind(e.subject_kind.as_str())
            .bind(e.subject_id.as_str())
            .bind(e.scope.as_str())
            .bind(e.state.as_str())
            .bind(i64_of(e.rows_erased, "rows_erased")?)
            .bind(i64::from(e.attempts))
            .bind(e.last_error.as_deref())
            .bind(e.requested_by.as_str())
            .bind(e.requested_at.to_string())
            .bind(e.completed_at.map(|x| x.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::EraseDerivedProjections {
            subject_kind,
            subject_id,
        } => {
            // Hard allowlist (INV-92): NEVER touch evidence_link, evidence_checkpoint,
            // audit_link, blob, chain_tombstone, or expiry_checkpoint.
            let mut total_deleted: i64 = 0;
            match subject_kind.as_str() {
                "finding" => {
                    for tbl in [
                        "DELETE FROM finding_mention WHERE boundary_id = ? AND finding_id = ?",
                        "DELETE FROM finding_comment WHERE boundary_id = ? AND finding_id = ?",
                        "DELETE FROM finding_assignment WHERE boundary_id = ? AND finding_id = ?",
                        "DELETE FROM sla_state WHERE boundary_id = ? AND finding_id = ?",
                    ] {
                        let res = sqlx::query(tbl)
                            .bind(b)
                            .bind(subject_id.as_str())
                            .execute(&mut *conn)
                            .await
                            .map_err(db_error)?;
                        total_deleted = total_deleted
                            .saturating_add(i64::try_from(res.rows_affected()).unwrap_or(i64::MAX));
                    }
                }
                "engagement" => {
                    for tbl in [
                        "DELETE FROM cloud_posture_result WHERE boundary_id = ? AND engagement_id = ?",
                        "DELETE FROM correlation_dlq WHERE boundary_id = ? AND engagement_id = ?",
                        "DELETE FROM correlation_checkpoint WHERE boundary_id = ? AND engagement_id = ?",
                        "DELETE FROM ranking WHERE boundary_id = ? AND scan_run_id IN (SELECT id FROM scan_run WHERE boundary_id = ? AND engagement_id = ?)",
                    ] {
                        let res = if tbl.contains("scan_run_id") {
                            sqlx::query(tbl)
                                .bind(b)
                                .bind(b)
                                .bind(subject_id.as_str())
                                .execute(&mut *conn)
                                .await
                                .map_err(db_error)?
                        } else {
                            sqlx::query(tbl)
                                .bind(b)
                                .bind(subject_id.as_str())
                                .execute(&mut *conn)
                                .await
                                .map_err(db_error)?
                        };
                        total_deleted = total_deleted
                            .saturating_add(i64::try_from(res.rows_affected()).unwrap_or(i64::MAX));
                    }
                }
                other => {
                    return Err(StoreError::Rejected(format!(
                        "erasure target {other:?} is not a permitted derived projection (INV-92)"
                    )));
                }
            }
            // Record actual rows erased when the caller already upserted the erasure_record
            // (or keep idempotent when invoked standalone).
            sqlx::query(
                "UPDATE erasure_record SET rows_erased = ? \
                 WHERE boundary_id = ? AND subject_kind = ? AND subject_id = ?",
            )
            .bind(total_deleted)
            .bind(b)
            .bind(subject_kind.as_str())
            .bind(subject_id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutDataExportJob(j) => {
            sqlx::query(
                "INSERT INTO data_export_job (boundary_id, id, subject_kind, subject_id, \
                 export_sha256, row_count, requested_by, requested_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(j.id.as_str())
            .bind(j.subject_kind.as_str())
            .bind(j.subject_id.as_str())
            .bind(j.export_sha256.to_string())
            .bind(i64_of(j.row_count, "row_count")?)
            .bind(j.requested_by.as_str())
            .bind(j.requested_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutChainTombstone(t) => {
            sqlx::query(
                "INSERT INTO chain_tombstone (boundary_id, id, chain_kind, engagement_id, \
                 expired_through_seq, tip_hash, cutoff_at, signer_key_hex, signature_hex, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(t.id.as_str())
            .bind(t.chain_kind.as_str())
            .bind(t.engagement_id.as_ref().map(|x| x.as_str()))
            .bind(i64_of(t.expired_through_seq, "expired_through_seq")?)
            .bind(t.tip_hash.to_string())
            .bind(t.cutoff_at.to_string())
            .bind(t.signer_key_hex.as_str())
            .bind(t.signature_hex.as_str())
            .bind(t.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutExpiryCheckpoint(c) => {
            sqlx::query(
                "INSERT INTO expiry_checkpoint (boundary_id, id, tombstone_id, chain_kind, \
                 engagement_id, checkpoint_seq, checkpoint_hash, signer_key_hex, signature_hex, \
                 created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(c.id.as_str())
            .bind(c.tombstone_id.as_str())
            .bind(c.chain_kind.as_str())
            .bind(c.engagement_id.as_ref().map(|x| x.as_str()))
            .bind(i64_of(c.checkpoint_seq, "checkpoint_seq")?)
            .bind(c.checkpoint_hash.to_string())
            .bind(c.signer_key_hex.as_str())
            .bind(c.signature_hex.as_str())
            .bind(c.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        other => {
            return Err(StoreError::Rejected(format!(
                "unexpected write in apply_p4: {other:?}"
            )));
        }
    }
    Ok(())
}
