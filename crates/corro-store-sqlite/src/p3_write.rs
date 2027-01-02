//! Phase P3 SQLite write handlers (`0004_p3.sql`, strictly defensive).

use corro_model::BoundaryId;
use corro_store::{StoreError, StoreResult, Write};
use sqlx::sqlite::SqliteConnection;

use crate::codec::db_error;
use crate::write::require_jcs;

pub(crate) async fn apply_p3(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    write: Write,
) -> StoreResult<()> {
    let b = boundary.as_str();
    match write {
        Write::PutGovPolicyEntry(e) => {
            sqlx::query(
                "INSERT INTO governance_policy_entry (boundary_id, id, code, description, \
                 read_only, disruption_level, reversible, prohibited, risk_class, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, code) DO NOTHING",
            )
            .bind(b)
            .bind(e.id.as_str())
            .bind(e.code.as_str())
            .bind(e.description.as_str())
            .bind(i64::from(e.read_only))
            .bind(e.disruption_level.as_str())
            .bind(i64::from(e.reversible))
            .bind(i64::from(e.prohibited))
            .bind(e.risk_class.as_str())
            .bind(e.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutLegalTemplate(t) => {
            sqlx::query(
                "INSERT INTO legal_template (boundary_id, id, version, content_sha256, \
                 counsel_reviewed, counsel_ref, revoked_at, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, version) DO NOTHING",
            )
            .bind(b)
            .bind(t.id.as_str())
            .bind(t.version.as_str())
            .bind(t.content_sha256.to_string())
            .bind(i64::from(t.counsel_reviewed))
            .bind(t.counsel_ref.as_deref())
            .bind(t.revoked_at.map(|x| x.to_string()))
            .bind(t.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutLegalSignoff(s) => {
            sqlx::query(
                "INSERT INTO legal_signoff (boundary_id, id, template_id, engagement_id, \
                 signed_by, signed_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(s.id.as_str())
            .bind(s.template_id.as_str())
            .bind(s.engagement_id.as_str())
            .bind(s.signed_by.as_str())
            .bind(s.signed_at.to_string())
            .bind(s.expires_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutClearanceRecord(c) => {
            sqlx::query(
                "INSERT INTO clearance_record (boundary_id, id, engagement_id, level, risk_cap, \
                 legal_signoff_id, granted_by, granted_at, expires_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(c.id.as_str())
            .bind(c.engagement_id.as_str())
            .bind(c.level.as_str())
            .bind(c.risk_cap.as_str())
            .bind(c.legal_signoff_id.as_ref().map(|x| x.as_str()))
            .bind(c.granted_by.as_str())
            .bind(c.granted_at.to_string())
            .bind(c.expires_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutGovProposal(p) => {
            if !p.is_simulated {
                return Err(StoreError::Rejected(
                    "governance proposal must be marked simulated (R-18)".into(),
                ));
            }
            sqlx::query(
                "INSERT INTO governance_proposal (boundary_id, id, engagement_id, policy_entry_id, \
                 target_ref, target_sha256, risk_class, clearance_level, window_start, window_end, \
                 roe_complete, status, refusal_code, approval_evidence_seq, is_simulated, \
                 proposed_by, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
            )
            .bind(b)
            .bind(p.id.as_str())
            .bind(p.engagement_id.as_str())
            .bind(p.policy_entry_id.as_str())
            .bind(p.target_ref.as_str())
            .bind(p.target_sha256.to_string())
            .bind(p.risk_class.as_str())
            .bind(p.clearance_level.as_str())
            .bind(p.window_start.to_string())
            .bind(p.window_end.to_string())
            .bind(i64::from(p.roe_complete))
            .bind(p.status.as_str())
            .bind(p.refusal_code.as_deref())
            .bind(
                p.approval_evidence_seq
                    .map(i64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::Rejected("approval_evidence_seq overflow".into()))?,
            )
            .bind(p.proposed_by.as_str())
            .bind(p.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpdateGovProposalStatus {
            id,
            status,
            refusal_code,
            approval_evidence_seq,
        } => {
            let seq = approval_evidence_seq
                .map(i64::try_from)
                .transpose()
                .map_err(|_| StoreError::Rejected("approval_evidence_seq overflow".into()))?;
            let res = sqlx::query(
                "UPDATE governance_proposal SET status = ?, refusal_code = ?, \
                 approval_evidence_seq = COALESCE(?, approval_evidence_seq) \
                 WHERE boundary_id = ? AND id = ?",
            )
            .bind(status.as_str())
            .bind(refusal_code.as_deref())
            .bind(seq)
            .bind(b)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::NotFound(format!("governance proposal {id}")));
            }
        }
        Write::PutGovApproval(a) => {
            sqlx::query(
                "INSERT INTO governance_approval (boundary_id, id, proposal_id, policy_entry_id, \
                 target_sha256, approver_id, approver_role, consumed, evidence_seq, approved_at, \
                 expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(a.id.as_str())
            .bind(a.proposal_id.as_str())
            .bind(a.policy_entry_id.as_str())
            .bind(a.target_sha256.to_string())
            .bind(a.approver_id.as_str())
            .bind(a.approver_role.as_str())
            .bind(i64::from(a.consumed))
            .bind(
                a.evidence_seq
                    .map(i64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::Rejected("evidence_seq overflow".into()))?,
            )
            .bind(a.approved_at.to_string())
            .bind(a.expires_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::MarkGovApprovalConsumed { id } => {
            let res = sqlx::query(
                "UPDATE governance_approval SET consumed = 1 WHERE boundary_id = ? AND id = ? AND consumed = 0",
            )
            .bind(b)
            .bind(id.as_str())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                let exists = sqlx::query(
                    "SELECT 1 FROM governance_approval WHERE boundary_id = ? AND id = ?",
                )
                .bind(b)
                .bind(id.as_str())
                .fetch_optional(conn)
                .await
                .map_err(db_error)?;
                if exists.is_some() {
                    return Err(StoreError::Conflict {
                        entity: format!("governance approval {id}"),
                        expected: "unconsumed".to_owned(),
                        found: "consumed".to_owned(),
                    });
                }
                return Err(StoreError::NotFound(format!("governance approval {id}")));
            }
        }
        Write::PutHaltEvent(h) => {
            sqlx::query(
                "INSERT INTO halt_event (boundary_id, id, epoch, reason, halted_by, halted_at) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(h.id.as_str())
            .bind(
                i64::try_from(h.epoch)
                    .map_err(|_| StoreError::Rejected("epoch overflow".into()))?,
            )
            .bind(h.reason.as_str())
            .bind(h.halted_by.as_str())
            .bind(h.halted_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutResumeAuth(r) => {
            sqlx::query(
                "INSERT INTO resume_authorization (boundary_id, id, halt_event_id, resume_epoch, \
                 reason, authorized_by, authorized_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(r.id.as_str())
            .bind(r.halt_event_id.as_str())
            .bind(
                i64::try_from(r.resume_epoch)
                    .map_err(|_| StoreError::Rejected("epoch overflow".into()))?,
            )
            .bind(r.reason.as_str())
            .bind(r.authorized_by.as_str())
            .bind(r.authorized_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutSimulationRun(s) => {
            if !s.is_simulated {
                return Err(StoreError::Rejected(
                    "simulation_run must set is_simulated = true (R-18)".into(),
                ));
            }
            require_jcs("simulation_run.summary_jcs", &s.summary_jcs)?;
            sqlx::query(
                "INSERT INTO simulation_run (boundary_id, id, engagement_id, seed, is_simulated, \
                 event_count, halted, completed_at, capture_content, capture_sha256, \
                 capture_purged_at, summary_jcs, created_at) \
                 VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(s.id.as_str())
            .bind(s.engagement_id.as_str())
            .bind(s.seed)
            .bind(
                i64::try_from(s.event_count)
                    .map_err(|_| StoreError::Rejected("count overflow".into()))?,
            )
            .bind(i64::from(s.halted))
            .bind(s.completed_at.map(|x| x.to_string()))
            .bind(s.capture_content.as_deref())
            .bind(s.capture_sha256.map(|d| d.to_string()))
            .bind(s.capture_purged_at.map(|x| x.to_string()))
            .bind(s.summary_jcs.as_str())
            .bind(s.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PurgeSimulationCapture { id, purged_at } => {
            let res = sqlx::query(
                "UPDATE simulation_run SET capture_content = NULL, capture_purged_at = ? \
                 WHERE boundary_id = ? AND id = ?",
            )
            .bind(purged_at.to_string())
            .bind(b)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::NotFound(format!("simulation run {id}")));
            }
        }
        Write::PutSimulationEvent(e) => {
            if !e.is_simulated {
                return Err(StoreError::Rejected(
                    "simulation_event must set is_simulated = true (R-18)".into(),
                ));
            }
            require_jcs("simulation_event.payload_jcs", &e.payload_jcs)?;
            sqlx::query(
                "INSERT INTO simulation_event (boundary_id, id, simulation_run_id, seq, \
                 event_kind, outcome, refusal_code, is_simulated, payload_jcs, occurred_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
            )
            .bind(b)
            .bind(e.id.as_str())
            .bind(e.simulation_run_id.as_str())
            .bind(i64::try_from(e.seq).map_err(|_| StoreError::Rejected("seq overflow".into()))?)
            .bind(e.event_kind.as_str())
            .bind(e.outcome.as_str())
            .bind(e.refusal_code.as_deref())
            .bind(e.payload_jcs.as_str())
            .bind(e.occurred_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        other => {
            crate::p4_write::apply_p4(conn, boundary, other).await?;
        }
    }
    Ok(())
}
