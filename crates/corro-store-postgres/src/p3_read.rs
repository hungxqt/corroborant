//! Phase P3 PostgreSQL read handlers (`0004_p3.sql`, strictly defensive).

use corro_model::{
    BoundaryId, ClearanceId, ClearanceLevel, Digest32, DisruptionLevel, EngagementId,
    GovApprovalId, GovPolicyId, GovProposalId, GovernanceRiskClass, HaltEventId, LegalSignoffId,
    LegalTemplateId, PrincipalId, ProposalStatus, ResumeAuthId, SimulationEventId, SimulationRunId,
    UtcTimestamp,
};
use corro_store::{
    ClearanceRecord, GovApprovalRecord, GovPolicyEntryRecord, GovProposalRecord, HaltEventRecord,
    LegalSignoffRecord, LegalTemplateRecord, ResumeAuthRecord, SimulationEventRecord,
    SimulationRunRecord, StoreError, StoreResult,
};
use sqlx::Row;
use sqlx::postgres::PgConnection;

use crate::codec::db_error;

fn integrity(msg: impl Into<String>) -> StoreError {
    StoreError::Integrity(msg.into())
}

fn ts(column: &str, value: &str) -> StoreResult<UtcTimestamp> {
    UtcTimestamp::parse_canonical(value).map_err(|e| integrity(format!("column {column}: {e}")))
}

pub(crate) async fn gov_policy_entries(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<GovPolicyEntryRecord>> {
    let rows = sqlx::query(
        "SELECT id, code, description, read_only, disruption_level, reversible, prohibited, \
         risk_class, created_at FROM governance_policy_entry WHERE boundary_id = $1 ORDER BY code",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let ro: i64 = r.try_get("read_only").map_err(db_error)?;
            let dl: String = r.try_get("disruption_level").map_err(db_error)?;
            let rev: i64 = r.try_get("reversible").map_err(db_error)?;
            let proh: i64 = r.try_get("prohibited").map_err(db_error)?;
            let rc: String = r.try_get("risk_class").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(GovPolicyEntryRecord {
                id: GovPolicyId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                code: r.try_get("code").map_err(db_error)?,
                description: r.try_get("description").map_err(db_error)?,
                read_only: ro != 0,
                disruption_level: DisruptionLevel::parse(&dl)
                    .ok_or_else(|| integrity("bad disruption_level"))?,
                reversible: rev != 0,
                prohibited: proh != 0,
                risk_class: GovernanceRiskClass::parse(&rc)
                    .ok_or_else(|| integrity("bad risk_class"))?,
                created_at: ts("governance_policy_entry.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn legal_templates(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<LegalTemplateRecord>> {
    let rows = sqlx::query(
        "SELECT id, version, content_sha256, counsel_reviewed, counsel_ref, revoked_at, \
         created_at FROM legal_template WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let h: String = r.try_get("content_sha256").map_err(db_error)?;
            let cr: i64 = r.try_get("counsel_reviewed").map_err(db_error)?;
            let rev: Option<String> = r.try_get("revoked_at").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(LegalTemplateRecord {
                id: LegalTemplateId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                version: r.try_get("version").map_err(db_error)?,
                content_sha256: Digest32::parse(&h).map_err(|e| integrity(e.to_string()))?,
                counsel_reviewed: cr != 0,
                counsel_ref: r.try_get("counsel_ref").map_err(db_error)?,
                revoked_at: rev
                    .as_deref()
                    .map(|s| ts("legal_template.revoked_at", s))
                    .transpose()?,
                created_at: ts("legal_template.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn legal_signoffs(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<LegalSignoffRecord>> {
    let rows = sqlx::query(
        "SELECT id, template_id, engagement_id, signed_by, signed_at, expires_at \
         FROM legal_signoff WHERE boundary_id = $1 ORDER BY signed_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let tid: String = r.try_get("template_id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let sb: String = r.try_get("signed_by").map_err(db_error)?;
            let sa: String = r.try_get("signed_at").map_err(db_error)?;
            let ea: String = r.try_get("expires_at").map_err(db_error)?;
            Ok(LegalSignoffRecord {
                id: LegalSignoffId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                template_id: LegalTemplateId::parse(&tid).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                signed_by: PrincipalId::parse(&sb).map_err(|e| integrity(e.to_string()))?,
                signed_at: ts("legal_signoff.signed_at", &sa)?,
                expires_at: ts("legal_signoff.expires_at", &ea)?,
            })
        })
        .collect()
}

pub(crate) async fn clearances(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ClearanceRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, level, risk_cap, legal_signoff_id, granted_by, granted_at, \
         expires_at FROM clearance_record WHERE boundary_id = $1 ORDER BY granted_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let lv: String = r.try_get("level").map_err(db_error)?;
            let rc: String = r.try_get("risk_cap").map_err(db_error)?;
            let ls: Option<String> = r.try_get("legal_signoff_id").map_err(db_error)?;
            let gb: String = r.try_get("granted_by").map_err(db_error)?;
            let ga: String = r.try_get("granted_at").map_err(db_error)?;
            let ea: String = r.try_get("expires_at").map_err(db_error)?;
            Ok(ClearanceRecord {
                id: ClearanceId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                level: ClearanceLevel::parse(&lv)
                    .ok_or_else(|| integrity("bad clearance level"))?,
                risk_cap: GovernanceRiskClass::parse(&rc)
                    .ok_or_else(|| integrity("bad risk_cap"))?,
                legal_signoff_id: ls
                    .as_deref()
                    .map(LegalSignoffId::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                granted_by: PrincipalId::parse(&gb).map_err(|e| integrity(e.to_string()))?,
                granted_at: ts("clearance_record.granted_at", &ga)?,
                expires_at: ts("clearance_record.expires_at", &ea)?,
            })
        })
        .collect()
}

pub(crate) async fn gov_proposals(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<GovProposalRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, policy_entry_id, target_ref, target_sha256, risk_class, \
         clearance_level, window_start, window_end, roe_complete, status, refusal_code, \
         approval_evidence_seq, is_simulated, proposed_by, created_at \
         FROM governance_proposal WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let pid: String = r.try_get("policy_entry_id").map_err(db_error)?;
            let ts_h: String = r.try_get("target_sha256").map_err(db_error)?;
            let rc: String = r.try_get("risk_class").map_err(db_error)?;
            let cl: String = r.try_get("clearance_level").map_err(db_error)?;
            let ws: String = r.try_get("window_start").map_err(db_error)?;
            let we: String = r.try_get("window_end").map_err(db_error)?;
            let roe: i64 = r.try_get("roe_complete").map_err(db_error)?;
            let st: String = r.try_get("status").map_err(db_error)?;
            let eseq: Option<i64> = r.try_get("approval_evidence_seq").map_err(db_error)?;
            let sim: i64 = r.try_get("is_simulated").map_err(db_error)?;
            let pb: String = r.try_get("proposed_by").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(GovProposalRecord {
                id: GovProposalId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                policy_entry_id: GovPolicyId::parse(&pid).map_err(|e| integrity(e.to_string()))?,
                target_ref: r.try_get("target_ref").map_err(db_error)?,
                target_sha256: Digest32::parse(&ts_h).map_err(|e| integrity(e.to_string()))?,
                risk_class: GovernanceRiskClass::parse(&rc)
                    .ok_or_else(|| integrity("bad risk_class"))?,
                clearance_level: ClearanceLevel::parse(&cl)
                    .ok_or_else(|| integrity("bad clearance_level"))?,
                window_start: ts("governance_proposal.window_start", &ws)?,
                window_end: ts("governance_proposal.window_end", &we)?,
                roe_complete: roe != 0,
                status: ProposalStatus::parse(&st).ok_or_else(|| integrity("bad status"))?,
                refusal_code: r.try_get("refusal_code").map_err(db_error)?,
                approval_evidence_seq: eseq
                    .map(|v| {
                        u64::try_from(v).map_err(|_| integrity("negative approval_evidence_seq"))
                    })
                    .transpose()?,
                is_simulated: sim != 0,
                proposed_by: PrincipalId::parse(&pb).map_err(|e| integrity(e.to_string()))?,
                created_at: ts("governance_proposal.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn gov_approvals(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    proposal: &GovProposalId,
) -> StoreResult<Vec<GovApprovalRecord>> {
    let rows = sqlx::query(
        "SELECT id, proposal_id, policy_entry_id, target_sha256, approver_id, approver_role, \
         consumed, evidence_seq, approved_at, expires_at \
         FROM governance_approval WHERE boundary_id = $1 AND proposal_id = $2 ORDER BY approved_at, id",
    )
    .bind(boundary.as_str())
    .bind(proposal.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let prop: String = r.try_get("proposal_id").map_err(db_error)?;
            let pol: String = r.try_get("policy_entry_id").map_err(db_error)?;
            let th: String = r.try_get("target_sha256").map_err(db_error)?;
            let ap: String = r.try_get("approver_id").map_err(db_error)?;
            let cons: i64 = r.try_get("consumed").map_err(db_error)?;
            let eseq: Option<i64> = r.try_get("evidence_seq").map_err(db_error)?;
            let aa: String = r.try_get("approved_at").map_err(db_error)?;
            let ea: String = r.try_get("expires_at").map_err(db_error)?;
            Ok(GovApprovalRecord {
                id: GovApprovalId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                proposal_id: GovProposalId::parse(&prop).map_err(|e| integrity(e.to_string()))?,
                policy_entry_id: GovPolicyId::parse(&pol).map_err(|e| integrity(e.to_string()))?,
                target_sha256: Digest32::parse(&th).map_err(|e| integrity(e.to_string()))?,
                approver_id: PrincipalId::parse(&ap).map_err(|e| integrity(e.to_string()))?,
                approver_role: r.try_get("approver_role").map_err(db_error)?,
                consumed: cons != 0,
                evidence_seq: eseq
                    .map(|v| u64::try_from(v).map_err(|_| integrity("negative evidence_seq")))
                    .transpose()?,
                approved_at: ts("governance_approval.approved_at", &aa)?,
                expires_at: ts("governance_approval.expires_at", &ea)?,
            })
        })
        .collect()
}

pub(crate) async fn halt_events(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<HaltEventRecord>> {
    let rows = sqlx::query(
        "SELECT id, epoch, reason, halted_by, halted_at \
         FROM halt_event WHERE boundary_id = $1 ORDER BY epoch",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let ep: i64 = r.try_get("epoch").map_err(db_error)?;
            let hb: String = r.try_get("halted_by").map_err(db_error)?;
            let ha: String = r.try_get("halted_at").map_err(db_error)?;
            Ok(HaltEventRecord {
                id: HaltEventId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                epoch: u64::try_from(ep).map_err(|_| integrity("negative epoch"))?,
                reason: r.try_get("reason").map_err(db_error)?,
                halted_by: PrincipalId::parse(&hb).map_err(|e| integrity(e.to_string()))?,
                halted_at: ts("halt_event.halted_at", &ha)?,
            })
        })
        .collect()
}

pub(crate) async fn resume_auths(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ResumeAuthRecord>> {
    let rows = sqlx::query(
        "SELECT id, halt_event_id, resume_epoch, reason, authorized_by, authorized_at \
         FROM resume_authorization WHERE boundary_id = $1 ORDER BY resume_epoch",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let he: String = r.try_get("halt_event_id").map_err(db_error)?;
            let re: i64 = r.try_get("resume_epoch").map_err(db_error)?;
            let ab: String = r.try_get("authorized_by").map_err(db_error)?;
            let aa: String = r.try_get("authorized_at").map_err(db_error)?;
            Ok(ResumeAuthRecord {
                id: ResumeAuthId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                halt_event_id: HaltEventId::parse(&he).map_err(|e| integrity(e.to_string()))?,
                resume_epoch: u64::try_from(re).map_err(|_| integrity("negative resume_epoch"))?,
                reason: r.try_get("reason").map_err(db_error)?,
                authorized_by: PrincipalId::parse(&ab).map_err(|e| integrity(e.to_string()))?,
                authorized_at: ts("resume_authorization.authorized_at", &aa)?,
            })
        })
        .collect()
}

pub(crate) async fn simulation_runs(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<SimulationRunRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, seed, is_simulated, event_count, halted, completed_at, \
         capture_content, capture_sha256, capture_purged_at, summary_jcs, created_at \
         FROM simulation_run WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eid: String = r.try_get("engagement_id").map_err(db_error)?;
            let sim: i64 = r.try_get("is_simulated").map_err(db_error)?;
            let ec: i64 = r.try_get("event_count").map_err(db_error)?;
            let hal: i64 = r.try_get("halted").map_err(db_error)?;
            let comp: Option<String> = r.try_get("completed_at").map_err(db_error)?;
            let csha: Option<String> = r.try_get("capture_sha256").map_err(db_error)?;
            let cpa: Option<String> = r.try_get("capture_purged_at").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(SimulationRunRecord {
                id: SimulationRunId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                engagement_id: EngagementId::parse(&eid).map_err(|e| integrity(e.to_string()))?,
                seed: r.try_get("seed").map_err(db_error)?,
                is_simulated: sim != 0,
                event_count: u64::try_from(ec).map_err(|_| integrity("negative event_count"))?,
                halted: hal != 0,
                completed_at: comp
                    .as_deref()
                    .map(|s| ts("simulation_run.completed_at", s))
                    .transpose()?,
                capture_content: r.try_get("capture_content").map_err(db_error)?,
                capture_sha256: csha
                    .as_deref()
                    .map(Digest32::parse)
                    .transpose()
                    .map_err(|e| integrity(e.to_string()))?,
                capture_purged_at: cpa
                    .as_deref()
                    .map(|s| ts("simulation_run.capture_purged_at", s))
                    .transpose()?,
                summary_jcs: r.try_get("summary_jcs").map_err(db_error)?,
                created_at: ts("simulation_run.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn simulation_events(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    run: &SimulationRunId,
) -> StoreResult<Vec<SimulationEventRecord>> {
    let rows = sqlx::query(
        "SELECT id, simulation_run_id, seq, event_kind, outcome, refusal_code, is_simulated, \
         payload_jcs, occurred_at FROM simulation_event \
         WHERE boundary_id = $1 AND simulation_run_id = $2 ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(run.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let rid: String = r.try_get("simulation_run_id").map_err(db_error)?;
            let seq: i64 = r.try_get("seq").map_err(db_error)?;
            let sim: i64 = r.try_get("is_simulated").map_err(db_error)?;
            let oa: String = r.try_get("occurred_at").map_err(db_error)?;
            Ok(SimulationEventRecord {
                id: SimulationEventId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                simulation_run_id: SimulationRunId::parse(&rid)
                    .map_err(|e| integrity(e.to_string()))?,
                seq: u64::try_from(seq).map_err(|_| integrity("negative seq"))?,
                event_kind: r.try_get("event_kind").map_err(db_error)?,
                outcome: r.try_get("outcome").map_err(db_error)?,
                refusal_code: r.try_get("refusal_code").map_err(db_error)?,
                is_simulated: sim != 0,
                payload_jcs: r.try_get("payload_jcs").map_err(db_error)?,
                occurred_at: ts("simulation_event.occurred_at", &oa)?,
            })
        })
        .collect()
}
