//! Governed predefined defensive response operations with mandatory typed reversals,
//! `applied != verified`, separation of duties, and separate monotonic halt fence
//! (`P4.3`, `C19`, `INV-81..83`, `R-7`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{
    AuditOutcome, BoundaryId, EngagementId, IncidentId, PrincipalId, ResponseActionKind,
    ResponseBlastRadius, ResponseHaltId, ResponseJournalId, ResponseOpId, ResponseReversibility,
    ResponseState, UtcTimestamp, redact_text,
};
use corro_store::{
    ResponseHaltFenceRecord, ResponseJournalRecord, ResponseOperationRecord, Store, UnitOfWork,
    Write,
};
use serde_json::{Value, json};

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p4::{P4Error, canonical_str, redact_json, require_human, require_op};

/// Parameters for [`propose_response`].
#[derive(Debug, Clone)]
pub struct ProposeResponseInput<'a> {
    /// Engagement ID.
    pub engagement_id: &'a EngagementId,
    /// Optional linked incident.
    pub incident_id: Option<&'a IncidentId>,
    /// Predefined fixture operation (zero arbitrary commands!).
    pub action_kind: ResponseActionKind,
    /// Symbolic target fixture identifier.
    pub target_ref: &'a str,
    /// Canonical JSON reversal arguments.
    pub reversal_params: Value,
    /// Blast radius classification.
    pub blast_radius: ResponseBlastRadius,
    /// Reversibility classification.
    pub reversibility: ResponseReversibility,
    /// Idempotency key unique within boundary.
    pub idempotency_key: &'a str,
}

struct JournalEntryDraft<'a> {
    boundary: &'a BoundaryId,
    op_id: &'a ResponseOpId,
    step_kind: &'a str,
    state: ResponseState,
    detail: Value,
    actor: &'a PrincipalId,
    at: UtcTimestamp,
}

async fn append_journal_entry<S: Store>(
    store: &S,
    uow: &mut UnitOfWork,
    draft: JournalEntryDraft<'_>,
) -> Result<(), P4Error> {
    let existing = store.response_journal(draft.boundary, draft.op_id).await?;
    let seq = existing.last().map_or(1, |j| j.seq + 1);
    let id = ResponseJournalId::derive(&json!({
        "op": draft.op_id,
        "seq": seq,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    uow.push(Write::PutResponseJournal(ResponseJournalRecord {
        id,
        operation_id: draft.op_id.clone(),
        seq,
        step_kind: draft.step_kind.to_owned(),
        state: draft.state,
        detail_jcs: canonical_str(&draft.detail)?,
        actor_id: draft.actor.clone(),
        recorded_at: draft.at,
    }));
    Ok(())
}

/// Proposes a predefined, reversible defensive fixture response (`INV-81`, `INV-82`).
pub async fn propose_response<S: Store>(
    store: &S,
    auth: &Authorized,
    input: ProposeResponseInput<'_>,
    now: UtcTimestamp,
) -> Result<ResponseOperationRecord, P4Error> {
    require_op(auth, Operation::EngagementCreate)?;
    if input.target_ref.trim().is_empty() || input.idempotency_key.trim().is_empty() {
        return Err(P4Error::Refused("invalid-response-spec"));
    }
    if let Some(found) = store
        .response_operations(auth.boundary())
        .await?
        .into_iter()
        .find(|o| o.idempotency_key == input.idempotency_key)
    {
        return Ok(found);
    }
    let id = ResponseOpId::derive(&json!({
        "boundary": auth.boundary(),
        "idempotency_key": input.idempotency_key,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let reversal_kind = input.action_kind.required_reversal();
    let reversal_jcs = canonical_str(&redact_json(&input.reversal_params))?;
    let rec = ResponseOperationRecord {
        id: id.clone(),
        engagement_id: input.engagement_id.clone(),
        incident_id: input.incident_id.cloned(),
        action_kind: input.action_kind,
        target_ref: input.target_ref.to_owned(),
        reversal_kind,
        reversal_jcs,
        blast_radius: input.blast_radius,
        reversibility: input.reversibility,
        idempotency_key: input.idempotency_key.to_owned(),
        state: ResponseState::Proposed,
        halt_epoch_at_approve: 0,
        proposed_by: auth.principal().clone(),
        approved_by: None,
        applied_at: None,
        verified_at: None,
        verified_by: None,
        outcome_detail: None,
        created_at: now,
        updated_at: now,
    };
    let mut uow = UnitOfWork::new().with(Write::UpsertResponseOperation(rec.clone()));
    append_journal_entry(
        store,
        &mut uow,
        JournalEntryDraft {
            boundary: auth.boundary(),
            op_id: &id,
            step_kind: "propose",
            state: ResponseState::Proposed,
            detail: json!({
                "action": rec.action_kind.as_str(),
                "reversal": rec.reversal_kind.as_str(),
            }),
            actor: auth.principal(),
            at: now,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        auth.principal(),
        "response.propose",
        rec.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(rec)
}

/// Advances the separate monotonic response halt fence (human-only with mandatory reason, `INV-83`, `R-7`, `P5-F22`).
pub async fn advance_response_halt_fence<S: Store>(
    store: &S,
    auth: &Authorized,
    halted: bool,
    reason: &str,
    now: UtcTimestamp,
) -> Result<ResponseHaltFenceRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    require_human(store, auth.boundary(), auth.principal()).await?;
    if reason.trim().is_empty() {
        return Err(P4Error::Refused("halt-reason-required"));
    }
    let existing = store.response_halt_fences(auth.boundary()).await?;
    let next_epoch = existing.last().map_or(1, |h| h.epoch + 1);
    let id = ResponseHaltId::derive(&json!({
        "boundary": auth.boundary(),
        "epoch": next_epoch,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let rec = ResponseHaltFenceRecord {
        id,
        epoch: next_epoch,
        halted,
        reason: redact_text(reason.trim()),
        advanced_by: auth.principal().clone(),
        advanced_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        if halted {
            "response.halt"
        } else {
            "response.resume"
        },
        rec.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutResponseHaltFence(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Human-only independent approval capturing the current halt fence epoch (`INV-81`, `INV-83`).
pub async fn approve_response<S: Store>(
    store: &S,
    auth: &Authorized,
    op_id: &ResponseOpId,
    now: UtcTimestamp,
) -> Result<ResponseOperationRecord, P4Error> {
    require_op(auth, Operation::FindingsConfirm)?;
    require_human(store, auth.boundary(), auth.principal()).await?;
    let fences = store.response_halt_fences(auth.boundary()).await?;
    let (epoch, is_halted) = fences.last().map_or((0, false), |f| (f.epoch, f.halted));
    if is_halted {
        return Err(P4Error::Refused("response-halted"));
    }
    let Some(mut op) = store
        .response_operations(auth.boundary())
        .await?
        .into_iter()
        .find(|o| &o.id == op_id)
    else {
        return Err(P4Error::NotFound(format!("response {op_id}")));
    };
    if op.state != ResponseState::Proposed {
        return Err(P4Error::Refused("invalid-response-state"));
    }
    if &op.proposed_by == auth.principal() {
        return Err(P4Error::Refused("self-approval-forbidden"));
    }
    op.state = ResponseState::Approved;
    op.approved_by = Some(auth.principal().clone());
    op.halt_epoch_at_approve = epoch;
    op.updated_at = now;
    let mut uow = UnitOfWork::new().with(Write::UpsertResponseOperation(op.clone()));
    append_journal_entry(
        store,
        &mut uow,
        JournalEntryDraft {
            boundary: auth.boundary(),
            op_id,
            step_kind: "approve",
            state: ResponseState::Approved,
            detail: json!({ "halt_epoch": epoch }),
            actor: auth.principal(),
            at: now,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        auth.principal(),
        "response.approve",
        op.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(op)
}

/// Applies an approved fixture response. STRICTLY transitions to `Applied`, NEVER `Verified` (`INV-82`).
pub async fn apply_response_fixture<S: Store>(
    store: &S,
    auth: &Authorized,
    op_id: &ResponseOpId,
    now: UtcTimestamp,
) -> Result<ResponseOperationRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let fences = store.response_halt_fences(auth.boundary()).await?;
    let (epoch, is_halted) = fences.last().map_or((0, false), |f| (f.epoch, f.halted));
    if is_halted {
        return Err(P4Error::Refused("response-halted"));
    }
    let Some(mut op) = store
        .response_operations(auth.boundary())
        .await?
        .into_iter()
        .find(|o| &o.id == op_id)
    else {
        return Err(P4Error::NotFound(format!("response {op_id}")));
    };
    if op.state != ResponseState::Approved {
        return Err(P4Error::Refused("response-not-approved"));
    }
    if epoch != op.halt_epoch_at_approve {
        return Err(P4Error::Refused("stale-halt-fence-epoch"));
    }
    op.state = ResponseState::Applied;
    op.applied_at = Some(now);
    op.outcome_detail = Some("fixture-applied-awaiting-verification".to_owned());
    op.updated_at = now;
    let mut uow = UnitOfWork::new().with(Write::UpsertResponseOperation(op.clone()));
    append_journal_entry(
        store,
        &mut uow,
        JournalEntryDraft {
            boundary: auth.boundary(),
            op_id,
            step_kind: "apply",
            state: ResponseState::Applied,
            detail: json!({ "target_ref": op.target_ref, "note": "applied is not verified" }),
            actor: auth.principal(),
            at: now,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        auth.principal(),
        "response.apply",
        op.id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(op)
}

/// Independent verification outcome (`INV-82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseVerificationOutcome {
    /// Independently verified effective.
    Confirmed,
    /// Ambiguous outcome; must roll back or flag manual intervention.
    Ambiguous {
        /// When `true`, execute paired typed rollback; otherwise require manual intervention.
        auto_rollback: bool,
    },
    /// Verification proved apply failed.
    Failed,
}

/// Independently verifies an `Applied` response (`applied != verified`, `verifier != proposer`, `INV-82`, `P5-F22`).
pub async fn verify_response_outcome<S: Store>(
    store: &S,
    auth: &Authorized,
    op_id: &ResponseOpId,
    outcome: ResponseVerificationOutcome,
    detail: &str,
    now: UtcTimestamp,
) -> Result<ResponseOperationRecord, P4Error> {
    require_op(auth, Operation::FindingsConfirm)?;
    require_human(store, auth.boundary(), auth.principal()).await?;
    let Some(mut op) = store
        .response_operations(auth.boundary())
        .await?
        .into_iter()
        .find(|o| &o.id == op_id)
    else {
        return Err(P4Error::NotFound(format!("response {op_id}")));
    };
    if op.state != ResponseState::Applied {
        return Err(P4Error::Refused("response-not-applied"));
    }
    if op.approved_by.is_none() {
        return Err(P4Error::Refused("response-missing-approval"));
    }
    if &op.proposed_by == auth.principal() {
        return Err(P4Error::Refused("self-verification-forbidden"));
    }
    let (next_state, step_kind) = match outcome {
        ResponseVerificationOutcome::Confirmed => (ResponseState::Verified, "verify"),
        ResponseVerificationOutcome::Ambiguous {
            auto_rollback: true,
        } => (ResponseState::RolledBack, "rollback"),
        ResponseVerificationOutcome::Ambiguous {
            auto_rollback: false,
        } => (ResponseState::ManualInterventionRequired, "manual-required"),
        ResponseVerificationOutcome::Failed => (ResponseState::Failed, "verify-failed"),
    };
    op.state = next_state;
    op.verified_at = Some(now);
    op.verified_by = Some(auth.principal().clone());
    op.outcome_detail = Some(redact_text(detail));
    op.updated_at = now;
    let mut uow = UnitOfWork::new().with(Write::UpsertResponseOperation(op.clone()));
    append_journal_entry(
        store,
        &mut uow,
        JournalEntryDraft {
            boundary: auth.boundary(),
            op_id,
            step_kind,
            state: next_state,
            detail: json!({ "detail": redact_text(detail) }),
            actor: auth.principal(),
            at: now,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        auth.principal(),
        "response.verify",
        op.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(op)
}

/// Explicitly executes the paired typed reversal (`INV-81`, `INV-82`).
pub async fn rollback_response<S: Store>(
    store: &S,
    auth: &Authorized,
    op_id: &ResponseOpId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<ResponseOperationRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let Some(mut op) = store
        .response_operations(auth.boundary())
        .await?
        .into_iter()
        .find(|o| &o.id == op_id)
    else {
        return Err(P4Error::NotFound(format!("response {op_id}")));
    };
    if !matches!(
        op.state,
        ResponseState::Applied
            | ResponseState::Verified
            | ResponseState::ManualInterventionRequired
    ) {
        return Err(P4Error::Refused("response-not-rollbackable"));
    }
    op.state = ResponseState::RolledBack;
    op.outcome_detail = Some(redact_text(reason));
    op.updated_at = now;
    let mut uow = UnitOfWork::new().with(Write::UpsertResponseOperation(op.clone()));
    append_journal_entry(
        store,
        &mut uow,
        JournalEntryDraft {
            boundary: auth.boundary(),
            op_id,
            step_kind: "rollback",
            state: ResponseState::RolledBack,
            detail: json!({
                "reversal_kind": op.reversal_kind.as_str(),
                "reason": redact_text(reason),
            }),
            actor: auth.principal(),
            at: now,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        auth.principal(),
        "response.rollback",
        op.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(op)
}
