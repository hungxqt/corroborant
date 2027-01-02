//! Phase P3 defensive governance workflow gate (`P3.1`–`P3.3`).
//!
//! Strictly defensive: evaluates abstract policy metadata, legal template records,
//! 3-level clearance, dual-human single-use approvals, approval evidence custody,
//! monotonic kill-switch halt/resume fence, and 90-day synthetic capture retention.
//! **NO executor is attached** — active offensive `C16b` capabilities are excluded.
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use std::collections::BTreeSet;

use corro_model::{
    AuditOutcome, Blake3Digest, ClearanceId, ClearanceLevel, DisruptionLevel, EngagementId,
    EvidenceDraft, EvidenceLink, GovApprovalId, GovPolicyId, GovProposalId, GovernanceRiskClass,
    HaltEventId, LegalSignoffId, LegalTemplateId, ProposalStatus, ResumeAuthId, RetentionClass,
    SYNTHETIC_CAPTURE_RETENTION_DAYS, SimulationRunId, UtcTimestamp, is_bare_ip_target,
    redact_text, sha256, to_canonical_value_bytes,
};
use corro_store::{
    BlobWrite, ClearanceRecord, GovApprovalRecord, GovPolicyEntryRecord, GovProposalRecord,
    HaltEventRecord, LegalSignoffRecord, LegalTemplateRecord, PrincipalKind, ResumeAuthRecord,
    Store, StoreError, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::window::{AuthorizationWindow, SkewTolerance, WindowBound};

/// Runtime deployment mode checked by `INV-93` / `INV-103`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernanceMode {
    /// Local CLI mode: clearance levels 2 and 3 stop at `proposed` (`production-requires-team-server`).
    Local,
    /// Self-hosted team server mode.
    TeamServer,
}

/// Errors returned by Phase P3 defensive governance services.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GovernanceError {
    /// Wrong operation presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Referenced record not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Deterministic governance refusal code (`INV-73`).
    #[error("governance refused: {0}")]
    Refused(&'static str),
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn require_op(auth: &Authorized, expected: Operation) -> Result<(), GovernanceError> {
    if auth.operation() != expected {
        return Err(GovernanceError::WrongOperation {
            expected: expected.name(),
            found: auth.operation().name(),
        });
    }
    Ok(())
}

/// Input for [`register_policy_entry`] (`INV-65`, `INV-66`).
#[derive(Debug, Clone, Copy)]
pub struct PolicyEntryInput<'a> {
    /// Stable abstract policy code.
    pub code: &'a str,
    /// Human-readable description.
    pub description: &'a str,
    /// Read-only flag.
    pub read_only: bool,
    /// Disruption level.
    pub disruption: DisruptionLevel,
    /// Reversibility flag.
    pub reversible: bool,
    /// Prohibited flag (unapprovable under any clearance/role).
    pub prohibited: bool,
}

/// Registers an abstract defensive governance policy entry with mechanically derived risk class (`INV-65`, `INV-66`).
pub async fn register_policy_entry<S: Store>(
    store: &S,
    auth: &Authorized,
    input: PolicyEntryInput<'_>,
    now: UtcTimestamp,
) -> Result<GovPolicyEntryRecord, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    let trimmed = input.code.trim();
    if trimmed.is_empty() {
        return Err(GovernanceError::Refused("invalid-policy-code"));
    }
    let risk_class = GovernanceRiskClass::classify(
        input.read_only,
        input.disruption,
        input.reversible,
        input.prohibited,
    );
    let id = GovPolicyId::derive(&json!({
        "boundary": auth.boundary(),
        "code": trimmed,
    }))
    .map_err(|_| GovernanceError::Refused("invalid-policy-id"))?;
    let entry = GovPolicyEntryRecord {
        id: id.clone(),
        code: trimmed.to_owned(),
        description: redact_text(input.description.trim()),
        read_only: input.read_only,
        disruption_level: input.disruption,
        reversible: input.reversible,
        prohibited: input.prohibited,
        risk_class,
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.policy.register",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("code", trimmed)
    .detail("risk_class", risk_class.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutGovPolicyEntry(entry.clone())),
            audit,
        )
        .await?;
    Ok(entry)
}

/// Registers a versioned legal template (`INV-71`; unreviewed templates fail closed).
pub async fn register_legal_template<S: Store>(
    store: &S,
    auth: &Authorized,
    version: &str,
    content: &str,
    counsel_reviewed: bool,
    counsel_ref: Option<&str>,
    now: UtcTimestamp,
) -> Result<LegalTemplateRecord, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    if version.trim().is_empty() || content.trim().is_empty() {
        return Err(GovernanceError::Refused("invalid-legal-template"));
    }
    let id = LegalTemplateId::derive(&json!({
        "boundary": auth.boundary(),
        "version": version.trim(),
    }))
    .map_err(|_| GovernanceError::Refused("invalid-template-id"))?;
    let rec = LegalTemplateRecord {
        id: id.clone(),
        version: version.trim().to_owned(),
        content_sha256: sha256(content.as_bytes()),
        counsel_reviewed,
        counsel_ref: counsel_ref.map(|s| redact_text(s.trim())),
        revoked_at: None,
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.legal-template.register",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("counsel_reviewed", counsel_reviewed)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutLegalTemplate(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Input for [`grant_clearance`] (`INV-69`, `INV-71`).
#[derive(Debug, Clone, Copy)]
pub struct ClearanceInput<'a> {
    /// Engagement identifier.
    pub engagement_id: &'a EngagementId,
    /// Requested clearance level.
    pub level: ClearanceLevel,
    /// Narrow-only risk cap.
    pub risk_cap: GovernanceRiskClass,
    /// Optional legal sign-off ID (required for levels 2 and 3).
    pub legal_signoff_id: Option<&'a LegalSignoffId>,
    /// Expiry timestamp.
    pub expires_at: UtcTimestamp,
}

/// Grants a narrow-only engagement clearance (`INV-69`, `INV-71`).
pub async fn grant_clearance<S: Store>(
    store: &S,
    auth: &Authorized,
    input: ClearanceInput<'_>,
    now: UtcTimestamp,
) -> Result<ClearanceRecord, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    if input.risk_cap == GovernanceRiskClass::Prohibited {
        return Err(GovernanceError::Refused("prohibited-risk-cap"));
    }
    if input.expires_at <= now {
        return Err(GovernanceError::Refused("clearance-already-expired"));
    }
    if input.level.requires_legal_counsel() && input.legal_signoff_id.is_none() {
        return Err(GovernanceError::Refused("missing-legal-signoff"));
    }
    if let Some(signoff_id) = input.legal_signoff_id {
        let signoff = store
            .legal_signoffs(auth.boundary())
            .await?
            .into_iter()
            .find(|s| &s.id == signoff_id)
            .ok_or(GovernanceError::Refused("missing-legal-signoff"))?;
        if signoff.expires_at <= now {
            return Err(GovernanceError::Refused("legal-signoff-expired"));
        }
        if &signoff.engagement_id != input.engagement_id {
            return Err(GovernanceError::Refused(
                "legal-signoff-engagement-mismatch",
            ));
        }
    }
    let id = ClearanceId::derive(&json!({
        "boundary": auth.boundary(),
        "engagement": input.engagement_id.as_str(),
        "level": input.level.as_str(),
        "at": now.to_string(),
    }))
    .map_err(|_| GovernanceError::Refused("invalid-clearance-id"))?;
    let rec = ClearanceRecord {
        id: id.clone(),
        engagement_id: input.engagement_id.clone(),
        level: input.level,
        risk_cap: input.risk_cap,
        legal_signoff_id: input.legal_signoff_id.cloned(),
        granted_by: auth.principal().clone(),
        granted_at: now,
        expires_at: input.expires_at,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.clearance.grant",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("level", input.level.as_str())
    .detail("risk_cap", input.risk_cap.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutClearanceRecord(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Proposal submission input (strictly simulated metadata; bare IPs rejected at proposal, `INV-72`).
#[derive(Debug, Clone)]
pub struct ProposalInput<'a> {
    /// Engagement ID.
    pub engagement_id: &'a EngagementId,
    /// Policy entry ID.
    pub policy_entry_id: &'a GovPolicyId,
    /// Symbolic target label (bare IPs refused).
    pub target_ref: &'a str,
    /// Requested clearance level.
    pub clearance_level: ClearanceLevel,
    /// Window start (`INV-6`).
    pub window_start: UtcTimestamp,
    /// Window end (`INV-6`).
    pub window_end: UtcTimestamp,
    /// RoE completeness metadata flag (`INV-8`).
    pub roe_complete: bool,
}

/// Submits a governance proposal with strict `is_simulated = true` and bare-IP refusal (`INV-72`, `R-18`).
pub async fn submit_proposal<S: Store>(
    store: &S,
    auth: &Authorized,
    input: ProposalInput<'_>,
    now: UtcTimestamp,
) -> Result<GovProposalRecord, GovernanceError> {
    require_op(auth, Operation::EngagementCreate)?;
    if input.target_ref.trim().is_empty() {
        return Err(GovernanceError::Refused("empty-target"));
    }
    if is_bare_ip_target(input.target_ref) {
        return Err(GovernanceError::Refused("bare-ip-target-refused"));
    }
    if input.window_start >= input.window_end {
        return Err(GovernanceError::Refused("invalid-window"));
    }
    let entry = store
        .gov_policy_entries(auth.boundary())
        .await?
        .into_iter()
        .find(|e| &e.id == input.policy_entry_id)
        .ok_or_else(|| GovernanceError::NotFound("governance policy entry".into()))?;
    let target_clean = input.target_ref.trim();
    let target_sha256 = sha256(target_clean.as_bytes());
    let id = GovProposalId::derive(&json!({
        "boundary": auth.boundary(),
        "engagement": input.engagement_id.as_str(),
        "policy": entry.id.as_str(),
        "target_sha256": target_sha256.to_string(),
        "at": now.to_string(),
    }))
    .map_err(|_| GovernanceError::Refused("invalid-proposal-id"))?;
    let rec = GovProposalRecord {
        id: id.clone(),
        engagement_id: input.engagement_id.clone(),
        policy_entry_id: entry.id,
        target_ref: target_clean.to_owned(),
        target_sha256,
        // Mechanically copied from policy entry — caller cannot downgrade (`INV-66`).
        risk_class: entry.risk_class,
        clearance_level: input.clearance_level,
        window_start: input.window_start,
        window_end: input.window_end,
        roe_complete: input.roe_complete,
        status: ProposalStatus::Proposed,
        refusal_code: None,
        approval_evidence_seq: None,
        is_simulated: true,
        proposed_by: auth.principal().clone(),
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.proposal.submit",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("risk_class", rec.risk_class.as_str())
    .detail("is_simulated", true)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutGovProposal(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Records a single-use human approval bound strictly to `(proposal, policy_entry, target_sha256)` (`INV-67`).
pub async fn approve_proposal<S: Store>(
    store: &S,
    auth: &Authorized,
    proposal_id: &GovProposalId,
    expires_at: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<GovApprovalRecord, GovernanceError> {
    require_op(auth, Operation::FindingsConfirm)?;
    let principal = store
        .principals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == auth.principal())
        .ok_or_else(|| GovernanceError::NotFound("principal".into()))?;
    if principal.kind == PrincipalKind::Machine {
        return Err(GovernanceError::Refused("machine-cannot-approve"));
    }
    if expires_at <= now {
        return Err(GovernanceError::Refused("approval-expired"));
    }
    let proposal = store
        .gov_proposals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == proposal_id)
        .ok_or_else(|| GovernanceError::NotFound("proposal".into()))?;
    if proposal.risk_class == GovernanceRiskClass::Prohibited {
        return Err(GovernanceError::Refused("prohibited-class-unapprovable"));
    }
    if &proposal.proposed_by == auth.principal() {
        return Err(GovernanceError::Refused("self-approval-forbidden"));
    }
    let existing = store.gov_approvals(auth.boundary(), proposal_id).await?;
    if existing
        .iter()
        .any(|a| &a.approver_id == auth.principal() && !a.consumed)
    {
        return Err(GovernanceError::Refused("duplicate-approver"));
    }
    let id = GovApprovalId::derive(&json!({
        "boundary": auth.boundary(),
        "proposal": proposal.id.as_str(),
        "approver": auth.principal().as_str(),
        "seq": existing.len() + 1,
    }))
    .map_err(|_| GovernanceError::Refused("invalid-approval-id"))?;
    let approval = GovApprovalRecord {
        id: id.clone(),
        proposal_id: proposal.id,
        policy_entry_id: proposal.policy_entry_id,
        target_sha256: proposal.target_sha256,
        approver_id: auth.principal().clone(),
        approver_role: "reviewer".to_owned(),
        consumed: false,
        evidence_seq: None,
        approved_at: now,
        expires_at,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.proposal.approve",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("proposal", approval.proposal_id.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutGovApproval(approval.clone())),
            audit,
        )
        .await?;
    Ok(approval)
}

/// Evaluates a proposal through the strict cheapest-refusal-first governance gate (`INV-65..73`).
/// **Attaches NO executor.** On approval, seals approval evidence before marking `approved` (`INV-70`).
pub async fn evaluate_proposal<S: Store>(
    store: &S,
    auth: &Authorized,
    proposal_id: &GovProposalId,
    mode: GovernanceMode,
    now: UtcTimestamp,
) -> Result<GovProposalRecord, GovernanceError> {
    require_op(auth, Operation::FindingsConfirm)?;
    let mut proposal = store
        .gov_proposals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == proposal_id)
        .ok_or_else(|| GovernanceError::NotFound("proposal".into()))?;
    if proposal.status != ProposalStatus::Proposed {
        return Err(GovernanceError::Refused("proposal-already-evaluated"));
    }

    // Check kill-switch halt fence first (`R-7`, `INV-83`).
    if is_boundary_halted(store, auth.boundary()).await? {
        return refuse_proposal(store, auth, &mut proposal, "boundary-halted", now).await;
    }
    // 1. Registry metadata check (`INV-65`).
    let Some(entry) = store
        .gov_policy_entries(auth.boundary())
        .await?
        .into_iter()
        .find(|e| e.id == proposal.policy_entry_id)
    else {
        return refuse_proposal(store, auth, &mut proposal, "policy-entry-missing", now).await;
    };
    // 2. Prohibited class check (`INV-66`).
    if entry.prohibited || entry.risk_class == GovernanceRiskClass::Prohibited {
        return refuse_proposal(store, auth, &mut proposal, "prohibited-class", now).await;
    }
    // 3. Non-empty symbolic target / bare IP check (`INV-72`).
    if proposal.target_ref.trim().is_empty() || is_bare_ip_target(&proposal.target_ref) {
        return refuse_proposal(store, auth, &mut proposal, "bare-ip-target-refused", now).await;
    }
    // 4. Complete RoE metadata check (`INV-8`).
    if !proposal.roe_complete {
        return refuse_proposal(store, auth, &mut proposal, "roe-incomplete", now).await;
    }
    // 5. Shared window rule (`INV-6`, `R-1`: `start <= now < end`).
    let window = AuthorizationWindow {
        start: WindowBound::At(proposal.window_start),
        end: WindowBound::At(proposal.window_end),
    };
    if window.check(now, SkewTolerance::default()).is_err() {
        return refuse_proposal(store, auth, &mut proposal, "outside-window", now).await;
    }
    // 6. Local mode production refusal (`INV-93`, `INV-103`).
    if mode == GovernanceMode::Local && proposal.clearance_level.requires_team_server() {
        return refuse_proposal(
            store,
            auth,
            &mut proposal,
            "production-requires-team-server",
            now,
        )
        .await;
    }
    // 7. Clearance + narrow-only risk cap + external legal counsel check (`INV-69`, `INV-71`).
    let clearance = store
        .clearances(auth.boundary())
        .await?
        .into_iter()
        .filter(|c| {
            c.engagement_id == proposal.engagement_id
                && c.level >= proposal.clearance_level
                && c.expires_at > now
        })
        .max_by_key(|c| c.granted_at);
    let Some(clr) = clearance else {
        return refuse_proposal(store, auth, &mut proposal, "clearance-missing", now).await;
    };
    if entry.risk_class > clr.risk_cap {
        return refuse_proposal(store, auth, &mut proposal, "risk-cap-exceeded", now).await;
    }
    if proposal.clearance_level.requires_legal_counsel() {
        let valid_legal = check_legal_counsel_chain(store, auth.boundary(), &clr, now).await?;
        if !valid_legal {
            return refuse_proposal(
                store,
                auth,
                &mut proposal,
                "legal-counsel-review-missing",
                now,
            )
            .await;
        }
    }
    // 8. Risk-scaled distinct single-use human approvals (`INV-67`).
    let approvals = store.gov_approvals(auth.boundary(), &proposal.id).await?;
    let mut distinct = BTreeSet::new();
    let mut usable = Vec::new();
    for a in approvals {
        if a.consumed
            || a.expires_at <= now
            || a.policy_entry_id != proposal.policy_entry_id
            || a.target_sha256 != proposal.target_sha256
            || a.approver_id == proposal.proposed_by
        {
            continue;
        }
        if distinct.insert(a.approver_id.clone()) {
            usable.push(a);
        }
    }
    let required = entry.risk_class.required_approvals();
    if usable.len() < required {
        return refuse_proposal(
            store,
            auth,
            &mut proposal,
            "insufficient-human-approvals",
            now,
        )
        .await;
    }
    // 9. Seal canonical approval evidence + backing blob BEFORE marking approved (`INV-47`, `INV-70`).
    let head = store
        .evidence_head(auth.boundary(), &proposal.engagement_id)
        .await?;
    let payload = to_canonical_value_bytes(&json!({
        "is_simulated": true,
        "proposal": proposal.id.as_str(),
        "policy": proposal.policy_entry_id.as_str(),
        "target_sha256": proposal.target_sha256.to_string(),
        "approvers": usable.iter().take(required).map(|a| a.approver_id.as_str()).collect::<Vec<_>>(),
    }))
    .map_err(|_| GovernanceError::Refused("evidence-encode-failed"))?;
    let content_sha256 = sha256(&payload);
    let content_blake3 = Blake3Digest::from_bytes(*blake3::hash(&payload).as_bytes());
    let link = EvidenceLink::build(
        auth.boundary(),
        &proposal.engagement_id,
        head.as_ref(),
        EvidenceDraft {
            content_sha256,
            content_blake3,
            content_type: "application/vnd.corro.governance-approval+json".to_owned(),
            size: u64::try_from(payload.len()).unwrap_or(0),
            captured_at: now,
            producer: "governance-gate/1".to_owned(),
            retention_class: RetentionClass::Custody,
            idempotency_key: format!("gov-approval:{}", proposal.id.as_str()),
        },
    )
    .map_err(|_| GovernanceError::Refused("evidence-link-failed"))?;
    let ev_seq = link.seq;
    let mut work = UnitOfWork::new()
        .with(Write::PutBlob(BlobWrite {
            blake3: content_blake3,
            sha256: content_sha256,
            bytes: payload,
            retention_class: RetentionClass::Custody,
            created_at: now,
        }))
        .with(Write::AppendEvidence {
            expected_head: head,
            link,
        });
    for a in usable.into_iter().take(required) {
        work.push(Write::MarkGovApprovalConsumed { id: a.id });
    }
    work.push(Write::UpdateGovProposalStatus {
        id: proposal.id.clone(),
        status: ProposalStatus::Approved,
        refusal_code: None,
        approval_evidence_seq: Some(ev_seq),
    });
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.proposal.approved",
        proposal.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("evidence_seq", ev_seq)
    .detail("is_simulated", true)
    .build();
    store.commit(auth.boundary(), work, audit).await?;
    proposal.status = ProposalStatus::Approved;
    proposal.refusal_code = None;
    proposal.approval_evidence_seq = Some(ev_seq);
    Ok(proposal)
}

async fn check_legal_counsel_chain<S: Store>(
    store: &S,
    boundary: &corro_model::BoundaryId,
    clr: &ClearanceRecord,
    now: UtcTimestamp,
) -> Result<bool, GovernanceError> {
    let Some(signoff_id) = &clr.legal_signoff_id else {
        return Ok(false);
    };
    let Some(signoff) = store.legal_signoffs(boundary).await?.into_iter().find(|s| {
        &s.id == signoff_id && s.engagement_id == clr.engagement_id && s.expires_at > now
    }) else {
        return Ok(false);
    };
    let Some(template) = store
        .legal_templates(boundary)
        .await?
        .into_iter()
        .find(|t| t.id == signoff.template_id)
    else {
        return Ok(false);
    };
    Ok(template.counsel_reviewed && template.revoked_at.is_none())
}

async fn refuse_proposal<S: Store>(
    store: &S,
    auth: &Authorized,
    proposal: &mut GovProposalRecord,
    code: &'static str,
    now: UtcTimestamp,
) -> Result<GovProposalRecord, GovernanceError> {
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.proposal.refused",
        proposal.id.as_str(),
        AuditOutcome::Refused,
        now,
    )
    .detail("code", code)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpdateGovProposalStatus {
                id: proposal.id.clone(),
                status: ProposalStatus::Refused,
                refusal_code: Some(code.to_owned()),
                approval_evidence_seq: None,
            }),
            audit,
        )
        .await?;
    proposal.status = ProposalStatus::Refused;
    proposal.refusal_code = Some(code.to_owned());
    Ok(proposal.clone())
}

/// Returns `true` when the latest monotonic halt epoch exceeds the latest resume epoch (`R-7`, `INV-83`).
pub async fn is_boundary_halted<S: Store>(
    store: &S,
    boundary: &corro_model::BoundaryId,
) -> Result<bool, GovernanceError> {
    let max_halt = store
        .halt_events(boundary)
        .await?
        .into_iter()
        .map(|h| h.epoch)
        .max()
        .unwrap_or(0);
    let max_resume = store
        .resume_auths(boundary)
        .await?
        .into_iter()
        .map(|r| r.resume_epoch)
        .max()
        .unwrap_or(0);
    Ok(max_halt > max_resume)
}

/// Issues a monotonic kill-switch halt event (`R-7`, `INV-83`).
pub async fn trigger_halt<S: Store>(
    store: &S,
    auth: &Authorized,
    reason: &str,
    now: UtcTimestamp,
) -> Result<HaltEventRecord, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    if reason.trim().is_empty() {
        return Err(GovernanceError::Refused("halt-reason-required"));
    }
    let next_epoch = store
        .halt_events(auth.boundary())
        .await?
        .into_iter()
        .map(|h| h.epoch)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let id = HaltEventId::derive(&json!({
        "boundary": auth.boundary(),
        "epoch": next_epoch,
    }))
    .map_err(|_| GovernanceError::Refused("invalid-halt-id"))?;
    let rec = HaltEventRecord {
        id: id.clone(),
        epoch: next_epoch,
        reason: redact_text(reason.trim()),
        halted_by: auth.principal().clone(),
        halted_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.halt",
        id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("epoch", next_epoch)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutHaltEvent(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Authorizes governed monotonic resume strictly for the latest human-acknowledged halt epoch (`R-7`, `INV-83`).
pub async fn authorize_resume<S: Store>(
    store: &S,
    auth: &Authorized,
    halt_event_id: &HaltEventId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<ResumeAuthRecord, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    if reason.trim().is_empty() {
        return Err(GovernanceError::Refused("resume-reason-required"));
    }
    let principal = store
        .principals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == auth.principal())
        .ok_or_else(|| GovernanceError::NotFound("principal".into()))?;
    if principal.kind == PrincipalKind::Machine {
        return Err(GovernanceError::Refused("machine-cannot-resume"));
    }
    let halts = store.halt_events(auth.boundary()).await?;
    let Some(latest) = halts.iter().max_by_key(|h| h.epoch) else {
        return Err(GovernanceError::Refused("not-halted"));
    };
    if &latest.id != halt_event_id {
        return Err(GovernanceError::Refused("stale-halt-epoch"));
    }
    let id = ResumeAuthId::derive(&json!({
        "boundary": auth.boundary(),
        "halt_event": latest.id.as_str(),
        "resume_epoch": latest.epoch,
    }))
    .map_err(|_| GovernanceError::Refused("invalid-resume-id"))?;
    let rec = ResumeAuthRecord {
        id: id.clone(),
        halt_event_id: latest.id.clone(),
        resume_epoch: latest.epoch,
        reason: redact_text(reason.trim()),
        authorized_by: auth.principal().clone(),
        authorized_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.resume",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("resume_epoch", latest.epoch)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutResumeAuth(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Purges synthetic capture content 90+ days after completion while keeping hashes
/// and honoring active legal holds fail-closed (`P3.3`, `INV-92`, `INV-104`).
pub async fn purge_expired_synthetic_captures<S: Store>(
    store: &S,
    auth: &Authorized,
    now: UtcTimestamp,
) -> Result<usize, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    let active_hold = store
        .legal_holds(auth.boundary())
        .await?
        .into_iter()
        .any(|h| h.released_at.is_none());
    if active_hold {
        return Err(GovernanceError::Refused("legal-hold-blocks-purge"));
    }
    let retention_secs = SYNTHETIC_CAPTURE_RETENTION_DAYS * 86_400;
    let mut purged = 0_usize;
    let runs = store.simulation_runs(auth.boundary()).await?;
    for run in runs {
        if run.capture_content.is_none() || run.capture_purged_at.is_some() {
            continue;
        }
        let Some(completed_at) = run.completed_at else {
            continue;
        };
        let Ok(due_at) = completed_at.checked_add_seconds(retention_secs) else {
            continue;
        };
        if now >= due_at {
            let audit = AuditBuilder::new(
                auth.principal(),
                "simulation.capture-purge",
                run.id.as_str(),
                AuditOutcome::Recorded,
                now,
            )
            .detail(
                "retained_sha256",
                run.capture_sha256
                    .map(|d| d.to_string())
                    .unwrap_or_default(),
            )
            .build();
            store
                .commit(
                    auth.boundary(),
                    UnitOfWork::new().with(Write::PurgeSimulationCapture {
                        id: run.id.clone(),
                        purged_at: now,
                    }),
                    audit,
                )
                .await?;
            purged += 1;
        }
    }
    Ok(purged)
}

/// Returns a stable deterministic ID for a synthetic run (`P3.2`, `R-18`).
pub fn derive_simulation_run_id(
    boundary: &corro_model::BoundaryId,
    engagement_id: &EngagementId,
    seed: i64,
    created_at: UtcTimestamp,
) -> Result<SimulationRunId, GovernanceError> {
    SimulationRunId::derive(&json!({
        "boundary": boundary.as_str(),
        "engagement": engagement_id.as_str(),
        "seed": seed,
        "created_at": created_at.to_string(),
    }))
    .map_err(|_| GovernanceError::Refused("invalid-simulation-run-id"))
}

/// Convenience helper checking whether `legal_signoff` registration is valid (`INV-71`).
pub async fn record_legal_signoff<S: Store>(
    store: &S,
    auth: &Authorized,
    template_id: &LegalTemplateId,
    engagement_id: &EngagementId,
    expires_at: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<LegalSignoffRecord, GovernanceError> {
    require_op(auth, Operation::CredentialsManage)?;
    let template = store
        .legal_templates(auth.boundary())
        .await?
        .into_iter()
        .find(|t| &t.id == template_id)
        .ok_or_else(|| GovernanceError::NotFound("legal template".into()))?;
    if !template.counsel_reviewed || template.revoked_at.is_some() {
        return Err(GovernanceError::Refused("template-lacks-counsel-review"));
    }
    if expires_at <= now {
        return Err(GovernanceError::Refused("signoff-already-expired"));
    }
    let id = LegalSignoffId::derive(&json!({
        "boundary": auth.boundary(),
        "template": template_id.as_str(),
        "engagement": engagement_id.as_str(),
        "at": now.to_string(),
    }))
    .map_err(|_| GovernanceError::Refused("invalid-signoff-id"))?;
    let rec = LegalSignoffRecord {
        id: id.clone(),
        template_id: template_id.clone(),
        engagement_id: engagement_id.clone(),
        signed_by: auth.principal().clone(),
        signed_at: now,
        expires_at,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.legal-signoff.record",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutLegalSignoff(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}
