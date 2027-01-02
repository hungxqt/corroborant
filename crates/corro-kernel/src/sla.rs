//! Deterministic SLA state management, escalation-only overrides, and governed
//! self-expiring accepted risk (`P1.8`, `INV-61..INV-64`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{
    AuditOutcome, Exposure, FindingId, Reachability, RemediationStatus, RiskAcceptanceId, Severity,
    SlaTier, TriageStatus, UtcTimestamp, anchored_deadline, compute_sla_score, redact_text,
    validate_sla_override,
};
use corro_store::{
    PrincipalKind, RiskAcceptanceRecord, SlaStateRecord, Store, StoreError, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};

/// Errors from SLA and risk-acceptance operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SlaError {
    /// Wrong operation token presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Finding or principal not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Invalid SLA override or risk acceptance input (`INV-62..64`).
    #[error("SLA governance refused: {0}")]
    Refused(&'static str),
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Computes and persists anchored SLA state for `finding` (`INV-61..63`).
#[allow(clippy::too_many_arguments)]
pub async fn record_sla_state<S: Store>(
    store: &S,
    auth: &Authorized,
    finding: &FindingId,
    severity: Severity,
    kev: bool,
    reachability: Reachability,
    exposure: Exposure,
    anchor_detected_at: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<SlaStateRecord, SlaError> {
    if auth.operation() != Operation::SlaManage {
        return Err(SlaError::WrongOperation {
            expected: Operation::SlaManage.name(),
            found: auth.operation().name(),
        });
    }
    if store.finding(auth.boundary(), finding).await?.is_none() {
        return Err(SlaError::NotFound(format!("finding {finding}")));
    }
    let score = compute_sla_score(severity, kev, reachability, exposure);
    let tier = SlaTier::from_score(score);
    let existing = store.sla_state(auth.boundary(), finding).await?;
    let anchor = existing.as_ref().map_or(anchor_detected_at, |e| {
        e.anchor_detected_at.min(anchor_detected_at)
    });
    // Preserve an existing escalation-only override when it is strictly stricter (lower enum order).
    let (effective_tier, overridden_by, override_reason) = match &existing {
        Some(prev) if prev.overridden_by.is_some() && prev.tier < tier => (
            prev.tier,
            prev.overridden_by.clone(),
            prev.override_reason.clone(),
        ),
        _ => (
            tier,
            existing.as_ref().and_then(|e| e.overridden_by.clone()),
            existing.as_ref().and_then(|e| e.override_reason.clone()),
        ),
    };
    let mut deadline_at =
        anchored_deadline(anchor, effective_tier).ok_or(SlaError::Refused("deadline-overflow"))?;
    if let Some(prev) = &existing {
        deadline_at = deadline_at.min(prev.deadline_at);
    }
    let record = SlaStateRecord {
        finding: finding.clone(),
        score,
        tier: effective_tier,
        anchor_detected_at: anchor,
        deadline_at,
        overridden_by,
        override_reason,
        updated_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::SlaManage.name(),
        finding.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("score", u64::from(score))
    .detail("tier", tier.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertSlaState(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Escalates a finding's SLA tier strictly earlier than its anchored deadline (`INV-62..63`).
pub async fn escalate_sla<S: Store>(
    store: &S,
    auth: &Authorized,
    finding: &FindingId,
    target_tier: SlaTier,
    reason: &str,
    now: UtcTimestamp,
) -> Result<SlaStateRecord, SlaError> {
    if auth.operation() != Operation::SlaManage {
        return Err(SlaError::WrongOperation {
            expected: Operation::SlaManage.name(),
            found: auth.operation().name(),
        });
    }
    if reason.trim().is_empty() {
        return Err(SlaError::Refused("override-reason-required"));
    }
    let existing = store
        .sla_state(auth.boundary(), finding)
        .await?
        .ok_or_else(|| SlaError::NotFound(format!("sla_state {finding}")))?;
    let deadline_at = validate_sla_override(
        existing.tier,
        target_tier,
        existing.deadline_at,
        existing.anchor_detected_at,
    )
    .map_err(SlaError::Refused)?;
    let record = SlaStateRecord {
        finding: finding.clone(),
        score: existing.score,
        tier: target_tier,
        anchor_detected_at: existing.anchor_detected_at,
        deadline_at,
        overridden_by: Some(auth.principal().clone()),
        override_reason: Some(redact_text(reason.trim())),
        updated_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::SlaManage.name(),
        finding.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("override_tier", target_tier.as_str())
    .detail("deadline_at", deadline_at.to_string())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertSlaState(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Records a governed human-owned accepted risk with strictly future expiry (`INV-64`).
pub async fn accept_risk<S: Store>(
    store: &S,
    auth: &Authorized,
    finding: &FindingId,
    reason: &str,
    compensating_control: &str,
    expires_at: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<RiskAcceptanceRecord, SlaError> {
    if auth.operation() != Operation::SlaManage {
        return Err(SlaError::WrongOperation {
            expected: Operation::SlaManage.name(),
            found: auth.operation().name(),
        });
    }
    if reason.trim().is_empty() || compensating_control.trim().is_empty() {
        return Err(SlaError::Refused(
            "reason-and-compensating-control-required",
        ));
    }
    if expires_at <= now {
        return Err(SlaError::Refused("expiry-must-be-in-the-future"));
    }
    let owner = store
        .principals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == auth.principal())
        .ok_or_else(|| SlaError::NotFound(format!("principal {}", auth.principal())))?;
    if owner.kind == PrincipalKind::Machine {
        return Err(SlaError::Refused("machine-actor-cannot-accept-risk"));
    }
    let stored = store
        .finding(auth.boundary(), finding)
        .await?
        .ok_or_else(|| SlaError::NotFound(format!("finding {finding}")))?;
    let id = RiskAcceptanceId::derive(&json!({
        "boundary": auth.boundary(),
        "finding": finding,
        "owner": auth.principal(),
        "expires_at": expires_at.to_string(),
        "at": now.to_string(),
    }))
    .map_err(|_| SlaError::Refused("cannot-derive-risk-acceptance-id"))?;
    let record = RiskAcceptanceRecord {
        id: id.clone(),
        finding: finding.clone(),
        owner: auth.principal().clone(),
        reason: redact_text(reason.trim()),
        compensating_control: redact_text(compensating_control.trim()),
        accepted_at: now,
        expires_at,
        expired_at: None,
    };
    let detail_jcs = corro_model::to_canonical_value_bytes(&json!({
        "risk_acceptance_id": id.as_str(),
        "expires_at": expires_at.to_string(),
    }))
    .ok()
    .and_then(|b| String::from_utf8(b).ok())
    .unwrap_or_else(|| "{}".to_owned());
    let work = UnitOfWork::new()
        .with(Write::PutRiskAcceptance(record.clone()))
        .with(Write::SetFindingRemediation {
            finding: finding.clone(),
            expected_version: stored.version,
            remediation_status: RemediationStatus::RiskAccepted,
            actor: auth.principal().clone(),
            detail_jcs,
            at: now,
        });
    let audit = AuditBuilder::new(
        auth.principal(),
        "sla.risk-accept",
        finding.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("risk_acceptance_id", id.as_str())
    .detail("expires_at", expires_at.to_string())
    .build();
    store.commit(auth.boundary(), work, audit).await?;
    Ok(record)
}

/// Automatically reopens expired risk acceptances (`INV-64`), setting remediation
/// back to `Open` and triage to `Reopened` (incrementing `reopen_count` if terminal).
pub async fn reconcile_expired_risk_acceptances<S: Store>(
    store: &S,
    auth: &Authorized,
    now: UtcTimestamp,
) -> Result<usize, SlaError> {
    if auth.operation() != Operation::SlaManage {
        return Err(SlaError::WrongOperation {
            expected: Operation::SlaManage.name(),
            found: auth.operation().name(),
        });
    }
    let all = store.risk_acceptances(auth.boundary(), None).await?;
    let mut reopened = 0_usize;
    for ra in &all {
        if ra.expired_at.is_some() || ra.expires_at > now {
            continue;
        }
        let Some(f) = store.finding(auth.boundary(), &ra.finding).await? else {
            continue;
        };
        // P5-F32: if a newer unexpired acceptance covers the same finding, expire only the stale row.
        let has_active_replacement = all.iter().any(|other| {
            other.id != ra.id
                && other.finding == ra.finding
                && other.expired_at.is_none()
                && other.expires_at > now
        });
        let mut work = UnitOfWork::new().with(Write::MarkRiskAcceptanceExpired {
            id: ra.id.clone(),
            at: now,
        });
        if !has_active_replacement {
            let cur_triage = TriageStatus::parse(&f.status).unwrap_or(TriageStatus::New);
            let mut next_ver = f.version;
            if f.remediation_status == RemediationStatus::RiskAccepted {
                work.push(Write::SetFindingRemediation {
                    finding: ra.finding.clone(),
                    expected_version: next_ver,
                    remediation_status: RemediationStatus::Open,
                    actor: auth.principal().clone(),
                    detail_jcs: r#"{"reason":"risk-acceptance-expired"}"#.to_owned(),
                    at: now,
                });
                next_ver += 1;
            }
            if cur_triage.is_terminal() {
                work.push(Write::TransitionFindingTriage {
                    finding: ra.finding.clone(),
                    expected_version: next_ver,
                    status: TriageStatus::Reopened,
                    reopen_count: f.reopen_count.saturating_add(1),
                    confirmed_by: None,
                    confirmed_confidence_bps: None,
                    actor: auth.principal().clone(),
                    event_kind: "sla.risk-acceptance-expired".to_owned(),
                    detail_jcs: r#"{"reason":"risk-acceptance-expired"}"#.to_owned(),
                    at: now,
                });
            }
            reopened += 1;
        }
        let audit = AuditBuilder::new(
            auth.principal(),
            "sla.risk-accept-expire",
            ra.finding.as_str(),
            AuditOutcome::Allowed,
            now,
        )
        .detail("risk_acceptance_id", ra.id.as_str())
        .build();
        store.commit(auth.boundary(), work, audit).await?;
    }
    Ok(reopened)
}
