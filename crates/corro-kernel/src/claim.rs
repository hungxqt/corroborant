//! Bounded AI claim lifecycle (`Propose -> Verify -> Confirm`), basis-point
//! confidence bar enforcement, and non-retroactive audited threshold updates
//! (`P1.7`, `INV-1`, `INV-42..INV-45`, `R-17`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use corro_model::{
    AuditOutcome, ClaimId, ClaimPayload, ClaimStatus, ConfidenceBars, EngagementId, PrincipalId,
    UtcTimestamp, is_restricted_source_path, redact_text,
};
use corro_store::{
    ClaimRecord, ClaimVerdictRecord, ConfidenceBarAuditRecord, PrincipalKind, Store, StoreError,
    UnitOfWork, Write,
};

/// Errors from claim lifecycle operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimError {
    /// Wrong operation token presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Claim payload failed strict validation (`INV-45`).
    #[error("invalid claim payload: {0}")]
    InvalidPayload(&'static str),
    /// Referenced claim or principal was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Separation-of-duties or machine-actor refusal (`INV-1`, `INV-43`).
    #[error("claim governance refused: {0}")]
    Refused(&'static str),
    /// Restricted source path referenced in claim payload (`INV-36`).
    #[error("restricted source material refused: {0}")]
    RestrictedSource(String),
    /// Store failure (including status conflicts).
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn check_no_restricted_paths(payload: &ClaimPayload) -> Result<(), ClaimError> {
    if let ClaimPayload::StaticAnalysis { path, .. } = payload
        && is_restricted_source_path(path)
    {
        return Err(ClaimError::RestrictedSource(path.clone()));
    }
    Ok(())
}

fn redact_payload(payload: ClaimPayload) -> ClaimPayload {
    match payload {
        ClaimPayload::Reachability {
            finding_id,
            purl,
            verdict,
            rationale,
        } => ClaimPayload::Reachability {
            finding_id,
            purl,
            verdict,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::StaticAnalysis {
            rule_id,
            path,
            line,
            rationale,
        } => ClaimPayload::StaticAnalysis {
            rule_id,
            path,
            line,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::DynamicAnalysis {
            finding_id,
            evidence_seq,
            rationale,
        } => ClaimPayload::DynamicAnalysis {
            finding_id,
            evidence_seq,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::ThreatAssessment {
            finding_id,
            subject,
            rationale,
        } => ClaimPayload::ThreatAssessment {
            finding_id,
            subject: redact_text(&subject),
            rationale: redact_text(&rationale),
        },
        ClaimPayload::SeverityChange {
            finding_id,
            proposed_severity,
            rationale,
        } => ClaimPayload::SeverityChange {
            finding_id,
            proposed_severity,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::ClaimReview {
            target_claim_id,
            stance,
            rationale,
        } => ClaimPayload::ClaimReview {
            target_claim_id,
            stance,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::VexJustification {
            finding_id,
            status,
            justification,
            rationale,
        } => ClaimPayload::VexJustification {
            finding_id,
            status,
            justification,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::RiskSummary {
            engagement_id,
            summary,
        } => ClaimPayload::RiskSummary {
            engagement_id,
            summary: redact_text(&summary),
        },
        ClaimPayload::CorrelationNote {
            primary_finding_id,
            related_finding_id,
            rationale,
        } => ClaimPayload::CorrelationNote {
            primary_finding_id,
            related_finding_id,
            rationale: redact_text(&rationale),
        },
        ClaimPayload::InvestigationNote { finding_id, note } => ClaimPayload::InvestigationNote {
            finding_id,
            note: redact_text(&note),
        },
    }
}

/// Proposes a closed typed claim pinned to `engagement` (`INV-42`, `INV-45`).
pub async fn propose_claim<S: Store>(
    store: &S,
    auth: &Authorized,
    engagement: &EngagementId,
    payload: ClaimPayload,
    proposer_is_machine: bool,
    now: UtcTimestamp,
) -> Result<ClaimRecord, ClaimError> {
    if auth.operation() != Operation::ClaimPropose {
        return Err(ClaimError::WrongOperation {
            expected: Operation::ClaimPropose.name(),
            found: auth.operation().name(),
        });
    }
    propose_claim_inner(
        store,
        auth.boundary(),
        auth.principal(),
        engagement,
        payload,
        proposer_is_machine,
        now,
    )
    .await
}

/// Shared proposal entry point used by both authorized CLI/API and engagement-pinned MCP host.
pub async fn propose_claim_inner<S: Store>(
    store: &S,
    boundary: &corro_model::BoundaryId,
    proposer: &PrincipalId,
    engagement: &EngagementId,
    payload: ClaimPayload,
    caller_marks_machine: bool,
    now: UtcTimestamp,
) -> Result<ClaimRecord, ClaimError> {
    payload.validate().map_err(ClaimError::InvalidPayload)?;
    check_no_restricted_paths(&payload)?;
    let redacted = redact_payload(payload);
    if store.get_engagement(boundary, engagement).await?.is_none() {
        return Err(ClaimError::NotFound(format!("engagement {engagement}")));
    }
    // Monotonic taint: a Machine principal can never downgrade to false, and an untrusted
    // entry point such as the MCP host (`caller_marks_machine = true`) always marks the
    // claim machine-proposed even when running under a human operator's local credentials.
    let proposer_rec = store
        .principals(boundary)
        .await?
        .into_iter()
        .find(|p| &p.id == proposer)
        .ok_or_else(|| ClaimError::NotFound(format!("principal {proposer}")))?;
    let proposer_is_machine = caller_marks_machine || proposer_rec.kind == PrincipalKind::Machine;
    let id = redacted
        .derive_id(engagement, proposer.as_str())
        .map_err(|_| ClaimError::InvalidPayload("cannot derive claim id"))?;
    let payload_jcs = redacted
        .canonical_jcs()
        .map_err(|_| ClaimError::InvalidPayload("cannot canonicalize claim payload"))?;
    let record = ClaimRecord {
        id: id.clone(),
        engagement: engagement.clone(),
        kind: redacted.kind_name().to_owned(),
        claim_class: redacted.claim_class(),
        payload_jcs,
        proposer: proposer.clone(),
        proposer_is_machine,
        status: ClaimStatus::Proposed,
        created_at: now,
    };
    let audit = AuditBuilder::new(
        proposer,
        Operation::ClaimPropose.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("engagement_id", engagement.as_str())
    .detail("kind", record.kind.as_str())
    .detail("proposer_is_machine", proposer_is_machine)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutClaim(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Independently verifies a proposed claim (`INV-42..INV-44`).
/// Enforces `verifier != proposer`, compares against `bars.bar_for(claim.claim_class)`,
/// and stamps `applied_threshold_bps` permanently on the verdict.
pub async fn verify_claim<S: Store>(
    store: &S,
    auth: &Authorized,
    claim_id: &ClaimId,
    confidence_bps: u16,
    bars: ConfidenceBars,
    rationale: &str,
    now: UtcTimestamp,
) -> Result<ClaimVerdictRecord, ClaimError> {
    if auth.operation() != Operation::ClaimVerify {
        return Err(ClaimError::WrongOperation {
            expected: Operation::ClaimVerify.name(),
            found: auth.operation().name(),
        });
    }
    if confidence_bps > crate::finding::MAX_CONFIDENCE_BAR_BPS {
        return Err(ClaimError::InvalidPayload("confidence_bps must be <= 9900"));
    }
    if rationale.trim().is_empty() {
        return Err(ClaimError::InvalidPayload(
            "verification rationale required",
        ));
    }
    let claim = store
        .get_claim(auth.boundary(), claim_id)
        .await?
        .ok_or_else(|| ClaimError::NotFound(format!("claim {claim_id}")))?;
    if auth.principal() == &claim.proposer {
        return Err(ClaimError::Refused("self-verification-forbidden"));
    }
    let principal = store
        .principals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == auth.principal())
        .ok_or_else(|| ClaimError::NotFound(format!("principal {}", auth.principal())))?;
    if principal.kind == PrincipalKind::Machine {
        return Err(ClaimError::Refused("machine-actor-cannot-verify"));
    }

    let threshold = bars.bar_for(claim.claim_class);
    let decision = if confidence_bps >= threshold {
        ClaimStatus::Verified
    } else {
        ClaimStatus::Rejected
    };
    let verdict = ClaimVerdictRecord {
        claim: claim_id.clone(),
        seq: 0, // Assigned transactionally by store.
        verifier: auth.principal().clone(),
        decision,
        confidence_bps,
        applied_threshold_bps: threshold,
        rationale: redact_text(rationale.trim()),
        decided_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ClaimVerify.name(),
        claim_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("decision", decision.as_str())
    .detail("confidence_bps", u64::from(confidence_bps))
    .detail("applied_threshold_bps", u64::from(threshold))
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::RecordClaimVerdict {
                verdict: verdict.clone(),
                expected_status: ClaimStatus::Proposed,
            }),
            audit,
        )
        .await?;
    Ok(verdict)
}

/// Human-only confirmation of a verified claim (`INV-1`, `INV-42`, `INV-43`).
pub async fn confirm_claim<S: Store>(
    store: &S,
    auth: &Authorized,
    claim_id: &ClaimId,
    rationale: &str,
    now: UtcTimestamp,
) -> Result<ClaimVerdictRecord, ClaimError> {
    if auth.operation() != Operation::ClaimConfirm {
        return Err(ClaimError::WrongOperation {
            expected: Operation::ClaimConfirm.name(),
            found: auth.operation().name(),
        });
    }
    if rationale.trim().is_empty() {
        return Err(ClaimError::InvalidPayload(
            "confirmation rationale required",
        ));
    }
    let claim = store
        .get_claim(auth.boundary(), claim_id)
        .await?
        .ok_or_else(|| ClaimError::NotFound(format!("claim {claim_id}")))?;
    if auth.principal() == &claim.proposer {
        return Err(ClaimError::Refused("self-confirmation-forbidden"));
    }
    let principal = store
        .principals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == auth.principal())
        .ok_or_else(|| ClaimError::NotFound(format!("principal {}", auth.principal())))?;
    if principal.kind != PrincipalKind::Human && principal.kind != PrincipalKind::DeploymentOperator
    {
        return Err(ClaimError::Refused("machine-actor-cannot-confirm"));
    }
    let prior = store.claim_verdicts(auth.boundary(), claim_id).await?;
    let last_verified = prior
        .iter()
        .rev()
        .find(|v| v.decision == ClaimStatus::Verified)
        .ok_or(ClaimError::Refused("claim-not-verified"))?;
    let verdict = ClaimVerdictRecord {
        claim: claim_id.clone(),
        seq: 0,
        verifier: auth.principal().clone(),
        decision: ClaimStatus::Confirmed,
        confidence_bps: last_verified.confidence_bps,
        applied_threshold_bps: last_verified.applied_threshold_bps,
        rationale: redact_text(rationale.trim()),
        decided_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ClaimConfirm.name(),
        claim_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail(
        "applied_threshold_bps",
        u64::from(verdict.applied_threshold_bps),
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::RecordClaimVerdict {
                verdict: verdict.clone(),
                expected_status: ClaimStatus::Verified,
            }),
            audit,
        )
        .await?;
    Ok(verdict)
}

/// Raises deployment confidence threshold bars with audit (`INV-44`).
/// Explicitly non-retroactive: prior confirmed verdicts retain their original
/// `applied_threshold_bps`.
pub async fn raise_confidence_bars<S: Store>(
    store: &S,
    auth: &Authorized,
    _caller_current: ConfidenceBars,
    next: ConfidenceBars,
    reason: &str,
    now: UtcTimestamp,
) -> Result<ConfidenceBarAuditRecord, ClaimError> {
    if auth.operation() != Operation::ConfidenceManage {
        return Err(ClaimError::WrongOperation {
            expected: Operation::ConfidenceManage.name(),
            found: auth.operation().name(),
        });
    }
    if reason.trim().is_empty() {
        return Err(ClaimError::InvalidPayload("reason required"));
    }
    ConfidenceBars::validate(next.standard_bps, next.proof_bps, next.deterministic_bps)
        .map_err(ClaimError::InvalidPayload)?;
    let current = store
        .confidence_bar_audits(auth.boundary())
        .await?
        .last()
        .and_then(|entry| {
            ConfidenceBars::validate(entry.standard_bps, entry.proof_bps, entry.deterministic_bps)
                .ok()
        })
        .unwrap_or_default();
    if next.standard_bps < current.standard_bps
        || next.proof_bps < current.proof_bps
        || next.deterministic_bps < current.deterministic_bps
    {
        return Err(ClaimError::Refused("confidence-bars-raise-only"));
    }
    let entry = ConfidenceBarAuditRecord {
        seq: 0,
        standard_bps: next.standard_bps,
        proof_bps: next.proof_bps,
        deterministic_bps: next.deterministic_bps,
        changed_by: auth.principal().clone(),
        reason: redact_text(reason.trim()),
        changed_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ConfidenceManage.name(),
        auth.boundary().as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("standard_bps", u64::from(next.standard_bps))
    .detail("proof_bps", u64::from(next.proof_bps))
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutConfidenceBarAudit(entry.clone())),
            audit,
        )
        .await?;
    Ok(entry)
}
