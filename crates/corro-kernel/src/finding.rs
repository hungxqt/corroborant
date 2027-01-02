//! Findings lifecycle and shared confirmation gate (INV-1, INV-37..INV-40, INV-43, INV-54, INV-64, R-3..R-5).
//!
//! Every path that confirms a finding (initial triage confirmation, re-test
//! reproduction confirmation, and publishability checks for reports/clients)
//! flows through [`ConfirmationGate`] — there is no bypass path.

use corro_model::{
    AuditOutcome, ConfidenceBars, FindingCommentId, FindingId, FindingKind, FindingRetestId,
    PrincipalId, RemediationStatus, RetestOutcome, TriageStatus, UtcTimestamp,
    to_canonical_value_bytes,
};
use corro_store::{
    FindingCommentRecord, FindingRecord, FindingRetestRecord, PrincipalKind, PrincipalRecord,
    Store, StoreError, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};

/// Standard-class claim default confidence bar (0.75 = 7500 basis points).
pub const STANDARD_CONFIDENCE_BAR_BPS: u16 = 7_500;
/// Proof-class claim default confidence bar (0.95 = 9500 basis points).
pub const PROOF_CONFIDENCE_BAR_BPS: u16 = 9_500;
/// Maximum configurable confidence bar and deterministic proof score (0.99 = 9900 bps, INV-44).
pub const MAX_CONFIDENCE_BAR_BPS: u16 = 9_900;

/// Errors returned by finding lifecycle operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingError {
    /// Caller presented an authorization token for the wrong operation.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected operation name.
        expected: &'static str,
        /// Operation carried by the authorization token.
        found: &'static str,
    },
    /// Finding does not exist in this boundary.
    #[error("finding {0} not found")]
    NotFound(FindingId),
    /// Referenced principal does not exist in this boundary.
    #[error("principal {0} not found")]
    UnknownPrincipal(PrincipalId),
    /// Requested triage/remediation transition is forbidden by the explicit state graph (R-3).
    #[error("invalid transition from {from} to {to}")]
    InvalidTransition {
        /// Current status.
        from: String,
        /// Requested status.
        to: String,
    },
    /// Shared confirmation gate refused confirmation or publication (INV-1, INV-39, INV-40, INV-43).
    #[error("confirmation gate refused: {0}")]
    ConfirmationRefused(&'static str),
    /// Comment body or input is empty/invalid.
    #[error("invalid finding input: {0}")]
    InvalidInput(&'static str),
    /// Canonical JSON encoding or ID derivation failed.
    #[error("encoding error: {0}")]
    Encoding(String),
    /// Underlying store failure (including optimistic-concurrency conflicts).
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Shared confirmation gate decision (INV-1, INV-39, INV-40, INV-43, R-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationDecision {
    /// Distinct human verifier principal.
    pub verifier: PrincipalId,
    /// Applied effective confidence bar in basis points.
    pub applied_bar_bps: u16,
    /// Recorded confidence in basis points, when provided.
    pub confidence_bps: Option<u16>,
}

/// Single confirmation gate used by initial confirmation, re-test confirmation,
/// and publishability checks (INV-39, INV-40, INV-54).
pub struct ConfirmationGate;

impl ConfirmationGate {
    /// Evaluates whether `verifier` may confirm `finding` with optional `confidence_bps`.
    pub fn evaluate(
        finding: &FindingRecord,
        verifier: &PrincipalRecord,
        confidence_bps: Option<u16>,
        configured_proof_bar_bps: u16,
    ) -> Result<ConfirmationDecision, &'static str> {
        if verifier.kind == PrincipalKind::Machine {
            return Err("machine-actor-cannot-confirm");
        }
        if finding.proposed_by.as_ref() == Some(&verifier.id) {
            return Err("self-confirmation-forbidden");
        }
        let Some(kind) = FindingKind::parse(&finding.kind) else {
            return Err("unknown-finding-kind");
        };
        if kind.is_display_only() {
            return Err("display-only-finding-kind");
        }
        if !(PROOF_CONFIDENCE_BAR_BPS..=MAX_CONFIDENCE_BAR_BPS).contains(&configured_proof_bar_bps)
        {
            return Err("invalid-confidence-bar");
        }
        let requires_proof = finding.proposed_by_machine || kind.requires_proof_bar();
        let applied_bar_bps = if requires_proof {
            configured_proof_bar_bps
        } else {
            STANDARD_CONFIDENCE_BAR_BPS
        };
        if requires_proof {
            let Some(score) = confidence_bps else {
                return Err("confidence-below-proof-bar");
            };
            if score > MAX_CONFIDENCE_BAR_BPS {
                return Err("confidence-out-of-range");
            }
            if score < applied_bar_bps {
                return Err("confidence-below-proof-bar");
            }
        } else if let Some(score) = confidence_bps
            && score > MAX_CONFIDENCE_BAR_BPS
        {
            return Err("confidence-out-of-range");
        }
        Ok(ConfirmationDecision {
            verifier: verifier.id.clone(),
            applied_bar_bps,
            confidence_bps,
        })
    }

    /// Returns whether a persisted finding may be exposed to clients or rendered in reports
    /// (INV-39, INV-54) under default confidence bars.
    pub fn is_publishable(finding: &FindingRecord) -> bool {
        Self::is_publishable_with_bars(finding, ConfidenceBars::default())
    }

    /// Returns whether a persisted finding may be exposed to clients or rendered in reports
    /// under `bars` (`INV-39`, `INV-44`, `INV-54`, `P5-F04`). Applies the exact same
    /// kind/self-confirm/proof-bar predicates as [`Self::evaluate`].
    pub fn is_publishable_with_bars(finding: &FindingRecord, bars: ConfidenceBars) -> bool {
        if !matches!(
            TriageStatus::parse(&finding.status),
            Some(TriageStatus::Confirmed | TriageStatus::Remediated)
        ) {
            return false;
        }
        let Some(kind) = FindingKind::parse(&finding.kind) else {
            return false;
        };
        if kind.is_display_only() {
            return false;
        }
        let Some(ref confirmed_by) = finding.confirmed_by else {
            return false;
        };
        if finding.proposed_by.as_ref() == Some(confirmed_by) {
            return false;
        }
        if finding.proposed_by_machine || kind.requires_proof_bar() {
            finding
                .confirmed_confidence_bps
                .is_some_and(|bps| (bars.proof_bps..=MAX_CONFIDENCE_BAR_BPS).contains(&bps))
        } else {
            true
        }
    }
}

fn require_op(auth: &Authorized, expected: Operation) -> Result<(), FindingError> {
    if auth.operation() == expected {
        Ok(())
    } else {
        Err(FindingError::WrongOperation {
            expected: expected.name(),
            found: auth.operation().name(),
        })
    }
}

async fn load_principal<S: Store>(
    store: &S,
    boundary: &corro_model::BoundaryId,
    principal: &PrincipalId,
) -> Result<PrincipalRecord, FindingError> {
    store
        .principals(boundary)
        .await?
        .into_iter()
        .find(|p| &p.id == principal)
        .ok_or_else(|| FindingError::UnknownPrincipal(principal.clone()))
}

fn jcs_string(value: &serde_json::Value) -> Result<String, FindingError> {
    let bytes =
        to_canonical_value_bytes(value).map_err(|e| FindingError::Encoding(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| FindingError::Encoding(e.to_string()))
}

fn sanitize_note(note: Option<&str>) -> Option<String> {
    note.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(corro_model::redact::redact_text)
}

/// Transitions a finding's triage status along the closed state graph with
/// optimistic concurrency and atomic audit (INV-37, INV-38, INV-39, INV-52).
///
/// Transitioning to [`TriageStatus::Confirmed`] requires `Operation::FindingsConfirm`
/// and passes [`ConfirmationGate::evaluate`].
#[allow(clippy::too_many_arguments)]
pub async fn transition_triage<S: Store>(
    store: &S,
    auth: &Authorized,
    finding_id: &FindingId,
    expected_version: u64,
    next_status: TriageStatus,
    confidence_bps: Option<u16>,
    note: Option<&str>,
    now: UtcTimestamp,
) -> Result<FindingRecord, FindingError> {
    let bars = store
        .confidence_bar_audits(auth.boundary())
        .await?
        .last()
        .and_then(|entry| {
            ConfidenceBars::validate(entry.standard_bps, entry.proof_bps, entry.deterministic_bps)
                .ok()
        })
        .unwrap_or_default();
    transition_triage_with_bars(
        store,
        auth,
        finding_id,
        expected_version,
        next_status,
        confidence_bps,
        bars,
        note,
        now,
    )
    .await
}

/// Transitions a finding's triage status using explicit deployment [`ConfidenceBars`] (`INV-44`, `P5-F04`, `P5-F20`).
#[allow(clippy::too_many_arguments)]
pub async fn transition_triage_with_bars<S: Store>(
    store: &S,
    auth: &Authorized,
    finding_id: &FindingId,
    expected_version: u64,
    next_status: TriageStatus,
    confidence_bps: Option<u16>,
    bars: ConfidenceBars,
    note: Option<&str>,
    now: UtcTimestamp,
) -> Result<FindingRecord, FindingError> {
    let expected_op = if next_status == TriageStatus::Confirmed {
        Operation::FindingsConfirm
    } else {
        Operation::FindingsTriage
    };
    require_op(auth, expected_op)?;
    let boundary = auth.boundary();
    let current = store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))?;
    let current_status =
        TriageStatus::parse(&current.status).ok_or_else(|| FindingError::InvalidTransition {
            from: current.status.clone(),
            to: next_status.to_string(),
        })?;
    if !current_status.can_transition_to(next_status) {
        return Err(FindingError::InvalidTransition {
            from: current_status.to_string(),
            to: next_status.to_string(),
        });
    }
    let (confirmed_by, confirmed_confidence_bps, applied_bar) = if next_status
        == TriageStatus::Confirmed
    {
        let verifier = load_principal(store, boundary, auth.principal()).await?;
        let decision =
            ConfirmationGate::evaluate(&current, &verifier, confidence_bps, bars.proof_bps)
                .map_err(FindingError::ConfirmationRefused)?;
        (
            Some(decision.verifier),
            decision.confidence_bps,
            Some(decision.applied_bar_bps),
        )
    } else if matches!(
        next_status,
        TriageStatus::AcceptedNotAProblem | TriageStatus::NotReproduced | TriageStatus::Reopened
    ) {
        (None, None, None)
    } else {
        (
            current.confirmed_by.clone(),
            current.confirmed_confidence_bps,
            None,
        )
    };
    let reopen_count = if current_status.increments_reopen(next_status) {
        current.reopen_count.saturating_add(1)
    } else {
        current.reopen_count
    };
    let clean_note = sanitize_note(note);
    let detail_jcs = jcs_string(&json!({
        "applied_bar_bps": applied_bar,
        "confidence_bps": confirmed_confidence_bps,
        "note": clean_note,
        "reopen_count": reopen_count,
    }))?;
    let audit = AuditBuilder::new(
        auth.principal(),
        expected_op.name(),
        finding_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("from", current_status.as_str())
    .detail("to", next_status.as_str())
    .detail("expected_version", expected_version)
    .detail("reopen_count", reopen_count)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::TransitionFindingTriage {
                finding: finding_id.clone(),
                expected_version,
                status: next_status,
                reopen_count,
                confirmed_by,
                confirmed_confidence_bps,
                actor: auth.principal().clone(),
                event_kind: "triage.transition".to_owned(),
                detail_jcs,
                at: now,
            }),
            audit,
        )
        .await?;
    store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))
}

/// Updates a finding's independent remediation status (INV-64).
pub async fn set_remediation<S: Store>(
    store: &S,
    auth: &Authorized,
    finding_id: &FindingId,
    expected_version: u64,
    next: RemediationStatus,
    note: Option<&str>,
    now: UtcTimestamp,
) -> Result<FindingRecord, FindingError> {
    require_op(auth, Operation::FindingsRemediate)?;
    if next == RemediationStatus::RiskAccepted {
        return Err(FindingError::ConfirmationRefused("use-sla-accept-risk"));
    }
    let boundary = auth.boundary();
    let current = store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))?;
    if !current.remediation_status.can_transition_to(next) {
        return Err(FindingError::InvalidTransition {
            from: current.remediation_status.to_string(),
            to: next.to_string(),
        });
    }
    let detail_jcs = jcs_string(&json!({ "note": sanitize_note(note) }))?;
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::FindingsRemediate.name(),
        finding_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("from", current.remediation_status.as_str())
    .detail("to", next.as_str())
    .detail("expected_version", expected_version)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::SetFindingRemediation {
                finding: finding_id.clone(),
                expected_version,
                remediation_status: next,
                actor: auth.principal().clone(),
                detail_jcs,
                at: now,
            }),
            audit,
        )
        .await?;
    store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))
}

/// Assigns or unassigns a finding to an existing principal in the same boundary.
pub async fn assign<S: Store>(
    store: &S,
    auth: &Authorized,
    finding_id: &FindingId,
    expected_version: u64,
    assignee: Option<PrincipalId>,
    now: UtcTimestamp,
) -> Result<FindingRecord, FindingError> {
    require_op(auth, Operation::FindingsAssign)?;
    let boundary = auth.boundary();
    if let Some(ref target) = assignee {
        let _ = load_principal(store, boundary, target).await?;
    }
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::FindingsAssign.name(),
        finding_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("assignee", assignee.as_ref().map(PrincipalId::as_str))
    .detail("expected_version", expected_version)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::AssignFinding {
                finding: finding_id.clone(),
                expected_version,
                assignee,
                actor: auth.principal().clone(),
                at: now,
            }),
            audit,
        )
        .await?;
    store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))
}

/// Appends an immutable redacted comment on a finding.
pub async fn add_comment<S: Store>(
    store: &S,
    auth: &Authorized,
    finding_id: &FindingId,
    raw_body: &str,
    now: UtcTimestamp,
) -> Result<FindingCommentRecord, FindingError> {
    require_op(auth, Operation::FindingsComment)?;
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return Err(FindingError::InvalidInput("comment body cannot be empty"));
    }
    let boundary = auth.boundary();
    let _ = store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))?;
    let body = corro_model::redact::redact_text(trimmed);
    let id = FindingCommentId::derive(&json!({
        "boundary": boundary,
        "finding": finding_id,
        "author": auth.principal(),
        "body": body,
        "created_at": now.to_string(),
    }))
    .map_err(|e| FindingError::Encoding(e.to_string()))?;
    let record = FindingCommentRecord {
        id: id.clone(),
        finding: finding_id.clone(),
        author: auth.principal().clone(),
        body,
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::FindingsComment.name(),
        finding_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("comment_id", id.as_str())
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::AddFindingComment(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Records an individual re-test outcome (INV-40, R-4, R-5).
///
/// A `Reproduced` outcome ALWAYS passes [`ConfirmationGate::evaluate`] — the
/// exact same confirmation gate used for initial confirmation — before setting
/// status to `Confirmed` (from live state) or `Reopened` (from terminal state,
/// incrementing `reopen_count`). `NotReproduced` transitions to its own
/// distinct status (`not-reproduced`), never to `accepted-not-a-problem` (R-5).
#[allow(clippy::too_many_arguments)]
pub async fn record_retest<S: Store>(
    store: &S,
    auth: &Authorized,
    finding_id: &FindingId,
    expected_version: u64,
    outcome: RetestOutcome,
    confidence_bps: Option<u16>,
    evidence_seq: Option<u64>,
    note: Option<&str>,
    now: UtcTimestamp,
) -> Result<(FindingRetestRecord, FindingRecord), FindingError> {
    // INV-40 / R-4: confirming a reproduced finding requires the exact same
    // confirmation permission (Operation::FindingsConfirm) as initial confirmation.
    let expected_op = if outcome == RetestOutcome::Reproduced {
        Operation::FindingsConfirm
    } else {
        Operation::FindingsRetest
    };
    require_op(auth, expected_op)?;
    let boundary = auth.boundary();
    let current = store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))?;
    let current_status =
        TriageStatus::parse(&current.status).ok_or_else(|| FindingError::InvalidTransition {
            from: current.status.clone(),
            to: outcome.to_string(),
        })?;

    let (target_status, confirmed_by, confirmed_confidence_bps, applied_bar) = match outcome {
        RetestOutcome::Remediated => {
            if !current_status.can_transition_to(TriageStatus::Remediated) {
                return Err(FindingError::InvalidTransition {
                    from: current_status.to_string(),
                    to: TriageStatus::Remediated.to_string(),
                });
            }
            (Some(TriageStatus::Remediated), None, None, None)
        }
        RetestOutcome::NotReproduced => {
            if !current_status.can_transition_to(TriageStatus::NotReproduced) {
                return Err(FindingError::InvalidTransition {
                    from: current_status.to_string(),
                    to: TriageStatus::NotReproduced.to_string(),
                });
            }
            (Some(TriageStatus::NotReproduced), None, None, None)
        }
        RetestOutcome::Reproduced => {
            let verifier = load_principal(store, boundary, auth.principal()).await?;
            let decision = ConfirmationGate::evaluate(
                &current,
                &verifier,
                confidence_bps,
                PROOF_CONFIDENCE_BAR_BPS,
            )
            .map_err(FindingError::ConfirmationRefused)?;
            // If already Confirmed, record the retest and refreshed verifier metadata
            // without attempting a forbidden Confirmed -> Confirmed self-transition.
            let next = if current_status == TriageStatus::Confirmed {
                None
            } else if current_status.is_terminal() {
                Some(TriageStatus::Reopened)
            } else {
                Some(TriageStatus::Confirmed)
            };
            (
                next,
                Some(decision.verifier),
                decision.confidence_bps,
                Some(decision.applied_bar_bps),
            )
        }
    };
    let new_reopen_count = target_status.map(|next| {
        if current_status.increments_reopen(next) {
            current.reopen_count.saturating_add(1)
        } else {
            current.reopen_count
        }
    });
    let clean_note = sanitize_note(note);
    let id = FindingRetestId::derive(&json!({
        "boundary": boundary,
        "finding": finding_id,
        "actor": auth.principal(),
        "outcome": outcome.as_str(),
        "expected_version": expected_version,
        "recorded_at": now.to_string(),
    }))
    .map_err(|e| FindingError::Encoding(e.to_string()))?;
    let retest = FindingRetestRecord {
        id: id.clone(),
        finding: finding_id.clone(),
        actor: auth.principal().clone(),
        outcome,
        confidence_bps,
        evidence_seq,
        note: clean_note.clone(),
        recorded_at: now,
    };
    let detail_jcs = jcs_string(&json!({
        "outcome": outcome.as_str(),
        "retest_id": id.as_str(),
        "applied_bar_bps": applied_bar,
        "note": clean_note,
    }))?;
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::FindingsRetest.name(),
        finding_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("retest_id", id.as_str())
    .detail("outcome", outcome.as_str())
    .detail("expected_version", expected_version)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::RecordFindingRetest {
                retest: retest.clone(),
                expected_version,
                new_triage_status: target_status,
                new_reopen_count,
                confirmed_by,
                confirmed_confidence_bps,
                detail_jcs,
            }),
            audit,
        )
        .await?;
    let updated = store
        .finding(boundary, finding_id)
        .await?
        .ok_or_else(|| FindingError::NotFound(finding_id.clone()))?;
    Ok((retest, updated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use corro_model::{EngagementId, FindingClass, ScanRunId};

    fn principal(seed: &str, kind: PrincipalKind) -> PrincipalRecord {
        PrincipalRecord {
            id: PrincipalId::derive(&json!({"k": seed})).unwrap(),
            kind,
            display_name: seed.to_owned(),
            created_at: UtcTimestamp::EPOCH,
        }
    }

    fn base_finding(kind: &str, proposed_by: Option<PrincipalId>, machine: bool) -> FindingRecord {
        let eng = EngagementId::derive(&json!({"e": "1"})).unwrap();
        let run = ScanRunId::derive(&json!({"r": "1"})).unwrap();
        FindingRecord {
            id: FindingId::derive(&json!({"f": "1"})).unwrap(),
            engagement: eng,
            dedup_key: "dep:a@1".to_owned(),
            kind: kind.to_owned(),
            status: "new".to_owned(),
            first_seen_run: run.clone(),
            last_seen_run: run,
            version: 1,
            class: FindingClass::ActionableThirdParty,
            remediation_status: RemediationStatus::Open,
            reopen_count: 0,
            assignee: None,
            proposed_by,
            proposed_by_machine: machine,
            confirmed_by: None,
            confirmed_confidence_bps: None,
            priority_score: 50,
            updated_at: None,
        }
    }

    #[test]
    fn confirmation_gate_enforces_sod_machine_ban_kind_and_proof_bar() {
        let alice = principal("alice", PrincipalKind::Human);
        let bob = principal("bob", PrincipalKind::Human);
        let bot = principal("bot", PrincipalKind::Machine);

        // Machine cannot confirm (INV-1).
        let f = base_finding("dependency", Some(alice.id.clone()), false);
        assert_eq!(
            ConfirmationGate::evaluate(&f, &bot, Some(9900), PROOF_CONFIDENCE_BAR_BPS),
            Err("machine-actor-cannot-confirm")
        );

        // Self-confirmation forbidden (INV-1, INV-43).
        assert_eq!(
            ConfirmationGate::evaluate(&f, &alice, Some(9900), PROOF_CONFIDENCE_BAR_BPS),
            Err("self-confirmation-forbidden")
        );

        // Distinct human succeeds for dependency.
        assert!(ConfirmationGate::evaluate(&f, &bob, None, PROOF_CONFIDENCE_BAR_BPS).is_ok());

        // Display-only and unknown kinds always refused (INV-39).
        let disp = base_finding("imported-display-only", None, false);
        assert_eq!(
            ConfirmationGate::evaluate(&disp, &bob, Some(9900), PROOF_CONFIDENCE_BAR_BPS),
            Err("display-only-finding-kind")
        );
        let unknown = base_finding("exotic-unregistered", None, false);
        assert_eq!(
            ConfirmationGate::evaluate(&unknown, &bob, Some(9900), PROOF_CONFIDENCE_BAR_BPS),
            Err("unknown-finding-kind")
        );

        // Machine-proposed or exploitation findings require proof bar >= 9500 bps (INV-39, INV-44).
        let exploit = base_finding("exploitation", Some(bot.id.clone()), true);
        assert_eq!(
            ConfirmationGate::evaluate(&exploit, &bob, Some(9499), PROOF_CONFIDENCE_BAR_BPS),
            Err("confidence-below-proof-bar")
        );
        assert_eq!(
            ConfirmationGate::evaluate(&exploit, &bob, None, PROOF_CONFIDENCE_BAR_BPS),
            Err("confidence-below-proof-bar")
        );
        assert!(
            ConfirmationGate::evaluate(&exploit, &bob, Some(9500), PROOF_CONFIDENCE_BAR_BPS)
                .is_ok()
        );
        assert_eq!(
            ConfirmationGate::evaluate(&exploit, &bob, Some(10000), PROOF_CONFIDENCE_BAR_BPS),
            Err("confidence-out-of-range")
        );

        // Publishability mirrors ConfirmationGate exactly (INV-39, INV-54).
        let mut confirmed = exploit.clone();
        confirmed.status = "confirmed".to_owned();
        confirmed.confirmed_by = Some(bob.id.clone());
        confirmed.confirmed_confidence_bps = Some(9499);
        assert!(!ConfirmationGate::is_publishable(&confirmed));
        confirmed.confirmed_confidence_bps = Some(9500);
        assert!(ConfirmationGate::is_publishable(&confirmed));
        confirmed.kind = "imported-display-only".to_owned();
        assert!(!ConfirmationGate::is_publishable(&confirmed));
    }
}
