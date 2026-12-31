//! Engagement lifecycle rules (INV-4) and the lifecycle service.

use corro_model::{AuditOutcome, EngagementId, EngagementStatus, UtcTimestamp};
use corro_store::{EngagementRecord, Store, StoreError, UnitOfWork, Write};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::policy::EngagementPolicy;
use crate::refusal::{Refusal, RefusalReason};
use crate::{KernelError, aup};

/// Only draft and active engagements may execute tools (INV-4).
pub const fn can_execute(status: EngagementStatus) -> bool {
    matches!(status, EngagementStatus::Draft | EngagementStatus::Active)
}

/// Result of a requested status change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The status changes.
    Changed {
        /// Previous status.
        from: EngagementStatus,
        /// New status.
        to: EngagementStatus,
    },
    /// The engagement already has that status; nothing changes and nothing is audited.
    Unchanged,
}

/// A status change outside the lifecycle graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("engagement cannot move from {from:?} to {to:?}")]
pub struct TransitionError {
    /// Current status.
    pub from: EngagementStatus,
    /// Requested status.
    pub to: EngagementStatus,
}

/// draft -> active -> completed -> archived, with direct moves to archived; archived is terminal.
pub fn transition(
    from: EngagementStatus,
    to: EngagementStatus,
) -> Result<Transition, TransitionError> {
    use EngagementStatus::{Active, Archived, Completed, Draft};
    if from == to {
        return Ok(Transition::Unchanged);
    }
    let allowed = matches!(
        (from, to),
        (Draft, Active) | (Active, Completed) | (Draft | Active | Completed, Archived)
    );
    if allowed {
        Ok(Transition::Changed { from, to })
    } else {
        Err(TransitionError { from, to })
    }
}

/// The identifier of the engagement with `slug` in `boundary`.
pub fn engagement_id(
    boundary: &corro_model::BoundaryId,
    slug: &str,
) -> Result<EngagementId, corro_model::IdError> {
    EngagementId::derive(&json!({ "boundary": boundary, "slug": slug }))
}

/// Creates a draft engagement from `policy`. Creating the same slug again with
/// the same policy returns the existing engagement and writes nothing. A
/// re-test without a bounded window is refused (INV-5), so it never exists.
pub async fn create<S: Store>(
    store: &S,
    authorized: &Authorized,
    policy: &EngagementPolicy,
    now: UtcTimestamp,
) -> Result<EngagementRecord, KernelError> {
    if authorized.operation() != Operation::EngagementCreate {
        return Err(Refusal::new(RefusalReason::PermissionDenied).into());
    }
    let boundary = authorized.boundary();
    let id = engagement_id(boundary, &policy.slug)?;
    // INV-5: a re-test without a bounded window cannot exist, so it can never run.
    if let Err(reason) = policy.check_activation() {
        let audit = AuditBuilder::new(
            authorized.principal(),
            Operation::EngagementCreate.name(),
            id.as_str(),
            AuditOutcome::Refused,
            now,
        )
        .reason(reason.code())
        .detail("slug", policy.slug.as_str())
        .detail(
            "authz_policy_sha256",
            authorized.policy_sha256().to_string(),
        )
        .build();
        let _best_effort = store.append_audit(boundary, audit).await;
        return Err(Refusal::new(reason).into());
    }
    if let Some(existing) = store.get_engagement(boundary, &id).await? {
        if existing.policy_sha256 == policy.sha256() {
            return Ok(existing);
        }
        return Err(StoreError::Conflict {
            entity: format!("engagement {}", policy.slug),
            expected: policy.sha256().to_string(),
            found: existing.policy_sha256.to_string(),
        }
        .into());
    }
    let record = EngagementRecord {
        id: id.clone(),
        slug: policy.slug.clone(),
        status: EngagementStatus::Draft,
        version: 1,
        policy_jcs: policy.canonical_text(),
        policy_sha256: policy.sha256(),
        created_at: now,
        archived_at: None,
    };
    let audit = AuditBuilder::new(
        authorized.principal(),
        Operation::EngagementCreate.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("slug", policy.slug.as_str())
    .detail("policy_sha256", policy.sha256().to_string())
    .detail(
        "authz_policy_sha256",
        authorized.policy_sha256().to_string(),
    )
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutEngagement {
                record: record.clone(),
                expected_version: None,
            }),
            audit,
        )
        .await?;
    Ok(record)
}

const fn target_status(operation: Operation) -> Option<EngagementStatus> {
    match operation {
        Operation::EngagementActivate => Some(EngagementStatus::Active),
        Operation::EngagementComplete => Some(EngagementStatus::Completed),
        Operation::EngagementArchive => Some(EngagementStatus::Archived),
        _ => None,
    }
}

/// Moves an engagement along its lifecycle with the authorised operation
/// (activate, complete or archive). Activation is a protected action: it needs
/// the current acceptable-use acceptance (INV-91) and, for a re-test, a bounded
/// window (INV-5). Refusals are audited best-effort and returned.
pub async fn change_status<S: Store>(
    store: &S,
    authorized: &Authorized,
    engagement: &EngagementId,
    now: UtcTimestamp,
) -> Result<EngagementRecord, KernelError> {
    let operation = authorized.operation();
    let Some(to) = target_status(operation) else {
        return Err(Refusal::new(RefusalReason::PermissionDenied).into());
    };
    let boundary = authorized.boundary();
    let record = store
        .get_engagement(boundary, engagement)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("engagement {engagement}")))?;
    let from = record.status;
    let refuse = |reason: RefusalReason| async move {
        let audit = AuditBuilder::new(
            authorized.principal(),
            operation.name(),
            engagement.as_str(),
            AuditOutcome::Refused,
            now,
        )
        .reason(reason.code())
        .detail("from", from.as_str())
        .detail("to", to.as_str())
        .detail(
            "authz_policy_sha256",
            authorized.policy_sha256().to_string(),
        )
        .build();
        let _best_effort = store.append_audit(boundary, audit).await;
        Err(KernelError::Refused(Refusal::new(reason)))
    };
    match transition(record.status, to) {
        Ok(Transition::Unchanged) => return Ok(record),
        Ok(Transition::Changed { .. }) => {}
        Err(_) => return refuse(RefusalReason::EngagementTransitionInvalid).await,
    }
    if to == EngagementStatus::Active {
        let acceptances = store
            .aup_acceptances(boundary, authorized.principal())
            .await?;
        if let Err(refusal) =
            aup::require_current_acceptance(&acceptances, authorized.principal(), &aup::current())
        {
            return refuse(refusal.reason()).await;
        }
        let policy = EngagementPolicy::from_canonical_json(record.policy_jcs.as_bytes())?;
        if let Err(reason) = policy.check_activation() {
            return refuse(reason).await;
        }
    }
    let audit = AuditBuilder::new(
        authorized.principal(),
        operation.name(),
        engagement.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("from", record.status.as_str())
    .detail("to", to.as_str())
    .detail(
        "authz_policy_sha256",
        authorized.policy_sha256().to_string(),
    )
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::SetEngagementStatus {
                engagement: engagement.clone(),
                expected_version: record.version,
                status: to,
                at: now,
            }),
            audit,
        )
        .await?;
    store
        .get_engagement(boundary, engagement)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("engagement {engagement}")).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_graph_matches_inv_4() {
        use EngagementStatus::{Active, Archived, Completed, Draft};
        let allowed = [
            (Draft, Active),
            (Active, Completed),
            (Draft, Archived),
            (Active, Archived),
            (Completed, Archived),
        ];
        for from in EngagementStatus::ALL {
            for to in EngagementStatus::ALL {
                let result = transition(from, to);
                if from == to {
                    assert_eq!(result, Ok(Transition::Unchanged));
                } else if allowed.contains(&(from, to)) {
                    assert_eq!(result, Ok(Transition::Changed { from, to }));
                } else {
                    assert_eq!(result, Err(TransitionError { from, to }));
                }
            }
        }
        assert!(can_execute(Draft) && can_execute(Active));
        assert!(!can_execute(Completed) && !can_execute(Archived));
    }
}
