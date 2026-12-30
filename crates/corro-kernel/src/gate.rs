//! The single ordered execution gate (INV-9) that mints [`Permit`]s.
//!
//! Authorisation (INV-89) and acceptable use (INV-91) come first: `admit`
//! takes an [`Authorization`] that has passed the acceptable-use check. Then:
//! 1 lifecycle, 2 window (± skew), 3 scope (skipped for artifacts), 4a tool
//! family, 4b blackout (widened by skew), 5 sandbox and limits, 6 audit of the
//! allow. The first failing step refuses. A refusal is returned whether or not
//! its own audit write succeeds (INV-10); an allow that cannot be audited is
//! refused with `audit-unavailable`.

use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, PrincipalId, UtcTimestamp,
};
use corro_store::{EngagementRecord, Store, UnitOfWork};
use serde_json::json;

use crate::action::{Action, tool_family_of};
use crate::authz::Authorization;
use crate::engagement::can_execute;
use crate::permit::Permit;
use crate::policy::{EngagementPolicy, PolicyError};
use crate::refusal::{Refusal, RefusalReason};
use crate::roe::RulesOfEngagement;
use crate::scope::{Scope, ScopeDecision, Target};
use crate::window::{AuthorizationWindow, SkewTolerance};

/// What the gate knows about the engagement at decision time.
#[derive(Debug, Clone)]
pub struct EngagementSnapshot {
    /// Engagement identifier.
    pub id: EngagementId,
    /// Lifecycle status.
    pub status: EngagementStatus,
    /// Authorisation window.
    pub window: AuthorizationWindow,
    /// Scope.
    pub scope: Scope,
    /// Rules of engagement.
    pub roe: RulesOfEngagement,
}

impl EngagementSnapshot {
    /// The snapshot of a stored engagement (its policy is re-decoded).
    pub fn from_record(record: &EngagementRecord) -> Result<Self, PolicyError> {
        let policy = EngagementPolicy::from_canonical_json(record.policy_jcs.as_bytes())?;
        Ok(Self {
            id: record.id.clone(),
            status: record.status,
            window: policy.window,
            scope: policy.scope,
            roe: policy.roe,
        })
    }
}

/// How a request names what it touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetBinding {
    /// A live target; the scope step applies.
    Live(Target),
    /// An uploaded artifact; the scope step is skipped, every other step applies.
    Artifact(Target),
}

impl TargetBinding {
    /// The bound target.
    pub fn target(&self) -> &Target {
        match self {
            Self::Live(target) | Self::Artifact(target) => target,
        }
    }
}

/// Whether the sandbox and its resource limits can be established (INV-12, INV-13).
pub trait SandboxProbe {
    /// The refusal reason when the sandbox cannot be established.
    fn probe(&self) -> Result<(), RefusalReason>;
}

/// One gate decision, as written to the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateDecision {
    /// The authorised principal.
    pub actor: PrincipalId,
    /// Engagement.
    pub engagement: EngagementId,
    /// Action name.
    pub action: &'static str,
    /// The bound target.
    pub target: Target,
    /// Whether the target is an artifact.
    pub artifact: bool,
    /// Decision time.
    pub decided_at: UtcTimestamp,
    /// `None` for an allow.
    pub refusal: Option<RefusalReason>,
}

impl GateDecision {
    /// The audit entry for this decision (action `gate.admit`).
    pub fn audit_draft(&self) -> AuditDraft {
        let outcome = if self.refusal.is_some() {
            AuditOutcome::Refused
        } else {
            AuditOutcome::Allowed
        };
        let draft = AuditDraft::new(
            self.actor.clone(),
            "gate.admit",
            self.engagement.as_str(),
            outcome,
            self.decided_at,
        )
        .with_details(json!({
            "action": self.action,
            "target": self.target.to_string(),
            "binding": if self.artifact { "artifact" } else { "live" },
        }));
        match self.refusal {
            Some(reason) => draft.with_reason(reason.code()),
            None => draft,
        }
    }
}

/// The audit backend could not commit the record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit record could not be committed: {0}")]
pub struct AuditFailure(pub String);

/// The gate's audit port (INV-10).
pub trait GateAudit {
    /// Durably records an allow and returns its audit sequence number; failure refuses the action.
    fn record_allow(
        &mut self,
        decision: &GateDecision,
    ) -> impl Future<Output = Result<u64, AuditFailure>> + Send;
    /// Records a refusal; the gate ignores failures (best-effort).
    fn record_refusal(
        &mut self,
        decision: &GateDecision,
    ) -> impl Future<Output = Result<(), AuditFailure>> + Send;
}

/// Gate audit on a [`Store`]: allows through `commit`, refusals through `append_audit`.
#[derive(Debug)]
pub struct StoreGateAudit<'s, S> {
    store: &'s S,
    boundary: BoundaryId,
}

impl<'s, S: Store> StoreGateAudit<'s, S> {
    /// Audits into `boundary` of `store`.
    pub fn new(store: &'s S, boundary: BoundaryId) -> Self {
        Self { store, boundary }
    }
}

impl<S: Store> GateAudit for StoreGateAudit<'_, S> {
    async fn record_allow(&mut self, decision: &GateDecision) -> Result<u64, AuditFailure> {
        self.store
            .commit(&self.boundary, UnitOfWork::new(), decision.audit_draft())
            .await
            .map(|receipt| receipt.audit_seq)
            .map_err(|e| AuditFailure(e.to_string()))
    }

    async fn record_refusal(&mut self, decision: &GateDecision) -> Result<(), AuditFailure> {
        self.store
            .append_audit(&self.boundary, decision.audit_draft())
            .await
            .map(|_| ())
            .map_err(|e| AuditFailure(e.to_string()))
    }
}

/// The execution gate.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionGate {
    skew: SkewTolerance,
}

impl ExecutionGate {
    /// A gate applying the deployment's single skew tolerance.
    pub const fn new(skew: SkewTolerance) -> Self {
        Self { skew }
    }

    /// The skew tolerance.
    pub const fn skew(&self) -> SkewTolerance {
        self.skew
    }

    /// Runs the ordered steps and stops at the first refusal.
    pub async fn admit<A: Action>(
        &self,
        authorization: Authorization<A>,
        engagement: &EngagementSnapshot,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: &(dyn SandboxProbe + Sync),
        audit: &mut impl GateAudit,
    ) -> Result<Permit<A>, Refusal> {
        let decision = |refusal: Option<RefusalReason>| GateDecision {
            actor: authorization.principal().clone(),
            engagement: engagement.id.clone(),
            action: A::NAME,
            target: binding.target().clone(),
            artifact: matches!(binding, TargetBinding::Artifact(_)),
            decided_at: now,
            refusal,
        };
        let checked = if authorization.acceptable_use_checked() {
            self.check::<A>(engagement, binding, now, sandbox)
        } else {
            Err(RefusalReason::AcceptableUseNotAccepted)
        };
        if let Err(reason) = checked {
            // INV-10: the refusal is returned whether or not its audit write succeeds.
            let _best_effort = audit.record_refusal(&decision(Some(reason))).await;
            return Err(Refusal::new(reason));
        }
        match audit.record_allow(&decision(None)).await {
            Ok(audit_seq) => Ok(Permit::new(
                engagement.id.clone(),
                binding.target().clone(),
                now,
                audit_seq,
            )),
            Err(_) => Err(Refusal::new(RefusalReason::AuditUnavailable)),
        }
    }

    fn check<A: Action>(
        &self,
        engagement: &EngagementSnapshot,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: &(dyn SandboxProbe + Sync),
    ) -> Result<(), RefusalReason> {
        // 1. Lifecycle.
        if !can_execute(engagement.status) {
            return Err(RefusalReason::EngagementNotExecutable);
        }
        // 2. Window.
        engagement.window.check(now, self.skew)?;
        // 3. Scope (artifact-backed requests skip this step only).
        if let TargetBinding::Live(target) = binding {
            match engagement.scope.decide(target) {
                ScopeDecision::Allowed { .. } => {}
                ScopeDecision::Denied { .. } => return Err(RefusalReason::ScopeDenied),
                ScopeDecision::NotAllowed => return Err(RefusalReason::ScopeNotAllowed),
            }
        }
        // 4. Rules of engagement: tool family, then blackout.
        if !engagement.roe.permits_family(tool_family_of(A::NAME)) {
            return Err(RefusalReason::ToolFamilyNotPermitted);
        }
        if engagement.roe.active_blackout(now, self.skew) {
            return Err(RefusalReason::BlackoutActive);
        }
        // 5. Sandbox and resource limits.
        sandbox.probe()
    }
}
