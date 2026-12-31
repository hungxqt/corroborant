//! The single ordered execution gate (INV-9) that mints [`Permit`]s.
//!
//! Authorisation (INV-89) and acceptable use (INV-91) come first: `admit`
//! takes an [`Authorization`] that has passed the acceptable-use check. The
//! gate then reads the engagement from the store, in the authorisation's
//! boundary, and runs: 1 lifecycle (including INV-5 for re-tests), 2 window
//! (± skew), 3 scope (skipped only for content-addressed artifacts), 4a tool
//! family, 4b blackout (widened by skew), 5 sandbox and limits, 6 audit of the
//! allow. The first failing step refuses. A refusal is returned whether or
//! not its own audit write succeeds (INV-10); an allow that cannot be committed
//! to the audit chain is refused with `audit-unavailable`.
//!
//! The gate only audits through a [`Store`], in the boundary of the
//! authorisation (INV-95): there is no audit port a caller could replace. The
//! allow commit also asserts that the engagement still has the version the
//! gate checked, so a lifecycle change in between is never admitted.

use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, PrincipalId, UtcTimestamp,
};
use corro_store::{EngagementRecord, Store, StoreError, UnitOfWork, Write};

use crate::action::{Action, tool_family_of};
use crate::audit::AuditBuilder;
use crate::authz::Authorization;
use crate::engagement::{can_execute, engagement_id};
use crate::permit::Permit;
use crate::policy::{EngagementPolicy, PolicyError};
use crate::refusal::{Refusal, RefusalReason};
use crate::roe::RulesOfEngagement;
use crate::scope::{Scope, ScopeDecision, Target};
use crate::window::{AuthorizationWindow, SkewTolerance};

/// How long an [`Authorization`] stays usable at the gate after its decision.
pub const AUTHORIZATION_TTL_SECONDS: i64 = 300;

/// Attempts at committing an allow when the engagement changes meanwhile.
pub const MAX_ADMIT_ATTEMPTS: usize = 3;

/// What the gate knows about the engagement at decision time, decoded from
/// the stored record of one boundary.
#[derive(Debug, Clone)]
pub struct EngagementSnapshot {
    boundary: BoundaryId,
    id: EngagementId,
    version: u64,
    status: EngagementStatus,
    retest: bool,
    policy: EngagementPolicy,
}

impl EngagementSnapshot {
    /// The snapshot of an engagement stored in `boundary` (its policy is re-decoded).
    pub fn from_record(
        boundary: &BoundaryId,
        record: &EngagementRecord,
    ) -> Result<Self, PolicyError> {
        let policy = EngagementPolicy::from_canonical_json(record.policy_jcs.as_bytes())?;
        Ok(Self {
            boundary: boundary.clone(),
            id: record.id.clone(),
            version: record.version,
            status: record.status,
            retest: policy.retest,
            policy,
        })
    }

    /// The boundary the engagement belongs to.
    pub fn boundary(&self) -> &BoundaryId {
        &self.boundary
    }

    /// Engagement identifier.
    pub fn id(&self) -> &EngagementId {
        &self.id
    }

    /// The record version the snapshot was taken from.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Lifecycle status.
    pub fn status(&self) -> EngagementStatus {
        self.status
    }

    /// Whether the engagement is a re-test (INV-5).
    pub fn retest(&self) -> bool {
        self.retest
    }

    /// Authorisation window.
    pub fn window(&self) -> &AuthorizationWindow {
        &self.policy.window
    }

    /// Scope.
    pub fn scope(&self) -> &Scope {
        &self.policy.scope
    }

    /// Rules of engagement.
    pub fn roe(&self) -> &RulesOfEngagement {
        &self.policy.roe
    }
}

/// How a request names what it touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetBinding {
    /// A live target; the scope step applies.
    Live(Target),
    /// An uploaded artifact. The scope step is skipped only for content-addressed
    /// targets (an image pinned by digest); any other target is scope-checked.
    Artifact(Target),
}

impl TargetBinding {
    /// The bound target.
    pub fn target(&self) -> &Target {
        match self {
            Self::Live(target) | Self::Artifact(target) => target,
        }
    }

    /// Whether the scope step is skipped for this binding.
    pub fn skips_scope(&self) -> bool {
        match self {
            Self::Live(_) => false,
            Self::Artifact(target) => content_addressed(target),
        }
    }
}

/// An image reference pinned by digest names its content, not a place.
fn content_addressed(target: &Target) -> bool {
    matches!(target, Target::Image(_)) && target.to_string().contains('@')
}

/// Whether the sandbox and its resource limits can be established (INV-12, INV-13).
pub trait SandboxProbe {
    /// The refusal reason when the sandbox cannot be established.
    fn probe(&self) -> Result<(), RefusalReason>;
}

/// The result of a successful sandbox probe, passed to [`ExecutionGate::admit`].
///
/// Probing may compile a component and block; callers run it before `admit`
/// (on a blocking thread when they have an async runtime).
#[derive(Debug)]
pub struct SandboxReady {
    _private: (),
}

impl SandboxReady {
    /// Runs `probe` and returns its readiness or the refusal reason.
    pub fn probe(probe: &dyn SandboxProbe) -> Result<Self, RefusalReason> {
        probe.probe().map(|()| Self { _private: () })
    }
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
    /// Hash of the authorisation policy that authorised the principal.
    pub authz_policy_sha256: String,
    /// When the authorisation was decided.
    pub authorized_at: UtcTimestamp,
    /// `None` for an allow.
    pub refusal: Option<RefusalReason>,
}

impl GateDecision {
    /// The audit entry for this decision (action `gate.admit`), with redacted details.
    pub fn audit_draft(&self) -> AuditDraft {
        let outcome = if self.refusal.is_some() {
            AuditOutcome::Refused
        } else {
            AuditOutcome::Allowed
        };
        let builder = AuditBuilder::new(
            &self.actor,
            "gate.admit",
            self.engagement.as_str(),
            outcome,
            self.decided_at,
        )
        .detail("action", self.action)
        .detail("target", self.target.to_string())
        .detail("binding", if self.artifact { "artifact" } else { "live" })
        .detail("authz_policy_sha256", self.authz_policy_sha256.as_str())
        .detail("authorized_at", self.authorized_at.to_string());
        match self.refusal {
            Some(reason) => builder.reason(reason.code()).build(),
            None => builder.build(),
        }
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

    /// Runs the ordered steps for `engagement` of the authorisation's boundary
    /// and stops at the first refusal. Every decision is audited in that
    /// boundary; an allow is committed with an engagement-version assertion.
    pub async fn admit<A: Action, S: Store>(
        &self,
        store: &S,
        authorization: Authorization<A>,
        engagement: &EngagementId,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: Result<SandboxReady, RefusalReason>,
    ) -> Result<Permit<A>, Refusal> {
        let boundary = authorization.boundary().clone();
        let decision = |refusal: Option<RefusalReason>| GateDecision {
            actor: authorization.principal().clone(),
            engagement: engagement.clone(),
            action: A::NAME,
            target: binding.target().clone(),
            artifact: matches!(binding, TargetBinding::Artifact(_)),
            decided_at: now,
            authz_policy_sha256: authorization.policy_sha256().to_string(),
            authorized_at: authorization.decided_at(),
            refusal,
        };
        let sandbox = sandbox.map(|_ready| ());
        for attempt in 1..=MAX_ADMIT_ATTEMPTS {
            let checked = self
                .check::<A, S>(store, &authorization, engagement, binding, now, sandbox)
                .await;
            let version = match checked {
                Ok(version) => version,
                Err(reason) => {
                    // INV-10: the refusal is returned whether or not its audit write succeeds.
                    let _best_effort = store
                        .append_audit(&boundary, decision(Some(reason)).audit_draft())
                        .await;
                    return Err(Refusal::new(reason));
                }
            };
            let work = UnitOfWork::new().with(Write::AssertEngagementVersion {
                engagement: engagement.clone(),
                expected_version: version,
            });
            match store
                .commit(&boundary, work, decision(None).audit_draft())
                .await
            {
                Ok(receipt) => {
                    return Ok(Permit::new(
                        engagement.clone(),
                        binding.target().clone(),
                        now,
                        receipt.audit_seq,
                    ));
                }
                // The engagement changed after the checks: check it again.
                Err(StoreError::Conflict { .. }) if attempt < MAX_ADMIT_ATTEMPTS => {}
                Err(_) => break,
            }
        }
        let reason = RefusalReason::AuditUnavailable;
        let _best_effort = store
            .append_audit(&boundary, decision(Some(reason)).audit_draft())
            .await;
        Err(Refusal::new(reason))
    }

    /// The checks of one attempt; returns the engagement version they passed on.
    async fn check<A: Action, S: Store>(
        &self,
        store: &S,
        authorization: &Authorization<A>,
        engagement: &EngagementId,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: Result<(), RefusalReason>,
    ) -> Result<u64, RefusalReason> {
        let boundary = authorization.boundary();
        // Before the gate: acceptable use, a fresh decision, a credential still enrolled.
        if !authorization.acceptable_use_checked() {
            return Err(RefusalReason::AcceptableUseNotAccepted);
        }
        let skew = i64::from(self.skew.seconds());
        let decided = authorization.decided_at().unix_micros();
        let micros = |seconds: i64| seconds.saturating_mul(1_000_000);
        let fresh = now.unix_micros() >= decided.saturating_sub(micros(skew))
            && now.unix_micros() <= decided.saturating_add(micros(AUTHORIZATION_TTL_SECONDS));
        if !fresh {
            return Err(RefusalReason::Unauthenticated);
        }
        let credential = store
            .credential(boundary, &authorization.credential())
            .await
            .map_err(|_| RefusalReason::AuditUnavailable)?;
        let enrolled = credential.is_some_and(|record| {
            record.revoked_at.is_none() && &record.principal == authorization.principal()
        });
        if !enrolled {
            return Err(RefusalReason::Unauthenticated);
        }
        // 1. Lifecycle, on the engagement as stored in the authorisation's boundary.
        let record = store
            .get_engagement(boundary, engagement)
            .await
            .map_err(|_| RefusalReason::AuditUnavailable)?
            .ok_or(RefusalReason::EngagementNotExecutable)?;
        let bound = engagement_id(boundary, &record.slug).is_ok_and(|id| id == record.id);
        if !bound || &record.id != engagement {
            return Err(RefusalReason::EngagementNotExecutable);
        }
        let snapshot = EngagementSnapshot::from_record(boundary, &record)
            .map_err(|_| RefusalReason::EngagementNotExecutable)?;
        if !can_execute(snapshot.status) {
            return Err(RefusalReason::EngagementNotExecutable);
        }
        // INV-5 holds for every executable status, not only at activation.
        snapshot.policy.check_activation()?;
        // 2. Window.
        snapshot.window().check(now, self.skew)?;
        // 3. Scope (skipped only for content-addressed artifacts).
        if !binding.skips_scope() {
            match snapshot.scope().decide(binding.target()) {
                ScopeDecision::Allowed { .. } => {}
                ScopeDecision::Denied { .. } => return Err(RefusalReason::ScopeDenied),
                ScopeDecision::NotAllowed => return Err(RefusalReason::ScopeNotAllowed),
            }
        }
        // 4. Rules of engagement: tool family, then blackout.
        if !snapshot.roe().permits_family(tool_family_of(A::NAME)) {
            return Err(RefusalReason::ToolFamilyNotPermitted);
        }
        if snapshot.roe().active_blackout(now, self.skew) {
            return Err(RefusalReason::BlackoutActive);
        }
        // 5. Sandbox and resource limits (probed by the caller before admit).
        sandbox?;
        Ok(snapshot.version)
    }
}
