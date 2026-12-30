//! The single ordered execution gate (INV-9) that mints [`Permit`]s.

use corro_model::{EngagementId, EngagementStatus, UtcTimestamp};

use crate::action::{Action, tool_family_of};
use crate::engagement::can_execute;
use crate::permit::Permit;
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
    /// Engagement.
    pub engagement: EngagementId,
    /// Action name.
    pub action: &'static str,
    /// Decision time.
    pub decided_at: UtcTimestamp,
    /// `None` for an allow.
    pub refusal: Option<RefusalReason>,
}

/// The audit backend could not commit the record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit record could not be committed: {0}")]
pub struct AuditFailure(pub String);

/// The gate's audit port (INV-10).
pub trait GateAudit {
    /// Durably records an allow and returns its audit sequence number; failure refuses the action.
    fn record_allow(&mut self, decision: &GateDecision) -> Result<u64, AuditFailure>;
    /// Records a refusal; the gate ignores failures (best-effort).
    fn record_refusal(&mut self, decision: &GateDecision) -> Result<(), AuditFailure>;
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

    /// Runs the steps in `GateStep::ORDER` and stops at the first refusal.
    pub fn admit<A: Action>(
        &self,
        engagement: &EngagementSnapshot,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: &dyn SandboxProbe,
        audit: &mut dyn GateAudit,
    ) -> Result<Permit<A>, Refusal> {
        let decision = |refusal: Option<RefusalReason>| GateDecision {
            engagement: engagement.id.clone(),
            action: A::NAME,
            decided_at: now,
            refusal,
        };
        if let Err(reason) = self.check::<A>(engagement, binding, now, sandbox) {
            // INV-10: the refusal is returned whether or not its audit write succeeds.
            let _best_effort = audit.record_refusal(&decision(Some(reason)));
            return Err(Refusal::new(reason));
        }
        match audit.record_allow(&decision(None)) {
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
        sandbox: &dyn SandboxProbe,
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use corro_testkit::at_seconds as ts;

    use super::*;
    use crate::action::ScaAnalyze;
    use crate::roe::Blackout;
    use crate::scope::ScopeEntry;
    use crate::window::WindowBound;

    struct Sandbox(Result<(), RefusalReason>);

    impl SandboxProbe for Sandbox {
        fn probe(&self) -> Result<(), RefusalReason> {
            self.0
        }
    }

    #[derive(Default)]
    struct RecordingAudit {
        fail_allow: bool,
        fail_refusal: bool,
        allowed: Vec<GateDecision>,
        refused: Vec<GateDecision>,
    }

    impl GateAudit for RecordingAudit {
        fn record_allow(&mut self, decision: &GateDecision) -> Result<u64, AuditFailure> {
            if self.fail_allow {
                return Err(AuditFailure("disk full".to_owned()));
            }
            self.allowed.push(decision.clone());
            Ok(self.allowed.len() as u64)
        }

        fn record_refusal(&mut self, decision: &GateDecision) -> Result<(), AuditFailure> {
            if self.fail_refusal {
                return Err(AuditFailure("disk full".to_owned()));
            }
            self.refused.push(decision.clone());
            Ok(())
        }
    }

    fn repo() -> Target {
        Target::Repository("/work/app".to_owned())
    }

    fn snapshot(status: EngagementStatus) -> EngagementSnapshot {
        let families: BTreeSet<String> = ["sca".to_owned()].into_iter().collect();
        let blackout = Blackout {
            start: ts(150),
            end: ts(160),
        };
        EngagementSnapshot {
            id: EngagementId::parse("eng-00000000000000000000000000000000").unwrap(),
            status,
            window: AuthorizationWindow {
                start: WindowBound::At(ts(100)),
                end: WindowBound::At(ts(200)),
            },
            scope: Scope {
                allow: vec![ScopeEntry::Exact(repo())],
                deny: Vec::new(),
            },
            roe: RulesOfEngagement::new(families, vec![blackout]).unwrap(),
        }
    }

    fn admit(
        snapshot: &EngagementSnapshot,
        binding: &TargetBinding,
        now: i64,
        sandbox: Result<(), RefusalReason>,
        audit: &mut RecordingAudit,
    ) -> Result<Permit<ScaAnalyze>, Refusal> {
        ExecutionGate::new(SkewTolerance::default()).admit::<ScaAnalyze>(
            snapshot,
            binding,
            ts(now),
            &Sandbox(sandbox),
            audit,
        )
    }

    #[test]
    fn an_admitted_action_carries_its_audit_sequence() {
        let mut audit = RecordingAudit::default();
        let live = TargetBinding::Live(repo());
        let permit = admit(
            &snapshot(EngagementStatus::Active),
            &live,
            120,
            Ok(()),
            &mut audit,
        )
        .unwrap();
        assert_eq!(permit.audit_seq(), 1);
        assert_eq!(permit.action_name(), "sca.analyze");
        assert_eq!(permit.target(), &repo());
        assert_eq!(audit.allowed.len(), 1);
    }

    #[test]
    fn the_first_failing_step_in_order_decides_the_reason() {
        let mut audit = RecordingAudit::default();
        let live = TargetBinding::Live(repo());
        let other = TargetBinding::Live(Target::Repository("/elsewhere".to_owned()));
        let sandbox_down = Err(RefusalReason::SandboxUnavailable);
        let cases = [
            (
                EngagementStatus::Archived,
                &other,
                500,
                sandbox_down,
                "engagement-not-executable",
            ),
            (
                EngagementStatus::Active,
                &other,
                500,
                Ok(()),
                "window-ended",
            ),
            (
                EngagementStatus::Active,
                &other,
                50,
                Ok(()),
                "window-not-started",
            ),
            (
                EngagementStatus::Active,
                &other,
                120,
                Ok(()),
                "scope-not-allowed",
            ),
            (
                EngagementStatus::Draft,
                &live,
                155,
                Ok(()),
                "blackout-active",
            ),
            (
                EngagementStatus::Active,
                &live,
                120,
                sandbox_down,
                "sandbox-unavailable",
            ),
        ];
        for (status, binding, now, sandbox, expected) in cases {
            let refusal = admit(&snapshot(status), binding, now, sandbox, &mut audit).unwrap_err();
            assert_eq!(refusal.code(), expected);
        }
        assert_eq!(audit.refused.len(), 6);
        assert!(audit.allowed.is_empty());
    }

    #[test]
    fn an_allow_that_cannot_be_audited_is_refused() {
        let mut audit = RecordingAudit {
            fail_allow: true,
            ..RecordingAudit::default()
        };
        let live = TargetBinding::Live(repo());
        let refusal = admit(
            &snapshot(EngagementStatus::Active),
            &live,
            120,
            Ok(()),
            &mut audit,
        )
        .unwrap_err();
        assert_eq!(refusal.reason(), RefusalReason::AuditUnavailable);
    }

    #[test]
    fn a_refusal_is_returned_even_when_its_audit_fails() {
        let mut audit = RecordingAudit {
            fail_refusal: true,
            ..RecordingAudit::default()
        };
        let live = TargetBinding::Live(repo());
        let refusal = admit(
            &snapshot(EngagementStatus::Completed),
            &live,
            120,
            Ok(()),
            &mut audit,
        )
        .unwrap_err();
        assert_eq!(refusal.reason(), RefusalReason::EngagementNotExecutable);
    }

    #[test]
    fn artifact_backed_requests_skip_only_the_scope_step() {
        let mut audit = RecordingAudit::default();
        let artifact = TargetBinding::Artifact(Target::Repository("/uploads/build.tar".to_owned()));
        assert!(
            admit(
                &snapshot(EngagementStatus::Active),
                &artifact,
                120,
                Ok(()),
                &mut audit
            )
            .is_ok()
        );
        let refusal = admit(
            &snapshot(EngagementStatus::Active),
            &artifact,
            155,
            Ok(()),
            &mut audit,
        )
        .unwrap_err();
        assert_eq!(refusal.code(), "blackout-active");
    }

    #[test]
    fn a_malformed_deny_entry_denies_everything() {
        let mut snap = snapshot(EngagementStatus::Active);
        snap.scope
            .deny
            .push(ScopeEntry::Malformed("[::1".to_owned()));
        let mut audit = RecordingAudit::default();
        let live = TargetBinding::Live(repo());
        let refusal = admit(&snap, &live, 120, Ok(()), &mut audit).unwrap_err();
        assert_eq!(refusal.code(), "scope-denied");
    }
}
