//! The ordered gate on the store (M3 3.3): step order, INV-10 and fault injection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;

use common::{World, ts, world};
use corro_kernel::gate::{AuditFailure, GateDecision};
use corro_kernel::roe::{Blackout, RulesOfEngagement};
use corro_kernel::scope::{Scope, ScopeEntry, Target, TargetKind};
use corro_kernel::window::{AuthorizationWindow, SkewTolerance, WindowBound};
use corro_kernel::{
    EngagementSnapshot, ExecutionGate, GateAudit, Permit, RefusalReason, SandboxProbe, ScaAnalyze,
    StoreGateAudit, TargetBinding, aup,
};
use corro_model::{EngagementId, EngagementStatus};
use corro_store::Store;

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
    async fn record_allow(&mut self, decision: &GateDecision) -> Result<u64, AuditFailure> {
        if self.fail_allow {
            return Err(AuditFailure("disk full".to_owned()));
        }
        self.allowed.push(decision.clone());
        Ok(self.allowed.len() as u64)
    }

    async fn record_refusal(&mut self, decision: &GateDecision) -> Result<(), AuditFailure> {
        if self.fail_refusal {
            return Err(AuditFailure("disk full".to_owned()));
        }
        self.refused.push(decision.clone());
        Ok(())
    }
}

/// Snapshot, binding, time, sandbox probe result, expected refusal.
type Case<'a> = (
    EngagementSnapshot,
    &'a TargetBinding,
    i64,
    Result<(), RefusalReason>,
    RefusalReason,
);

fn repo(path: &str) -> Target {
    Target::parse(TargetKind::Repository, path).unwrap()
}

fn snapshot(status: EngagementStatus) -> EngagementSnapshot {
    let families: BTreeSet<String> = ["sca".to_owned()].into_iter().collect();
    EngagementSnapshot {
        id: EngagementId::parse("eng-00000000000000000000000000000000").unwrap(),
        status,
        window: AuthorizationWindow {
            start: WindowBound::At(ts(100)),
            end: WindowBound::At(ts(200)),
        },
        scope: Scope {
            allow: vec![ScopeEntry::from_policy("repository", "/work/app")],
            deny: vec![ScopeEntry::from_policy("repository", "/work/app/secret")],
        },
        roe: RulesOfEngagement::new(
            families,
            vec![Blackout {
                start: ts(150),
                end: ts(160),
            }],
        )
        .unwrap(),
    }
}

async fn admit(
    w: &World,
    snapshot: &EngagementSnapshot,
    binding: &TargetBinding,
    now: i64,
    sandbox: Result<(), RefusalReason>,
    audit: &mut RecordingAudit,
) -> Result<Permit<ScaAnalyze>, RefusalReason> {
    ExecutionGate::new(SkewTolerance::default())
        .admit::<ScaAnalyze>(
            w.sca_authorization().await,
            snapshot,
            binding,
            ts(now),
            &Sandbox(sandbox),
            audit,
        )
        .await
        .map_err(|refusal| refusal.reason())
}

#[tokio::test]
async fn the_first_failing_step_in_order_decides_the_reason() {
    let w = world().await;
    w.accept_aup().await;
    let live = TargetBinding::Live(repo("/work/app"));
    let outside = TargetBinding::Live(repo("/elsewhere"));
    let denied = TargetBinding::Live(repo("/work/app/secret/x"));
    let down = Err(RefusalReason::SandboxUnavailable);
    let mut family_snapshot = snapshot(EngagementStatus::Active);
    family_snapshot.roe =
        RulesOfEngagement::new(["recon".to_owned()].into_iter().collect(), vec![]).unwrap();
    let cases: Vec<Case<'_>> = vec![
        (
            snapshot(EngagementStatus::Archived),
            &outside,
            500,
            down,
            RefusalReason::EngagementNotExecutable,
        ),
        (
            snapshot(EngagementStatus::Completed),
            &live,
            120,
            Ok(()),
            RefusalReason::EngagementNotExecutable,
        ),
        (
            snapshot(EngagementStatus::Active),
            &outside,
            500,
            down,
            RefusalReason::WindowEnded,
        ),
        (
            snapshot(EngagementStatus::Active),
            &outside,
            50,
            down,
            RefusalReason::WindowNotStarted,
        ),
        (
            snapshot(EngagementStatus::Active),
            &denied,
            155,
            down,
            RefusalReason::ScopeDenied,
        ),
        (
            snapshot(EngagementStatus::Active),
            &outside,
            155,
            down,
            RefusalReason::ScopeNotAllowed,
        ),
        (
            family_snapshot,
            &live,
            155,
            down,
            RefusalReason::ToolFamilyNotPermitted,
        ),
        (
            snapshot(EngagementStatus::Draft),
            &live,
            155,
            down,
            RefusalReason::BlackoutActive,
        ),
        (
            snapshot(EngagementStatus::Active),
            &live,
            120,
            down,
            RefusalReason::SandboxUnavailable,
        ),
        (
            snapshot(EngagementStatus::Active),
            &live,
            120,
            Err(RefusalReason::ResourceLimitsUnavailable),
            RefusalReason::ResourceLimitsUnavailable,
        ),
    ];
    let mut audit = RecordingAudit::default();
    let count = cases.len();
    for (snap, binding, now, sandbox, expected) in cases {
        let result = admit(&w, &snap, binding, now, sandbox, &mut audit).await;
        assert_eq!(result.err(), Some(expected));
    }
    assert_eq!(audit.refused.len(), count);
    assert!(audit.allowed.is_empty());
    assert_eq!(
        audit.refused[0].refusal,
        Some(RefusalReason::EngagementNotExecutable)
    );
}

#[tokio::test]
async fn an_admitted_action_carries_its_audit_sequence() {
    let w = world().await;
    w.accept_aup().await;
    let mut audit = RecordingAudit::default();
    let live = TargetBinding::Live(repo("/work/app/src"));
    let permit = admit(
        &w,
        &snapshot(EngagementStatus::Active),
        &live,
        120,
        Ok(()),
        &mut audit,
    )
    .await
    .unwrap();
    assert_eq!(permit.audit_seq(), 1);
    assert_eq!(permit.action_name(), "sca.analyze");
    assert_eq!(permit.target(), &repo("/work/app/src"));
    assert_eq!(audit.allowed[0].actor, w.operator);
}

#[tokio::test]
async fn an_allow_that_cannot_be_audited_is_refused() {
    let w = world().await;
    w.accept_aup().await;
    let mut audit = RecordingAudit {
        fail_allow: true,
        ..RecordingAudit::default()
    };
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit(
        &w,
        &snapshot(EngagementStatus::Active),
        &live,
        120,
        Ok(()),
        &mut audit,
    )
    .await;
    assert_eq!(result.err(), Some(RefusalReason::AuditUnavailable));
}

#[tokio::test]
async fn a_refusal_is_returned_even_when_its_audit_fails() {
    let w = world().await;
    w.accept_aup().await;
    let mut audit = RecordingAudit {
        fail_refusal: true,
        ..RecordingAudit::default()
    };
    let live = TargetBinding::Live(repo("/work/app"));
    let result = admit(
        &w,
        &snapshot(EngagementStatus::Completed),
        &live,
        120,
        Ok(()),
        &mut audit,
    )
    .await;
    assert_eq!(result.err(), Some(RefusalReason::EngagementNotExecutable));
}

#[tokio::test]
async fn artifact_backed_requests_skip_only_the_scope_step() {
    let w = world().await;
    w.accept_aup().await;
    let mut audit = RecordingAudit::default();
    let artifact = TargetBinding::Artifact(repo("/uploads/build"));
    let snap = snapshot(EngagementStatus::Active);
    assert!(
        admit(&w, &snap, &artifact, 120, Ok(()), &mut audit)
            .await
            .is_ok()
    );
    let result = admit(&w, &snap, &artifact, 155, Ok(()), &mut audit).await;
    assert_eq!(result.err(), Some(RefusalReason::BlackoutActive));
}

#[tokio::test]
async fn the_gate_refuses_without_the_acceptable_use_check() {
    let w = world().await;
    let authorization = w
        .authorizer
        .decide::<ScaAnalyze>(&w.principal().await, &w.credential().await, &w.resource())
        .unwrap();
    let mut audit = RecordingAudit::default();
    let live = TargetBinding::Live(repo("/work/app"));
    let result = ExecutionGate::new(SkewTolerance::default())
        .admit(
            authorization,
            &snapshot(EngagementStatus::Active),
            &live,
            ts(120),
            &Sandbox(Ok(())),
            &mut audit,
        )
        .await;
    assert_eq!(
        result.err().map(|r| r.code()),
        Some("acceptable-use-not-accepted")
    );
    let acceptances = w
        .store
        .aup_acceptances(&w.boundary, &w.operator)
        .await
        .unwrap();
    let unaccepted = w
        .authorizer
        .decide::<ScaAnalyze>(&w.principal().await, &w.credential().await, &w.resource())
        .unwrap();
    assert!(aup::accept_for(unaccepted, &acceptances, &aup::current()).is_err());
}

#[tokio::test]
async fn store_audit_commits_allows_and_appends_refusals() {
    let w = world().await;
    w.accept_aup().await;
    let before = w.audit_seq().await;
    let gate = ExecutionGate::new(SkewTolerance::default());
    let mut audit = StoreGateAudit::new(&w.store, w.boundary.clone());
    let live = TargetBinding::Live(repo("/work/app"));
    let permit = gate
        .admit(
            w.sca_authorization().await,
            &snapshot(EngagementStatus::Active),
            &live,
            ts(120),
            &Sandbox(Ok(())),
            &mut audit,
        )
        .await
        .unwrap();
    assert_eq!(permit.audit_seq(), before + 1);
    let refused = gate
        .admit(
            w.sca_authorization().await,
            &snapshot(EngagementStatus::Active),
            &TargetBinding::Live(repo("/etc")),
            ts(120),
            &Sandbox(Ok(())),
            &mut audit,
        )
        .await;
    assert_eq!(refused.err().map(|r| r.code()), Some("scope-not-allowed"));
    let links = w
        .store
        .audit_links(&w.boundary, before + 1, 10)
        .await
        .unwrap();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].action, "gate.admit");
    assert_eq!(links[0].details["target"], "repository:/work/app");
    assert_eq!(links[1].reason.as_deref(), Some("scope-not-allowed"));
    assert!(links.iter().all(|link| link.actor == w.operator));
}
