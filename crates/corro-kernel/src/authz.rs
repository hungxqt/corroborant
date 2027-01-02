//! Ordered authorisation (INV-89). Each step can only remove permissions; the
//! last step asks the built-in Cedar policy set (`authz_policy.cedar`) whether
//! a role of the principal holds the permission. The result is a token that
//! cannot be built outside this module.
//!
//! Decisions read only what the kernel itself loaded from the store: the
//! [`Authenticated`] identity of [`crate::authn::authenticate`]. Nothing a
//! caller asserts about a principal or a credential is ever trusted.

use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::str::FromStr;

use cedar_policy::{
    Authorizer as CedarAuthorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicySet, Request, RestrictedExpression,
};
use corro_model::{AuditOutcome, BoundaryId, Digest32, PrincipalId, UtcTimestamp, sha256};
use corro_store::{CredentialKind, CredentialRecord, PrincipalKind, Role, Store};

use crate::action::{Action, tool_family_of};
use crate::audit::AuditBuilder;
use crate::authn::Authenticated;
use crate::refusal::{AuthzStep, Refusal, RefusalReason};

/// Identifier and version of the built-in policy set.
pub const POLICY_ID: &str = "corro.authz/v1";

/// The built-in Cedar policy text.
pub const POLICY_TEXT: &str = include_str!("authz_policy.cedar");

/// The Cedar schema the built-in policy set is validated against (in tests).
pub const SCHEMA_TEXT: &str = include_str!("authz_schema.cedarschema");

/// Operations that a recovery credential may perform (closed allowlist).
pub const RECOVERY_ALLOWLIST: &[&str] = &["credential.enrol", "credential.revoke"];

/// Commands that do not run a tool but still need authorisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// Create the local boundary (platform-only).
    BoundaryInit,
    /// Accept the acceptable-use text.
    AupAccept,
    /// Create an engagement.
    EngagementCreate,
    /// Activate an engagement.
    EngagementActivate,
    /// Complete an engagement.
    EngagementComplete,
    /// Archive an engagement.
    EngagementArchive,
    /// Read engagements.
    EngagementRead,
    /// Test a target against a scope.
    ScopeTest,
    /// Read findings.
    FindingsRead,
    /// Transition finding triage state.
    FindingsTriage,
    /// Confirm or publish a finding through the shared confirmation gate (INV-39).
    FindingsConfirm,
    /// Add a comment on a finding.
    FindingsComment,
    /// Assign or unassign a finding.
    FindingsAssign,
    /// Record an individual re-test on a finding (INV-40).
    FindingsRetest,
    /// Update independent remediation status on a finding (INV-64).
    FindingsRemediate,
    /// Export an SBOM.
    SbomExport,
    /// Run the CI gate.
    GateCi,
    /// Import advisories.
    VulnImport,
    /// Sync advisories.
    VulnSync,
    /// Read catalogue status.
    VulnRead,
    /// Verify evidence.
    EvidenceVerify,
    /// Export an evidence anchor.
    EvidenceAnchor,
    /// Verify the audit chain.
    AuditVerify,
    /// Run the retention purge.
    RetentionRun,
    /// Load a retention policy.
    RetentionLoadPolicy,
    /// Enrol, rotate or revoke credentials (P1.3).
    CredentialsManage,
    /// Manage admin-linked OIDC subject bindings (P1.3).
    OidcManage,
    /// Add or remove boundary memberships (P1.3).
    MembershipManage,
    /// Push signed sync events into a boundary (P1.4).
    SyncPush,
    /// Read signed sync status and events (P1.4).
    SyncRead,
    /// Enqueue a background scan job (enqueue-only posture, C2, P1.3).
    JobEnqueue,
    /// Create or update a long-lived project (P1.5, INV-33).
    ProjectCreate,
    /// Read projects, snapshots, and quality measures (P1.5).
    ProjectRead,
    /// Trigger a project code-assurance scan snapshot (P1.5).
    ProjectScan,
    /// Create or revoke keep-and-flag suppressions (P1.5, INV-32).
    SuppressionManage,
    /// Record an independent reachability verdict (P1.6).
    ReachabilityRecord,
    /// Withdraw a reachability verdict with audit (P1.6, INV-27).
    ReachabilityWithdraw,
    /// Propose a bounded typed claim (P1.7, INV-42).
    ClaimPropose,
    /// Independently verify a claim (P1.7, INV-43).
    ClaimVerify,
    /// Confirm a claim through the human confirmation gate (P1.7, INV-1).
    ClaimConfirm,
    /// Raise confidence threshold bars (P1.7, INV-44).
    ConfidenceManage,
    /// Render a deterministic report from persisted state (P1.8, INV-53).
    ReportRender,
    /// Read rendered reports (P1.8).
    ReportRead,
    /// Manage SLA overrides and risk acceptances (P1.8, INV-62..64).
    SlaManage,
    /// Read SLA status and deadlines (P1.8).
    SlaRead,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 45] = [
        Self::BoundaryInit,
        Self::AupAccept,
        Self::EngagementCreate,
        Self::EngagementActivate,
        Self::EngagementComplete,
        Self::EngagementArchive,
        Self::EngagementRead,
        Self::ScopeTest,
        Self::FindingsRead,
        Self::FindingsTriage,
        Self::FindingsConfirm,
        Self::FindingsComment,
        Self::FindingsAssign,
        Self::FindingsRetest,
        Self::FindingsRemediate,
        Self::SbomExport,
        Self::GateCi,
        Self::VulnImport,
        Self::VulnSync,
        Self::VulnRead,
        Self::EvidenceVerify,
        Self::EvidenceAnchor,
        Self::AuditVerify,
        Self::RetentionRun,
        Self::RetentionLoadPolicy,
        Self::CredentialsManage,
        Self::OidcManage,
        Self::MembershipManage,
        Self::SyncPush,
        Self::SyncRead,
        Self::JobEnqueue,
        Self::ProjectCreate,
        Self::ProjectRead,
        Self::ProjectScan,
        Self::SuppressionManage,
        Self::ReachabilityRecord,
        Self::ReachabilityWithdraw,
        Self::ClaimPropose,
        Self::ClaimVerify,
        Self::ClaimConfirm,
        Self::ConfidenceManage,
        Self::ReportRender,
        Self::ReportRead,
        Self::SlaManage,
        Self::SlaRead,
    ];

    /// Stable action name, as audited and as named in the Cedar policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BoundaryInit => "boundary.init",
            Self::AupAccept => "aup.accept",
            Self::EngagementCreate => "engagement.create",
            Self::EngagementActivate => "engagement.activate",
            Self::EngagementComplete => "engagement.complete",
            Self::EngagementArchive => "engagement.archive",
            Self::EngagementRead => "engagement.read",
            Self::ScopeTest => "scope.test",
            Self::FindingsRead => "findings.read",
            Self::FindingsTriage => "findings.triage",
            Self::FindingsConfirm => "findings.confirm",
            Self::FindingsComment => "findings.comment",
            Self::FindingsAssign => "findings.assign",
            Self::FindingsRetest => "findings.retest",
            Self::FindingsRemediate => "findings.remediate",
            Self::SbomExport => "sbom.export",
            Self::GateCi => "gate.ci",
            Self::VulnImport => "vuln.import",
            Self::VulnSync => "vuln.sync",
            Self::VulnRead => "vuln.read",
            Self::EvidenceVerify => "evidence.verify",
            Self::EvidenceAnchor => "evidence.anchor",
            Self::AuditVerify => "audit.verify",
            Self::RetentionRun => "retention.run",
            Self::RetentionLoadPolicy => "retention.load-policy",
            Self::CredentialsManage => "credentials.manage",
            Self::OidcManage => "oidc.manage",
            Self::MembershipManage => "membership.manage",
            Self::SyncPush => "sync.push",
            Self::SyncRead => "sync.read",
            Self::JobEnqueue => "job.enqueue",
            Self::ProjectCreate => "project.create",
            Self::ProjectRead => "project.read",
            Self::ProjectScan => "project.scan",
            Self::SuppressionManage => "suppression.manage",
            Self::ReachabilityRecord => "reachability.record",
            Self::ReachabilityWithdraw => "reachability.withdraw",
            Self::ClaimPropose => "claim.propose",
            Self::ClaimVerify => "claim.verify",
            Self::ClaimConfirm => "claim.confirm",
            Self::ConfidenceManage => "confidence.manage",
            Self::ReportRender => "report.render",
            Self::ReportRead => "report.read",
            Self::SlaManage => "sla.manage",
            Self::SlaRead => "sla.read",
        }
    }

    /// Whether only the bootstrap credential may perform it.
    pub const fn platform_only(self) -> bool {
        matches!(self, Self::BoundaryInit)
    }

    /// Whether the principal must be a member of the boundary.
    pub const fn requires_membership(self) -> bool {
        !matches!(self, Self::BoundaryInit)
    }
}

/// The principal asking, as loaded from the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Principal {
    /// Identifier.
    pub(crate) id: PrincipalId,
    /// Kind, from the principal record.
    pub(crate) kind: PrincipalKind,
    /// Roles bound in the boundary.
    pub(crate) roles: Vec<Role>,
    /// Whether the principal holds a role in the boundary.
    pub(crate) member: bool,
}

/// The credential presented, with the record enrolled for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    /// SHA-256 of the public key that was loaded.
    pub(crate) presented_key_sha256: Digest32,
    /// The enrolled credential found for that key, if any.
    pub(crate) enrolled: Option<CredentialRecord>,
    /// The credential kind as presented (`local-key`, `bootstrap-local`).
    pub(crate) kind: String,
    /// Whether this is a recovery credential.
    pub(crate) recovery: bool,
}

/// What the decision applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRef {
    /// The boundary.
    pub boundary: BoundaryId,
}

/// Proof that a principal may run gated action `A`; built only by [`Authorizer`].
#[derive(Debug)]
pub struct Authorization<A: Action> {
    principal: PrincipalId,
    boundary: BoundaryId,
    credential: Digest32,
    policy_sha256: Digest32,
    decided_at: UtcTimestamp,
    acceptable_use_checked: bool,
    _action: PhantomData<fn() -> A>,
}

impl<A: Action> Authorization<A> {
    /// The authorised principal.
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// The boundary.
    pub fn boundary(&self) -> &BoundaryId {
        &self.boundary
    }

    /// SHA-256 of the credential's public key.
    pub fn credential(&self) -> Digest32 {
        self.credential
    }

    /// Hash of the policy set that decided.
    pub fn policy_sha256(&self) -> Digest32 {
        self.policy_sha256
    }

    /// Decision time.
    pub fn decided_at(&self) -> UtcTimestamp {
        self.decided_at
    }

    /// Whether the acceptable-use check has passed (the gate refuses otherwise).
    pub fn acceptable_use_checked(&self) -> bool {
        self.acceptable_use_checked
    }

    pub(crate) fn mark_acceptable_use(mut self) -> Self {
        self.acceptable_use_checked = true;
        self
    }
}

/// Proof that a principal may perform a non-gated [`Operation`]; built only by [`Authorizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    principal: PrincipalId,
    boundary: BoundaryId,
    operation: Operation,
    policy_sha256: Digest32,
    decided_at: UtcTimestamp,
}

impl Authorized {
    /// The authorised principal.
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// The boundary.
    pub fn boundary(&self) -> &BoundaryId {
        &self.boundary
    }

    /// The operation.
    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// Hash of the policy set that decided.
    pub fn policy_sha256(&self) -> Digest32 {
        self.policy_sha256
    }

    /// Decision time.
    pub fn decided_at(&self) -> UtcTimestamp {
        self.decided_at
    }
}

/// Proof that a machine principal may run an `exec.*` action the scheduler assigned to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheduled {
    principal: PrincipalId,
    boundary: BoundaryId,
    action: String,
    policy_sha256: Digest32,
}

impl Scheduled {
    /// The machine principal.
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// The boundary.
    pub fn boundary(&self) -> &BoundaryId {
        &self.boundary
    }

    /// The assigned action.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// Hash of the policy set that decided.
    pub fn policy_sha256(&self) -> Digest32 {
        self.policy_sha256
    }
}

/// The policy set failed to load (a build defect).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("built-in authorisation policy is invalid: {0}")]
pub struct PolicyLoadError(String);

/// The ordered authoriser.
#[derive(Debug, Clone)]
pub struct Authorizer {
    policies: PolicySet,
    policy_sha256: Digest32,
}

struct AuthzRequest<'a> {
    action: &'a str,
    platform_only: bool,
    requires_membership: bool,
    assigned_by_scheduler: bool,
}

/// A refused decision with the steps that passed before it (the decision trace).
struct Denied {
    refusal: Refusal,
    passed: Vec<&'static str>,
}

fn uid(type_name: &str, id: &str) -> Result<EntityUid, Refusal> {
    let type_name = EntityTypeName::from_str(type_name)
        .map_err(|_| Refusal::new(RefusalReason::PermissionDenied))?;
    Ok(EntityUid::from_type_name_and_id(
        type_name,
        EntityId::new(id),
    ))
}

impl Authorizer {
    /// Loads the built-in policy set.
    pub fn built_in() -> Result<Self, PolicyLoadError> {
        let policies =
            PolicySet::from_str(POLICY_TEXT).map_err(|e| PolicyLoadError(e.to_string()))?;
        Ok(Self {
            policies,
            policy_sha256: sha256(POLICY_TEXT.as_bytes()),
        })
    }

    /// SHA-256 of the policy text, recorded in audit details.
    pub fn policy_sha256(&self) -> Digest32 {
        self.policy_sha256
    }

    /// Authorises gated action `A` for an authenticated principal.
    pub fn decide<A: Action>(
        &self,
        who: &Authenticated,
        resource: &ResourceRef,
        now: UtcTimestamp,
    ) -> Result<Authorization<A>, Refusal> {
        self.decide_traced::<A>(who, resource, now)
            .map_err(|denied| denied.refusal)
    }

    fn decide_traced<A: Action>(
        &self,
        who: &Authenticated,
        resource: &ResourceRef,
        now: UtcTimestamp,
    ) -> Result<Authorization<A>, Denied> {
        self.ordered(
            who,
            resource,
            &AuthzRequest {
                action: A::NAME,
                platform_only: false,
                requires_membership: true,
                assigned_by_scheduler: false,
            },
        )?;
        Ok(Authorization {
            principal: who.principal().id.clone(),
            boundary: resource.boundary.clone(),
            credential: who.credential().presented_key_sha256,
            policy_sha256: self.policy_sha256,
            decided_at: now,
            acceptable_use_checked: false,
            _action: PhantomData,
        })
    }

    /// Authorises a non-gated operation for an authenticated principal.
    pub fn decide_operation(
        &self,
        who: &Authenticated,
        operation: Operation,
        resource: &ResourceRef,
        now: UtcTimestamp,
    ) -> Result<Authorized, Refusal> {
        self.decide_operation_traced(who, operation, resource, now)
            .map_err(|denied| denied.refusal)
    }

    fn decide_operation_traced(
        &self,
        who: &Authenticated,
        operation: Operation,
        resource: &ResourceRef,
        now: UtcTimestamp,
    ) -> Result<Authorized, Denied> {
        self.ordered(
            who,
            resource,
            &AuthzRequest {
                action: operation.name(),
                platform_only: operation.platform_only(),
                requires_membership: operation.requires_membership(),
                assigned_by_scheduler: false,
            },
        )?;
        Ok(Authorized {
            principal: who.principal().id.clone(),
            boundary: resource.boundary.clone(),
            operation,
            policy_sha256: self.policy_sha256,
            decided_at: now,
        })
    }

    /// [`Authorizer::decide`], auditing a refusal (best-effort) in the principal's boundary.
    pub async fn decide_audited<A: Action, S: Store>(
        &self,
        store: &S,
        who: &Authenticated,
        resource: &ResourceRef,
        now: UtcTimestamp,
    ) -> Result<Authorization<A>, Refusal> {
        match self.decide_traced::<A>(who, resource, now) {
            Ok(authorization) => Ok(authorization),
            Err(denied) => Err(self.audit_denied(store, who, A::NAME, denied, now).await),
        }
    }

    /// [`Authorizer::decide_operation`], auditing a refusal (best-effort) in the
    /// principal's boundary.
    pub async fn decide_operation_audited<S: Store>(
        &self,
        store: &S,
        who: &Authenticated,
        operation: Operation,
        resource: &ResourceRef,
        now: UtcTimestamp,
    ) -> Result<Authorized, Refusal> {
        match self.decide_operation_traced(who, operation, resource, now) {
            Ok(authorized) => Ok(authorized),
            Err(denied) => Err(self
                .audit_denied(store, who, operation.name(), denied, now)
                .await),
        }
    }

    async fn audit_denied<S: Store>(
        &self,
        store: &S,
        who: &Authenticated,
        action: &str,
        denied: Denied,
        now: UtcTimestamp,
    ) -> Refusal {
        let audit = AuditBuilder::new(
            &who.principal().id,
            action,
            who.boundary().as_str(),
            AuditOutcome::Refused,
            now,
        )
        .reason(denied.refusal.code())
        .detail("authz_policy", POLICY_ID)
        .detail("authz_policy_sha256", self.policy_sha256.to_string())
        .detail("authz_trace", denied.passed)
        .build();
        // INV-10: the refusal stands whether or not its audit is written.
        let _best_effort = store.append_audit(who.boundary(), audit).await;
        denied.refusal
    }

    /// Authorises an `exec.*` action that the scheduler assigned to a machine principal.
    pub fn check_scheduled(
        &self,
        who: &Authenticated,
        action: &str,
        resource: &ResourceRef,
    ) -> Result<Scheduled, Refusal> {
        self.ordered(
            who,
            resource,
            &AuthzRequest {
                action,
                platform_only: false,
                requires_membership: true,
                assigned_by_scheduler: true,
            },
        )
        .map_err(|denied| denied.refusal)?;
        Ok(Scheduled {
            principal: who.principal().id.clone(),
            boundary: resource.boundary.clone(),
            action: action.to_owned(),
            policy_sha256: self.policy_sha256,
        })
    }

    /// Evaluates the steps in [`AuthzStep::ORDER`]; the first failing step refuses.
    fn ordered(
        &self,
        who: &Authenticated,
        resource: &ResourceRef,
        request: &AuthzRequest<'_>,
    ) -> Result<(), Denied> {
        let mut passed = Vec::new();
        for step in AuthzStep::ORDER {
            if let Err(refusal) = self.step(step, who, resource, request) {
                return Err(Denied { refusal, passed });
            }
            passed.push(step.as_str());
        }
        Ok(())
    }

    fn step(
        &self,
        step: AuthzStep,
        who: &Authenticated,
        resource: &ResourceRef,
        request: &AuthzRequest<'_>,
    ) -> Result<(), Refusal> {
        let principal = who.principal();
        let credential = who.credential();
        let refuse = |reason| Err(Refusal::new(reason));
        let kind = CredentialKind::parse(&credential.kind);
        match step {
            AuthzStep::Authenticated => {
                let valid = credential.enrolled.as_ref().is_some_and(|record| {
                    record.key_sha256 == credential.presented_key_sha256
                        && record.principal == principal.id
                        && record.revoked_at.is_none()
                });
                if !valid {
                    return refuse(RefusalReason::Unauthenticated);
                }
            }
            AuthzStep::KnownCredentialKind => {
                let enrolled_kind = credential.enrolled.as_ref().map(|r| r.kind);
                if kind.is_none() || kind != enrolled_kind {
                    return refuse(RefusalReason::UnknownCredentialKind);
                }
            }
            AuthzStep::BootstrapOnlyForDeploymentOperator => {
                if kind == Some(CredentialKind::BootstrapLocal)
                    && principal.kind != PrincipalKind::DeploymentOperator
                {
                    return refuse(RefusalReason::BootstrapRequiresDeploymentOperator);
                }
            }
            // Local deployments have no single sign-on; the step passes and is part of the trace.
            AuthzStep::SsoSatisfied => {}
            AuthzStep::MembershipIfRequired => {
                // Membership is held in one boundary: the one the identity was loaded from.
                let in_boundary = resource.boundary == *who.boundary();
                if request.requires_membership && !(principal.member && in_boundary) {
                    return refuse(RefusalReason::MembershipRequired);
                }
            }
            AuthzStep::RecoveryCredentialAllowlist => {
                if credential.recovery && !RECOVERY_ALLOWLIST.contains(&request.action) {
                    return refuse(RefusalReason::RecoveryCredentialNotAllowed);
                }
            }
            AuthzStep::PlatformOnlyRequiresBootstrap => {
                if request.platform_only && kind != Some(CredentialKind::BootstrapLocal) {
                    return refuse(RefusalReason::PlatformOnlyRequiresBootstrap);
                }
            }
            AuthzStep::RoleHoldsPermission => {
                if !self.cedar_allows(principal, resource, request)? {
                    return refuse(RefusalReason::PermissionDenied);
                }
            }
        }
        Ok(())
    }

    fn cedar_allows(
        &self,
        principal: &Principal,
        resource: &ResourceRef,
        request: &AuthzRequest<'_>,
    ) -> Result<bool, Refusal> {
        let denied = |_| Refusal::new(RefusalReason::PermissionDenied);
        let principal_uid = uid("Corro::Principal", principal.id.as_str())?;
        let mut parents = HashSet::new();
        let mut entities = Vec::new();
        for role in &principal.roles {
            let role_uid = uid("Corro::Role", role.as_str())?;
            parents.insert(role_uid.clone());
            entities.push(Entity::new_no_attrs(role_uid, HashSet::new()));
        }
        let attrs = HashMap::from([(
            "kind".to_owned(),
            RestrictedExpression::new_string(principal.kind.as_str().to_owned()),
        )]);
        entities.push(
            Entity::new(principal_uid.clone(), attrs, parents)
                .map_err(|e| denied(e.to_string()))?,
        );
        let entities =
            Entities::from_entities(entities, None).map_err(|e| denied(e.to_string()))?;
        let context = Context::from_pairs([
            (
                "family".to_owned(),
                RestrictedExpression::new_string(tool_family_of(request.action).to_owned()),
            ),
            (
                "assigned_by_scheduler".to_owned(),
                RestrictedExpression::new_bool(request.assigned_by_scheduler),
            ),
        ])
        .map_err(|e| denied(e.to_string()))?;
        let cedar_request = Request::new(
            principal_uid,
            uid("Corro::Action", request.action)?,
            uid("Corro::Boundary", resource.boundary.as_str())?,
            context,
            None,
        )
        .map_err(|e| denied(e.to_string()))?;
        let response =
            CedarAuthorizer::new().is_authorized(&cedar_request, &self.policies, &entities);
        // Cedar skips a policy whose evaluation errors; a skipped `forbid` would fail open,
        // so any evaluation error denies.
        if response.diagnostics().errors().next().is_some() {
            return Ok(false);
        }
        Ok(response.decision() == Decision::Allow)
    }
}

#[cfg(test)]
mod tests {
    use corro_model::UtcTimestamp;
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;
    use crate::action::{ReachabilityAnalyze, ScaAnalyze, StaticAnalyze};

    fn boundary() -> BoundaryId {
        BoundaryId::parse("bnd-00000000000000000000000000000000").unwrap()
    }

    fn principal(kind: PrincipalKind, roles: &[Role]) -> Principal {
        Principal {
            id: PrincipalId::derive(&json!({"kind": kind.as_str()})).unwrap(),
            kind,
            roles: roles.to_vec(),
            member: true,
        }
    }

    fn credential(of: &Principal, kind: CredentialKind) -> Credential {
        let key = sha256(of.id.as_str().as_bytes());
        Credential {
            presented_key_sha256: key,
            enrolled: Some(CredentialRecord {
                key_sha256: key,
                principal: of.id.clone(),
                kind,
                created_at: UtcTimestamp::EPOCH,
                revoked_at: None,
            }),
            kind: kind.as_str().to_owned(),
            recovery: false,
        }
    }

    fn who(p: &Principal, c: &Credential) -> Authenticated {
        Authenticated::from_parts(boundary(), p.clone(), c.clone(), UtcTimestamp::EPOCH)
    }

    fn resource() -> ResourceRef {
        ResourceRef {
            boundary: boundary(),
        }
    }

    fn decide(p: &Principal, c: &Credential, op: Operation) -> Result<Authorized, &'static str> {
        Authorizer::built_in()
            .unwrap()
            .decide_operation(&who(p, c), op, &resource(), UtcTimestamp::EPOCH)
            .map_err(|r| r.code())
    }

    #[test]
    fn the_built_in_policy_loads_and_is_pinned() {
        let authorizer = Authorizer::built_in().unwrap();
        assert_eq!(authorizer.policy_sha256(), sha256(POLICY_TEXT.as_bytes()));
        // A policy edit must be deliberate: update this pin together with the text.
        assert_eq!(
            authorizer.policy_sha256().to_hex(),
            include_str!("authz_policy.sha256").trim()
        );
    }

    #[test]
    fn the_policy_set_validates_against_the_schema() {
        let (schema, _warnings) = cedar_policy::Schema::from_cedarschema_str(SCHEMA_TEXT).unwrap();
        let policies = PolicySet::from_str(POLICY_TEXT).unwrap();
        let result = cedar_policy::Validator::new(schema)
            .validate(&policies, cedar_policy::ValidationMode::Strict);
        let errors: Vec<String> = result.validation_errors().map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn every_operation_and_action_is_in_the_policy_and_schema() {
        for name in Operation::ALL.iter().map(|op| op.name()).chain([
            ScaAnalyze::NAME,
            StaticAnalyze::NAME,
            ReachabilityAnalyze::NAME,
        ]) {
            let quoted = format!("Corro::Action::\"{name}\"");
            assert!(
                POLICY_TEXT.contains(&quoted),
                "{name} missing from the policy"
            );
            assert!(
                SCHEMA_TEXT.contains(&format!("\"{name}\"")),
                "{name} missing from the schema"
            );
        }
    }

    #[test]
    fn roles_hold_their_permissions() {
        let analyst = principal(PrincipalKind::Human, &[Role::Analyst]);
        let reviewer = principal(PrincipalKind::Human, &[Role::Reviewer]);
        let viewer = principal(PrincipalKind::Human, &[Role::Viewer]);
        let admin = principal(PrincipalKind::Human, &[Role::Administrator]);
        let key = |p: &Principal| credential(p, CredentialKind::LocalKey);
        assert!(decide(&analyst, &key(&analyst), Operation::EngagementActivate).is_ok());
        assert_eq!(
            decide(&analyst, &key(&analyst), Operation::EngagementArchive).unwrap_err(),
            "permission-denied"
        );
        assert_eq!(
            decide(&analyst, &key(&analyst), Operation::FindingsConfirm).unwrap_err(),
            "permission-denied"
        );
        assert!(decide(&reviewer, &key(&reviewer), Operation::FindingsConfirm).is_ok());
        assert!(decide(&viewer, &key(&viewer), Operation::FindingsRead).is_ok());
        assert_eq!(
            decide(&viewer, &key(&viewer), Operation::EngagementCreate).unwrap_err(),
            "permission-denied"
        );
        for op in Operation::ALL {
            if !op.platform_only() {
                assert!(decide(&admin, &key(&admin), op).is_ok(), "{}", op.name());
            }
        }
        let authz = Authorizer::built_in().unwrap();
        let gated = authz
            .decide::<ScaAnalyze>(
                &who(&analyst, &key(&analyst)),
                &resource(),
                UtcTimestamp::EPOCH,
            )
            .unwrap();
        assert_eq!(gated.principal(), &analyst.id);
        assert_eq!(gated.decided_at(), UtcTimestamp::EPOCH);
        assert!(!gated.acceptable_use_checked());
        assert!(
            authz
                .decide::<ScaAnalyze>(
                    &who(&viewer, &key(&viewer)),
                    &resource(),
                    UtcTimestamp::EPOCH
                )
                .is_err()
        );
    }

    #[test]
    fn administrators_hold_only_the_listed_actions() {
        let admin = principal(PrincipalKind::Human, &[Role::Administrator]);
        let key = credential(&admin, CredentialKind::LocalKey);
        let authz = Authorizer::built_in().unwrap();
        let refused = authz
            .ordered(
                &who(&admin, &key),
                &resource(),
                &AuthzRequest {
                    action: "attack.exploit",
                    platform_only: false,
                    requires_membership: true,
                    assigned_by_scheduler: false,
                },
            )
            .unwrap_err();
        assert_eq!(refused.refusal.code(), "permission-denied");
        assert_eq!(refused.passed.len(), AuthzStep::ORDER.len() - 1);
    }

    #[test]
    fn the_steps_refuse_in_order() {
        let admin = principal(PrincipalKind::Human, &[Role::Administrator]);
        let operator = principal(PrincipalKind::DeploymentOperator, &[Role::Administrator]);
        let good = credential(&admin, CredentialKind::LocalKey);

        let mut revoked = good.clone();
        if let Some(record) = revoked.enrolled.as_mut() {
            record.revoked_at = Some(UtcTimestamp::EPOCH);
        }
        assert_eq!(
            decide(&admin, &revoked, Operation::FindingsRead).unwrap_err(),
            "unauthenticated"
        );
        let mut stranger = good.clone();
        stranger.presented_key_sha256 = sha256(b"other key");
        assert_eq!(
            decide(&admin, &stranger, Operation::FindingsRead).unwrap_err(),
            "unauthenticated"
        );
        let unenrolled = Credential {
            enrolled: None,
            ..good.clone()
        };
        assert_eq!(
            decide(&admin, &unenrolled, Operation::FindingsRead).unwrap_err(),
            "unauthenticated"
        );

        let mut unknown = good.clone();
        unknown.kind = "hardware-token".into();
        assert_eq!(
            decide(&admin, &unknown, Operation::FindingsRead).unwrap_err(),
            "unknown-credential-kind"
        );
        let bootstrap_for_human = credential(&admin, CredentialKind::BootstrapLocal);
        assert_eq!(
            decide(&admin, &bootstrap_for_human, Operation::FindingsRead).unwrap_err(),
            "bootstrap-requires-deployment-operator"
        );
        let outsider = Principal {
            member: false,
            ..admin.clone()
        };
        assert_eq!(
            decide(&outsider, &good, Operation::FindingsRead).unwrap_err(),
            "membership-required"
        );
        let other_boundary = ResourceRef {
            boundary: BoundaryId::parse("bnd-11111111111111111111111111111111").unwrap(),
        };
        assert_eq!(
            Authorizer::built_in()
                .unwrap()
                .decide_operation(
                    &who(&admin, &good),
                    Operation::FindingsRead,
                    &other_boundary,
                    UtcTimestamp::EPOCH
                )
                .unwrap_err()
                .code(),
            "membership-required"
        );
        let recovery = Credential {
            recovery: true,
            ..good.clone()
        };
        assert_eq!(
            decide(&admin, &recovery, Operation::FindingsRead).unwrap_err(),
            "recovery-credential-not-allowed"
        );
        assert_eq!(
            decide(&admin, &good, Operation::BoundaryInit).unwrap_err(),
            "platform-only-requires-bootstrap"
        );
        let bootstrap = credential(&operator, CredentialKind::BootstrapLocal);
        assert!(decide(&operator, &bootstrap, Operation::BoundaryInit).is_ok());
    }

    #[test]
    fn machine_principals_only_run_assigned_exec_actions() {
        let machine = principal(PrincipalKind::Machine, &[Role::Analyst]);
        let key = credential(&machine, CredentialKind::LocalKey);
        let authz = Authorizer::built_in().unwrap();
        let me = who(&machine, &key);
        assert_eq!(
            decide(&machine, &key, Operation::EngagementActivate).unwrap_err(),
            "permission-denied"
        );
        assert!(
            authz
                .decide::<ScaAnalyze>(&me, &resource(), UtcTimestamp::EPOCH)
                .is_err()
        );
        let scheduled = authz
            .check_scheduled(&me, "exec.scan", &resource())
            .unwrap();
        assert_eq!(scheduled.action(), "exec.scan");
        // A machine without a role runs nothing, not even assigned work.
        let roleless = principal(PrincipalKind::Machine, &[]);
        let roleless_key = credential(&roleless, CredentialKind::LocalKey);
        let roleless_who = Authenticated::from_parts(
            boundary(),
            Principal {
                member: true,
                ..roleless
            },
            roleless_key,
            UtcTimestamp::EPOCH,
        );
        assert!(
            authz
                .check_scheduled(&roleless_who, "exec.scan", &resource())
                .is_err()
        );
        let human = principal(PrincipalKind::Human, &[Role::Viewer]);
        let human_key = credential(&human, CredentialKind::LocalKey);
        assert!(
            authz
                .check_scheduled(&who(&human, &human_key), "exec.scan", &resource())
                .is_err()
        );
    }

    fn arb_roles() -> impl Strategy<Value = Vec<Role>> {
        prop::collection::vec(prop::sample::select(Role::ALL.to_vec()), 0..4)
    }

    proptest! {
        #[test]
        fn a_step_never_grants_more(
            roles in arb_roles(),
            drop in any::<prop::sample::Index>(),
            op in prop::sample::select(Operation::ALL.to_vec()),
            member in any::<bool>(),
            recovery in any::<bool>(),
            machine in any::<bool>(),
        ) {
            let kind = if machine { PrincipalKind::Machine } else { PrincipalKind::Human };
            let mut p = principal(kind, &roles);
            p.member = member;
            let mut c = credential(&p, CredentialKind::LocalKey);
            c.recovery = recovery;
            let full = decide(&p, &c, op);
            // Fewer roles never turn a refusal into an allow.
            if !roles.is_empty() {
                let mut fewer = p.clone();
                fewer.roles.remove(drop.index(roles.len()));
                if full.is_err() {
                    prop_assert!(decide(&fewer, &c, op).is_err());
                }
            }
            // An allow implies every earlier step passed on its own.
            if full.is_ok() {
                prop_assert!(member || !op.requires_membership());
                prop_assert!(!recovery || RECOVERY_ALLOWLIST.contains(&op.name()));
                prop_assert!(!machine);
                prop_assert!(!roles.is_empty());
            }
        }
    }
}
