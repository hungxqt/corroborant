//! Ordered authorisation (INV-89). Each step can only remove permissions; the
//! last step asks the built-in Cedar policy set (`authz_policy.cedar`) whether
//! a role of the principal holds the permission. The result is a token that
//! cannot be built outside this module.

use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::str::FromStr;

use cedar_policy::{
    Authorizer as CedarAuthorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicySet, Request, RestrictedExpression,
};
use corro_model::{BoundaryId, Digest32, PrincipalId, sha256};
use corro_store::{CredentialKind, CredentialRecord, PrincipalKind, Role};

use crate::action::{Action, tool_family_of};
use crate::refusal::{AuthzStep, Refusal, RefusalReason};

/// Identifier and version of the built-in policy set.
pub const POLICY_ID: &str = "corro.authz/v1";

/// The built-in Cedar policy text.
pub const POLICY_TEXT: &str = include_str!("authz_policy.cedar");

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
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 19] = [
        Self::BoundaryInit,
        Self::AupAccept,
        Self::EngagementCreate,
        Self::EngagementActivate,
        Self::EngagementComplete,
        Self::EngagementArchive,
        Self::EngagementRead,
        Self::ScopeTest,
        Self::FindingsRead,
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

/// The principal asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Identifier.
    pub id: PrincipalId,
    /// Kind.
    pub kind: PrincipalKind,
    /// Roles held in the boundary.
    pub roles: Vec<Role>,
    /// Whether the principal is a member of the boundary.
    pub member: bool,
}

/// The credential presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// SHA-256 of the public key that was loaded and proven.
    pub presented_key_sha256: Digest32,
    /// The enrolled credential found for that key, if any.
    pub enrolled: Option<CredentialRecord>,
    /// The credential kind as presented (`local-key`, `bootstrap-local`).
    pub kind: String,
    /// Whether this is a recovery credential.
    pub recovery: bool,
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
    policy_sha256: Digest32,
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

    /// Hash of the policy set that decided.
    pub fn policy_sha256(&self) -> Digest32 {
        self.policy_sha256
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

    /// Authorises gated action `A`.
    pub fn decide<A: Action>(
        &self,
        principal: &Principal,
        credential: &Credential,
        resource: &ResourceRef,
    ) -> Result<Authorization<A>, Refusal> {
        self.ordered(
            principal,
            credential,
            resource,
            &AuthzRequest {
                action: A::NAME,
                platform_only: false,
                requires_membership: true,
                assigned_by_scheduler: false,
            },
        )?;
        Ok(Authorization {
            principal: principal.id.clone(),
            boundary: resource.boundary.clone(),
            policy_sha256: self.policy_sha256,
            acceptable_use_checked: false,
            _action: PhantomData,
        })
    }

    /// Authorises a non-gated operation.
    pub fn decide_operation(
        &self,
        principal: &Principal,
        credential: &Credential,
        operation: Operation,
        resource: &ResourceRef,
    ) -> Result<Authorized, Refusal> {
        self.ordered(
            principal,
            credential,
            resource,
            &AuthzRequest {
                action: operation.name(),
                platform_only: operation.platform_only(),
                requires_membership: operation.requires_membership(),
                assigned_by_scheduler: false,
            },
        )?;
        Ok(Authorized {
            principal: principal.id.clone(),
            boundary: resource.boundary.clone(),
            operation,
            policy_sha256: self.policy_sha256,
        })
    }

    /// Evaluates the steps in [`AuthzStep::ORDER`]; the first failing step refuses.
    /// Also exposed for machine principals, whose `exec.*` actions the scheduler assigns.
    pub fn check_scheduled(
        &self,
        principal: &Principal,
        credential: &Credential,
        action: &str,
        resource: &ResourceRef,
    ) -> Result<(), Refusal> {
        self.ordered(
            principal,
            credential,
            resource,
            &AuthzRequest {
                action,
                platform_only: false,
                requires_membership: true,
                assigned_by_scheduler: true,
            },
        )
    }

    fn ordered(
        &self,
        principal: &Principal,
        credential: &Credential,
        resource: &ResourceRef,
        request: &AuthzRequest<'_>,
    ) -> Result<(), Refusal> {
        for step in AuthzStep::ORDER {
            self.step(step, principal, credential, resource, request)?;
        }
        Ok(())
    }

    fn step(
        &self,
        step: AuthzStep,
        principal: &Principal,
        credential: &Credential,
        resource: &ResourceRef,
        request: &AuthzRequest<'_>,
    ) -> Result<(), Refusal> {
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
                if request.requires_membership && !principal.member {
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
        Ok(response.decision() == Decision::Allow)
    }
}

#[cfg(test)]
mod tests {
    use corro_model::UtcTimestamp;
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;
    use crate::action::ScaAnalyze;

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

    fn resource() -> ResourceRef {
        ResourceRef {
            boundary: boundary(),
        }
    }

    fn decide(p: &Principal, c: &Credential, op: Operation) -> Result<Authorized, &'static str> {
        Authorizer::built_in()
            .unwrap()
            .decide_operation(p, c, op, &resource())
            .map_err(|r| r.code())
    }

    #[test]
    fn the_built_in_policy_loads_and_is_hashed() {
        let authorizer = Authorizer::built_in().unwrap();
        assert_eq!(authorizer.policy_sha256(), sha256(POLICY_TEXT.as_bytes()));
    }

    #[test]
    fn roles_hold_their_permissions() {
        let analyst = principal(PrincipalKind::Human, &[Role::Analyst]);
        let viewer = principal(PrincipalKind::Human, &[Role::Viewer]);
        let admin = principal(PrincipalKind::Human, &[Role::Administrator]);
        let key = |p: &Principal| credential(p, CredentialKind::LocalKey);
        assert!(decide(&analyst, &key(&analyst), Operation::EngagementActivate).is_ok());
        assert_eq!(
            decide(&analyst, &key(&analyst), Operation::EngagementArchive).unwrap_err(),
            "permission-denied"
        );
        assert!(decide(&viewer, &key(&viewer), Operation::FindingsRead).is_ok());
        assert_eq!(
            decide(&viewer, &key(&viewer), Operation::EngagementCreate).unwrap_err(),
            "permission-denied"
        );
        assert!(decide(&admin, &key(&admin), Operation::RetentionLoadPolicy).is_ok());
        let authz = Authorizer::built_in().unwrap();
        let gated = authz
            .decide::<ScaAnalyze>(&analyst, &key(&analyst), &resource())
            .unwrap();
        assert_eq!(gated.principal(), &analyst.id);
        assert!(!gated.acceptable_use_checked());
        assert!(
            authz
                .decide::<ScaAnalyze>(&viewer, &key(&viewer), &resource())
                .is_err()
        );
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
        let machine = principal(PrincipalKind::Machine, &[Role::Administrator]);
        let key = credential(&machine, CredentialKind::LocalKey);
        let authz = Authorizer::built_in().unwrap();
        assert_eq!(
            decide(&machine, &key, Operation::EngagementActivate).unwrap_err(),
            "permission-denied"
        );
        assert!(
            authz
                .decide::<ScaAnalyze>(&machine, &key, &resource())
                .is_err()
        );
        assert!(
            authz
                .check_scheduled(&machine, &key, "exec.scan", &resource())
                .is_ok()
        );
        let human = principal(PrincipalKind::Human, &[Role::Viewer]);
        let human_key = credential(&human, CredentialKind::LocalKey);
        assert!(
            authz
                .check_scheduled(&human, &human_key, "exec.scan", &resource())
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
