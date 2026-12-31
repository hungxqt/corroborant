//! Authentication (INV-89 step 1, INV-90 P0 part): the kernel loads the
//! identity it authorises.
//!
//! [`authenticate`] takes the operator's loaded key and reads everything else
//! from the store: the credential enrolled for the key's fingerprint, the
//! principal record it belongs to, and the roles bound in the boundary.
//! Membership is derived from those bindings. The resulting
//! [`Authenticated`] has private fields, and it is the only input the
//! authoriser accepts.

use corro_model::{AuditOutcome, BoundaryId, PrincipalId, UtcTimestamp};
use corro_store::{CredentialRecord, PrincipalKind, Role, Store};

use crate::KernelError;
use crate::audit::AuditBuilder;
use crate::authz::{Credential, Principal};
use crate::identity::{IdentityError, OperatorKey, init_plan};
use crate::refusal::{Refusal, RefusalReason};

/// An identity loaded by the kernel: a principal of one boundary that holds
/// the private key of an enrolled, unrevoked credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    boundary: BoundaryId,
    principal: Principal,
    credential: Credential,
    at: UtcTimestamp,
}

impl Authenticated {
    pub(crate) fn from_parts(
        boundary: BoundaryId,
        principal: Principal,
        credential: Credential,
        at: UtcTimestamp,
    ) -> Self {
        Self {
            boundary,
            principal,
            credential,
            at,
        }
    }

    pub(crate) fn principal(&self) -> &Principal {
        &self.principal
    }

    pub(crate) fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The boundary the identity was loaded from.
    pub fn boundary(&self) -> &BoundaryId {
        &self.boundary
    }

    /// The principal.
    pub fn principal_id(&self) -> &PrincipalId {
        &self.principal.id
    }

    /// The principal's kind, from its record.
    pub fn principal_kind(&self) -> PrincipalKind {
        self.principal.kind
    }

    /// The roles bound to the principal in the boundary.
    pub fn roles(&self) -> &[Role] {
        &self.principal.roles
    }

    /// When the identity was loaded.
    pub fn authenticated_at(&self) -> UtcTimestamp {
        self.at
    }
}

fn unauthenticated() -> KernelError {
    KernelError::Refused(Refusal::new(RefusalReason::Unauthenticated))
}

/// Loads the identity of `key` in `boundary`. Refuses with `unauthenticated`
/// when no unrevoked credential is enrolled for the key's fingerprint or when
/// its principal record is missing.
pub async fn authenticate<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    key: &OperatorKey,
    now: UtcTimestamp,
) -> Result<Authenticated, KernelError> {
    let fingerprint = key.fingerprint();
    let Some(enrolled) = store.credential(boundary, &fingerprint).await? else {
        return Err(unauthenticated());
    };
    if enrolled.revoked_at.is_some() || enrolled.key_sha256 != fingerprint {
        return Err(unauthenticated());
    }
    let Some(record) = store
        .principals(boundary)
        .await?
        .into_iter()
        .find(|p| p.id == enrolled.principal)
    else {
        return Err(unauthenticated());
    };
    let roles = store.role_bindings(boundary, &record.id).await?;
    let principal = Principal {
        id: record.id,
        kind: record.kind,
        member: !roles.is_empty(),
        roles,
    };
    let credential = Credential {
        presented_key_sha256: fingerprint,
        kind: enrolled.kind.as_str().to_owned(),
        enrolled: Some(enrolled),
        recovery: false,
    };
    Ok(Authenticated::from_parts(
        boundary.clone(),
        principal,
        credential,
        now,
    ))
}

/// The boundary created by [`initialise`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initialised {
    /// The boundary.
    pub boundary: BoundaryId,
    /// The deployment operator (bootstrap credential = install key).
    pub deployment_operator: PrincipalId,
    /// The human operator (local-key credential = operator key).
    pub operator: PrincipalId,
    /// False when the boundary already existed, so nothing was written.
    pub created: bool,
}

/// Creates the local boundary of `install_key` with its deployment operator and
/// a human operator, audited as `boundary.init` by the deployment operator.
///
/// Possession of the install key is the authority for this platform-only step:
/// the boundary identifier is derived from it. Running it again with the same
/// keys writes nothing.
pub async fn initialise<S: Store>(
    store: &S,
    install_key: &OperatorKey,
    operator_key: &OperatorKey,
    operator_name: &str,
    now: UtcTimestamp,
) -> Result<Initialised, KernelError> {
    let plan = init_plan(install_key, operator_key, operator_name, now).map_err(identity)?;
    let existing = store.get_boundary(&plan.boundary).await?;
    let initialised = Initialised {
        boundary: plan.boundary.clone(),
        deployment_operator: plan.deployment_operator.clone(),
        operator: plan.operator.clone(),
        created: existing.is_none(),
    };
    if existing.is_some() {
        return Ok(initialised);
    }
    let audit = AuditBuilder::new(
        &plan.deployment_operator,
        crate::authz::Operation::BoundaryInit.name(),
        plan.boundary.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("operator", plan.operator.as_str())
    .detail("install_key_fp", install_key.fingerprint().to_string())
    .build();
    store.commit(&plan.boundary, plan.work, audit).await?;
    Ok(initialised)
}

fn identity(error: IdentityError) -> KernelError {
    match error {
        IdentityError::Id(id) => KernelError::Id(id),
        other => KernelError::Identity(other.to_string()),
    }
}

/// The enrolled credential of an authenticated identity.
pub fn enrolled_credential(who: &Authenticated) -> Option<&CredentialRecord> {
    who.credential.enrolled.as_ref()
}
