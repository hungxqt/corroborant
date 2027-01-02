//! Authentication (INV-89 step 1, INV-90 P0 part): the kernel loads the
//! identity it authorises.
//!
//! [`authenticate`] takes the operator's loaded key and reads everything else
//! from the store: the credential enrolled for the key's fingerprint, the
//! principal record it belongs to, and the roles bound in the boundary.
//! Membership is derived from those bindings. The resulting
//! [`Authenticated`] has private fields, and it is the only input the
//! authoriser accepts.

use corro_model::{AuditOutcome, BoundaryId, PrincipalId, UtcTimestamp, sha256};
use corro_store::{CredentialKind, CredentialRecord, MembershipStatus, PrincipalKind, Role, Store};
use ed25519_dalek::{Signature, VerifyingKey};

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

async fn is_removed_member<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    principal: &PrincipalId,
) -> Result<bool, KernelError> {
    Ok(store
        .memberships(boundary)
        .await?
        .into_iter()
        .any(|m| &m.principal == principal && m.status == MembershipStatus::Removed))
}

/// Authenticates a signed HTTP request using an enrolled Ed25519 public key
/// and a strict signature over the canonical request bytes (P1.3, INV-89, INV-90).
pub async fn authenticate_signed_request<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
    now: UtcTimestamp,
) -> Result<Authenticated, KernelError> {
    let verifying = VerifyingKey::from_bytes(public_key).map_err(|_| unauthenticated())?;
    let sig = Signature::from_bytes(signature);
    verifying
        .verify_strict(message, &sig)
        .map_err(|_| unauthenticated())?;
    let fingerprint = sha256(public_key);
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
    let removed = is_removed_member(store, boundary, &record.id).await?;
    let principal = Principal {
        id: record.id,
        kind: record.kind,
        member: !roles.is_empty() && !removed,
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

/// Authenticates an already-cryptographically-verified OIDC `(issuer, subject)`
/// by requiring an exact active admin-linked row in `oidc_link` (INV-90, P1.3).
/// Roles and membership are loaded strictly from the store, never from IdP claims.
pub async fn authenticate_oidc<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    issuer: &str,
    subject: &str,
    now: UtcTimestamp,
) -> Result<Authenticated, KernelError> {
    let Some(link) = store
        .oidc_link_by_subject(boundary, issuer, subject)
        .await?
    else {
        return Err(unauthenticated());
    };
    if link.revoked_at.is_some() || link.issuer != issuer || link.subject != subject {
        return Err(unauthenticated());
    }
    let Some(record) = store
        .principals(boundary)
        .await?
        .into_iter()
        .find(|p| p.id == link.principal)
    else {
        return Err(unauthenticated());
    };
    let roles = store.role_bindings(boundary, &record.id).await?;
    let removed = is_removed_member(store, boundary, &record.id).await?;
    let key_sha256 = sha256(link.id.as_str().as_bytes());
    let enrolled = CredentialRecord {
        key_sha256,
        principal: record.id.clone(),
        kind: CredentialKind::OidcFederated,
        created_at: link.created_at,
        revoked_at: link.revoked_at,
    };
    let principal = Principal {
        id: record.id,
        kind: record.kind,
        member: !roles.is_empty() && !removed,
        roles,
    };
    let credential = Credential {
        presented_key_sha256: key_sha256,
        kind: CredentialKind::OidcFederated.as_str().to_owned(),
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
