//! Acceptable use per operator and boundary (INV-91, R-6).
//!
//! The text is embedded in the binary with a version and a hash. Protected
//! actions in P0, activating an engagement and every execution through the
//! gate, require that the acting principal accepted the current version in
//! the current boundary; an acceptance by one operator never covers another.
//! The kernel reads acceptances from the store itself, from the boundary and
//! for the principal of the authorisation being checked.

use corro_model::{AuditOutcome, Digest32, PrincipalId, UtcTimestamp, sha256};
use corro_store::{AupAcceptance, Store, UnitOfWork, Write};

use crate::KernelError;
use crate::action::Action;
use crate::audit::AuditBuilder;
use crate::authz::{Authorization, Authorized, Operation};
use crate::refusal::{Refusal, RefusalReason};

/// An acceptable-use text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptableUse {
    /// Version label.
    pub version: &'static str,
    /// SHA-256 of `text`.
    pub sha256: Digest32,
    /// The text shown to the operator.
    pub text: &'static str,
}

const V1_TEXT: &str = include_str!("aup_v1.txt");

/// The current acceptable-use text.
pub fn current() -> AcceptableUse {
    AcceptableUse {
        version: "1",
        sha256: sha256(V1_TEXT.as_bytes()),
        text: V1_TEXT,
    }
}

/// Refuses unless `principal` accepted exactly `current` (same version and
/// text hash). Entries of other principals never count.
pub(crate) fn require_current_acceptance(
    acceptances: &[AupAcceptance],
    principal: &PrincipalId,
    current: &AcceptableUse,
) -> Result<(), Refusal> {
    let accepted = acceptances.iter().any(|acceptance| {
        &acceptance.principal == principal
            && acceptance.aup_version == current.version
            && acceptance.aup_sha256 == current.sha256
    });
    if accepted {
        Ok(())
    } else {
        Err(Refusal::new(RefusalReason::AcceptableUseNotAccepted))
    }
}

/// Marks a gated authorisation as having passed the acceptable-use check, after
/// reading the acceptances of its principal in its boundary from `store`. A
/// refusal is audited (best-effort) in that boundary.
pub async fn accept_for<A: Action, S: Store>(
    store: &S,
    authorization: Authorization<A>,
    now: UtcTimestamp,
) -> Result<Authorization<A>, KernelError> {
    let boundary = authorization.boundary().clone();
    let principal = authorization.principal().clone();
    let acceptances = store.aup_acceptances(&boundary, &principal).await?;
    let aup = current();
    if let Err(refusal) = require_current_acceptance(&acceptances, &principal, &aup) {
        let audit = AuditBuilder::new(
            &principal,
            A::NAME,
            boundary.as_str(),
            AuditOutcome::Refused,
            now,
        )
        .reason(refusal.code())
        .detail("aup_version", aup.version)
        .detail("aup_sha256", aup.sha256.to_string())
        .build();
        let _best_effort = store.append_audit(&boundary, audit).await;
        return Err(refusal.into());
    }
    Ok(authorization.mark_acceptable_use())
}

/// Records that the authorised principal accepts `version` of the acceptable-use
/// text in its boundary. Only the current version can be accepted; accepting it
/// again is a no-op in the store.
pub async fn record_acceptance<S: Store>(
    store: &S,
    authorized: &Authorized,
    version: &str,
    now: UtcTimestamp,
) -> Result<AupAcceptance, KernelError> {
    if authorized.operation() != Operation::AupAccept {
        return Err(Refusal::new(RefusalReason::PermissionDenied).into());
    }
    let aup = current();
    if version != aup.version {
        return Err(KernelError::AupVersion {
            requested: version.to_owned(),
            current: aup.version,
        });
    }
    let acceptance = AupAcceptance {
        principal: authorized.principal().clone(),
        aup_version: aup.version.to_owned(),
        aup_sha256: aup.sha256,
        accepted_at: now,
    };
    let audit = AuditBuilder::new(
        authorized.principal(),
        Operation::AupAccept.name(),
        aup.version,
        AuditOutcome::Allowed,
        now,
    )
    .detail("aup_sha256", aup.sha256.to_string())
    .detail(
        "authz_policy_sha256",
        authorized.policy_sha256().to_string(),
    )
    .build();
    store
        .commit(
            authorized.boundary(),
            UnitOfWork::new().with(Write::PutAupAcceptance(acceptance.clone())),
            audit,
        )
        .await?;
    Ok(acceptance)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn principal(name: &str) -> PrincipalId {
        PrincipalId::derive(&json!({ "name": name })).unwrap()
    }

    fn accepted(by: &PrincipalId, version: &str, sha: Digest32) -> AupAcceptance {
        AupAcceptance {
            principal: by.clone(),
            aup_version: version.to_owned(),
            aup_sha256: sha,
            accepted_at: UtcTimestamp::EPOCH,
        }
    }

    #[test]
    fn the_current_text_is_versioned_and_pinned() {
        let aup = current();
        assert_eq!(aup.version, "1");
        assert_eq!(aup.sha256, sha256(aup.text.as_bytes()));
        // Editing the text changes its hash and voids every acceptance of version "1":
        // a text change must come with a new version and a new pin.
        assert_eq!(
            aup.sha256.to_hex(),
            "4eab5b37858edde569a6aad24836cbfe409c16552a6e5d29292f79f1850f7938"
        );
        assert!(
            aup.text
                .starts_with("Corroborant acceptable use, version 1")
        );
    }

    #[test]
    fn acceptance_is_per_operator_and_per_version() {
        let (a, b) = (principal("a"), principal("b"));
        let aup = current();
        let by_a = [accepted(&a, aup.version, aup.sha256)];
        assert_eq!(require_current_acceptance(&by_a, &a, &aup), Ok(()));
        let refused = require_current_acceptance(&by_a, &b, &aup).unwrap_err();
        assert_eq!(refused.code(), "acceptable-use-not-accepted");
        let newer = AcceptableUse {
            version: "2",
            sha256: sha256(b"v2"),
            text: "v2",
        };
        assert!(require_current_acceptance(&by_a, &a, &newer).is_err());
        let other_text = [accepted(&a, aup.version, sha256(b"edited"))];
        assert!(require_current_acceptance(&other_text, &a, &aup).is_err());
        assert!(require_current_acceptance(&[], &a, &aup).is_err());
    }
}
