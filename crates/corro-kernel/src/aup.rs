//! Acceptable use per operator and boundary (INV-91, R-6).
//!
//! The text is embedded in the binary with a version and a hash. Protected
//! actions in P0, activating an engagement and every execution through the
//! gate, require that the acting principal accepted the current version in
//! the current boundary; an acceptance by one operator never covers another.

use corro_model::{BoundaryId, Digest32, PrincipalId, sha256};
use corro_store::AupAcceptance;

use crate::action::Action;
use crate::authz::Authorization;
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
/// text hash). `acceptances` are the principal's acceptances read from
/// `boundary`; entries of other principals never count.
pub fn require_current_acceptance(
    acceptances: &[AupAcceptance],
    principal: &PrincipalId,
    boundary: &BoundaryId,
    current: &AcceptableUse,
) -> Result<(), Refusal> {
    let _ = boundary; // acceptances are read per boundary by the store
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

/// Marks a gated authorisation as having passed the acceptable-use check.
pub fn accept_for<A: Action>(
    authorization: Authorization<A>,
    acceptances: &[AupAcceptance],
    current: &AcceptableUse,
) -> Result<Authorization<A>, Refusal> {
    require_current_acceptance(
        acceptances,
        authorization.principal(),
        authorization.boundary(),
        current,
    )?;
    Ok(authorization.mark_acceptable_use())
}

#[cfg(test)]
mod tests {
    use corro_model::UtcTimestamp;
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
    fn the_current_text_is_versioned_and_hashed() {
        let aup = current();
        assert_eq!(aup.version, "1");
        assert_eq!(aup.sha256, sha256(aup.text.as_bytes()));
        assert!(
            aup.text
                .starts_with("Corroborant acceptable use, version 1")
        );
    }

    #[test]
    fn acceptance_is_per_operator_and_per_version() {
        let boundary = BoundaryId::parse("bnd-00000000000000000000000000000000").unwrap();
        let (a, b) = (principal("a"), principal("b"));
        let aup = current();
        let by_a = [accepted(&a, aup.version, aup.sha256)];
        assert_eq!(
            require_current_acceptance(&by_a, &a, &boundary, &aup),
            Ok(())
        );
        let refused = require_current_acceptance(&by_a, &b, &boundary, &aup).unwrap_err();
        assert_eq!(refused.code(), "acceptable-use-not-accepted");
        let newer = AcceptableUse {
            version: "2",
            sha256: sha256(b"v2"),
            text: "v2",
        };
        assert!(require_current_acceptance(&by_a, &a, &boundary, &newer).is_err());
        let other_text = [accepted(&a, aup.version, sha256(b"edited"))];
        assert!(require_current_acceptance(&other_text, &a, &boundary, &aup).is_err());
        assert!(require_current_acceptance(&[], &a, &boundary, &aup).is_err());
    }
}
