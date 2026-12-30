//! Local identity (INV-90 P0 part): ed25519 keys on the operator's machine.
//!
//! The store keeps only the SHA-256 of each public key; private keys stay in
//! key files. `init` creates a boundary keyed by the install key, the
//! deployment-operator principal (bootstrap credential = install key) and a
//! human operator principal (local-key credential = operator key).
//!
//! Key files are created with mode 0600 on Unix. On Windows they inherit the
//! per-user ACL of the profile directory they are written to.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use corro_model::{
    BoundaryId, Digest32, HashDomain, IdError, PrincipalId, UtcTimestamp, framed_sha256,
    hash::to_hex, sha256,
};
use corro_store::{
    BoundaryRecord, CredentialKind, CredentialRecord, PrincipalKind, PrincipalRecord, Role,
    RoleBinding, UnitOfWork, Write,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::json;
use zeroize::Zeroizing;

use crate::authz::Credential;

const KEY_FILE_HEADER: &str = "corro-ed25519-secret-v1";

/// Identity errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The operating system's random source failed.
    #[error("random source unavailable: {0}")]
    Random(String),
    /// A key file could not be read or written.
    #[error("key file {path}: {detail}")]
    KeyFile {
        /// Path.
        path: String,
        /// What went wrong.
        detail: String,
    },
    /// An identifier could not be derived.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// An ed25519 signing key. The secret is zeroed when dropped.
pub struct OperatorKey {
    signing: SigningKey,
}

impl std::fmt::Debug for OperatorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OperatorKey({})", self.fingerprint())
    }
}

impl OperatorKey {
    /// A new key from 32 bytes of operating-system randomness.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut secret = Zeroizing::new([0_u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|e| IdentityError::Random(e.to_string()))?;
        Ok(Self::from_secret(&secret))
    }

    /// A key from its 32 secret bytes.
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(secret),
        }
    }

    /// The public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// SHA-256 of the public key: the credential key stored in the boundary.
    pub fn fingerprint(&self) -> Digest32 {
        sha256(&self.public_key())
    }

    /// Signs the framed hash of `payload` under `domain`.
    pub fn sign(&self, domain: HashDomain, payload: &[u8]) -> [u8; 64] {
        let digest = framed_sha256(domain, payload);
        self.signing.sign(digest.as_bytes()).to_bytes()
    }

    /// Writes the key to a new file (fails if the file exists).
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        let fail = |detail: String| IdentityError::KeyFile {
            path: path.display().to_string(),
            detail,
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| fail(e.to_string()))?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|e| fail(e.to_string()))?;
        let secret = Zeroizing::new(to_hex(self.signing.as_bytes()));
        let text = Zeroizing::new(format!("{KEY_FILE_HEADER}\n{}\n", secret.as_str()));
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| fail(e.to_string()))
    }

    /// Reads a key file written by [`OperatorKey::save`].
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let fail = |detail: &str| IdentityError::KeyFile {
            path: path.display().to_string(),
            detail: detail.to_owned(),
        };
        let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| fail(&e.to_string()))?);
        let mut lines = text.lines();
        if lines.next() != Some(KEY_FILE_HEADER) {
            return Err(fail("not a Corroborant key file"));
        }
        let hex = lines.next().ok_or_else(|| fail("missing key"))?;
        let secret = Zeroizing::new(
            corro_model::hash::from_hex_32(hex.trim()).ok_or_else(|| fail("malformed key"))?,
        );
        Ok(Self::from_secret(&secret))
    }
}

/// Verifies a signature made by [`OperatorKey::sign`].
pub fn verify(public_key: &[u8; 32], domain: HashDomain, payload: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    let digest = framed_sha256(domain, payload);
    key.verify(digest.as_bytes(), &signature).is_ok()
}

/// The boundary of an install key.
pub fn boundary_id(install_key: &OperatorKey) -> Result<BoundaryId, IdentityError> {
    Ok(BoundaryId::derive(&json!({
        "install_key": to_hex(&install_key.public_key())
    }))?)
}

/// The principal identifier of a key in a boundary.
pub fn principal_id(
    boundary: &BoundaryId,
    kind: PrincipalKind,
    key: &OperatorKey,
) -> Result<PrincipalId, IdentityError> {
    Ok(PrincipalId::derive(&json!({
        "boundary": boundary,
        "kind": kind.as_str(),
        "key_fp": key.fingerprint().to_hex(),
    }))?)
}

/// What `init` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitPlan {
    /// The new boundary.
    pub boundary: BoundaryId,
    /// The deployment operator (bootstrap credential).
    pub deployment_operator: PrincipalId,
    /// The human operator (local-key credential).
    pub operator: PrincipalId,
    /// The writes: boundary, two principals, their credentials and roles.
    pub work: UnitOfWork,
}

/// Plans the records of a new local boundary.
pub fn init_plan(
    install_key: &OperatorKey,
    operator_key: &OperatorKey,
    operator_name: &str,
    now: UtcTimestamp,
) -> Result<InitPlan, IdentityError> {
    let boundary = boundary_id(install_key)?;
    let deployment_operator =
        principal_id(&boundary, PrincipalKind::DeploymentOperator, install_key)?;
    let operator = principal_id(&boundary, PrincipalKind::Human, operator_key)?;
    let mut work = UnitOfWork::new();
    work.push(Write::PutBoundary(BoundaryRecord {
        id: boundary.clone(),
        kind: "local".to_owned(),
        install_key_fp: install_key.fingerprint().to_string(),
        created_at: now,
    }));
    for (id, kind, name, key, credential) in [
        (
            &deployment_operator,
            PrincipalKind::DeploymentOperator,
            "Deployment operator",
            install_key,
            CredentialKind::BootstrapLocal,
        ),
        (
            &operator,
            PrincipalKind::Human,
            operator_name,
            operator_key,
            CredentialKind::LocalKey,
        ),
    ] {
        work.push(Write::PutPrincipal(PrincipalRecord {
            id: id.clone(),
            kind,
            display_name: name.to_owned(),
            created_at: now,
        }))
        .push(Write::PutCredential(CredentialRecord {
            key_sha256: key.fingerprint(),
            principal: id.clone(),
            kind: credential,
            created_at: now,
            revoked_at: None,
        }))
        .push(Write::PutRoleBinding(RoleBinding {
            principal: id.clone(),
            role: Role::Administrator,
        }));
    }
    Ok(InitPlan {
        boundary,
        deployment_operator,
        operator,
        work,
    })
}

/// The credential presented by a loaded key, with the record enrolled for it.
pub fn presented_credential(key: &OperatorKey, enrolled: Option<CredentialRecord>) -> Credential {
    let kind = enrolled
        .as_ref()
        .map_or(CredentialKind::LocalKey, |record| record.kind);
    Credential {
        presented_key_sha256: key.fingerprint(),
        enrolled,
        kind: kind.as_str().to_owned(),
        recovery: false,
    }
}

#[cfg(test)]
mod tests {
    use corro_model::hash::domains;

    use super::*;

    #[test]
    fn signatures_verify_only_for_their_key_domain_and_payload() {
        let key = OperatorKey::from_secret(&[7; 32]);
        let signature = key.sign(domains::EVIDENCE_CHECKPOINT, b"head");
        let public = key.public_key();
        assert!(verify(
            &public,
            domains::EVIDENCE_CHECKPOINT,
            b"head",
            &signature
        ));
        assert!(!verify(
            &public,
            domains::EVIDENCE_CHECKPOINT,
            b"tail",
            &signature
        ));
        assert!(!verify(
            &public,
            domains::RETENTION_POLICY,
            b"head",
            &signature
        ));
        let other = OperatorKey::from_secret(&[8; 32]).public_key();
        assert!(!verify(
            &other,
            domains::EVIDENCE_CHECKPOINT,
            b"head",
            &signature
        ));
        assert!(!verify(
            &public,
            domains::EVIDENCE_CHECKPOINT,
            b"head",
            &signature[..10]
        ));
    }

    #[test]
    fn generated_keys_differ_and_round_trip_through_files() {
        let a = OperatorKey::generate().unwrap();
        let b = OperatorKey::generate().unwrap();
        assert_ne!(a.public_key(), b.public_key());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys").join("operator.key");
        a.save(&path).unwrap();
        assert!(
            a.save(&path).is_err(),
            "an existing key file is never overwritten"
        );
        let loaded = OperatorKey::load(&path).unwrap();
        assert_eq!(loaded.public_key(), a.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::write(dir.path().join("bad.key"), "something else\n").unwrap();
        assert!(OperatorKey::load(&dir.path().join("bad.key")).is_err());
    }

    #[test]
    fn init_plans_one_boundary_with_two_principals() {
        let install = OperatorKey::from_secret(&[1; 32]);
        let operator = OperatorKey::from_secret(&[2; 32]);
        let plan = init_plan(&install, &operator, "Alice", UtcTimestamp::EPOCH).unwrap();
        assert_eq!(plan.boundary, boundary_id(&install).unwrap());
        assert_ne!(plan.deployment_operator, plan.operator);
        let principals = plan
            .work
            .writes()
            .iter()
            .filter(|w| matches!(w, Write::PutPrincipal(_)))
            .count();
        assert_eq!(principals, 2);
        let again = init_plan(&install, &operator, "Alice", UtcTimestamp::EPOCH).unwrap();
        assert_eq!(again, plan, "identifiers are deterministic");
    }
}
