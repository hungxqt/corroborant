//! Local identity (INV-90 P0 part): ed25519 keys on the operator's machine.
//!
//! The store keeps only the SHA-256 of each public key; private keys stay in
//! key files. `init` creates a boundary keyed by the install key, the
//! deployment-operator principal (bootstrap credential = install key) and a
//! human operator principal (local-key credential = operator key).
//!
//! Key files are created in directories of mode 0700 with file mode 0600 on
//! Unix, and `load` refuses key files accessible to group or others. On
//! Windows, `save` applies a protected current-user-only DACL via the safe
//! `windows-acl` crate before writing secret bytes, and `load` refuses files
//! granting non-zero access to any SID other than the current user; see
//! `docs/decisions/0007-windows-key-file-dacl.md`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::Path;

use corro_model::{
    BoundaryId, Digest32, HashDomain, IdError, PrincipalId, UtcTimestamp, framed_sha256,
    hash::to_hex, sha256,
};
use corro_store::{
    BoundaryRecord, CredentialKind, CredentialRecord, PrincipalKind, PrincipalRecord, Role,
    RoleBinding, UnitOfWork, Write,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::json;
use zeroize::Zeroizing;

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

#[cfg(windows)]
fn current_user_sid() -> Result<(Vec<u8>, String), String> {
    let user = windows_acl::helper::current_user()
        .ok_or_else(|| "cannot determine current Windows user".to_owned())?;
    let mut sid = windows_acl::helper::name_to_sid(&user, None)
        .map_err(|code| format!("cannot resolve SID for current user {user:?}: error {code}"))?;
    let sid_str = windows_acl::helper::sid_to_string(sid.as_mut_ptr().cast())
        .map_err(|code| format!("cannot format current user SID: error {code}"))?;
    Ok((sid, sid_str))
}

#[cfg(windows)]
fn is_allow_ace(entry_type: windows_acl::acl::AceType) -> bool {
    use windows_acl::acl::AceType;
    matches!(
        entry_type,
        AceType::AccessAllow
            | AceType::AccessAllowCallback
            | AceType::AccessAllowObject
            | AceType::AccessAllowCallbackObject
    )
}

#[cfg(windows)]
fn verify_windows_dacl(path: &Path) -> Result<(), String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "key file path is not valid UTF-8".to_owned())?;
    let (_, current_sid) = current_user_sid()?;
    let acl = windows_acl::acl::ACL::from_file_path(path_str, false)
        .map_err(|code| format!("cannot read DACL: error {code}"))?;
    let entries = acl
        .all()
        .map_err(|code| format!("cannot enumerate DACL entries: error {code}"))?;
    let mut has_owner_allow = false;
    for entry in entries {
        if !is_allow_ace(entry.entry_type) || entry.mask == 0 {
            continue;
        }
        if entry.string_sid == current_sid {
            has_owner_allow = true;
        } else {
            return Err(format!(
                "key file DACL permissions are too open: grants mask 0x{:x} to SID {}",
                entry.mask, entry.string_sid
            ));
        }
    }
    if !has_owner_allow {
        return Err("key file DACL does not grant access to the current user".to_owned());
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_windows_dacl(path: &Path, inheritable: bool) -> Result<(), String> {
    const FULL_CONTROL: u32 = 0x001F_01FF;
    let path_str = path
        .to_str()
        .ok_or_else(|| "key file path is not valid UTF-8".to_owned())?;
    let (mut owner_sid, owner_sid_str) = current_user_sid()?;
    let mut acl = windows_acl::acl::ACL::from_file_path(path_str, false)
        .map_err(|code| format!("cannot open DACL: error {code}"))?;
    let existing = acl
        .all()
        .map_err(|code| format!("cannot enumerate DACL entries: error {code}"))?;
    let mut other_sids = std::collections::BTreeSet::new();
    for entry in existing {
        if entry.string_sid != owner_sid_str && !entry.string_sid.is_empty() {
            other_sids.insert(entry.string_sid);
        }
    }
    // Apply owner allow first so the file stays accessible (and PROTECTED_DACL is set).
    acl.allow(owner_sid.as_mut_ptr().cast(), inheritable, FULL_CONTROL)
        .map_err(|code| format!("cannot set owner DACL entry: error {code}"))?;
    for sid_text in other_sids {
        let mut sid = windows_acl::helper::string_to_sid(&sid_text)
            .map_err(|code| format!("cannot parse SID {sid_text}: error {code}"))?;
        let _ = acl
            .remove_entry(sid.as_mut_ptr().cast(), None, None)
            .map_err(|code| format!("cannot remove DACL entry for {sid_text}: error {code}"))?;
    }
    verify_windows_dacl(path)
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

    /// Signs raw canonical message or pre-hashed digest bytes directly (Ed25519).
    pub fn sign_raw(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Writes the key to a new file (fails if the file exists).
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        let fail = |detail: String| IdentityError::KeyFile {
            path: path.display().to_string(),
            detail,
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| fail(e.to_string()))?;
            }
            #[cfg(not(unix))]
            {
                let parent_missing = !parent.exists();
                fs::create_dir_all(parent).map_err(|e| fail(e.to_string()))?;
                #[cfg(windows)]
                if parent_missing {
                    restrict_windows_dacl(parent, true).map_err(fail)?;
                }
            }
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|e| fail(e.to_string()))?;
        #[cfg(windows)]
        if let Err(detail) = restrict_windows_dacl(path, false) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(fail(detail));
        }
        let secret = Zeroizing::new(to_hex(self.signing.as_bytes()));
        let text = Zeroizing::new(format!("{KEY_FILE_HEADER}\n{}\n", secret.as_str()));
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| fail(e.to_string()))
    }

    /// Reads a key file written by [`OperatorKey::save`].
    ///
    /// On Unix, files with any group or other permission bits (`0o077`) are
    /// refused before reading the secret. On Windows, files whose DACL grants
    /// access to any SID other than the current user are refused before reading
    /// the secret; see `docs/decisions/0007-windows-key-file-dacl.md`.
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let fail = |detail: &str| IdentityError::KeyFile {
            path: path.display().to_string(),
            detail: detail.to_owned(),
        };
        let mut file = fs::File::open(path).map_err(|e| fail(&e.to_string()))?;
        let metadata = file.metadata().map_err(|e| fail(&e.to_string()))?;
        if !metadata.is_file() {
            return Err(fail("not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(fail(
                    "key file permissions are too open; expected mode 0600 or stricter",
                ));
            }
        }
        #[cfg(windows)]
        verify_windows_dacl(path).map_err(|detail| fail(&detail))?;
        let mut text = Zeroizing::new(String::new());
        file.read_to_string(&mut text)
            .map_err(|e| fail(&e.to_string()))?;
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

/// Verifies a signature made by [`OperatorKey::sign`] using strict ed25519
/// verification (rejects weak small-order keys and malleable signatures).
pub fn verify(public_key: &[u8; 32], domain: HashDomain, payload: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    let digest = framed_sha256(domain, payload);
    key.verify_strict(digest.as_bytes(), &signature).is_ok()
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

    #[cfg(unix)]
    #[test]
    fn unix_key_directory_is_private_and_permissive_key_files_are_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let key = OperatorKey::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key_dir = dir.path().join("private").join("keys");
        let path = key_dir.join("operator.key");
        key.save(&path).unwrap();
        assert_eq!(
            fs::metadata(&key_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for mode in [0o640, 0o604, 0o644, 0o660] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let err = OperatorKey::load(&path).unwrap_err();
            assert!(
                err.to_string().contains("permissions"),
                "mode {mode:o}: {err}"
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            OperatorKey::load(&path).unwrap().public_key(),
            key.public_key()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_key_file_dacl_is_owner_only_and_permissive_acls_are_refused() {
        let key = OperatorKey::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key_dir = dir.path().join("private").join("keys");
        let path = key_dir.join("operator.key");
        key.save(&path).unwrap();

        let (_, owner_sid) = current_user_sid().unwrap();
        let path_str = path.to_str().unwrap();
        let mut acl = windows_acl::acl::ACL::from_file_path(path_str, false).unwrap();
        for entry in acl.all().unwrap() {
            if is_allow_ace(entry.entry_type) && entry.mask != 0 {
                assert_eq!(
                    entry.string_sid, owner_sid,
                    "unexpected non-owner ACE on key file: sid={} mask=0x{:x}",
                    entry.string_sid, entry.mask
                );
            }
        }
        assert_eq!(
            OperatorKey::load(&path).unwrap().public_key(),
            key.public_key()
        );

        // Grant Everyone (S-1-1-0) read access (GENERIC_READ | FILE_READ_ATTRIBUTES/SYNCHRONIZE).
        let mut everyone = windows_acl::helper::string_to_sid("S-1-1-0").unwrap();
        assert!(
            acl.allow(everyone.as_mut_ptr().cast(), false, 0x0012_0089)
                .unwrap()
        );
        let err = OperatorKey::load(&path).unwrap_err();
        assert!(
            err.to_string().contains("DACL") || err.to_string().contains("permissions"),
            "expected DACL refusal, got: {err}"
        );

        // Remove Everyone ACE and confirm load succeeds again.
        let removed = acl
            .remove_entry(everyone.as_mut_ptr().cast(), None, None)
            .unwrap();
        assert!(removed >= 1);
        assert_eq!(
            OperatorKey::load(&path).unwrap().public_key(),
            key.public_key()
        );
    }

    #[test]
    fn weak_small_order_keys_and_signatures_are_rejected_strictly() {
        // The compressed ed25519 identity point (order 1) satisfies the
        // non-strict verification equation with R = identity and S = 0.
        let mut identity_key = [0_u8; 32];
        identity_key[0] = 1;
        let mut forged = [0_u8; 64];
        forged[0] = 1;
        assert!(!verify(
            &identity_key,
            domains::EVIDENCE_CHECKPOINT,
            b"head",
            &forged
        ));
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
