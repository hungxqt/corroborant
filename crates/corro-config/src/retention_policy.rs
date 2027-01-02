//! Signed retention policies and store-backed retention validation (M8 8.1, 8.2).
//!
//! A retention duration at or above the class floor is always allowed. A shorter
//! duration requires a valid [`SignedRetentionPolicy`] stored in the boundary,
//! signed by an enrolled, unrevoked Administrator credential under hash domain
//! `corro.retention-policy.v1` with an explicit reason per class.
//!
//! Loading a policy commits `Write::PutRetentionPolicy` and the audit entry
//! `retention.policy_load` atomically through [`Store::commit`]: if the audit
//! write fails, the policy is never stored and does not take effect (INV-52).

use std::collections::BTreeMap;

use corro_kernel::audit::AuditBuilder;
use corro_kernel::identity::{OperatorKey, verify as verify_signature};
use corro_model::hash::{domains, from_hex_32, to_hex};
use corro_model::{
    AuditOutcome, BoundaryId, CanonDuration, CanonError, PrincipalId, RetentionClass, UtcTimestamp,
    framed_sha256, from_slice_strict, sha256, to_canonical_bytes,
};
use corro_store::{RetentionPolicyRecord, Role, Store, StoreError, UnitOfWork, Write};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ConfigError;
use crate::retention::{self, Retention, RetentionSettings};

/// Schema identifier of signed retention policies.
pub const POLICY_SCHEMA: &str = "corro.retention-policy/v1";

/// Audit action recorded whenever a retention policy is loaded.
pub const LOAD_POLICY_ACTION: &str = "retention.policy_load";

/// One class-level retention override inside a signed policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionRule {
    /// Configurable P0 retention class.
    pub class: RetentionClass,
    /// Authorised retention duration (must be non-zero).
    pub duration: CanonDuration,
    /// Justification for this override; must be non-empty.
    pub reason: String,
}

/// A retention policy signed with an Administrator Ed25519 key (domain `corro.retention-policy.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRetentionPolicy {
    /// Always [`POLICY_SCHEMA`].
    pub schema: String,
    /// Boundary this policy applies to (prevents cross-boundary replay).
    pub boundary: BoundaryId,
    /// Per-class rules, unique by class, sorted by class in canonical form.
    pub rules: Vec<RetentionRule>,
    /// When the policy was signed.
    pub issued_at: UtcTimestamp,
    /// Optional expiry instant; after this instant the policy stops authorising shortenings.
    pub expires_at: Option<UtcTimestamp>,
    /// Signer public key, `ed25519:<64 lowercase hex>`.
    pub signer: String,
    /// Lowercase hex Ed25519 signature over the framed hash of the payload without `signature`.
    pub signature: String,
}

/// Payload covered by the policy signature (identical fields except `signature`).
#[derive(Serialize)]
struct SignedPayload<'a> {
    schema: &'a str,
    boundary: &'a BoundaryId,
    rules: &'a [RetentionRule],
    issued_at: UtcTimestamp,
    expires_at: Option<UtcTimestamp>,
    signer: &'a str,
}

/// Errors raised while parsing, verifying or loading a signed retention policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyLoadError {
    /// Policy bytes are not strict canonical JSON or fail schema checks.
    #[error("invalid retention policy: {0}")]
    Canon(#[from] CanonError),
    /// Schema mismatch.
    #[error("retention policy schema must be {POLICY_SCHEMA}, got {0:?}")]
    Schema(String),
    /// Boundary mismatch (cross-boundary replay refused).
    #[error("retention policy belongs to boundary {found}, not {expected}")]
    BoundaryMismatch {
        /// Expected boundary.
        expected: BoundaryId,
        /// Boundary carried by the policy.
        found: BoundaryId,
    },
    /// Rules list is empty, repeats a class, names an unsupported class, has zero duration or lacks a reason.
    #[error("invalid retention policy rule: {0}")]
    InvalidRule(String),
    /// Policy has expired.
    #[error("retention policy expired at {0}")]
    Expired(UtcTimestamp),
    /// Signer string or signature bytes are malformed or fail Ed25519 verification.
    #[error("retention policy signature is invalid: {0}")]
    InvalidSignature(&'static str),
    /// Signer key is not an enrolled, unrevoked credential of the boundary.
    #[error("retention policy signer is not an active enrolled credential")]
    SignerNotEnrolled,
    /// Signer principal does not hold the Administrator role.
    #[error("retention policy signer does not hold the administrator role")]
    SignerNotAdministrator,
    /// Store or audit failure (if committing fails, the policy does not take effect).
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A retention policy that passed canonical, signature, credential, role and expiry checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRetentionPolicy {
    /// Deterministic policy identifier derived from its canonical JSON.
    pub id: String,
    /// Canonical JSON bytes of the signed policy.
    pub policy_jcs: String,
    /// Plain SHA-256 of `policy_jcs`.
    pub sha256: corro_model::Digest32,
    /// Raw 64-byte Ed25519 signature.
    pub signature: Vec<u8>,
    /// Enrolled Administrator principal whose key signed the policy.
    pub approved_by: PrincipalId,
    /// The verified policy document.
    pub policy: SignedRetentionPolicy,
}

fn signer_text(key: &OperatorKey) -> String {
    format!("ed25519:{}", to_hex(&key.public_key()))
}

fn parse_signer_key(text: &str) -> Option<[u8; 32]> {
    from_hex_32(text.strip_prefix("ed25519:")?)
}

fn decode_signature(text: &str) -> Option<[u8; 64]> {
    let bytes = text.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0_u8; 64];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn payload_bytes(policy: &SignedRetentionPolicy) -> Result<Vec<u8>, PolicyLoadError> {
    Ok(to_canonical_bytes(&SignedPayload {
        schema: &policy.schema,
        boundary: &policy.boundary,
        rules: &policy.rules,
        issued_at: policy.issued_at,
        expires_at: policy.expires_at,
        signer: &policy.signer,
    })?)
}

fn validate_rules(rules: &[RetentionRule]) -> Result<(), PolicyLoadError> {
    if rules.is_empty() {
        return Err(PolicyLoadError::InvalidRule(
            "policy must contain at least one rule".to_owned(),
        ));
    }
    let mut prev: Option<RetentionClass> = None;
    for rule in rules {
        if retention::floor(rule.class).is_none() {
            return Err(PolicyLoadError::InvalidRule(format!(
                "class {} has no configurable P0 duration",
                rule.class
            )));
        }
        if rule.class == RetentionClass::Custody {
            return Err(PolicyLoadError::InvalidRule(
                "custody retention cannot be shortened in P0".to_owned(),
            ));
        }
        if rule.duration.seconds() == 0 {
            return Err(PolicyLoadError::InvalidRule(format!(
                "duration for {} must be positive",
                rule.class
            )));
        }
        if rule.reason.trim().is_empty() {
            return Err(PolicyLoadError::InvalidRule(format!(
                "rule for {} must state a non-empty reason",
                rule.class
            )));
        }
        if let Some(previous) = prev
            && rule.class <= previous
        {
            return Err(PolicyLoadError::InvalidRule(
                "rules must be unique and sorted by retention class".to_owned(),
            ));
        }
        prev = Some(rule.class);
    }
    Ok(())
}

impl SignedRetentionPolicy {
    /// Signs a retention policy with `key` under domain `corro.retention-policy.v1`.
    pub fn sign(
        boundary: BoundaryId,
        mut rules: Vec<RetentionRule>,
        issued_at: UtcTimestamp,
        expires_at: Option<UtcTimestamp>,
        key: &OperatorKey,
    ) -> Result<Self, PolicyLoadError> {
        rules.sort_by_key(|rule| rule.class);
        validate_rules(&rules)?;
        let signer = signer_text(key);
        let mut policy = Self {
            schema: POLICY_SCHEMA.to_owned(),
            boundary,
            rules,
            issued_at,
            expires_at,
            signer,
            signature: String::new(),
        };
        let payload = payload_bytes(&policy)?;
        let sig = key.sign(domains::RETENTION_POLICY, &payload);
        policy.signature = to_hex(&sig);
        Ok(policy)
    }

    /// Encodes the signed policy as canonical JSON (`corro-jcs-1`).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, PolicyLoadError> {
        Ok(to_canonical_bytes(self)?)
    }
}

/// Strictly parses and verifies a signed retention policy against the store's credentials,
/// Administrator role bindings, boundary identity and expiry time.
pub async fn verify_policy<S: Store>(
    store: &S,
    expected_boundary: &BoundaryId,
    bytes: &[u8],
    now: UtcTimestamp,
) -> Result<VerifiedRetentionPolicy, PolicyLoadError> {
    let policy: SignedRetentionPolicy = from_slice_strict(bytes)?;
    if policy.schema != POLICY_SCHEMA {
        return Err(PolicyLoadError::Schema(policy.schema));
    }
    if policy.boundary != *expected_boundary {
        return Err(PolicyLoadError::BoundaryMismatch {
            expected: expected_boundary.clone(),
            found: policy.boundary,
        });
    }
    validate_rules(&policy.rules)?;
    if let Some(expires_at) = policy.expires_at
        && now > expires_at
    {
        return Err(PolicyLoadError::Expired(expires_at));
    }
    let public_key = parse_signer_key(&policy.signer)
        .ok_or(PolicyLoadError::InvalidSignature("malformed signer key"))?;
    let sig_bytes = decode_signature(&policy.signature)
        .ok_or(PolicyLoadError::InvalidSignature("malformed signature hex"))?;
    let payload = payload_bytes(&policy)?;
    if !verify_signature(&public_key, domains::RETENTION_POLICY, &payload, &sig_bytes) {
        return Err(PolicyLoadError::InvalidSignature(
            "signature verification failed",
        ));
    }
    let credential = store
        .credential(expected_boundary, &sha256(&public_key))
        .await?
        .filter(|cred| cred.revoked_at.is_none())
        .ok_or(PolicyLoadError::SignerNotEnrolled)?;
    let roles = store
        .role_bindings(expected_boundary, &credential.principal)
        .await?;
    if !roles.contains(&Role::Administrator) {
        return Err(PolicyLoadError::SignerNotAdministrator);
    }
    let canonical = to_canonical_bytes(&policy)?;
    let policy_hash = sha256(&canonical);
    let id = format!(
        "rtp-{}",
        &framed_sha256(domains::RETENTION_POLICY, &canonical).to_hex()[..32]
    );
    let policy_jcs = String::from_utf8(canonical)
        .map_err(|_| PolicyLoadError::InvalidSignature("policy JSON is not UTF-8"))?;
    Ok(VerifiedRetentionPolicy {
        id,
        policy_jcs,
        sha256: policy_hash,
        signature: sig_bytes.to_vec(),
        approved_by: credential.principal,
        policy,
    })
}

/// Active effective duration per class from previously stored, verified policies.
async fn previous_durations<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    now: UtcTimestamp,
) -> Result<BTreeMap<RetentionClass, CanonDuration>, StoreError> {
    let mut current: BTreeMap<RetentionClass, CanonDuration> = BTreeMap::new();
    for (class, _) in retention::CONFIGURABLE {
        if let Some(floor) = retention::floor(class) {
            current.insert(class, floor);
        }
    }
    for record in store.retention_policies(boundary).await? {
        if let Ok(verified) =
            verify_policy(store, boundary, record.policy_jcs.as_bytes(), now).await
        {
            for rule in verified.policy.rules {
                current.insert(rule.class, rule.duration);
            }
        }
    }
    Ok(current)
}

/// Verifies and stores a signed retention policy together with its audit entry (M8.2).
///
/// The audit entry records the actor, each class's old and new duration, the reason, and the
/// policy SHA-256. Because policy and audit commit in one unit of work, an audit failure leaves
/// the stored policy unchanged.
pub async fn load_retention_policy<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    bytes: &[u8],
    now: UtcTimestamp,
) -> Result<RetentionPolicyRecord, PolicyLoadError> {
    let verified = match verify_policy(store, boundary, bytes, now).await {
        Ok(verified) => verified,
        Err(error) => {
            tracing::error!(boundary = %boundary, %error, "rejected retention policy");
            return Err(error);
        }
    };
    let old = previous_durations(store, boundary, now).await?;
    let changes: Vec<serde_json::Value> = verified
        .policy
        .rules
        .iter()
        .map(|rule| {
            let previous = old.get(&rule.class).map(|d| d.to_string());
            json!({
                "class": rule.class.as_str(),
                "old": previous,
                "new": rule.duration.to_string(),
                "reason": rule.reason,
            })
        })
        .collect();
    let record = RetentionPolicyRecord {
        id: verified.id.clone(),
        policy_jcs: verified.policy_jcs,
        sha256: verified.sha256,
        signature: verified.signature,
        approved_by: verified.approved_by.clone(),
        loaded_at: now,
    };
    let audit = AuditBuilder::new(
        actor,
        LOAD_POLICY_ACTION,
        &verified.id,
        AuditOutcome::Recorded,
        now,
    )
    .detail("sha256", verified.sha256.to_string())
    .detail("approved_by", verified.approved_by.to_string())
    .detail("signer", verified.policy.signer.as_str())
    .detail("changes", serde_json::Value::Array(changes))
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutRetentionPolicy(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Validates configured retention durations against the floors and any valid signed retention
/// policies stored in `boundary` (M8.1).
///
/// Durations at or above the floor always pass. A shorter duration passes only when a stored
/// policy re-verifies (signature, unrevoked Administrator key, boundary match, not expired) and
/// authorises a duration at or below the configured one. Otherwise this logs at `error` level
/// and returns [`ConfigError::RetentionBelowFloor`] (CLI exit code 2).
pub async fn approve_retention<S: Store>(
    settings: &RetentionSettings,
    store: &S,
    boundary: &BoundaryId,
    now: UtcTimestamp,
) -> Result<Retention, ConfigError> {
    if settings.shortenings().is_empty() {
        return settings.approve(|_| false);
    }
    let stored = store.retention_policies(boundary).await.map_err(|error| {
        tracing::error!(boundary = %boundary, %error, "cannot read retention policies");
        ConfigError::Read {
            path: "store:retention_policy".to_owned(),
            message: error.to_string(),
        }
    })?;
    let mut allowed: BTreeMap<RetentionClass, CanonDuration> = BTreeMap::new();
    for record in stored {
        match verify_policy(store, boundary, record.policy_jcs.as_bytes(), now).await {
            Ok(verified) => {
                if sha256(verified.policy_jcs.as_bytes()) != record.sha256 {
                    tracing::warn!(policy = %record.id, "ignoring retention policy with hash mismatch");
                    continue;
                }
                for rule in verified.policy.rules {
                    allowed
                        .entry(rule.class)
                        .and_modify(|min| {
                            if rule.duration.seconds() < min.seconds() {
                                *min = rule.duration;
                            }
                        })
                        .or_insert(rule.duration);
                }
            }
            Err(error) => {
                tracing::warn!(policy = %record.id, %error, "ignoring unverified retention policy");
            }
        }
    }
    settings
        .approve(|shortening| {
            // Local `RawOutput` (P30D) rules must never silently shorten server P90D floors.
            let is_server_floor = crate::retention::floor(shortening.class)
                .is_some_and(|class_floor| shortening.floor.seconds() > class_floor.seconds());
            if is_server_floor {
                return false;
            }
            allowed
                .get(&shortening.class)
                .is_some_and(|authorised| authorised.seconds() <= shortening.configured.seconds())
        })
        .inspect_err(|error| {
            tracing::error!(boundary = %boundary, %error, "retention configuration refused");
        })
}
