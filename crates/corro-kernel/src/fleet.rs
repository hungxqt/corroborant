//! Fleet agent enrollment, revocation, signed canonical telemetry/update manifests
//! with chained key rotation, and canary rollout control (`P4.1`, `C17`, `INV-75..77`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use std::collections::BTreeMap;

use corro_model::hash::{domains, framed_sha256, from_hex_32, to_hex};
use corro_model::{
    AgentId, AgentStatus, AgentTelemetryId, AuditOutcome, BoundaryId, CertRevocationId, Digest32,
    EnrollTokenId, PrincipalId, RolloutPlanId, RolloutState, UtcTimestamp, is_version_below_floor,
    is_version_downgrade, redact_text, sha256,
};
use corro_store::{
    AgentCertRevocationRecord, AgentEnrollmentTokenRecord, AgentRecord, AgentTelemetryRecord,
    RolloutPlanRecord, Store, StoreError, UnitOfWork, UpdateManifestRecord, Write,
};
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p4::{P4Error, add_seconds, canonical_str, require_op, verify_ed25519_strict};

/// Issues a one-time enrollment token returning `(record, raw_token_secret)` (`INV-75`).
pub async fn issue_enrollment_token<S: Store>(
    store: &S,
    auth: &Authorized,
    agent_group: &str,
    ttl_seconds: i64,
    now: UtcTimestamp,
) -> Result<(AgentEnrollmentTokenRecord, String), P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let group = agent_group.trim();
    if group.is_empty() || ttl_seconds <= 0 {
        return Err(P4Error::Refused("invalid-enrollment-token-spec"));
    }
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw).map_err(|e| P4Error::InvalidInput(format!("rng failed: {e}")))?;
    let secret = to_hex(&raw);
    let token_sha256 = sha256(secret.as_bytes());
    let expires_at =
        add_seconds(now, ttl_seconds).ok_or(P4Error::Refused("invalid-token-expiry"))?;
    let id = EnrollTokenId::derive(&json!({
        "boundary": auth.boundary(),
        "token_sha256": token_sha256,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let rec = AgentEnrollmentTokenRecord {
        id,
        token_sha256,
        agent_group: group.to_owned(),
        expires_at,
        consumed_at: None,
        consumed_by_agent: None,
        created_by: auth.principal().clone(),
        created_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.token.issue",
        rec.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutAgentEnrollmentToken(rec.clone())),
            audit,
        )
        .await?;
    Ok((rec, secret))
}

/// Parameters for [`enroll_agent`].
#[derive(Debug, Clone)]
pub struct EnrollAgentInput<'a> {
    /// Raw one-time enrollment token secret.
    pub raw_token: &'a str,
    /// Agent SemVer version.
    pub version: &'a str,
    /// Minimum allowed version floor (if active rollout defines one).
    pub version_floor: Option<&'a str>,
    /// Client X.509 certificate serial hex.
    pub cert_serial: &'a str,
    /// SHA-256 fingerprint of the client certificate DER.
    pub cert_fingerprint: Digest32,
    /// Ed25519 telemetry-signing public key hex (64 lowercase hex chars).
    pub public_key_hex: &'a str,
}

/// Consumes a one-time enrollment token atomically and enrolls an agent (`INV-75`, `P5-F17`).
/// Refuses revoked certificates or already-revoked agent identities permanently.
pub async fn enroll_agent<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    input: EnrollAgentInput<'_>,
    now: UtcTimestamp,
) -> Result<AgentRecord, P4Error> {
    let Some(pk_bytes) = from_hex_32(input.public_key_hex) else {
        return Err(P4Error::Refused("invalid-agent-public-key"));
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
        return Err(P4Error::Refused("invalid-agent-public-key"));
    };
    if vk.is_weak() {
        return Err(P4Error::Refused("weak-agent-public-key"));
    }
    if let Some(floor) = input.version_floor {
        match is_version_below_floor(input.version, floor) {
            Some(false) => {}
            Some(true) => return Err(P4Error::Refused("agent-version-below-floor")),
            None => return Err(P4Error::Refused("invalid-agent-version")),
        }
    }
    let token_hash = sha256(input.raw_token.as_bytes());
    let Some(tok) = store
        .agent_enrollment_token_by_hash(boundary, &token_hash)
        .await?
    else {
        return Err(P4Error::Refused("invalid-enrollment-token"));
    };
    if tok.consumed_at.is_some() {
        return Err(P4Error::Refused("enrollment-token-already-used"));
    }
    if now >= tok.expires_at {
        return Err(P4Error::Refused("enrollment-token-expired"));
    }
    let revocations = store.agent_revocations(boundary).await?;
    if revocations
        .iter()
        .any(|r| r.cert_fingerprint == input.cert_fingerprint || r.cert_serial == input.cert_serial)
    {
        return Err(P4Error::Refused("agent-cert-revoked"));
    }
    let agent_id = AgentId::derive(&json!({
        "boundary": boundary,
        "cert_fingerprint": input.cert_fingerprint,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    if let Some(existing) = store.agent(boundary, &agent_id).await?
        && existing.status == AgentStatus::Revoked
    {
        return Err(P4Error::Refused("agent-cert-revoked"));
    }
    let rec = AgentRecord {
        id: agent_id.clone(),
        agent_group: tok.agent_group.clone(),
        version: input.version.to_owned(),
        cert_serial: input.cert_serial.to_owned(),
        cert_fingerprint: input.cert_fingerprint,
        public_key_hex: input.public_key_hex.to_owned(),
        status: AgentStatus::Active,
        last_heartbeat_at: now,
        healthy: true,
        health_reason: None,
        enrolled_at: now,
        revoked_at: None,
    };
    let uow = UnitOfWork::new()
        .with(Write::UpsertAgent(rec.clone()))
        .with(Write::ConsumeAgentEnrollmentToken {
            id: tok.id,
            agent_id,
            at: now,
        });
    let audit = AuditBuilder::new(
        actor,
        "fleet.agent.enroll",
        rec.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(boundary, uow, audit).await?;
    Ok(rec)
}

/// Revokes an agent client certificate fail-closed (`INV-75`).
pub async fn revoke_agent_certificate<S: Store>(
    store: &S,
    auth: &Authorized,
    agent_id: &AgentId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<AgentCertRevocationRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let Some(agent) = store.agent(auth.boundary(), agent_id).await? else {
        return Err(P4Error::NotFound(format!("agent {agent_id}")));
    };
    let rev_id = CertRevocationId::derive(&json!({
        "boundary": auth.boundary(),
        "cert_serial": agent.cert_serial,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let rev = AgentCertRevocationRecord {
        id: rev_id,
        agent_id: agent.id,
        cert_serial: agent.cert_serial,
        cert_fingerprint: agent.cert_fingerprint,
        reason: redact_text(reason),
        revoked_by: auth.principal().clone(),
        revoked_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.agent.revoke",
        rev.agent_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::RevokeAgentCert(rev.clone())),
            audit,
        )
        .await?;
    Ok(rev)
}

/// Computes the canonical framed digest for a signed telemetry envelope (`INV-76`).
pub fn telemetry_digest(
    agent_id: &AgentId,
    seq: u64,
    occurred_at: UtcTimestamp,
    payload_jcs: &str,
) -> Result<Digest32, P4Error> {
    let env = canonical_str(&json!({
        "agent_id": agent_id.as_str(),
        "seq": seq,
        "occurred_at": occurred_at.to_string(),
        "payload_sha256": sha256(payload_jcs.as_bytes()).to_string(),
    }))?;
    Ok(framed_sha256(domains::AGENT_TELEMETRY, env.as_bytes()))
}

/// Typed envelope for [`verify_and_record_telemetry`].
#[derive(Debug, Clone, Copy)]
pub struct TelemetryEnvelope<'a> {
    /// Enrolled agent identifier.
    pub agent_id: &'a AgentId,
    /// SHA-256 fingerprint of the mTLS peer certificate.
    pub peer_cert_fp: &'a Digest32,
    /// Strictly increasing per-agent sequence number.
    pub seq: u64,
    /// Canonical JSON telemetry payload.
    pub payload_jcs: &'a str,
    /// Detached Ed25519 signature hex.
    pub signature_hex: &'a str,
    /// Agent-reported event timestamp.
    pub occurred_at: UtcTimestamp,
}

/// Verifies peer cert identity, revocation, strict Ed25519 signature, and atomic
/// DB-enforced `seq > MAX(seq)` monotonicity (`INV-75`, `INV-76`, `P5-F33`).
pub async fn verify_and_record_telemetry<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    envelope: TelemetryEnvelope<'_>,
    now: UtcTimestamp,
) -> Result<AgentTelemetryRecord, P4Error> {
    let Some(agent) = store.agent(boundary, envelope.agent_id).await? else {
        return Err(P4Error::Refused("unknown-agent"));
    };
    if &agent.cert_fingerprint != envelope.peer_cert_fp {
        return Err(P4Error::Refused("peer-cert-mismatch"));
    }
    if agent.status == AgentStatus::Revoked {
        return Err(P4Error::Refused("agent-cert-revoked"));
    }
    let revocations = store.agent_revocations(boundary).await?;
    if revocations
        .iter()
        .any(|r| r.cert_fingerprint == agent.cert_fingerprint || r.cert_serial == agent.cert_serial)
    {
        return Err(P4Error::Refused("agent-cert-revoked"));
    }
    if agent.status == AgentStatus::Stale {
        return Err(P4Error::Refused("agent-version-stale"));
    }
    if envelope.seq == 0 {
        return Err(P4Error::Refused("telemetry-replay-seq"));
    }
    let digest = telemetry_digest(
        envelope.agent_id,
        envelope.seq,
        envelope.occurred_at,
        envelope.payload_jcs,
    )?;
    if !verify_ed25519_strict(&agent.public_key_hex, &digest, envelope.signature_hex) {
        return Err(P4Error::Refused("invalid-telemetry-signature"));
    }
    let id = AgentTelemetryId::derive(&json!({
        "boundary": boundary,
        "agent_id": envelope.agent_id,
        "seq": envelope.seq,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let rec = AgentTelemetryRecord {
        id,
        agent_id: envelope.agent_id.clone(),
        seq: envelope.seq,
        payload_jcs: envelope.payload_jcs.to_owned(),
        payload_sha256: digest,
        signature_hex: envelope.signature_hex.to_owned(),
        occurred_at: envelope.occurred_at,
        received_at: now,
    };
    let audit = AuditBuilder::new(
        actor,
        "fleet.telemetry.ingest",
        rec.id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .build();
    match store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutAgentTelemetry(rec.clone())),
            audit,
        )
        .await
    {
        Ok(_) => Ok(rec),
        Err(StoreError::Conflict { .. }) => Err(P4Error::Refused("telemetry-replay-seq")),
        Err(other) => Err(P4Error::Store(other)),
    }
}

/// Computes the canonical framed digest for a signed agent update manifest (`INV-77`).
pub fn update_manifest_digest(
    version: &str,
    key_id: &str,
    previous_key_id: Option<&str>,
    artifact_sha256: &Digest32,
) -> Result<Digest32, P4Error> {
    update_manifest_rotation_digest(
        version,
        key_id,
        previous_key_id,
        artifact_sha256,
        None,
        None,
    )
}

/// Computes the canonical framed digest for a signed agent update manifest, optionally
/// committing to a rotated `(next_key_id, next_pubkey_hex)` key pair (`INV-77`, `P5-F06`).
pub fn update_manifest_rotation_digest(
    version: &str,
    key_id: &str,
    previous_key_id: Option<&str>,
    artifact_sha256: &Digest32,
    next_key_id: Option<&str>,
    next_pubkey_hex: Option<&str>,
) -> Result<Digest32, P4Error> {
    let body = match (next_key_id, next_pubkey_hex) {
        (None, None) => json!({
            "version": version,
            "key_id": key_id,
            "previous_key_id": previous_key_id,
            "artifact_sha256": artifact_sha256.to_string(),
        }),
        (Some(nk), Some(np)) => json!({
            "version": version,
            "key_id": key_id,
            "previous_key_id": previous_key_id,
            "artifact_sha256": artifact_sha256.to_string(),
            "next_key_id": nk,
            "next_pubkey_hex": np,
        }),
        _ => return Err(P4Error::Refused("incomplete-key-rotation")),
    };
    let env = canonical_str(&body)?;
    Ok(framed_sha256(domains::AGENT_UPDATE, env.as_bytes()))
}

/// Borrowed update manifest fields verified without requiring `corro-store` (`INV-77`).
#[derive(Debug, Clone, Copy)]
pub struct UpdateManifestRef<'a> {
    /// Currently installed agent SemVer version.
    pub current_version: &'a str,
    /// Candidate target SemVer version.
    pub target_version: &'a str,
    /// Trusted signer key identifier (must already be in `trusted_keys`).
    pub key_id: &'a str,
    /// Optional previous key identifier when documenting lineage (`!= key_id`).
    pub previous_key_id: Option<&'a str>,
    /// Optional newly introduced rotated key identifier (signed by `key_id`).
    pub next_key_id: Option<&'a str>,
    /// Optional newly introduced rotated Ed25519 public key hex (signed by `key_id`).
    pub next_pubkey_hex: Option<&'a str>,
    /// Expected SHA-256 digest of the update artifact bytes.
    pub artifact_sha256: &'a Digest32,
    /// Signer Ed25519 public key hex claimed by the manifest.
    pub signer_pubkey_hex: &'a str,
    /// Detached Ed25519 signature hex.
    pub signature_hex: &'a str,
}

/// Verifies a signed update manifest from plain fields without requiring `corro-store`
/// (reused by `corro-agent` directly, `INV-77`, `P5-F06`).
///
/// Returns `Ok(Some((next_key_id, next_pubkey_hex)))` when the manifest validly rotates
/// to a new key signed by an already-trusted `key_id`.
pub fn verify_update_manifest_fields(
    manifest: UpdateManifestRef<'_>,
    trusted_keys: &BTreeMap<String, String>,
) -> Result<Option<(String, String)>, P4Error> {
    match is_version_downgrade(manifest.current_version, manifest.target_version) {
        Some(true) => return Err(P4Error::Refused("update-downgrade-rejected")),
        Some(false) => {}
        None => return Err(P4Error::Refused("invalid-update-version")),
    }
    if manifest.previous_key_id == Some(manifest.key_id) {
        return Err(P4Error::Refused("invalid-key-rotation"));
    }
    // `key_id` itself MUST be in `trusted_keys`; `previous_key_id` never bypasses trust.
    let expected_pubkey = trusted_keys
        .get(manifest.key_id)
        .ok_or(P4Error::Refused("untrusted-update-signer"))?;
    if expected_pubkey != manifest.signer_pubkey_hex {
        return Err(P4Error::Refused("update-signer-key-mismatch"));
    }
    let rotation = match (manifest.next_key_id, manifest.next_pubkey_hex) {
        (None, None) => None,
        (Some(next_id), Some(next_pub)) => {
            let trimmed_id = next_id.trim();
            if trimmed_id.is_empty() || trimmed_id == manifest.key_id {
                return Err(P4Error::Refused("invalid-key-rotation"));
            }
            let Some(next_bytes) = from_hex_32(next_pub) else {
                return Err(P4Error::Refused("invalid-next-pubkey"));
            };
            let Ok(next_vk) = VerifyingKey::from_bytes(&next_bytes) else {
                return Err(P4Error::Refused("invalid-next-pubkey"));
            };
            if next_vk.is_weak() {
                return Err(P4Error::Refused("weak-next-pubkey"));
            }
            Some((trimmed_id.to_owned(), next_pub.to_owned()))
        }
        _ => return Err(P4Error::Refused("incomplete-key-rotation")),
    };
    let digest = update_manifest_rotation_digest(
        manifest.target_version,
        manifest.key_id,
        manifest.previous_key_id,
        manifest.artifact_sha256,
        rotation.as_ref().map(|(k, _)| k.as_str()),
        rotation.as_ref().map(|(_, p)| p.as_str()),
    )?;
    if !verify_ed25519_strict(expected_pubkey, &digest, manifest.signature_hex) {
        return Err(P4Error::Refused("invalid-update-signature"));
    }
    Ok(rotation)
}

fn extract_rotation_fields(payload_jcs: &str) -> (Option<String>, Option<String>) {
    let Ok(val) = serde_json::from_str::<Value>(payload_jcs) else {
        return (None, None);
    };
    (
        val.get("next_key_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        val.get("next_pubkey_hex")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    )
}

/// Verifies a signed update manifest record and blocks SemVer downgrades & unknown signers (`INV-77`).
pub fn verify_update_manifest(
    current_version: &str,
    trusted_keys: &BTreeMap<String, String>,
    manifest: &UpdateManifestRecord,
) -> Result<Option<(String, String)>, P4Error> {
    let (next_key_id, next_pubkey_hex) = extract_rotation_fields(&manifest.payload_jcs);
    verify_update_manifest_fields(
        UpdateManifestRef {
            current_version,
            target_version: &manifest.version,
            key_id: &manifest.key_id,
            previous_key_id: manifest.previous_key_id.as_deref(),
            next_key_id: next_key_id.as_deref(),
            next_pubkey_hex: next_pubkey_hex.as_deref(),
            artifact_sha256: &manifest.artifact_sha256,
            signer_pubkey_hex: &manifest.signer_pubkey_hex,
            signature_hex: &manifest.signature_hex,
        },
        trusted_keys,
    )
}

/// Verifies an ordered chain of signed update manifests, admitting rotated keys signed
/// by an already-trusted key along the chain (`INV-77`, `P5-F06`).
pub fn verify_update_manifest_chain(
    initial_version: &str,
    initial_trusted_keys: &BTreeMap<String, String>,
    manifests: &[UpdateManifestRecord],
) -> Result<BTreeMap<String, String>, P4Error> {
    let mut trusted = initial_trusted_keys.clone();
    let mut cur_version = initial_version;
    for manifest in manifests {
        if let Some((next_id, next_pub)) = verify_update_manifest(cur_version, &trusted, manifest)?
        {
            trusted.insert(next_id, next_pub);
        }
        cur_version = &manifest.version;
    }
    Ok(trusted)
}

/// Creates a staged canary rollout plan; refuses unconditional fleet-wide rollouts and downgrades (`INV-77`).
pub async fn create_rollout_plan<S: Store>(
    store: &S,
    auth: &Authorized,
    current_version: &str,
    target_version: &str,
    version_floor: &str,
    canary_groups: &[String],
    now: UtcTimestamp,
) -> Result<RolloutPlanRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    if canary_groups.is_empty() || canary_groups.iter().any(|g| g.trim().is_empty()) {
        return Err(P4Error::Refused("canary-group-required"));
    }
    match is_version_downgrade(current_version, target_version) {
        Some(true) => return Err(P4Error::Refused("rollout-downgrade-rejected")),
        Some(false) => {}
        None => return Err(P4Error::Refused("invalid-rollout-version")),
    }
    match is_version_below_floor(target_version, version_floor) {
        Some(true) => return Err(P4Error::Refused("target-below-version-floor")),
        Some(false) => {}
        None => return Err(P4Error::Refused("invalid-version-floor")),
    }
    let mut groups: Vec<String> = canary_groups.iter().map(|g| g.trim().to_owned()).collect();
    groups.sort();
    groups.dedup();
    let canary_groups_jcs = canonical_str(&json!(groups))?;
    let id = RolloutPlanId::derive(&json!({
        "boundary": auth.boundary(),
        "target_version": target_version,
        "created_at": now.to_string(),
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let plan = RolloutPlanRecord {
        id,
        target_version: target_version.to_owned(),
        version_floor: version_floor.to_owned(),
        canary_groups_jcs,
        state: RolloutState::Canary,
        halt_reason: None,
        created_by: auth.principal().clone(),
        created_at: now,
        updated_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.rollout.create",
        plan.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertRolloutPlan(plan.clone())),
            audit,
        )
        .await?;
    Ok(plan)
}

/// Evaluates canary agent health signals and auto-halts the rollout on any unhealthy canary (`INV-77`).
pub async fn evaluate_rollout_health<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    plan_id: &RolloutPlanId,
    now: UtcTimestamp,
) -> Result<RolloutPlanRecord, P4Error> {
    let plans = store.rollout_plans(boundary).await?;
    let Some(mut plan) = plans.into_iter().find(|p| &p.id == plan_id) else {
        return Err(P4Error::NotFound(format!("rollout {plan_id}")));
    };
    if plan.state != RolloutState::Canary {
        return Ok(plan);
    }
    let canary_groups: Vec<String> = serde_json::from_str(&plan.canary_groups_jcs)
        .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let agents = store.agents(boundary).await?;
    if let Some(bad) = agents.iter().find(|a| {
        canary_groups.contains(&a.agent_group) && a.status == AgentStatus::Active && !a.healthy
    }) {
        plan.state = RolloutState::Halted;
        plan.halt_reason = Some(redact_text(&format!(
            "unhealthy canary {}: {}",
            bad.id,
            bad.health_reason.as_deref().unwrap_or("unspecified")
        )));
        plan.updated_at = now;
        let audit = AuditBuilder::new(
            actor,
            "fleet.rollout.auto_halt",
            plan.id.as_str(),
            AuditOutcome::Recorded,
            now,
        )
        .build();
        store
            .commit(
                boundary,
                UnitOfWork::new().with(Write::UpsertRolloutPlan(plan.clone())),
                audit,
            )
            .await?;
    }
    Ok(plan)
}

/// Manually pauses a `Canary` rollout with an audited reason (`INV-77`, `P5-F17`).
pub async fn pause_rollout<S: Store>(
    store: &S,
    auth: &Authorized,
    plan_id: &RolloutPlanId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<RolloutPlanRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    if reason.trim().is_empty() {
        return Err(P4Error::Refused("pause-reason-required"));
    }
    let Some(mut plan) = store
        .rollout_plans(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == plan_id)
    else {
        return Err(P4Error::NotFound(format!("rollout {plan_id}")));
    };
    if plan.state != RolloutState::Canary {
        return Err(P4Error::Refused("rollout-not-canary"));
    }
    plan.state = RolloutState::Paused;
    plan.halt_reason = Some(redact_text(reason.trim()));
    plan.updated_at = now;
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.rollout.pause",
        plan.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("reason", plan.halt_reason.as_deref().unwrap_or_default())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertRolloutPlan(plan.clone())),
            audit,
        )
        .await?;
    Ok(plan)
}

/// Resumes a manually `Paused` rollout back into `Canary` state (`INV-77`, `P5-F17`).
pub async fn resume_paused_rollout<S: Store>(
    store: &S,
    auth: &Authorized,
    plan_id: &RolloutPlanId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<RolloutPlanRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    if reason.trim().is_empty() {
        return Err(P4Error::Refused("resume-reason-required"));
    }
    let Some(mut plan) = store
        .rollout_plans(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == plan_id)
    else {
        return Err(P4Error::NotFound(format!("rollout {plan_id}")));
    };
    if plan.state != RolloutState::Paused {
        return Err(P4Error::Refused("rollout-not-paused"));
    }
    plan.state = RolloutState::Canary;
    plan.halt_reason = None;
    plan.updated_at = now;
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.rollout.resume",
        plan.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("reason", redact_text(reason.trim()))
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertRolloutPlan(plan.clone())),
            audit,
        )
        .await?;
    Ok(plan)
}

/// Manually halts a `Canary` or `Paused` rollout permanently with an audited reason (`INV-77`, `P5-F17`).
pub async fn halt_rollout<S: Store>(
    store: &S,
    auth: &Authorized,
    plan_id: &RolloutPlanId,
    reason: &str,
    now: UtcTimestamp,
) -> Result<RolloutPlanRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    if reason.trim().is_empty() {
        return Err(P4Error::Refused("halt-reason-required"));
    }
    let Some(mut plan) = store
        .rollout_plans(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == plan_id)
    else {
        return Err(P4Error::NotFound(format!("rollout {plan_id}")));
    };
    if plan.state == RolloutState::Promoted {
        return Err(P4Error::Refused("rollout-already-promoted"));
    }
    plan.state = RolloutState::Halted;
    plan.halt_reason = Some(redact_text(reason.trim()));
    plan.updated_at = now;
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.rollout.halt",
        plan.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("reason", plan.halt_reason.as_deref().unwrap_or_default())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertRolloutPlan(plan.clone())),
            audit,
        )
        .await?;
    Ok(plan)
}

/// Promotes a canary rollout strictly after at least one healthy canary runs `target_version` (`INV-77`).
pub async fn promote_rollout<S: Store>(
    store: &S,
    auth: &Authorized,
    plan_id: &RolloutPlanId,
    now: UtcTimestamp,
) -> Result<RolloutPlanRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let plans = store.rollout_plans(auth.boundary()).await?;
    let Some(mut plan) = plans.into_iter().find(|p| &p.id == plan_id) else {
        return Err(P4Error::NotFound(format!("rollout {plan_id}")));
    };
    if plan.state == RolloutState::Halted {
        return Err(P4Error::Refused("rollout-halted"));
    }
    if plan.state == RolloutState::Paused {
        return Err(P4Error::Refused("rollout-paused"));
    }
    if plan.state == RolloutState::Promoted {
        return Ok(plan);
    }
    let canary_groups: Vec<String> = serde_json::from_str(&plan.canary_groups_jcs)
        .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let agents = store.agents(auth.boundary()).await?;
    let canaries: Vec<_> = agents
        .iter()
        .filter(|a| canary_groups.contains(&a.agent_group) && a.status == AgentStatus::Active)
        .collect();
    if canaries.is_empty() {
        return Err(P4Error::Refused("no-active-canary-agents"));
    }
    if canaries.iter().any(|a| !a.healthy) {
        return Err(P4Error::Refused("canary-unhealthy"));
    }
    if !canaries.iter().any(|a| a.version == plan.target_version) {
        return Err(P4Error::Refused("canary-not-on-target-version"));
    }
    plan.state = RolloutState::Promoted;
    plan.updated_at = now;
    let audit = AuditBuilder::new(
        auth.principal(),
        "fleet.rollout.promote",
        plan.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertRolloutPlan(plan.clone())),
            audit,
        )
        .await?;
    Ok(plan)
}
