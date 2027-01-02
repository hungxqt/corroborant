//! Thin façade and shared internal helpers for Phase P4 defensive services,
//! split by domain into [`crate::fleet`], [`crate::incident`], [`crate::response`],
//! [`crate::cloud_posture`], and [`crate::data_governance`].
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::hash::from_hex_32;
use corro_model::redact::{is_sensitive_field, redact_text};
use corro_model::{
    Blake3Digest, BoundaryId, Digest32, EngagementId, EvidenceDraft, EvidenceLink, PrincipalId,
    RetentionClass, UtcTimestamp, sha256, to_canonical_value_bytes,
};
use corro_store::{BlobWrite, PrincipalKind, Store, StoreError, UnitOfWork, Write};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::authz::{Authorized, Operation};

/// Errors returned by Phase P4 kernel services.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum P4Error {
    /// Wrong authorization operation presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Referenced record not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Deterministic invariant refusal code.
    #[error("governance refused: {0}")]
    Refused(&'static str),
    /// Invalid caller input.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Storage error.
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub(crate) fn require_op(auth: &Authorized, expected: Operation) -> Result<(), P4Error> {
    if auth.operation() != expected {
        return Err(P4Error::WrongOperation {
            expected: expected.name(),
            found: auth.operation().name(),
        });
    }
    Ok(())
}

pub(crate) fn canonical_str(value: &Value) -> Result<String, P4Error> {
    let bytes =
        to_canonical_value_bytes(value).map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| P4Error::InvalidInput(e.to_string()))
}

pub(crate) fn decode_hex_64(text: &str) -> Option<[u8; 64]> {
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
    for i in 0..64 {
        out[i] = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

/// Strict Ed25519 signature verification rejecting weak/small-order keys (`INV-76`, `INV-77`, `INV-104`).
pub(crate) fn verify_ed25519_strict(pubkey_hex: &str, digest: &Digest32, sig_hex: &str) -> bool {
    let Some(pk) = from_hex_32(pubkey_hex) else {
        return false;
    };
    let Some(sig) = decode_hex_64(sig_hex) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    if vk.is_weak() {
        return false;
    }
    let signature = Signature::from_bytes(&sig);
    vk.verify_strict(digest.as_bytes(), &signature).is_ok()
}

pub(crate) fn add_seconds(ts: UtcTimestamp, secs: i64) -> Option<UtcTimestamp> {
    let delta = secs.checked_mul(1_000_000)?;
    UtcTimestamp::from_unix_micros(ts.unix_micros().checked_add(delta)?).ok()
}

/// Checks whether a principal holds human kind (fail-closed if missing).
pub(crate) async fn require_human<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    principal: &PrincipalId,
) -> Result<(), P4Error> {
    let principals = store.principals(boundary).await?;
    let found = principals.iter().find(|p| &p.id == principal);
    match found {
        Some(p) if p.kind == PrincipalKind::Human => Ok(()),
        Some(_) => Err(P4Error::Refused("human-actor-required")),
        None => Err(P4Error::Refused("unknown-principal")),
    }
}

/// Recursively redacts sensitive field values (reusing `corro_model::redact::is_sensitive_field`)
/// and free-form secret text inside JSON payloads.
pub(crate) fn redact_json(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_text(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_sensitive_field(k) {
                    out.insert(k.clone(), Value::String("[redacted]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_json(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Typed request for sealing a canonical payload and backing blob atomically in a [`UnitOfWork`].
pub(crate) struct EvidenceSealSpec<'a> {
    pub(crate) boundary: &'a BoundaryId,
    pub(crate) engagement: &'a EngagementId,
    pub(crate) producer: &'a str,
    pub(crate) idempotency_key: &'a str,
    pub(crate) canonical_payload: &'a [u8],
    pub(crate) captured_at: UtcTimestamp,
}

/// Builds a fresh evidence link and stores its backing content-addressed blob in `uow` (`INV-47`, `INV-78`).
pub(crate) async fn seal_evidence_in_uow<S: Store>(
    store: &S,
    uow: &mut UnitOfWork,
    spec: EvidenceSealSpec<'_>,
) -> Result<u64, P4Error> {
    let head = store.evidence_head(spec.boundary, spec.engagement).await?;
    let content_sha256 = sha256(spec.canonical_payload);
    let b3 = Blake3Digest::from_bytes(*blake3::hash(spec.canonical_payload).as_bytes());
    let link = EvidenceLink::build(
        spec.boundary,
        spec.engagement,
        head.as_ref(),
        EvidenceDraft {
            content_sha256,
            content_blake3: b3,
            content_type: "application/json".to_owned(),
            size: u64::try_from(spec.canonical_payload.len()).unwrap_or(u64::MAX),
            captured_at: spec.captured_at,
            producer: spec.producer.to_owned(),
            retention_class: RetentionClass::Custody,
            idempotency_key: spec.idempotency_key.to_owned(),
        },
    )
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let seq = link.seq;
    uow.push(Write::PutBlob(BlobWrite {
        blake3: b3,
        sha256: content_sha256,
        bytes: spec.canonical_payload.to_vec(),
        retention_class: RetentionClass::Custody,
        created_at: spec.captured_at,
    }));
    uow.push(Write::AppendEvidence {
        expected_head: head,
        link,
    });
    Ok(seq)
}

pub use crate::cloud_posture::{CloudPostureInput, evaluate_cloud_posture_snapshot};
pub use crate::data_governance::{
    active_hold_matches, execute_projection_erasure, expire_chain_after_seven_years,
    export_subject_data, place_legal_hold, release_legal_hold, verify_tombstone_and_checkpoint,
};
pub use crate::fleet::{
    EnrollAgentInput, TelemetryEnvelope, UpdateManifestRef, create_rollout_plan, enroll_agent,
    evaluate_rollout_health, halt_rollout, issue_enrollment_token, pause_rollout, promote_rollout,
    resume_paused_rollout, revoke_agent_certificate, telemetry_digest, update_manifest_digest,
    update_manifest_rotation_digest, verify_and_record_telemetry, verify_update_manifest,
    verify_update_manifest_chain, verify_update_manifest_fields,
};
pub use crate::incident::{
    CorrelationSummary, IncidentTransition, IngestDetectionInput, correlate_detections,
    ingest_detection, transition_incident,
};
pub use crate::response::{
    ProposeResponseInput, ResponseVerificationOutcome, advance_response_halt_fence,
    apply_response_fixture, approve_response, propose_response, rollback_response,
    verify_response_outcome,
};
