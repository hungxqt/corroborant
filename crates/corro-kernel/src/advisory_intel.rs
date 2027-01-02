//! Advisory hit isolation, signed retraction envelopes, and sync schedule governance (`P2.1`, `C4`, `INV-18..23`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::hash::{domains, framed_sha256};
use corro_model::{
    AdvisoryHitId, AdvisoryHitStatus, AdvisoryRetractionId, AuditOutcome, Digest32, UtcTimestamp,
    redact_text, to_canonical_value_bytes,
};
use corro_store::{
    AdvisoryHitRecord, AdvisoryRetractionRecord, Store, SyncScheduleRecord, UnitOfWork, Write,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p2::{P2Error, require_op};

/// Records an advisory hit strictly isolated from findings (`P2.1`, `C4`).
/// Raw `AdvisoryHitStatus::Retracted` is refused: retractions require a verified
/// signed envelope via [`apply_signed_retraction`] (`INV-19`).
pub async fn record_advisory_hit<S: Store>(
    store: &S,
    auth: &Authorized,
    advisory_id: &str,
    purl: &str,
    asset_ref: &str,
    status: AdvisoryHitStatus,
    now: UtcTimestamp,
) -> Result<AdvisoryHitRecord, P2Error> {
    require_op(auth, Operation::VulnImport)?;
    if status == AdvisoryHitStatus::Retracted {
        return Err(P2Error::Refused("retraction-requires-signed-envelope"));
    }
    let advisory_id = advisory_id.trim();
    let purl = purl.trim();
    let asset_ref = asset_ref.trim();
    if advisory_id.is_empty() || purl.is_empty() || asset_ref.is_empty() {
        return Err(P2Error::Refused("invalid-advisory-hit"));
    }
    let id = AdvisoryHitId::derive(&json!({
        "boundary": auth.boundary(),
        "advisory_id": advisory_id,
        "purl": purl,
        "asset_ref": asset_ref,
    }))
    .map_err(|_| P2Error::Refused("invalid-advisory-hit-id"))?;
    let hit = AdvisoryHitRecord {
        id: id.clone(),
        advisory_id: advisory_id.to_owned(),
        purl: purl.to_owned(),
        asset_ref: asset_ref.to_owned(),
        status,
        first_seen_at: now,
        last_seen_at: now,
        retracted_at: None,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "advisory.hit",
        id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("advisory_id", advisory_id)
    .detail("status", status.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertAdvisoryHit(hit.clone())),
            audit,
        )
        .await?;
    Ok(hit)
}

/// Input envelope for [`apply_signed_retraction`] (`P2.1`, `INV-19`).
#[derive(Debug, Clone, Copy)]
pub struct SignedRetractionInput<'a> {
    /// Expected authoritative source namespace.
    pub expected_source: &'a str,
    /// Declared source identifier in the retraction envelope.
    pub source_id: &'a str,
    /// Advisory identifier to retract.
    pub advisory_id: &'a str,
    /// Monotonic revision version string.
    pub revision: &'a str,
    /// Human-readable retraction rationale.
    pub reason: &'a str,
    /// Trusted Ed25519 verifying key bytes (must come from deployment trust root).
    pub public_key: &'a [u8; 32],
    /// Detached Ed25519 signature bytes over [`retraction_digest`].
    pub signature: &'a [u8],
}

/// Computes the canonical domain-separated SHA-256 digest signed for an advisory retraction (`INV-19`, `R-16`).
pub fn retraction_digest(
    source_id: &str,
    advisory_id: &str,
    revision: &str,
    reason: &str,
) -> Result<Digest32, P2Error> {
    let payload = to_canonical_value_bytes(&json!({
        "advisory_id": advisory_id,
        "reason": reason,
        "revision": revision,
        "source_id": source_id,
    }))
    .map_err(|_| P2Error::Refused("retraction-canonicalize-failed"))?;
    Ok(framed_sha256(domains::ADVISORY_RETRACTION, &payload))
}

fn revision_is_newer(candidate: &str, existing: &str) -> bool {
    if candidate == existing {
        return false;
    }
    if let Some(is_downgrade) = corro_model::is_version_downgrade(existing, candidate) {
        return !is_downgrade;
    }
    if let (Ok(c), Ok(e)) = (candidate.parse::<u64>(), existing.parse::<u64>()) {
        return c > e;
    }
    candidate > existing
}

/// Verifies a signed retraction envelope strictly with `ed25519_dalek::VerifyingKey::verify_strict`
/// over the canonical domain-separated digest and marks matching `advisory_hit` rows `retracted`
/// without modifying `finding` records (`INV-19`, `P5-F02`).
pub async fn apply_signed_retraction<S: Store>(
    store: &S,
    auth: &Authorized,
    input: SignedRetractionInput<'_>,
    now: UtcTimestamp,
) -> Result<(AdvisoryRetractionRecord, usize), P2Error> {
    require_op(auth, Operation::VulnImport)?;
    if input.expected_source != input.source_id
        || input.source_id.trim().is_empty()
        || input.advisory_id.trim().is_empty()
        || input.revision.trim().is_empty()
        || input.reason.trim().is_empty()
    {
        return Err(P2Error::Refused("invalid-retraction-envelope"));
    }
    let sig_arr: [u8; 64] = input
        .signature
        .try_into()
        .map_err(|_| P2Error::Refused("invalid-retraction-signature"))?;
    let vk = VerifyingKey::from_bytes(input.public_key)
        .map_err(|_| P2Error::Refused("invalid-retraction-key"))?;
    if vk.is_weak() {
        return Err(P2Error::Refused("weak-retraction-key"));
    }
    let digest = retraction_digest(
        input.source_id,
        input.advisory_id,
        input.revision,
        input.reason,
    )?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(digest.as_bytes(), &sig)
        .map_err(|_| P2Error::Refused("invalid-retraction-signature"))?;

    // Verify source exists in boundary and advisory revision (when present) belongs to that source.
    let sources = store.advisory_sources(auth.boundary()).await?;
    if !sources.iter().any(|s| s.id == input.source_id) {
        return Err(P2Error::Refused("unknown-advisory-source"));
    }
    let revisions = store
        .advisory_revisions(auth.boundary(), input.advisory_id)
        .await?;
    if !revisions.is_empty() && !revisions.iter().any(|r| r.source_id == input.source_id) {
        return Err(P2Error::Refused("retraction-source-mismatch"));
    }
    let prior = store.advisory_retractions(auth.boundary()).await?;
    if prior.iter().any(|r| {
        r.source_id == input.source_id
            && r.advisory_id == input.advisory_id
            && !revision_is_newer(input.revision, &r.revision)
    }) {
        return Err(P2Error::Refused("stale-retraction-revision"));
    }

    let signer_fp = corro_model::sha256(input.public_key).to_string();
    let id = AdvisoryRetractionId::derive(&json!({
        "boundary": auth.boundary(),
        "source_id": input.source_id,
        "advisory_id": input.advisory_id,
        "revision": input.revision,
    }))
    .map_err(|_| P2Error::Refused("invalid-retraction-id"))?;
    let record = AdvisoryRetractionRecord {
        id: id.clone(),
        advisory_id: input.advisory_id.to_owned(),
        source_id: input.source_id.to_owned(),
        revision: input.revision.to_owned(),
        signer_fp,
        signature: sig_arr.to_vec(),
        reason: redact_text(input.reason.trim()),
        retracted_at: now,
    };
    let mut work = UnitOfWork::new().with(Write::PutAdvisoryRetraction(record.clone()));
    let matching = store
        .advisory_hits(auth.boundary())
        .await?
        .into_iter()
        .filter(|h| h.advisory_id == input.advisory_id && h.status != AdvisoryHitStatus::Retracted)
        .collect::<Vec<_>>();
    let updated_hits = matching.len();
    for mut hit in matching {
        hit.status = AdvisoryHitStatus::Retracted;
        hit.last_seen_at = now;
        hit.retracted_at = Some(now);
        work.push(Write::UpsertAdvisoryHit(hit));
    }
    let audit = AuditBuilder::new(
        auth.principal(),
        "advisory.retract",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("source_id", input.source_id)
    .detail("advisory_id", input.advisory_id)
    .detail("retracted_hits", u64::try_from(updated_hits).unwrap_or(0))
    .build();
    store.commit(auth.boundary(), work, audit).await?;
    Ok((record, updated_hits))
}

/// Persists a scheduled advisory synchronization entry (`interval_seconds >= 60`).
pub async fn upsert_sync_schedule<S: Store>(
    store: &S,
    auth: &Authorized,
    source_id: &str,
    interval_seconds: i64,
    next_run_at: UtcTimestamp,
    enabled: bool,
    now: UtcTimestamp,
) -> Result<SyncScheduleRecord, P2Error> {
    require_op(auth, Operation::VulnImport)?;
    let trimmed = source_id.trim();
    if trimmed.is_empty() {
        return Err(P2Error::Refused("invalid-source-id"));
    }
    if interval_seconds < 60 {
        return Err(P2Error::Refused("schedule-interval-too-short"));
    }
    let rec = SyncScheduleRecord {
        source_id: trimmed.to_owned(),
        interval_seconds,
        next_run_at,
        last_run_at: None,
        enabled,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "advisory.schedule",
        trimmed,
        AuditOutcome::Allowed,
        now,
    )
    .detail("interval_seconds", interval_seconds)
    .detail("enabled", enabled)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::UpsertSyncSchedule(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}
