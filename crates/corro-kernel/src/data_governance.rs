//! Legal holds, governed export, projection-only erasure (never alters evidence/audit),
//! and 7-year whole-chain expiry via signed tombstones and checkpoints
//! (`P4.5`, `C24`, `INV-92`, `INV-104`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use std::collections::BTreeSet;

use corro_model::hash::{domains, framed_sha256, to_hex};
use corro_model::{
    AuditOutcome, ChainKind, ChainTombstoneId, DataExportId, Digest32, EngagementId, ErasureId,
    ErasureState, ExpiryCheckpointId, FindingId, SEVEN_YEARS_SECONDS, UtcTimestamp, redact_text,
    sha256, to_canonical_value_bytes,
};
use corro_store::{
    ChainTombstoneRecord, DataExportJobRecord, ErasureRecord, ExpiryCheckpointRecord,
    LegalHoldRecord, Store, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::{self, AuditBuilder};
use crate::authz::{Authorized, Operation};
use crate::evidence::{self, VerifyOptions};
use crate::identity::OperatorKey;
use crate::p4::{P4Error, add_seconds, canonical_str, require_op, verify_ed25519_strict};

const LEGAL_HOLD_KINDS: &[&str] = &[
    "all",
    "boundary",
    "engagement",
    "finding",
    "blob",
    "evidence",
    "audit",
];

/// Places a legal hold blocking retention purges, projection erasure, and chain expiry (`INV-92`, `P5-F33`).
pub async fn place_legal_hold<S: Store>(
    store: &S,
    auth: &Authorized,
    subject_kind: &str,
    subject_id: &str,
    reason: &str,
    now: UtcTimestamp,
) -> Result<LegalHoldRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let kind = subject_kind.trim();
    let subj = subject_id.trim();
    let clean_reason = reason.trim();
    if kind.is_empty() || subj.is_empty() || clean_reason.is_empty() {
        return Err(P4Error::Refused("invalid-legal-hold"));
    }
    if !LEGAL_HOLD_KINDS.contains(&kind) {
        return Err(P4Error::Refused("invalid-legal-hold-kind"));
    }
    let key_bytes = to_canonical_value_bytes(&json!({
        "boundary": auth.boundary().as_str(),
        "subject_kind": kind,
        "subject_id": subj,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let id = format!(
        "hld-{}",
        &framed_sha256(domains::ID_BOUNDARY, &key_bytes).to_hex()[..32]
    );
    let rec = LegalHoldRecord {
        id,
        subject_kind: kind.to_owned(),
        subject_id: subj.to_owned(),
        placed_by: auth.principal().clone(),
        reason: redact_text(clean_reason),
        placed_at: now,
        released_at: None,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.hold.place",
        rec.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutLegalHold(rec.clone())),
            audit,
        )
        .await?;
    Ok(rec)
}

/// Releases an active legal hold (`INV-92`).
pub async fn release_legal_hold<S: Store>(
    store: &S,
    auth: &Authorized,
    hold_id: &str,
    now: UtcTimestamp,
) -> Result<LegalHoldRecord, P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let holds = store.legal_holds(auth.boundary()).await?;
    let Some(mut hold) = holds.into_iter().find(|h| h.id == hold_id) else {
        return Err(P4Error::NotFound(format!("legal hold {hold_id}")));
    };
    hold.released_at = Some(now);
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.hold.release",
        hold.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutLegalHold(hold.clone())),
            audit,
        )
        .await?;
    Ok(hold)
}

/// Generates a deterministic subject export manifest and records the export job (`C24`, `P5-F11`).
/// Requires `Operation::ReportRender` so read-only viewers cannot trigger export jobs.
pub async fn export_subject_data<S: Store>(
    store: &S,
    auth: &Authorized,
    subject_kind: &str,
    subject_id: &str,
    now: UtcTimestamp,
) -> Result<(DataExportJobRecord, String), P4Error> {
    require_op(auth, Operation::ReportRender)?;
    let (row_count, body) = match subject_kind {
        "engagement" => {
            let eng = EngagementId::parse(subject_id)
                .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
            let findings = store.findings(auth.boundary(), &eng).await?;
            let incidents = store.incidents(auth.boundary(), &eng).await?;
            let rows = u64::try_from(findings.len() + incidents.len()).unwrap_or(0);
            let doc = canonical_str(&json!({
                "subject_kind": subject_kind,
                "subject_id": subject_id,
                "findings": findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(),
                "incidents": incidents.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            }))?;
            (rows, doc)
        }
        "finding" => {
            let fid =
                FindingId::parse(subject_id).map_err(|e| P4Error::InvalidInput(e.to_string()))?;
            let comments = store.finding_comments(auth.boundary(), &fid).await?;
            let doc = canonical_str(&json!({
                "subject_kind": subject_kind,
                "subject_id": subject_id,
                "comments": comments.iter().map(|c| redact_text(&c.body)).collect::<Vec<_>>(),
            }))?;
            (u64::try_from(comments.len()).unwrap_or(0), doc)
        }
        other => {
            return Err(P4Error::InvalidInput(format!(
                "unsupported export kind {other}"
            )));
        }
    };
    let digest = sha256(body.as_bytes());
    let id = DataExportId::derive(&json!({
        "boundary": auth.boundary(),
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "export_sha256": digest,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let job = DataExportJobRecord {
        id,
        subject_kind: subject_kind.to_owned(),
        subject_id: subject_id.to_owned(),
        export_sha256: digest,
        row_count,
        requested_by: auth.principal().clone(),
        requested_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.export",
        job.id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutDataExportJob(job.clone())),
            audit,
        )
        .await?;
    Ok((job, body))
}

/// Executes governed projection-only erasure with fail-closed legal-hold check and
/// idempotent retry support (`INV-92`, `C24`, `P5-F13`).
///
/// Pushes `UpsertErasureRecord` BEFORE `EraseDerivedProjections` so the store updates
/// `erasure_record.rows_erased` with the exact deleted row count, and returns the
/// persisted record. NEVER touches `evidence_link`, `evidence_checkpoint`, `audit_link`,
/// `blob`, `chain_tombstone`, or `expiry_checkpoint`.
pub async fn execute_projection_erasure<S: Store, F>(
    store: &S,
    auth: &Authorized,
    subject_kind: &str,
    subject_id: &str,
    hold_check: F,
    now: UtcTimestamp,
) -> Result<ErasureRecord, P4Error>
where
    F: FnOnce(&[LegalHoldRecord], &str, &str) -> Result<bool, String>,
{
    require_op(auth, Operation::CredentialsManage)?;
    if !matches!(subject_kind, "finding" | "engagement") {
        return Err(P4Error::Refused("erasure-target-not-projection"));
    }
    let id = ErasureId::derive(&json!({
        "boundary": auth.boundary(),
        "subject_kind": subject_kind,
        "subject_id": subject_id,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let existing = store
        .erasure_records(auth.boundary())
        .await?
        .into_iter()
        .find(|e| e.id == id);
    if let Some(done) = &existing
        && done.state == ErasureState::Completed
    {
        return Ok(done.clone());
    }
    let attempts = existing.as_ref().map_or(1, |e| e.attempts + 1);
    let holds = store.legal_holds(auth.boundary()).await?;
    let mut blocked = match hold_check(&holds, subject_kind, subject_id) {
        Err(err) => {
            let rec = ErasureRecord {
                id,
                subject_kind: subject_kind.to_owned(),
                subject_id: subject_id.to_owned(),
                scope: "derived-projections".to_owned(),
                state: ErasureState::BlockedHold,
                rows_erased: 0,
                attempts,
                last_error: Some(format!(
                    "hold-check-error (fail-closed): {}",
                    redact_text(&err)
                )),
                requested_by: auth.principal().clone(),
                requested_at: existing.as_ref().map_or(now, |e| e.requested_at),
                completed_at: None,
            };
            let audit = AuditBuilder::new(
                auth.principal(),
                "governance.erase.blocked",
                rec.id.as_str(),
                AuditOutcome::Refused,
                now,
            )
            .build();
            store
                .commit(
                    auth.boundary(),
                    UnitOfWork::new().with(Write::UpsertErasureRecord(rec.clone())),
                    audit,
                )
                .await?;
            return Err(P4Error::Refused("legal-hold-check-failed"));
        }
        Ok(val) => val,
    };
    // Defense-in-depth hold hierarchy check: boundary hold blocks all subjects, and
    // engagement holds also block findings belonging to that engagement (`P5-F13`).
    if !blocked {
        blocked = active_hold_matches(&holds, "boundary", auth.boundary().as_str()).unwrap_or(true);
    }
    if !blocked
        && subject_kind == "finding"
        && let Ok(fid) = FindingId::parse(subject_id)
        && let Some(finding) = store.finding(auth.boundary(), &fid).await?
    {
        blocked =
            active_hold_matches(&holds, "engagement", finding.engagement.as_str()).unwrap_or(true);
    }
    if blocked {
        let rec = ErasureRecord {
            id,
            subject_kind: subject_kind.to_owned(),
            subject_id: subject_id.to_owned(),
            scope: "derived-projections".to_owned(),
            state: ErasureState::BlockedHold,
            rows_erased: 0,
            attempts,
            last_error: Some("active-legal-hold".to_owned()),
            requested_by: auth.principal().clone(),
            requested_at: existing.as_ref().map_or(now, |e| e.requested_at),
            completed_at: None,
        };
        let audit = AuditBuilder::new(
            auth.principal(),
            "governance.erase.blocked",
            rec.id.as_str(),
            AuditOutcome::Refused,
            now,
        )
        .build();
        store
            .commit(
                auth.boundary(),
                UnitOfWork::new().with(Write::UpsertErasureRecord(rec.clone())),
                audit,
            )
            .await?;
        return Err(P4Error::Refused("legal-hold-active"));
    }

    let rec = ErasureRecord {
        id: id.clone(),
        subject_kind: subject_kind.to_owned(),
        subject_id: subject_id.to_owned(),
        scope: "derived-projections".to_owned(),
        state: ErasureState::Completed,
        rows_erased: 0,
        attempts,
        last_error: None,
        requested_by: auth.principal().clone(),
        requested_at: existing.as_ref().map_or(now, |e| e.requested_at),
        completed_at: Some(now),
    };
    // `UpsertErasureRecord` MUST precede `EraseDerivedProjections` so the store's
    // `UPDATE erasure_record SET rows_erased = ?` hits the persisted row.
    let uow = UnitOfWork::new()
        .with(Write::UpsertErasureRecord(rec.clone()))
        .with(Write::EraseDerivedProjections {
            subject_kind: subject_kind.to_owned(),
            subject_id: subject_id.to_owned(),
        });
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.erase.completed",
        rec.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok(store
        .erasure_records(auth.boundary())
        .await?
        .into_iter()
        .find(|e| e.id == id)
        .unwrap_or(rec))
}

/// Default fail-closed hold matcher: blocks if any unreleased hold covers `subject_id`,
/// `"*"`, or `"all"` (`INV-92`, `P5-F13`).
pub fn active_hold_matches(
    holds: &[LegalHoldRecord],
    subject_kind: &str,
    subject_id: &str,
) -> Result<bool, String> {
    let matched = holds.iter().any(|h| {
        h.released_at.is_none()
            && ((h.subject_kind == subject_kind && h.subject_id == subject_id)
                || h.subject_id == "*"
                || h.subject_kind == "all")
    });
    Ok(matched)
}

fn tombstone_digest(
    chain_kind: ChainKind,
    engagement_id: Option<&EngagementId>,
    expired_through_seq: u64,
    tip_hash: &Digest32,
    cutoff_at: UtcTimestamp,
) -> Result<Digest32, P4Error> {
    let env = canonical_str(&json!({
        "chain_kind": chain_kind.as_str(),
        "engagement_id": engagement_id.map(|e| e.as_str()),
        "expired_through_seq": expired_through_seq,
        "tip_hash": tip_hash.to_string(),
        "cutoff_at": cutoff_at.to_string(),
    }))?;
    Ok(framed_sha256(domains::CHAIN_TOMBSTONE, env.as_bytes()))
}

fn expiry_checkpoint_digest(
    tombstone_id: &ChainTombstoneId,
    chain_kind: ChainKind,
    engagement_id: Option<&EngagementId>,
    checkpoint_seq: u64,
    checkpoint_hash: &Digest32,
) -> Result<Digest32, P4Error> {
    let env = canonical_str(&json!({
        "tombstone_id": tombstone_id.as_str(),
        "chain_kind": chain_kind.as_str(),
        "engagement_id": engagement_id.map(|e| e.as_str()),
        "checkpoint_seq": checkpoint_seq,
        "checkpoint_hash": checkpoint_hash.to_string(),
    }))?;
    Ok(framed_sha256(domains::EXPIRY_CHECKPOINT, env.as_bytes()))
}

/// Separate 7-year whole-chain expiry producing a signed tombstone + signed checkpoint (`INV-104`, `P5-F05`).
///
/// Enforces:
/// 1. `cutoff_at <= now - 7 years`.
/// 2. `signer` matches an active (unrevoked) credential owned by `auth.principal()`.
/// 3. No active legal hold applies (`all`, `*`, `boundary`, `chain_kind`, or `engagement`).
/// 4. Full chain integrity passes before expiring (`evidence::verify` or `audit::verify_chain`).
/// 5. Every single link in the chain has timestamp `<= cutoff_at`.
pub async fn expire_chain_after_seven_years<S: Store>(
    store: &S,
    auth: &Authorized,
    signer: &OperatorKey,
    chain_kind: ChainKind,
    engagement_id: Option<&EngagementId>,
    cutoff_at: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<(ChainTombstoneRecord, ExpiryCheckpointRecord), P4Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let max_allowed_cutoff =
        add_seconds(now, -SEVEN_YEARS_SECONDS).ok_or(P4Error::Refused("invalid-cutoff-window"))?;
    if cutoff_at > max_allowed_cutoff {
        return Err(P4Error::Refused("chain-retention-floor-seven-years"));
    }

    // Verify signer credential is active and belongs to the authenticated principal.
    let signer_fp = signer.fingerprint();
    let owned_active = store
        .credential(auth.boundary(), &signer_fp)
        .await?
        .is_some_and(|c| c.revoked_at.is_none() && &c.principal == auth.principal());
    if !owned_active {
        return Err(P4Error::Refused("untrusted-expiry-signer"));
    }

    // Check full hold hierarchy: all / * / boundary / chain_kind / engagement.
    let holds = store.legal_holds(auth.boundary()).await?;
    let mut blocked = active_hold_matches(&holds, "boundary", auth.boundary().as_str())
        .map_err(|_| P4Error::Refused("legal-hold-check-failed"))?;
    if !blocked {
        let kind_subj = engagement_id.map_or(auth.boundary().as_str(), |e| e.as_str());
        blocked = active_hold_matches(&holds, chain_kind.as_str(), kind_subj)
            .map_err(|_| P4Error::Refused("legal-hold-check-failed"))?;
    }
    if !blocked && let Some(eng) = engagement_id {
        blocked = active_hold_matches(&holds, "engagement", eng.as_str())
            .map_err(|_| P4Error::Refused("legal-hold-check-failed"))?;
    }
    if blocked {
        return Err(P4Error::Refused("legal-hold-active"));
    }

    // Verify full chain integrity and prove every link is at or before `cutoff_at`.
    let (seq, tip_hash) = match chain_kind {
        ChainKind::Evidence => {
            let eng = engagement_id.ok_or(P4Error::Refused("engagement-required-for-evidence"))?;
            let check = evidence::verify(
                store,
                auth.boundary(),
                eng,
                &VerifyOptions {
                    full: true,
                    anchor: None,
                },
            )
            .await
            .map_err(|_| P4Error::Refused("chain-verification-failed"))?;
            if check.broken.is_some() {
                return Err(P4Error::Refused("chain-not-intact"));
            }
            let head = check
                .head
                .ok_or_else(|| P4Error::NotFound("empty evidence chain".to_owned()))?;
            let mut next = 1_u64;
            loop {
                let page = store
                    .evidence_links(auth.boundary(), eng, next, 1_000)
                    .await?;
                let Some(last) = page.last() else {
                    break;
                };
                if page.iter().any(|l| l.captured_at > cutoff_at) {
                    return Err(P4Error::Refused("chain-contains-unexpired-links"));
                }
                next = last.seq + 1;
            }
            (head.seq, head.link_hash)
        }
        ChainKind::Audit => {
            let check = audit::verify_chain(store, auth.boundary(), None).await?;
            if !check.intact() {
                return Err(P4Error::Refused("chain-not-intact"));
            }
            let head = check
                .head
                .ok_or_else(|| P4Error::NotFound("empty audit chain".to_owned()))?;
            let mut next = 1_u64;
            loop {
                let page = store.audit_links(auth.boundary(), next, 1_000).await?;
                let Some(last) = page.last() else {
                    break;
                };
                if page.iter().any(|l| l.at > cutoff_at) {
                    return Err(P4Error::Refused("chain-contains-unexpired-links"));
                }
                next = last.seq + 1;
            }
            (head.seq, head.link_hash)
        }
    };

    let pub_hex = to_hex(&signer.public_key());
    let t_digest = tombstone_digest(chain_kind, engagement_id, seq, &tip_hash, cutoff_at)?;
    let t_sig = to_hex(&signer.sign_raw(t_digest.as_bytes()));
    let t_id = ChainTombstoneId::derive(&json!({
        "boundary": auth.boundary(),
        "chain_kind": chain_kind.as_str(),
        "engagement": engagement_id.map(|e| e.as_str()),
        "expired_through_seq": seq,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let tombstone = ChainTombstoneRecord {
        id: t_id.clone(),
        chain_kind,
        engagement_id: engagement_id.cloned(),
        expired_through_seq: seq,
        tip_hash,
        cutoff_at,
        signer_key_hex: pub_hex.clone(),
        signature_hex: t_sig,
        created_at: now,
    };
    let c_digest = expiry_checkpoint_digest(&t_id, chain_kind, engagement_id, seq, &tip_hash)?;
    let c_sig = to_hex(&signer.sign_raw(c_digest.as_bytes()));
    let c_id = ExpiryCheckpointId::derive(&json!({
        "tombstone": t_id,
        "checkpoint_seq": seq,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
    let checkpoint = ExpiryCheckpointRecord {
        id: c_id,
        tombstone_id: t_id,
        chain_kind,
        engagement_id: engagement_id.cloned(),
        checkpoint_seq: seq,
        checkpoint_hash: tip_hash,
        signer_key_hex: pub_hex,
        signature_hex: c_sig,
        created_at: now,
    };
    let uow = UnitOfWork::new()
        .with(Write::PutChainTombstone(tombstone.clone()))
        .with(Write::PutExpiryCheckpoint(checkpoint.clone()));
    let audit = AuditBuilder::new(
        auth.principal(),
        "governance.chain.expire",
        tombstone.id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok((tombstone, checkpoint))
}

/// Verifies cryptographic signatures and linkage of a tombstone + expiry checkpoint (`INV-104`).
pub fn verify_tombstone_and_checkpoint(
    tombstone: &ChainTombstoneRecord,
    checkpoint: &ExpiryCheckpointRecord,
    trusted_pubkeys: &BTreeSet<String>,
) -> bool {
    if !trusted_pubkeys.contains(&tombstone.signer_key_hex)
        || checkpoint.tombstone_id != tombstone.id
        || checkpoint.checkpoint_seq != tombstone.expired_through_seq
        || checkpoint.checkpoint_hash != tombstone.tip_hash
        || checkpoint.signer_key_hex != tombstone.signer_key_hex
    {
        return false;
    }
    let Ok(t_digest) = tombstone_digest(
        tombstone.chain_kind,
        tombstone.engagement_id.as_ref(),
        tombstone.expired_through_seq,
        &tombstone.tip_hash,
        tombstone.cutoff_at,
    ) else {
        return false;
    };
    let Ok(c_digest) = expiry_checkpoint_digest(
        &checkpoint.tombstone_id,
        checkpoint.chain_kind,
        checkpoint.engagement_id.as_ref(),
        checkpoint.checkpoint_seq,
        &checkpoint.checkpoint_hash,
    ) else {
        return false;
    };
    verify_ed25519_strict(
        &tombstone.signer_key_hex,
        &t_digest,
        &tombstone.signature_hex,
    ) && verify_ed25519_strict(
        &checkpoint.signer_key_hex,
        &c_digest,
        &checkpoint.signature_hex,
    )
}
