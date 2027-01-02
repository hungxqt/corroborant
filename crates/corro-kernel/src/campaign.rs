//! Re-test campaigns, immutable sealed snapshots, comparable-coverage deltas,
//! and governed sign-off with supersession on reopen (`P2.2`, `C13`, `INV-55..58`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{
    AuditOutcome, CampaignDeltaId, CampaignId, CampaignSignoffId, CampaignSnapshotId,
    CampaignStatus, EngagementId, ScanRunId, SignoffStatus, SnapshotState, UtcTimestamp,
    compute_campaign_delta, redact_text, sha256, to_canonical_bytes, to_canonical_value_bytes,
};
use corro_store::{
    CampaignDeltaRecord, CampaignEngagementRecord, CampaignRecord, CampaignSignoffRecord,
    CampaignSnapshotRecord, CoverageStatus, PrincipalKind, ScanStatus, Store, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p2::{P2Error, require_op};

/// Creates a re-test campaign and links baseline engagement (`INV-55`).
pub async fn create_campaign<S: Store>(
    store: &S,
    auth: &Authorized,
    slug: &str,
    baseline_engagement: &EngagementId,
    now: UtcTimestamp,
) -> Result<CampaignRecord, P2Error> {
    require_op(auth, Operation::EngagementCreate)?;
    corro_model::validate_project_slug(slug).map_err(|_| P2Error::Refused("invalid-slug"))?;
    if store
        .get_engagement(auth.boundary(), baseline_engagement)
        .await?
        .is_none()
    {
        return Err(P2Error::NotFound(format!(
            "engagement {baseline_engagement}"
        )));
    }
    let id = CampaignId::derive(&json!({
        "boundary": auth.boundary(),
        "slug": slug,
    }))
    .map_err(|_| P2Error::Refused("invalid-campaign-id"))?;
    let record = CampaignRecord {
        id: id.clone(),
        slug: slug.to_owned(),
        status: CampaignStatus::Open,
        created_at: now,
        updated_at: now,
    };
    let link = CampaignEngagementRecord {
        campaign: id.clone(),
        engagement: baseline_engagement.clone(),
        role: "baseline".to_owned(),
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "campaign.create",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("slug", slug)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new()
                .with(Write::PutCampaign(record.clone()))
                .with(Write::PutCampaignEngagement(link)),
            audit,
        )
        .await?;
    Ok(record)
}

/// Attaches a distinct re-test engagement to an existing campaign (`INV-55`).
pub async fn attach_retest_engagement<S: Store>(
    store: &S,
    auth: &Authorized,
    campaign: &CampaignId,
    retest_engagement: &EngagementId,
    now: UtcTimestamp,
) -> Result<CampaignEngagementRecord, P2Error> {
    require_op(auth, Operation::EngagementCreate)?;
    if !store
        .campaigns(auth.boundary())
        .await?
        .iter()
        .any(|c| &c.id == campaign)
    {
        return Err(P2Error::NotFound(format!("campaign {campaign}")));
    }
    if store
        .get_engagement(auth.boundary(), retest_engagement)
        .await?
        .is_none()
    {
        return Err(P2Error::NotFound(format!("engagement {retest_engagement}")));
    }
    let links = store
        .campaign_engagements(auth.boundary(), campaign)
        .await?;
    if links
        .iter()
        .any(|l| &l.engagement == retest_engagement && l.role == "baseline")
    {
        return Err(P2Error::Refused("retest-must-be-distinct-engagement"));
    }
    let link = CampaignEngagementRecord {
        campaign: campaign.clone(),
        engagement: retest_engagement.clone(),
        role: "retest".to_owned(),
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "campaign.attach-retest",
        campaign.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("engagement", retest_engagement.as_str())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutCampaignEngagement(link.clone())),
            audit,
        )
        .await?;
    Ok(link)
}

/// Seals an immutable campaign snapshot derived strictly from a completed server-stored
/// run belonging to an engagement linked to `campaign` (`INV-56`).
pub async fn seal_campaign_snapshot<S: Store>(
    store: &S,
    auth: &Authorized,
    campaign: &CampaignId,
    engagement: &EngagementId,
    scan_run: &ScanRunId,
    scanners: &[String],
    now: UtcTimestamp,
) -> Result<CampaignSnapshotRecord, P2Error> {
    require_op(auth, Operation::EngagementCreate)?;
    if !store
        .campaigns(auth.boundary())
        .await?
        .iter()
        .any(|c| &c.id == campaign)
    {
        return Err(P2Error::NotFound(format!("campaign {campaign}")));
    }
    if !store
        .campaign_engagements(auth.boundary(), campaign)
        .await?
        .iter()
        .any(|l| &l.engagement == engagement)
    {
        return Err(P2Error::Refused("engagement-not-in-campaign"));
    }
    let run = store
        .scan_run(auth.boundary(), scan_run)
        .await?
        .ok_or_else(|| P2Error::NotFound(format!("scan_run {scan_run}")))?;
    if &run.engagement != engagement {
        return Err(P2Error::Refused("scan-run-engagement-mismatch"));
    }
    if run.status != ScanStatus::Completed {
        return Err(P2Error::Refused("scan-run-not-completed"));
    }
    let cov = run.coverage_status.unwrap_or(CoverageStatus::Partial);
    let mut keys: Vec<String> = store
        .findings(auth.boundary(), engagement)
        .await?
        .into_iter()
        .map(|f| f.dedup_key)
        .collect();
    keys.sort();
    keys.dedup();
    let mut sorted_scanners = scanners.to_vec();
    sorted_scanners.sort();
    sorted_scanners.dedup();
    let content_bytes = to_canonical_value_bytes(&json!({
        "campaign": campaign.as_str(),
        "coverage_status": cov.as_str(),
        "engagement": engagement.as_str(),
        "finding_keys": keys,
        "scan_run": scan_run.as_str(),
        "scanners": sorted_scanners,
    }))
    .map_err(|_| P2Error::Refused("canonicalize-failed"))?;
    let content_sha256 = sha256(&content_bytes);
    let content_jcs =
        String::from_utf8(content_bytes).map_err(|_| P2Error::Refused("non-utf8-snapshot"))?;
    let id = CampaignSnapshotId::derive(&json!({
        "boundary": auth.boundary(),
        "campaign": campaign.as_str(),
        "scan_run": scan_run.as_str(),
        "content_sha256": content_sha256.to_string(),
    }))
    .map_err(|_| P2Error::Refused("invalid-snapshot-id"))?;
    let snapshot = CampaignSnapshotRecord {
        id: id.clone(),
        campaign: campaign.clone(),
        engagement: engagement.clone(),
        scan_run: scan_run.clone(),
        state: SnapshotState::Final,
        coverage_status: cov,
        content_jcs,
        content_sha256,
        sealed_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "campaign.snapshot",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("content_sha256", content_sha256.to_string())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutCampaignSnapshot(snapshot.clone())),
            audit,
        )
        .await?;
    Ok(snapshot)
}

/// Computes and persists a conservative comparable-coverage delta (`INV-57`).
/// Requires `Operation::EngagementCreate` so read-only viewers cannot mutate deltas (`P5-F11`).
pub async fn compute_and_store_delta<S: Store>(
    store: &S,
    auth: &Authorized,
    campaign: &CampaignId,
    from: &CampaignSnapshotRecord,
    to: &CampaignSnapshotRecord,
    now: UtcTimestamp,
) -> Result<CampaignDeltaRecord, P2Error> {
    require_op(auth, Operation::EngagementCreate)?;
    if &from.campaign != campaign || &to.campaign != campaign {
        return Err(P2Error::Refused("snapshot-campaign-mismatch"));
    }
    if from.id == to.id {
        return Err(P2Error::Refused("delta-requires-distinct-snapshots"));
    }
    let parse_snap = |s: &CampaignSnapshotRecord| -> (Vec<String>, Vec<String>) {
        let v: serde_json::Value =
            serde_json::from_str(&s.content_jcs).unwrap_or(serde_json::Value::Null);
        let keys = v["finding_keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let scanners = v["scanners"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        (keys, scanners)
    };
    let (b_keys, b_scanners) = parse_snap(from);
    let (r_keys, r_scanners) = parse_snap(to);
    let summary = compute_campaign_delta(
        &b_keys,
        from.coverage_status == CoverageStatus::Complete,
        &b_scanners,
        &r_keys,
        to.coverage_status == CoverageStatus::Complete,
        &r_scanners,
    );
    let delta_bytes =
        to_canonical_bytes(&summary).map_err(|_| P2Error::Refused("delta-canonicalize-failed"))?;
    let delta_jcs =
        String::from_utf8(delta_bytes).map_err(|_| P2Error::Refused("non-utf8-delta"))?;
    let id = CampaignDeltaId::derive(&json!({
        "boundary": auth.boundary(),
        "campaign": campaign.as_str(),
        "from": from.id.as_str(),
        "to": to.id.as_str(),
    }))
    .map_err(|_| P2Error::Refused("invalid-delta-id"))?;
    let record = CampaignDeltaRecord {
        id: id.clone(),
        campaign: campaign.clone(),
        from_snapshot: from.id.clone(),
        to_snapshot: to.id.clone(),
        fixed_count: u64::try_from(summary.fixed.len()).unwrap_or(u64::MAX),
        remaining_count: u64::try_from(summary.remaining.len()).unwrap_or(u64::MAX),
        new_count: u64::try_from(summary.new_items.len()).unwrap_or(u64::MAX),
        inconclusive_count: u64::try_from(summary.inconclusive.len()).unwrap_or(u64::MAX),
        delta_jcs,
        computed_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "campaign.delta",
        id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("fixed_count", record.fixed_count)
    .detail("inconclusive_count", record.inconclusive_count)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutCampaignDelta(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Records a governed campaign sign-off, superseding any previous `in-force` sign-off
/// on reopen (`INV-58`). Incomplete or unsealed snapshots cannot be signed off.
pub async fn signoff_campaign<S: Store>(
    store: &S,
    auth: &Authorized,
    campaign: &CampaignId,
    snapshot: &CampaignSnapshotRecord,
    override_reason: Option<&str>,
    now: UtcTimestamp,
) -> Result<CampaignSignoffRecord, P2Error> {
    require_op(auth, Operation::FindingsConfirm)?;
    let principal = store
        .principals(auth.boundary())
        .await?
        .into_iter()
        .find(|p| &p.id == auth.principal())
        .ok_or_else(|| P2Error::NotFound(format!("principal {}", auth.principal())))?;
    if principal.kind == PrincipalKind::Machine {
        return Err(P2Error::Refused("machine-actor-cannot-signoff"));
    }
    if &snapshot.campaign != campaign {
        return Err(P2Error::Refused("snapshot-campaign-mismatch"));
    }
    if snapshot.state != SnapshotState::Final {
        return Err(P2Error::Refused("snapshot-not-final"));
    }
    if snapshot.coverage_status != CoverageStatus::Complete {
        return Err(P2Error::Refused(
            "incomplete-coverage-snapshot-cannot-be-signed-off",
        ));
    }
    let existing = store.campaign_signoffs(auth.boundary(), campaign).await?;
    let active = existing
        .iter()
        .rev()
        .find(|s| s.status == SignoffStatus::InForce);
    let id = CampaignSignoffId::derive(&json!({
        "boundary": auth.boundary(),
        "campaign": campaign.as_str(),
        "snapshot": snapshot.id.as_str(),
        "seq": existing.len() + 1,
    }))
    .map_err(|_| P2Error::Refused("invalid-signoff-id"))?;
    let mut work = UnitOfWork::new();
    let supersedes_id = active.map(|a| {
        work.push(Write::MarkCampaignSignoffReplaced { id: a.id.clone() });
        a.id.clone()
    });
    let record = CampaignSignoffRecord {
        id: id.clone(),
        campaign: campaign.clone(),
        snapshot: snapshot.id.clone(),
        status: SignoffStatus::InForce,
        signed_by: auth.principal().clone(),
        override_reason: override_reason.map(|s| redact_text(s.trim())),
        supersedes_id,
        signed_at: now,
    };
    work.push(Write::PutCampaignSignoff(record.clone()));
    let audit = AuditBuilder::new(
        auth.principal(),
        "campaign.signoff",
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("snapshot_id", snapshot.id.as_str())
    .build();
    store.commit(auth.boundary(), work, audit).await?;
    Ok(record)
}
