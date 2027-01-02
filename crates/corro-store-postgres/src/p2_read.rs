//! Phase P2 PostgreSQL read handlers & atomic leader lease acquisition (`P2.1`–`P2.4`).

use corro_model::{
    AdvisoryHitId, AdvisoryHitStatus, AdvisoryRetractionId, BoundaryId, CampaignDeltaId,
    CampaignId, CampaignSignoffId, CampaignSnapshotId, CampaignStatus, Digest32, EngagementId,
    FindingCommentId, FindingId, FindingMentionId, OutboxEventId, OutboxState, PrincipalId,
    PublishDestinationId, RemoteWriteId, RemoteWriteState, ScanRunId, SignoffStatus, SnapshotState,
    UtcTimestamp,
};
use corro_store::{
    AdvisoryHitRecord, AdvisoryRetractionRecord, CampaignDeltaRecord, CampaignEngagementRecord,
    CampaignRecord, CampaignSignoffRecord, CampaignSnapshotRecord, CoverageStatus,
    FindingMentionRecord, LeaderLeaseRecord, NotificationRuleRecord, OutboxEventRecord,
    PublishDestinationRecord, RemoteWriteJournalRecord, SchedulerCursorRecord, StoreError,
    StoreResult, SyncScheduleRecord,
};
use sqlx::Row;
use sqlx::postgres::PgConnection;

use crate::codec::db_error;

fn integrity(msg: impl Into<String>) -> StoreError {
    StoreError::Integrity(msg.into())
}

fn ts(column: &str, value: &str) -> StoreResult<UtcTimestamp> {
    UtcTimestamp::parse_canonical(value).map_err(|e| integrity(format!("column {column}: {e}")))
}

pub(crate) async fn advisory_retractions(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<AdvisoryRetractionRecord>> {
    let rows = sqlx::query(
        "SELECT id, advisory_id, source_id, revision, signer_fp, signature, reason, retracted_at \
         FROM advisory_retraction WHERE boundary_id = $1 ORDER BY retracted_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let at: String = r.try_get("retracted_at").map_err(db_error)?;
            Ok(AdvisoryRetractionRecord {
                id: AdvisoryRetractionId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                advisory_id: r.try_get("advisory_id").map_err(db_error)?,
                source_id: r.try_get("source_id").map_err(db_error)?,
                revision: r.try_get("revision").map_err(db_error)?,
                signer_fp: r.try_get("signer_fp").map_err(db_error)?,
                signature: r.try_get("signature").map_err(db_error)?,
                reason: r.try_get("reason").map_err(db_error)?,
                retracted_at: ts("advisory_retraction.retracted_at", &at)?,
            })
        })
        .collect()
}

pub(crate) async fn advisory_hits(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<AdvisoryHitRecord>> {
    let rows = sqlx::query(
        "SELECT id, advisory_id, purl, asset_ref, status, first_seen_at, last_seen_at, retracted_at \
         FROM advisory_hit WHERE boundary_id = $1 ORDER BY last_seen_at DESC, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let st: String = r.try_get("status").map_err(db_error)?;
            let fs: String = r.try_get("first_seen_at").map_err(db_error)?;
            let ls: String = r.try_get("last_seen_at").map_err(db_error)?;
            let rt: Option<String> = r.try_get("retracted_at").map_err(db_error)?;
            Ok(AdvisoryHitRecord {
                id: AdvisoryHitId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                advisory_id: r.try_get("advisory_id").map_err(db_error)?,
                purl: r.try_get("purl").map_err(db_error)?,
                asset_ref: r.try_get("asset_ref").map_err(db_error)?,
                status: AdvisoryHitStatus::parse(&st).ok_or_else(|| integrity("bad hit status"))?,
                first_seen_at: ts("advisory_hit.first_seen_at", &fs)?,
                last_seen_at: ts("advisory_hit.last_seen_at", &ls)?,
                retracted_at: rt
                    .as_deref()
                    .map(|s| ts("advisory_hit.retracted_at", s))
                    .transpose()?,
            })
        })
        .collect()
}

pub(crate) async fn sync_schedules(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<SyncScheduleRecord>> {
    let rows = sqlx::query(
        "SELECT source_id, interval_seconds, next_run_at, last_run_at, enabled \
         FROM sync_schedule WHERE boundary_id = $1 ORDER BY source_id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let nr: String = r.try_get("next_run_at").map_err(db_error)?;
            let lr: Option<String> = r.try_get("last_run_at").map_err(db_error)?;
            let en: i64 = r.try_get("enabled").map_err(db_error)?;
            Ok(SyncScheduleRecord {
                source_id: r.try_get("source_id").map_err(db_error)?,
                interval_seconds: r.try_get("interval_seconds").map_err(db_error)?,
                next_run_at: ts("sync_schedule.next_run_at", &nr)?,
                last_run_at: lr
                    .as_deref()
                    .map(|s| ts("sync_schedule.last_run_at", s))
                    .transpose()?,
                enabled: en != 0,
            })
        })
        .collect()
}

pub(crate) async fn campaigns(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<CampaignRecord>> {
    let rows = sqlx::query(
        "SELECT id, slug, status, created_at, updated_at FROM campaign \
         WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let st: String = r.try_get("status").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            let ua: String = r.try_get("updated_at").map_err(db_error)?;
            Ok(CampaignRecord {
                id: CampaignId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                slug: r.try_get("slug").map_err(db_error)?,
                status: CampaignStatus::parse(&st)
                    .ok_or_else(|| integrity("bad campaign status"))?,
                created_at: ts("campaign.created_at", &ca)?,
                updated_at: ts("campaign.updated_at", &ua)?,
            })
        })
        .collect()
}

pub(crate) async fn campaign_engagements(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    campaign: &CampaignId,
) -> StoreResult<Vec<CampaignEngagementRecord>> {
    let rows = sqlx::query(
        "SELECT engagement_id, role FROM campaign_engagement \
         WHERE boundary_id = $1 AND campaign_id = $2 ORDER BY role, engagement_id",
    )
    .bind(boundary.as_str())
    .bind(campaign.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let eng: String = r.try_get("engagement_id").map_err(db_error)?;
            Ok(CampaignEngagementRecord {
                campaign: campaign.clone(),
                engagement: EngagementId::parse(&eng).map_err(|e| integrity(e.to_string()))?,
                role: r.try_get("role").map_err(db_error)?,
            })
        })
        .collect()
}

pub(crate) async fn campaign_snapshots(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    campaign: &CampaignId,
) -> StoreResult<Vec<CampaignSnapshotRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, scan_run_id, state, coverage_status, content_jcs, \
         content_sha256, sealed_at FROM campaign_snapshot \
         WHERE boundary_id = $1 AND campaign_id = $2 ORDER BY sealed_at, id",
    )
    .bind(boundary.as_str())
    .bind(campaign.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let eng: String = r.try_get("engagement_id").map_err(db_error)?;
            let run: String = r.try_get("scan_run_id").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let cov: String = r.try_get("coverage_status").map_err(db_error)?;
            let h: String = r.try_get("content_sha256").map_err(db_error)?;
            let sa: String = r.try_get("sealed_at").map_err(db_error)?;
            Ok(CampaignSnapshotRecord {
                id: CampaignSnapshotId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                campaign: campaign.clone(),
                engagement: EngagementId::parse(&eng).map_err(|e| integrity(e.to_string()))?,
                scan_run: ScanRunId::parse(&run).map_err(|e| integrity(e.to_string()))?,
                state: SnapshotState::parse(&st).ok_or_else(|| integrity("bad snapshot state"))?,
                coverage_status: CoverageStatus::parse(&cov)
                    .ok_or_else(|| integrity("bad coverage"))?,
                content_jcs: r.try_get("content_jcs").map_err(db_error)?,
                content_sha256: Digest32::parse(&h).map_err(|e| integrity(e.to_string()))?,
                sealed_at: ts("campaign_snapshot.sealed_at", &sa)?,
            })
        })
        .collect()
}

pub(crate) async fn campaign_deltas(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    campaign: &CampaignId,
) -> StoreResult<Vec<CampaignDeltaRecord>> {
    let rows = sqlx::query(
        "SELECT id, from_snapshot_id, to_snapshot_id, fixed_count, remaining_count, new_count, \
         inconclusive_count, delta_jcs, computed_at FROM campaign_delta \
         WHERE boundary_id = $1 AND campaign_id = $2 ORDER BY computed_at, id",
    )
    .bind(boundary.as_str())
    .bind(campaign.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let f: String = r.try_get("from_snapshot_id").map_err(db_error)?;
            let t: String = r.try_get("to_snapshot_id").map_err(db_error)?;
            let ca: String = r.try_get("computed_at").map_err(db_error)?;
            let u = |col: &str| -> StoreResult<u64> {
                let v: i64 = r.try_get(col).map_err(db_error)?;
                u64::try_from(v).map_err(|_| integrity("negative delta count"))
            };
            Ok(CampaignDeltaRecord {
                id: CampaignDeltaId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                campaign: campaign.clone(),
                from_snapshot: CampaignSnapshotId::parse(&f)
                    .map_err(|e| integrity(e.to_string()))?,
                to_snapshot: CampaignSnapshotId::parse(&t).map_err(|e| integrity(e.to_string()))?,
                fixed_count: u("fixed_count")?,
                remaining_count: u("remaining_count")?,
                new_count: u("new_count")?,
                inconclusive_count: u("inconclusive_count")?,
                delta_jcs: r.try_get("delta_jcs").map_err(db_error)?,
                computed_at: ts("campaign_delta.computed_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn campaign_signoffs(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    campaign: &CampaignId,
) -> StoreResult<Vec<CampaignSignoffRecord>> {
    let rows = sqlx::query(
        "SELECT id, snapshot_id, status, signed_by, override_reason, supersedes_id, signed_at \
         FROM campaign_signoff WHERE boundary_id = $1 AND campaign_id = $2 ORDER BY signed_at, id",
    )
    .bind(boundary.as_str())
    .bind(campaign.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let snap: String = r.try_get("snapshot_id").map_err(db_error)?;
            let st: String = r.try_get("status").map_err(db_error)?;
            let sb: String = r.try_get("signed_by").map_err(db_error)?;
            let sup: Option<String> = r.try_get("supersedes_id").map_err(db_error)?;
            let sa: String = r.try_get("signed_at").map_err(db_error)?;
            Ok(CampaignSignoffRecord {
                id: CampaignSignoffId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                campaign: campaign.clone(),
                snapshot: CampaignSnapshotId::parse(&snap).map_err(|e| integrity(e.to_string()))?,
                status: SignoffStatus::parse(&st).ok_or_else(|| integrity("bad signoff status"))?,
                signed_by: PrincipalId::parse(&sb).map_err(|e| integrity(e.to_string()))?,
                override_reason: r.try_get("override_reason").map_err(db_error)?,
                supersedes_id: sup
                    .as_deref()
                    .map(|s| CampaignSignoffId::parse(s).map_err(|e| integrity(e.to_string())))
                    .transpose()?,
                signed_at: ts("campaign_signoff.signed_at", &sa)?,
            })
        })
        .collect()
}

pub(crate) async fn finding_mentions(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<FindingMentionRecord>> {
    let rows = sqlx::query(
        "SELECT id, comment_id, mentioned_principal_id, created_at FROM finding_mention \
         WHERE boundary_id = $1 AND finding_id = $2 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let cid: String = r.try_get("comment_id").map_err(db_error)?;
            let pid: String = r.try_get("mentioned_principal_id").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(FindingMentionRecord {
                id: FindingMentionId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                finding: finding.clone(),
                comment: FindingCommentId::parse(&cid).map_err(|e| integrity(e.to_string()))?,
                mentioned_principal: PrincipalId::parse(&pid)
                    .map_err(|e| integrity(e.to_string()))?,
                created_at: ts("finding_mention.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn outbox_events(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<OutboxEventRecord>> {
    let rows = sqlx::query(
        "SELECT id, idempotency_key, schema_version, event_kind, payload_jcs, mandatory_alert, \
         state, attempts, next_attempt_at, last_error, created_at, delivered_at \
         FROM outbox_event WHERE boundary_id = $1 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let sv: i64 = r.try_get("schema_version").map_err(db_error)?;
            let ma: i64 = r.try_get("mandatory_alert").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let at: i64 = r.try_get("attempts").map_err(db_error)?;
            let na: String = r.try_get("next_attempt_at").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            let da: Option<String> = r.try_get("delivered_at").map_err(db_error)?;
            Ok(OutboxEventRecord {
                id: OutboxEventId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                idempotency_key: r.try_get("idempotency_key").map_err(db_error)?,
                schema_version: u32::try_from(sv).map_err(|_| integrity("bad schema_version"))?,
                event_kind: r.try_get("event_kind").map_err(db_error)?,
                payload_jcs: r.try_get("payload_jcs").map_err(db_error)?,
                mandatory_alert: ma != 0,
                state: OutboxState::parse(&st).ok_or_else(|| integrity("bad outbox state"))?,
                attempts: u32::try_from(at).map_err(|_| integrity("bad attempts"))?,
                next_attempt_at: ts("outbox_event.next_attempt_at", &na)?,
                last_error: r.try_get("last_error").map_err(db_error)?,
                created_at: ts("outbox_event.created_at", &ca)?,
                delivered_at: da
                    .as_deref()
                    .map(|s| ts("outbox_event.delivered_at", s))
                    .transpose()?,
            })
        })
        .collect()
}

pub(crate) async fn notification_rules(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<NotificationRuleRecord>> {
    let rows = sqlx::query(
        "SELECT id, event_kind, channel_url, enabled, created_at FROM notification_rule \
         WHERE boundary_id = $1 ORDER BY event_kind, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let en: i64 = r.try_get("enabled").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(NotificationRuleRecord {
                id: r.try_get("id").map_err(db_error)?,
                event_kind: r.try_get("event_kind").map_err(db_error)?,
                channel_url: r.try_get("channel_url").map_err(db_error)?,
                enabled: en != 0,
                created_at: ts("notification_rule.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn publish_destinations(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<PublishDestinationRecord>> {
    let rows = sqlx::query(
        "SELECT id, name, kind, endpoint_url, enabled, created_by, created_at \
         FROM publish_destination WHERE boundary_id = $1 ORDER BY name",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let en: i64 = r.try_get("enabled").map_err(db_error)?;
            let cb: String = r.try_get("created_by").map_err(db_error)?;
            let ca: String = r.try_get("created_at").map_err(db_error)?;
            Ok(PublishDestinationRecord {
                id: PublishDestinationId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                name: r.try_get("name").map_err(db_error)?,
                kind: r.try_get("kind").map_err(db_error)?,
                endpoint_url: r.try_get("endpoint_url").map_err(db_error)?,
                enabled: en != 0,
                created_by: PrincipalId::parse(&cb).map_err(|e| integrity(e.to_string()))?,
                created_at: ts("publish_destination.created_at", &ca)?,
            })
        })
        .collect()
}

pub(crate) async fn remote_writes(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<RemoteWriteJournalRecord>> {
    let rows = sqlx::query(
        "SELECT id, destination_id, idempotency_key, payload_jcs, payload_sha256, state, \
         remote_ref, attempts, last_error, updated_at FROM remote_write_journal \
         WHERE boundary_id = $1 ORDER BY updated_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id: String = r.try_get("id").map_err(db_error)?;
            let dest: String = r.try_get("destination_id").map_err(db_error)?;
            let hash: String = r.try_get("payload_sha256").map_err(db_error)?;
            let st: String = r.try_get("state").map_err(db_error)?;
            let at: i64 = r.try_get("attempts").map_err(db_error)?;
            let ua: String = r.try_get("updated_at").map_err(db_error)?;
            Ok(RemoteWriteJournalRecord {
                id: RemoteWriteId::parse(&id).map_err(|e| integrity(e.to_string()))?,
                destination: PublishDestinationId::parse(&dest)
                    .map_err(|e| integrity(e.to_string()))?,
                idempotency_key: r.try_get("idempotency_key").map_err(db_error)?,
                payload_jcs: r.try_get("payload_jcs").map_err(db_error)?,
                payload_sha256: Digest32::parse(&hash).map_err(|e| integrity(e.to_string()))?,
                state: RemoteWriteState::parse(&st)
                    .ok_or_else(|| integrity("bad remote write state"))?,
                remote_ref: r.try_get("remote_ref").map_err(db_error)?,
                attempts: u32::try_from(at).map_err(|_| integrity("bad attempts"))?,
                last_error: r.try_get("last_error").map_err(db_error)?,
                updated_at: ts("remote_write_journal.updated_at", &ua)?,
            })
        })
        .collect()
}

pub(crate) async fn acquire_leader_lease(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    lease_name: &str,
    holder_id: &str,
    ttl_seconds: i64,
    now: UtcTimestamp,
) -> StoreResult<Option<LeaderLeaseRecord>> {
    let expires_at = now
        .checked_add_seconds(ttl_seconds.max(1))
        .map_err(|_| StoreError::Rejected("lease ttl overflow".into()))?;
    // Serialize concurrent lease elections per (boundary, lease_name).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("corro:lease:{boundary}:{lease_name}"))
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    let existing = sqlx::query(
        "SELECT holder_id, fencing_token, expires_at FROM leader_lease \
         WHERE boundary_id = $1 AND lease_name = $2 FOR UPDATE",
    )
    .bind(boundary.as_str())
    .bind(lease_name)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    let next_token: u64 = match existing {
        None => 1,
        Some(row) => {
            let cur_holder: String = row.try_get("holder_id").map_err(db_error)?;
            let cur_tok: i64 = row.try_get("fencing_token").map_err(db_error)?;
            let cur_exp_str: String = row.try_get("expires_at").map_err(db_error)?;
            let cur_exp = ts("leader_lease.expires_at", &cur_exp_str)?;
            if cur_holder != holder_id && cur_exp > now {
                return Ok(None);
            }
            u64::try_from(cur_tok)
                .map_err(|_| integrity("negative fencing_token"))?
                .saturating_add(1)
        }
    };
    sqlx::query(
        "INSERT INTO leader_lease (boundary_id, lease_name, holder_id, fencing_token, \
         expires_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (boundary_id, lease_name) DO UPDATE SET \
         holder_id = EXCLUDED.holder_id, fencing_token = EXCLUDED.fencing_token, \
         expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at",
    )
    .bind(boundary.as_str())
    .bind(lease_name)
    .bind(holder_id)
    .bind(i64::try_from(next_token).map_err(|_| StoreError::Rejected("token overflow".into()))?)
    .bind(expires_at.to_string())
    .bind(now.to_string())
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(Some(LeaderLeaseRecord {
        lease_name: lease_name.to_owned(),
        holder_id: holder_id.to_owned(),
        fencing_token: next_token,
        expires_at,
        updated_at: now,
    }))
}

pub(crate) async fn scheduler_cursor(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Option<SchedulerCursorRecord>> {
    let row = sqlx::query(
        "SELECT last_dispatched, dispatch_count FROM scheduler_cursor WHERE boundary_id = $1",
    )
    .bind(boundary.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(|r| {
        let ld: String = r.try_get("last_dispatched").map_err(db_error)?;
        let dc: i64 = r.try_get("dispatch_count").map_err(db_error)?;
        Ok(SchedulerCursorRecord {
            last_dispatched: ts("scheduler_cursor.last_dispatched", &ld)?,
            dispatch_count: u64::try_from(dc).map_err(|_| integrity("negative dispatch_count"))?,
        })
    })
    .transpose()
}
