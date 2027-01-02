//! Phase P2 PostgreSQL write handlers (mirrors SQLite `p2_write.rs` cleanly).

use corro_model::{BoundaryId, UtcTimestamp};
use corro_store::{StoreError, StoreResult, Write};
use sqlx::Row;
use sqlx::postgres::PgConnection;

use crate::codec::db_error;
use crate::write::require_jcs;

pub(crate) async fn apply_p2(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    write: Write,
) -> StoreResult<()> {
    let b = boundary.as_str();
    match write {
        Write::PutAdvisoryRetraction(r) => {
            sqlx::query(
                "INSERT INTO advisory_retraction (boundary_id, id, advisory_id, source_id, \
                 revision, signer_fp, signature, reason, retracted_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(b)
            .bind(r.id.as_str())
            .bind(r.advisory_id.as_str())
            .bind(r.source_id.as_str())
            .bind(r.revision.as_str())
            .bind(r.signer_fp.as_str())
            .bind(r.signature.as_slice())
            .bind(r.reason.as_str())
            .bind(r.retracted_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertAdvisoryHit(h) => {
            sqlx::query(
                "INSERT INTO advisory_hit (boundary_id, id, advisory_id, purl, asset_ref, status, \
                 first_seen_at, last_seen_at, retracted_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (boundary_id, advisory_id, purl, asset_ref) DO UPDATE SET \
                 status = EXCLUDED.status, last_seen_at = EXCLUDED.last_seen_at, \
                 retracted_at = COALESCE(EXCLUDED.retracted_at, advisory_hit.retracted_at)",
            )
            .bind(b)
            .bind(h.id.as_str())
            .bind(h.advisory_id.as_str())
            .bind(h.purl.as_str())
            .bind(h.asset_ref.as_str())
            .bind(h.status.as_str())
            .bind(h.first_seen_at.to_string())
            .bind(h.last_seen_at.to_string())
            .bind(h.retracted_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertSyncSchedule(s) => {
            sqlx::query(
                "INSERT INTO sync_schedule (boundary_id, source_id, interval_seconds, next_run_at, \
                 last_run_at, enabled) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (boundary_id, source_id) DO UPDATE SET \
                 interval_seconds = EXCLUDED.interval_seconds, next_run_at = EXCLUDED.next_run_at, \
                 last_run_at = EXCLUDED.last_run_at, enabled = EXCLUDED.enabled",
            )
            .bind(b)
            .bind(s.source_id.as_str())
            .bind(s.interval_seconds)
            .bind(s.next_run_at.to_string())
            .bind(s.last_run_at.map(|t| t.to_string()))
            .bind(i64::from(s.enabled))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCampaign(c) => {
            sqlx::query(
                "INSERT INTO campaign (boundary_id, id, slug, status, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET status = EXCLUDED.status, \
                 updated_at = EXCLUDED.updated_at",
            )
            .bind(b)
            .bind(c.id.as_str())
            .bind(c.slug.as_str())
            .bind(c.status.as_str())
            .bind(c.created_at.to_string())
            .bind(c.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCampaignEngagement(e) => {
            sqlx::query(
                "INSERT INTO campaign_engagement (boundary_id, campaign_id, engagement_id, role) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (boundary_id, campaign_id, engagement_id) DO NOTHING",
            )
            .bind(b)
            .bind(e.campaign.as_str())
            .bind(e.engagement.as_str())
            .bind(e.role.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCampaignSnapshot(s) => {
            require_jcs("campaign_snapshot.content_jcs", &s.content_jcs)?;
            sqlx::query(
                "INSERT INTO campaign_snapshot (boundary_id, id, campaign_id, engagement_id, \
                 scan_run_id, state, coverage_status, content_jcs, content_sha256, sealed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(b)
            .bind(s.id.as_str())
            .bind(s.campaign.as_str())
            .bind(s.engagement.as_str())
            .bind(s.scan_run.as_str())
            .bind(s.state.as_str())
            .bind(s.coverage_status.as_str())
            .bind(s.content_jcs.as_str())
            .bind(s.content_sha256.to_string())
            .bind(s.sealed_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCampaignDelta(d) => {
            require_jcs("campaign_delta.delta_jcs", &d.delta_jcs)?;
            sqlx::query(
                "INSERT INTO campaign_delta (boundary_id, id, campaign_id, from_snapshot_id, \
                 to_snapshot_id, fixed_count, remaining_count, new_count, inconclusive_count, \
                 delta_jcs, computed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .bind(b)
            .bind(d.id.as_str())
            .bind(d.campaign.as_str())
            .bind(d.from_snapshot.as_str())
            .bind(d.to_snapshot.as_str())
            .bind(
                i64::try_from(d.fixed_count)
                    .map_err(|_| StoreError::Rejected("overflow".into()))?,
            )
            .bind(
                i64::try_from(d.remaining_count)
                    .map_err(|_| StoreError::Rejected("overflow".into()))?,
            )
            .bind(i64::try_from(d.new_count).map_err(|_| StoreError::Rejected("overflow".into()))?)
            .bind(
                i64::try_from(d.inconclusive_count)
                    .map_err(|_| StoreError::Rejected("overflow".into()))?,
            )
            .bind(d.delta_jcs.as_str())
            .bind(d.computed_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCampaignSignoff(s) => {
            sqlx::query(
                "INSERT INTO campaign_signoff (boundary_id, id, campaign_id, snapshot_id, \
                 status, signed_by, override_reason, supersedes_id, signed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(b)
            .bind(s.id.as_str())
            .bind(s.campaign.as_str())
            .bind(s.snapshot.as_str())
            .bind(s.status.as_str())
            .bind(s.signed_by.as_str())
            .bind(s.override_reason.as_deref())
            .bind(s.supersedes_id.as_ref().map(|x| x.as_str()))
            .bind(s.signed_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::MarkCampaignSignoffReplaced { id } => {
            let res = sqlx::query(
                "UPDATE campaign_signoff SET status = 'replaced' \
                 WHERE boundary_id = $1 AND id = $2 AND status = 'in-force'",
            )
            .bind(b)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::Conflict {
                    entity: format!("campaign signoff {id}"),
                    expected: "in-force".to_owned(),
                    found: "missing or already replaced".to_owned(),
                });
            }
        }
        Write::PutFindingMention(m) => {
            sqlx::query(
                "INSERT INTO finding_mention (boundary_id, id, finding_id, comment_id, \
                 mentioned_principal_id, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(b)
            .bind(m.id.as_str())
            .bind(m.finding.as_str())
            .bind(m.comment.as_str())
            .bind(m.mentioned_principal.as_str())
            .bind(m.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::EnqueueOutboxEvent(e) => {
            require_jcs("outbox_event.payload_jcs", &e.payload_jcs)?;
            sqlx::query(
                "INSERT INTO outbox_event (boundary_id, id, idempotency_key, schema_version, \
                 event_kind, payload_jcs, mandatory_alert, state, attempts, next_attempt_at, \
                 last_error, created_at, delivered_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                 ON CONFLICT (boundary_id, idempotency_key) DO NOTHING",
            )
            .bind(b)
            .bind(e.id.as_str())
            .bind(e.idempotency_key.as_str())
            .bind(i64::from(e.schema_version))
            .bind(e.event_kind.as_str())
            .bind(e.payload_jcs.as_str())
            .bind(i64::from(e.mandatory_alert))
            .bind(e.state.as_str())
            .bind(i64::from(e.attempts))
            .bind(e.next_attempt_at.to_string())
            .bind(e.last_error.as_deref())
            .bind(e.created_at.to_string())
            .bind(e.delivered_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpdateOutboxEventState {
            id,
            state,
            attempts,
            next_attempt_at,
            last_error,
            delivered_at,
        } => {
            let res = sqlx::query(
                "UPDATE outbox_event SET state = $1, attempts = $2, next_attempt_at = $3, \
                 last_error = $4, delivered_at = $5 WHERE boundary_id = $6 AND id = $7",
            )
            .bind(state.as_str())
            .bind(i64::from(attempts))
            .bind(next_attempt_at.to_string())
            .bind(last_error.as_deref())
            .bind(delivered_at.map(|t| t.to_string()))
            .bind(b)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::NotFound(format!("outbox event {id}")));
            }
        }
        Write::PutNotificationRule(r) => {
            sqlx::query(
                "INSERT INTO notification_rule (boundary_id, id, event_kind, channel_url, \
                 enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (boundary_id, event_kind, channel_url) DO UPDATE SET \
                 enabled = EXCLUDED.enabled",
            )
            .bind(b)
            .bind(r.id.as_str())
            .bind(r.event_kind.as_str())
            .bind(r.channel_url.as_str())
            .bind(i64::from(r.enabled))
            .bind(r.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutPublishDestination(d) => {
            sqlx::query(
                "INSERT INTO publish_destination (boundary_id, id, name, kind, endpoint_url, \
                 enabled, created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (boundary_id, name) DO UPDATE SET endpoint_url = EXCLUDED.endpoint_url, \
                 enabled = EXCLUDED.enabled",
            )
            .bind(b)
            .bind(d.id.as_str())
            .bind(d.name.as_str())
            .bind(d.kind.as_str())
            .bind(d.endpoint_url.as_str())
            .bind(i64::from(d.enabled))
            .bind(d.created_by.as_str())
            .bind(d.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutRemoteWrite(w) => {
            require_jcs("remote_write_journal.payload_jcs", &w.payload_jcs)?;
            sqlx::query(
                "INSERT INTO remote_write_journal (boundary_id, id, destination_id, \
                 idempotency_key, payload_jcs, payload_sha256, state, remote_ref, attempts, \
                 last_error, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT (boundary_id, idempotency_key) DO NOTHING",
            )
            .bind(b)
            .bind(w.id.as_str())
            .bind(w.destination.as_str())
            .bind(w.idempotency_key.as_str())
            .bind(w.payload_jcs.as_str())
            .bind(w.payload_sha256.to_string())
            .bind(w.state.as_str())
            .bind(w.remote_ref.as_deref())
            .bind(i64::from(w.attempts))
            .bind(w.last_error.as_deref())
            .bind(w.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpdateRemoteWriteState {
            id,
            state,
            remote_ref,
            attempts,
            last_error,
            updated_at,
        } => {
            let res = sqlx::query(
                "UPDATE remote_write_journal SET state = $1, remote_ref = $2, attempts = $3, \
                 last_error = $4, updated_at = $5 WHERE boundary_id = $6 AND id = $7",
            )
            .bind(state.as_str())
            .bind(remote_ref.as_deref())
            .bind(i64::from(attempts))
            .bind(last_error.as_deref())
            .bind(updated_at.to_string())
            .bind(b)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::NotFound(format!("remote write {id}")));
            }
        }
        Write::UpsertSchedulerCursor(c) => {
            sqlx::query(
                "INSERT INTO scheduler_cursor (boundary_id, last_dispatched, dispatch_count) \
                 VALUES ($1, $2, $3) ON CONFLICT (boundary_id) DO UPDATE SET \
                 last_dispatched = EXCLUDED.last_dispatched, dispatch_count = EXCLUDED.dispatch_count",
            )
            .bind(b)
            .bind(c.last_dispatched.to_string())
            .bind(
                i64::try_from(c.dispatch_count)
                    .map_err(|_| StoreError::Rejected("overflow".into()))?,
            )
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::RequireLeaderFence {
            lease_name,
            holder_id,
            fencing_token,
            now,
        } => {
            let row = sqlx::query(
                "SELECT holder_id, fencing_token, expires_at FROM leader_lease \
                 WHERE boundary_id = $1 AND lease_name = $2 FOR SHARE",
            )
            .bind(b)
            .bind(lease_name.as_str())
            .fetch_optional(conn)
            .await
            .map_err(db_error)?;
            let Some(row) = row else {
                return Err(StoreError::Fenced);
            };
            let cur_holder: String = row.try_get("holder_id").map_err(db_error)?;
            let cur_tok: i64 = row.try_get("fencing_token").map_err(db_error)?;
            let cur_exp_str: String = row.try_get("expires_at").map_err(db_error)?;
            let cur_exp = UtcTimestamp::parse_canonical(&cur_exp_str).map_err(|e| {
                StoreError::Integrity(format!("column leader_lease.expires_at: {e}"))
            })?;
            let cur_tok_u64 = u64::try_from(cur_tok)
                .map_err(|_| StoreError::Integrity("negative fencing_token".into()))?;
            if cur_holder != holder_id || cur_tok_u64 != fencing_token || cur_exp <= now {
                return Err(StoreError::Fenced);
            }
        }
        other => {
            crate::p3_write::apply_p3(conn, boundary, other).await?;
        }
    }
    Ok(())
}
