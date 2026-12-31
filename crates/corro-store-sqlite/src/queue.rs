//! The job queue on SQLite: one `UPDATE … RETURNING` claims a job and bumps
//! its fencing token; terminal writes check the token inside the transaction.

use corro_model::{AuditDraft, BoundaryId, JobId, UtcTimestamp};
use corro_store::{
    ClaimedJob, CommitReceipt, JobKind, JobOutcome, JobState, StoreError, StoreResult, UnitOfWork,
    WorkQueue, WorkerId,
};

use crate::codec::{self, db_error};
use crate::{SqliteStore, apply_unit};

impl WorkQueue for SqliteStore {
    async fn claim(
        &self,
        worker: &WorkerId,
        kinds: &[JobKind],
        lease_seconds: u32,
        now: UtcTimestamp,
    ) -> StoreResult<Option<ClaimedJob>> {
        let Some(first) = kinds.first() else {
            return Ok(None);
        };
        // Three placeholders cover every job kind; unused ones repeat the first kind.
        let kind_at = |index: usize| kinds.get(index).unwrap_or(first).as_str();
        let expires = now
            .checked_add_seconds(i64::from(lease_seconds))
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
        let row = sqlx::query(
            "UPDATE job SET state = 'leased', lease_owner = ?, lease_expires_at = ?, \
             fencing_token = fencing_token + 1, attempts = attempts + 1 \
             WHERE (boundary_id, id) = (SELECT boundary_id, id FROM job \
               WHERE kind IN (?, ?, ?) AND not_before <= ? \
               AND (state = 'queued' OR (state = 'leased' AND lease_expires_at <= ?)) \
               ORDER BY not_before, id LIMIT 1) \
             RETURNING boundary_id, id, kind, payload_jcs, fencing_token, attempts, \
             lease_expires_at",
        )
        .bind(worker.0.as_str())
        .bind(expires.to_string())
        .bind(kind_at(0))
        .bind(kind_at(1))
        .bind(kind_at(2))
        .bind(now.to_string())
        .bind(now.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref()
            .map(|row| {
                Ok(ClaimedJob {
                    boundary: codec::boundary_id(row, "boundary_id")?,
                    id: codec::job_id(row, "id")?,
                    kind: codec::named(row, "kind", JobKind::parse)?,
                    payload_jcs: codec::jcs_text(row, "payload_jcs")?,
                    fencing_token: codec::uint(row, "fencing_token")?,
                    attempts: codec::uint32(row, "attempts")?,
                    lease_expires_at: codec::timestamp(row, "lease_expires_at")?,
                })
            })
            .transpose()
    }

    async fn complete(
        &self,
        boundary: &BoundaryId,
        job: &JobId,
        fencing_token: u64,
        outcome: JobOutcome,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        let mut tx = self.begin().await?;
        let row =
            sqlx::query("SELECT state, fencing_token FROM job WHERE boundary_id = ? AND id = ?")
                .bind(boundary.as_str())
                .bind(job.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?
                .ok_or_else(|| StoreError::NotFound(format!("job {job}")))?;
        let state = codec::named(&row, "state", JobState::parse)?;
        if state != JobState::Leased || codec::uint(&row, "fencing_token")? != fencing_token {
            return Err(StoreError::Fenced);
        }
        let (next_state, result, not_before) = match outcome {
            JobOutcome::Succeeded { result_jcs } => (JobState::Succeeded, Some(result_jcs), None),
            JobOutcome::Failed { result_jcs } => (JobState::Failed, Some(result_jcs), None),
            JobOutcome::Retry { not_before } => (JobState::Queued, None, Some(not_before)),
        };
        if let Some(result) = &result {
            crate::write::require_jcs("job result", result)?;
        }
        sqlx::query(
            "UPDATE job SET state = ?, lease_owner = NULL, lease_expires_at = NULL, \
             result_jcs = COALESCE(?, result_jcs), not_before = COALESCE(?, not_before) \
             WHERE boundary_id = ? AND id = ? AND fencing_token = ?",
        )
        .bind(next_state.as_str())
        .bind(result)
        .bind(not_before.map(|t| t.to_string()))
        .bind(boundary.as_str())
        .bind(job.as_str())
        .bind(codec::int(fencing_token)?)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let (receipt, purged) = apply_unit(&mut tx, boundary, work, audit).await?;
        tx.commit().await.map_err(db_error)?;
        if purged {
            self.truncate_wal().await?;
        }
        Ok(receipt)
    }
}
