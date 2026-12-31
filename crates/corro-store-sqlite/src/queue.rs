//! The job queue on SQLite: one `UPDATE … RETURNING` claims a job and bumps
//! its fencing token; terminal writes check the token inside the transaction.
//!
//! `claim` is intentionally unaudited (operational lease dispatch; terminal
//! outcomes are audited atomically in `complete`, see `corro-store` docs, F9).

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
        if kinds.is_empty() {
            return Ok(None);
        }
        // Deduplicate kinds and build the exact IN (?, ...) list so no kind is dropped (F10).
        let mut unique: Vec<&str> = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let s = kind.as_str();
            if !unique.contains(&s) {
                unique.push(s);
            }
        }
        let expires = now
            .checked_add_seconds(i64::from(lease_seconds))
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
        let now_text = now.to_string();
        let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            "UPDATE job SET state = 'leased', lease_owner = ",
        );
        qb.push_bind(worker.0.as_str())
            .push(", lease_expires_at = ")
            .push_bind(expires.to_string())
            .push(
                ", fencing_token = fencing_token + 1, attempts = attempts + 1 \
                 WHERE (boundary_id, id) = (SELECT boundary_id, id FROM job WHERE kind IN (",
            );
        {
            let mut sep = qb.separated(", ");
            for kind in &unique {
                sep.push_bind(*kind);
            }
        }
        qb.push(") AND not_before <= ")
            .push_bind(now_text.as_str())
            .push(" AND (state = 'queued' OR (state = 'leased' AND lease_expires_at <= ")
            .push_bind(now_text.as_str())
            .push(
                ")) ORDER BY not_before, id LIMIT 1) \
                 RETURNING boundary_id, id, kind, payload_jcs, fencing_token, attempts, \
                 lease_expires_at",
            );
        let row = qb
            .build()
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
        crate::write::verify_blobs_in_unit(&work).await?;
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
