//! Job queue on PostgreSQL: narrow `SECURITY DEFINER` claim (`FOR UPDATE SKIP LOCKED`)
//! and boundary-scoped fenced completion (`INV-95`, `INV-105`).

use corro_model::{AuditDraft, BoundaryId, JobId, UtcTimestamp};
use corro_store::{
    ClaimedJob, CommitReceipt, JobKind, JobOutcome, JobState, StoreError, StoreResult, UnitOfWork,
    WorkQueue, WorkerId,
};

use crate::codec::{self, db_error};
use crate::{PostgresStore, apply_unit};

impl WorkQueue for PostgresStore {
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
        let mut unique: Vec<String> = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let s = kind.as_str().to_owned();
            if !unique.contains(&s) {
                unique.push(s);
            }
        }
        let expires = now
            .checked_add_seconds(i64::from(lease_seconds))
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
        let row = sqlx::query(
            "SELECT boundary_id, id, kind, payload_jcs, fencing_token, attempts, lease_expires_at \
             FROM corro_claim_job($1, $2, $3, $4)",
        )
        .bind(worker.0.as_str())
        .bind(&unique)
        .bind(expires.to_string())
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
        crate::write::verify_blobs_in_unit(&work).await?;
        let mut tx = self.begin_scoped(boundary).await?;
        let row = sqlx::query(
            "SELECT state, fencing_token FROM job WHERE boundary_id = $1 AND id = $2 FOR UPDATE",
        )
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
            "UPDATE job SET state = $1, lease_owner = NULL, lease_expires_at = NULL, \
             result_jcs = COALESCE($2, result_jcs), not_before = COALESCE($3, not_before) \
             WHERE boundary_id = $4 AND id = $5 AND fencing_token = $6",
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
        let receipt = apply_unit(&mut tx, boundary, work, audit).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(receipt)
    }
}
