//! Idempotent local retention purge job (M8 8.3, INV-92, INV-104).
//!
//! - Job ids are deterministic in `{boundary, kind: "purge", idempotency_key: {class, subject, expires_on}}`.
//! - Every candidate blob or rotated operational log is checked against legal holds before
//!   deletion. When the legal-hold checker returns an error, nothing is deleted, a warning is
//!   logged, and a deterministic retry job is enqueued (fail-closed, INV-92).
//! - Custody content is never purged in P0.
//! - Content purging goes through [`ContentPurger`] so it can call the guarded
//!   `corro_kernel::evidence::purge_content` directly once `kernelfix`'s M4 review fix M7 lands
//!   on `main`.

use std::collections::BTreeSet;
use std::path::Path;

use corro_kernel::audit::AuditBuilder;
use corro_model::{
    AuditOutcome, Blake3Digest, BoundaryId, CanonDuration, IdError, JobId, PrincipalId,
    RetentionClass, UtcTimestamp, to_canonical_value_bytes,
};
use corro_store::{JobKind, JobSpec, Store, StoreError, StoreResult, UnitOfWork, Write};
use serde_json::json;

use crate::retention::Retention;

/// Audit action recorded when an expired operational log file is purged.
pub const PURGE_LOG_ACTION: &str = "retention.purge_log";

/// Prefix and suffix of daily rotated operational log files.
const LOG_PREFIX: &str = "corro-";
const LOG_SUFFIX: &str = ".jsonl";

/// Errors returned by the purge runner.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PurgeError {
    /// Store failure while listing due content or reading logs.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Deterministic job id derivation failed.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Cutoff timestamp underflowed the calendar.
    #[error("retention cutoff timestamp is invalid for {class}")]
    InvalidCutoff {
        /// Retention class.
        class: RetentionClass,
    },
    /// Operational log directory could not be read.
    #[error("cannot inspect log directory {path}: {message}")]
    LogIo {
        /// Directory or file path.
        path: String,
        /// Error message.
        message: String,
    },
}

/// Summary of one purge run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Blobs whose content was purged (hashes retained in evidence links).
    pub purged_blobs: u64,
    /// Daily operational log files removed.
    pub purged_logs: u64,
    /// Candidates skipped because an active legal hold applies.
    pub skipped_held: u64,
    /// Blobs skipped because the store refused purge (custody or longer-lived evidence link).
    pub skipped_protected: u64,
    /// Candidates left untouched because the legal-hold checker failed (retry job enqueued).
    pub deferred_checker_error: u64,
    /// Deterministic job ids enqueued for retry after a checker failure.
    pub retry_jobs: Vec<JobId>,
}

/// Fail-closed legal-hold check (INV-92).
pub trait LegalHoldChecker: Send + Sync {
    /// Returns `Ok(true)` if an active legal hold covers `subject`, `Ok(false)` if clear, or
    /// `Err(_)` if the hold state could not be verified (callers must never delete on error).
    fn is_held(
        &self,
        boundary: &BoundaryId,
        class: RetentionClass,
        subject: &str,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}

/// Default [`LegalHoldChecker`] backed by [`Store::legal_holds`] and evidence links.
pub struct StoreLegalHoldChecker<'a, S>(pub &'a S);

impl<S: Store> LegalHoldChecker for StoreLegalHoldChecker<'_, S> {
    async fn is_held(
        &self,
        boundary: &BoundaryId,
        _class: RetentionClass,
        subject: &str,
    ) -> StoreResult<bool> {
        let holds = self.0.legal_holds(boundary).await?;
        let mut held_engagements = BTreeSet::new();
        for hold in holds {
            if hold.released_at.is_some() {
                continue;
            }
            if hold.subject_kind == "all" || hold.subject_id == "*" {
                return Ok(true);
            }
            match hold.subject_kind.as_str() {
                "boundary" if hold.subject_id == boundary.as_str() => return Ok(true),
                "blob" | "log" if hold.subject_id == subject => return Ok(true),
                "engagement" => {
                    held_engagements.insert(hold.subject_id);
                }
                _ => {}
            }
        }
        if held_engagements.is_empty() || !subject.starts_with("blake3:") {
            return Ok(false);
        }
        // Check whether any evidence link in a held engagement references this blob.
        let engagements = self.0.list_engagements(boundary).await?;
        for engagement in engagements {
            if !held_engagements.contains(engagement.id.as_str()) {
                continue;
            }
            let mut from_seq = 1_u64;
            loop {
                let page = self
                    .0
                    .evidence_links(boundary, &engagement.id, from_seq, 1_000)
                    .await?;
                let count = page.len();
                if page
                    .iter()
                    .any(|link| link.content_blake3.to_string() == subject)
                {
                    return Ok(true);
                }
                if count < 1_000 {
                    break;
                }
                from_seq = page.last().map_or(from_seq + 1_000, |link| link.seq + 1);
            }
        }
        Ok(false)
    }
}

/// Fail-closed content purger bridging M8.3 to `corro_kernel::evidence::purge_content`.
///
/// Once `kernelfix`'s M4 review fix M7 adds explicit legal-hold and floor guards to
/// `corro_kernel::evidence::purge_content`, [`KernelContentPurger::purge_blob`] forwards those
/// flags directly.
pub trait ContentPurger: Send + Sync {
    /// Purges a blob's content only when both `legal_hold_clear` and `floor_elapsed` are `true`.
    fn purge_blob(
        &self,
        boundary: &BoundaryId,
        actor: &PrincipalId,
        blake3: &Blake3Digest,
        now: UtcTimestamp,
        legal_hold_clear: bool,
        floor_elapsed: bool,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

/// Default [`ContentPurger`] calling `corro_kernel::evidence::purge_content` after asserting both
/// explicit fail-closed guards.
pub struct KernelContentPurger<'a, S>(pub &'a S);

impl<S: Store> ContentPurger for KernelContentPurger<'_, S> {
    async fn purge_blob(
        &self,
        boundary: &BoundaryId,
        actor: &PrincipalId,
        blake3: &Blake3Digest,
        now: UtcTimestamp,
        legal_hold_clear: bool,
        floor_elapsed: bool,
    ) -> StoreResult<()> {
        if !legal_hold_clear {
            return Err(StoreError::Rejected(format!(
                "refusing to purge blob {blake3}: legal hold not cleared"
            )));
        }
        if !floor_elapsed {
            return Err(StoreError::Rejected(format!(
                "refusing to purge blob {blake3}: retention floor not elapsed"
            )));
        }
        let guard = corro_kernel::evidence::PurgeGuard {
            legal_hold: corro_kernel::evidence::LegalHoldCheck::Clear,
            floor_check: Ok(()),
        };
        corro_kernel::evidence::purge_content(self.0, boundary, actor, blake3, &guard, now)
            .await
            .map_err(|error| match error {
                corro_kernel::evidence::PurgeError::Store(err) => err,
                corro_kernel::evidence::PurgeError::NotFound(b) => {
                    StoreError::NotFound(format!("blob {b}"))
                }
                other => StoreError::Rejected(other.to_string()),
            })
    }
}

/// Derives the deterministic purge job id for `(boundary, class, subject, expires_on)`.
pub fn purge_job_id(
    boundary: &BoundaryId,
    class: RetentionClass,
    subject: &str,
    expires_on: &str,
) -> Result<JobId, PurgeError> {
    Ok(JobId::derive(&json!({
        "boundary": boundary,
        "kind": JobKind::Purge.as_str(),
        "idempotency_key": {
            "class": class.as_str(),
            "subject": subject,
            "expires_on": expires_on,
        },
    }))?)
}

fn utc_date(ts: UtcTimestamp) -> String {
    let text = ts.to_string();
    text.get(..10).unwrap_or(&text).to_owned()
}

fn parse_log_date(file_name: &str) -> Option<&str> {
    let date = file_name
        .strip_prefix(LOG_PREFIX)?
        .strip_suffix(LOG_SUFFIX)?;
    let b = date.as_bytes();
    if b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        Some(date)
    } else {
        None
    }
}

async fn enqueue_retry<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    class: RetentionClass,
    subject: &str,
    expires_on: &str,
    now: UtcTimestamp,
) -> Result<JobId, PurgeError> {
    let job_id = purge_job_id(boundary, class, subject, expires_on)?;
    let key_jcs = String::from_utf8(
        to_canonical_value_bytes(&json!({
            "class": class.as_str(),
            "subject": subject,
            "expires_on": expires_on,
        }))
        .unwrap_or_default(),
    )
    .unwrap_or_default();
    let payload_jcs = String::from_utf8(
        to_canonical_value_bytes(&json!({
            "class": class.as_str(),
            "subject": subject,
            "expires_on": expires_on,
        }))
        .unwrap_or_default(),
    )
    .unwrap_or_default();
    let not_before = now
        .checked_add_duration(CanonDuration::from_days(1))
        .unwrap_or(now);
    let spec = JobSpec {
        id: job_id.clone(),
        kind: JobKind::Purge,
        idempotency_key: key_jcs,
        payload_jcs,
        not_before,
    };
    let audit = AuditBuilder::new(
        actor,
        "retention.purge_deferred",
        subject,
        AuditOutcome::Recorded,
        now,
    )
    .detail("job", job_id.to_string())
    .detail("class", class.as_str())
    .detail("expires_on", expires_on)
    .detail("reason", "legal-hold-checker-error")
    .build();
    let _ = store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::EnqueueJob(spec)),
            audit,
        )
        .await;
    Ok(job_id)
}

/// Runs one idempotent retention purge pass with the default [`StoreLegalHoldChecker`] and
/// [`KernelContentPurger`]. This is the entry point for `corro retention run` and post-scan
/// housekeeping.
pub async fn run_retention<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    retention: &Retention,
    log_dir: Option<&Path>,
    now: UtcTimestamp,
) -> Result<PurgeReport, PurgeError> {
    let holds = StoreLegalHoldChecker(store);
    let purger = KernelContentPurger(store);
    run_retention_purge(
        store, boundary, actor, retention, log_dir, now, &holds, &purger,
    )
    .await
}

/// Runs one idempotent retention purge pass with explicit legal-hold checker and content purger.
#[allow(clippy::too_many_arguments)]
pub async fn run_retention_purge<S, H, P>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    retention: &Retention,
    log_dir: Option<&Path>,
    now: UtcTimestamp,
    holds: &H,
    purger: &P,
) -> Result<PurgeReport, PurgeError>
where
    S: Store,
    H: LegalHoldChecker,
    P: ContentPurger,
{
    let mut report = PurgeReport::default();

    // 1. Purge due raw-output blobs (custody is never purged in P0).
    if let Some(duration) = retention.duration(RetentionClass::RawOutput) {
        let cutoff = now
            .checked_sub_duration(duration)
            .map_err(|_| PurgeError::InvalidCutoff {
                class: RetentionClass::RawOutput,
            })?;
        let expires_on = utc_date(cutoff);
        let due = store
            .retention_due(boundary, RetentionClass::RawOutput, cutoff)
            .await?;
        for blake3 in due {
            let subject = blake3.to_string();
            let held = match holds
                .is_held(boundary, RetentionClass::RawOutput, &subject)
                .await
            {
                Ok(held) => held,
                Err(error) => {
                    tracing::warn!(
                        boundary = %boundary,
                        blob = %subject,
                        %error,
                        "legal-hold check failed; deferring purge and scheduling retry"
                    );
                    report.deferred_checker_error += 1;
                    let job_id = enqueue_retry(
                        store,
                        boundary,
                        actor,
                        RetentionClass::RawOutput,
                        &subject,
                        &expires_on,
                        now,
                    )
                    .await?;
                    report.retry_jobs.push(job_id);
                    continue;
                }
            };
            if held {
                report.skipped_held += 1;
                continue;
            }
            let Some(blob) = store.get_blob(boundary, &blake3).await? else {
                continue;
            };
            if blob.purged_at.is_some() {
                continue;
            }
            let floor_elapsed =
                blob.retention_class == RetentionClass::RawOutput && blob.created_at < cutoff;
            if !floor_elapsed {
                report.skipped_protected += 1;
                continue;
            }
            match purger
                .purge_blob(boundary, actor, &blake3, now, true, floor_elapsed)
                .await
            {
                Ok(()) => report.purged_blobs += 1,
                Err(StoreError::Rejected(_)) => report.skipped_protected += 1,
                Err(error) => return Err(error.into()),
            }
        }
    }

    // 2. Purge daily rotated operational logs (`corro-YYYY-MM-DD.jsonl`) past the cutoff date.
    if let (Some(dir), Some(duration)) =
        (log_dir, retention.duration(RetentionClass::OperationalLog))
    {
        let cutoff = now
            .checked_sub_duration(duration)
            .map_err(|_| PurgeError::InvalidCutoff {
                class: RetentionClass::OperationalLog,
            })?;
        let cutoff_date = utc_date(cutoff);
        if dir.exists() {
            let entries = std::fs::read_dir(dir).map_err(|error| PurgeError::LogIo {
                path: dir.display().to_string(),
                message: error.to_string(),
            })?;
            let mut candidates = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|error| PurgeError::LogIo {
                    path: dir.display().to_string(),
                    message: error.to_string(),
                })?;
                let kind = entry.file_type().map_err(|error| PurgeError::LogIo {
                    path: entry.path().display().to_string(),
                    message: error.to_string(),
                })?;
                if !kind.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(date) = parse_log_date(&name)
                    && date < cutoff_date.as_str()
                {
                    candidates.push((name, entry.path()));
                }
            }
            candidates.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, path) in candidates {
                let held = match holds
                    .is_held(boundary, RetentionClass::OperationalLog, &name)
                    .await
                {
                    Ok(held) => held,
                    Err(error) => {
                        tracing::warn!(
                            boundary = %boundary,
                            log = %name,
                            %error,
                            "legal-hold check failed for operational log; deferring purge"
                        );
                        report.deferred_checker_error += 1;
                        let job_id = enqueue_retry(
                            store,
                            boundary,
                            actor,
                            RetentionClass::OperationalLog,
                            &name,
                            &cutoff_date,
                            now,
                        )
                        .await?;
                        report.retry_jobs.push(job_id);
                        continue;
                    }
                };
                if held {
                    report.skipped_held += 1;
                    continue;
                }
                std::fs::remove_file(&path).map_err(|error| PurgeError::LogIo {
                    path: path.display().to_string(),
                    message: error.to_string(),
                })?;
                let audit =
                    AuditBuilder::new(actor, PURGE_LOG_ACTION, &name, AuditOutcome::Recorded, now)
                        .detail("class", RetentionClass::OperationalLog.as_str())
                        .detail("cutoff_date", cutoff_date.as_str())
                        .build();
                store.append_audit(boundary, audit).await?;
                report.purged_logs += 1;
            }
        }
    }

    Ok(report)
}
