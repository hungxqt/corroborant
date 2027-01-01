//! Job submission and the local scheduler (R-14, INV-12, INV-13, INV-105).
//!
//! There is only one execution path for scans: [`submit`] enqueues a `scan` job
//! whose deterministic idempotency key is `{engagement, ordinal}`, and
//! [`LocalScheduler::run_until_idle`] probes the sandbox before claiming each
//! job and runs the stages of plan §2.7.

use std::path::PathBuf;
use std::sync::Arc;

use corro_kernel::identity::OperatorKey;
use corro_kernel::window::SkewTolerance;
use corro_kernel::{Authorizer, Refusal, SandboxProbe, SandboxReady};
use corro_model::{
    AuditOutcome, BoundaryId, ChainHead, Digest32, EngagementId, IdError, JobId, PrincipalId,
    ScanRunId, UtcTimestamp, to_canonical_value_bytes,
};
use corro_store::{
    CoverageStatus, JobKind, JobSpec, Store, StoreError, UnitOfWork, WorkQueue, WorkerId, Write,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::acquire::AcquireLimits;
use crate::analyzer::Analyzer;
use crate::documents::project_subject;
use crate::run;

/// Schema of a scan job payload.
pub const SCAN_JOB_SCHEMA: &str = "corro.scan-job/v1";

/// Operator credentials passed to the scheduler; the kernel authenticates the
/// key against the store on every run (`authn::authenticate`).
#[derive(Clone, Debug)]
pub struct Operator {
    /// Operator's loaded signing key.
    pub key: Arc<OperatorKey>,
}

impl Operator {
    /// Wraps a loaded operator key.
    pub fn new(key: OperatorKey) -> Self {
        Self { key: Arc::new(key) }
    }
}

/// Settings shared by every run of a [`LocalScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineSettings {
    /// Deployment clock-skew tolerance (one window rule, INV-6).
    pub skew: SkewTolerance,
    /// Directory acquisition limits.
    pub acquire_limits: AcquireLimits,
    /// Worker identifier recorded on job leases.
    pub worker: WorkerId,
    /// Lease duration in seconds.
    pub lease_seconds: u32,
    /// Tool name written to SBOMs, reports and run manifests.
    pub tool_name: String,
    /// Tool version written to SBOMs, reports and run manifests.
    pub tool_version: String,
}

impl Default for PipelineSettings {
    fn default() -> Self {
        Self {
            skew: SkewTolerance::default(),
            acquire_limits: AcquireLimits::default(),
            worker: WorkerId("local".to_owned()),
            lease_seconds: 600,
            tool_name: "corro".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Request to submit a scan job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Engagement covering the scan.
    pub engagement: EngagementId,
    /// Ordinal within the engagement (starting at 1).
    pub ordinal: u64,
    /// Target directory to scan.
    pub target: PathBuf,
}

/// Serialised job payload stored in `job.payload_jcs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanPayload {
    pub(crate) schema: String,
    pub(crate) engagement: EngagementId,
    pub(crate) ordinal: u64,
    pub(crate) target: String,
    pub(crate) subject: String,
}

/// Errors from [`submit`] and [`next_ordinal`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PipelineError {
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Identifier derivation failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Canonical JSON encoding failure.
    #[error("canonical encoding failed: {0}")]
    Canon(String),
    /// Target path is not valid UTF-8.
    #[error("scan target path is not valid UTF-8")]
    InvalidPath,
}

fn scan_job_id(
    boundary: &BoundaryId,
    engagement: &EngagementId,
    ordinal: u64,
) -> Result<JobId, IdError> {
    JobId::derive(&json!({
        "boundary": boundary,
        "kind": JobKind::Scan.as_str(),
        "idempotency_key": {
            "engagement": engagement,
            "ordinal": ordinal,
        },
    }))
}

/// Returns the next unused ordinal (`max + 1`, or `1` when none exist) for an engagement,
/// advancing past ordinals already occupied by refused or failed scan jobs.
pub async fn next_ordinal<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> Result<u64, PipelineError> {
    let runs = store.scan_runs(boundary, engagement).await?;
    let mut ordinal = runs.iter().map(|r| r.ordinal).max().unwrap_or(0) + 1;
    while store
        .job(boundary, &scan_job_id(boundary, engagement, ordinal)?)
        .await?
        .is_some()
    {
        ordinal += 1;
    }
    Ok(ordinal)
}

/// Enqueues a `scan` job with deterministic idempotency key `{engagement, ordinal}`.
/// Submitting the same `(boundary, engagement, ordinal)` again is a no-op returning
/// the same [`JobId`].
pub async fn submit<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    actor: &PrincipalId,
    request: &ScanRequest,
    now: UtcTimestamp,
) -> Result<JobId, PipelineError> {
    let target = request
        .target
        .to_str()
        .ok_or(PipelineError::InvalidPath)?
        .to_owned();
    let subject = project_subject(&request.target);
    let key_value = json!({
        "engagement": request.engagement,
        "ordinal": request.ordinal,
    });
    let key_bytes =
        to_canonical_value_bytes(&key_value).map_err(|e| PipelineError::Canon(e.to_string()))?;
    let payload = ScanPayload {
        schema: SCAN_JOB_SCHEMA.to_owned(),
        engagement: request.engagement.clone(),
        ordinal: request.ordinal,
        target,
        subject,
    };
    let payload_bytes = corro_model::to_canonical_bytes(&payload)
        .map_err(|e| PipelineError::Canon(e.to_string()))?;
    // Plan §3.2: job id derives from {boundary, kind, idempotency_key}.
    let id = scan_job_id(boundary, &request.engagement, request.ordinal)?;
    let spec = JobSpec {
        id: id.clone(),
        kind: JobKind::Scan,
        idempotency_key: String::from_utf8_lossy(&key_bytes).into_owned(),
        payload_jcs: String::from_utf8_lossy(&payload_bytes).into_owned(),
        not_before: now,
    };
    let audit = corro_kernel::audit::AuditBuilder::new(
        actor,
        "scan.submitted",
        request.engagement.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("job_id", id.as_str())
    .detail("ordinal", request.ordinal)
    .build();
    store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::EnqueueJob(spec)),
            audit,
        )
        .await?;
    Ok(id)
}

/// Result of a completed scan run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    /// Job identifier.
    pub job_id: JobId,
    /// Scan run identifier.
    pub scan_run_id: ScanRunId,
    /// Engagement identifier.
    pub engagement: EngagementId,
    /// Ordinal within the engagement.
    pub ordinal: u64,
    /// Project name (never an absolute path).
    pub subject: String,
    /// Admission time.
    pub admitted_at: UtcTimestamp,
    /// Completion time.
    pub finished_at: UtcTimestamp,
    /// SHA-256 of the sealed run manifest.
    pub run_manifest_sha256: Digest32,
    /// Coverage status of the `sca` dimension.
    pub coverage_status: CoverageStatus,
    /// Number of components inventoried.
    pub components: u64,
    /// Number of confirmed findings (`affected`).
    pub findings: u64,
    /// Number of undecided review items.
    pub review_items: u64,
    /// Head of the engagement's evidence chain after sealing.
    pub evidence_head: ChainHead,
}

/// Outcome of one scan job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    /// The scan ran, sealed all evidence and completed.
    Completed(ScanResult),
    /// Governance refused the scan (authz, AUP or execution gate).
    Refused(Refusal),
    /// The scan failed due to an operational or analyzer error.
    Failed(String),
}

/// Report of one job executed by [`LocalScheduler::run_until_idle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobReport {
    /// Job identifier.
    pub job_id: JobId,
    /// Outcome.
    pub outcome: ScanOutcome,
}

/// Errors from [`LocalScheduler::run_until_idle`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchedulerError {
    /// The sandbox probe refused before any job was claimed (INV-12, INV-13).
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// Store failure while claiming or completing a job.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Local single-process scheduler that claims queued `scan` jobs and executes
/// them through the single pipeline path.
pub struct LocalScheduler<S, A> {
    store: S,
    analyzer: Arc<A>,
    probe: Arc<dyn SandboxProbe + Send + Sync>,
    operator: Operator,
    authorizer: Authorizer,
    settings: PipelineSettings,
}

impl<S, A> LocalScheduler<S, A>
where
    S: Store + WorkQueue,
    A: Analyzer,
{
    /// Creates a scheduler.
    pub fn new(
        store: S,
        analyzer: Arc<A>,
        probe: Arc<dyn SandboxProbe + Send + Sync>,
        operator: Operator,
        authorizer: Authorizer,
        settings: PipelineSettings,
    ) -> Self {
        Self {
            store,
            analyzer,
            probe,
            operator,
            authorizer,
            settings,
        }
    }

    /// Runs queued `scan` jobs until the queue is empty.
    ///
    /// The sandbox probe runs on a blocking thread before every claim: when it
    /// fails, no job is claimed and [`SchedulerError::Refused`] is returned
    /// (INV-12, INV-13).
    pub async fn run_until_idle(
        &self,
        now: UtcTimestamp,
    ) -> Result<Vec<JobReport>, SchedulerError> {
        let mut reports = Vec::new();
        loop {
            let probe = Arc::clone(&self.probe);
            let probe_result = tokio::task::spawn_blocking(move || SandboxReady::probe(&*probe))
                .await
                .map_err(|_| {
                    SchedulerError::Refused(Refusal::new(
                        corro_kernel::RefusalReason::SandboxUnavailable,
                    ))
                })?;
            let ready = match probe_result {
                Ok(ready) => ready,
                Err(reason) => return Err(SchedulerError::Refused(Refusal::new(reason))),
            };
            let Some(job) = self
                .store
                .claim(
                    &self.settings.worker,
                    &[JobKind::Scan],
                    self.settings.lease_seconds,
                    now,
                )
                .await?
            else {
                break;
            };
            let outcome = run::execute_scan(
                &self.store,
                &self.analyzer,
                &self.operator,
                &self.authorizer,
                &self.settings,
                &job,
                ready,
                now,
            )
            .await;
            reports.push(JobReport {
                job_id: job.id,
                outcome,
            });
        }
        Ok(reports)
    }
}
