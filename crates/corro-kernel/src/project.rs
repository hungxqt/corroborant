//! Long-lived Project lifecycle, immutable snapshots, keep-and-flag
//! suppressions, and restricted source guards (`P1.5`, `INV-31..INV-36`, `R-8`).

use corro_model::{
    AuditOutcome, FindingId, GitSourceBinding, ProjectError, ProjectId, ProjectSnapshotId,
    ProjectSnapshotKind, QualityRating, SuppressionId, UtcTimestamp, is_restricted_source_path,
    sha256, to_canonical_value_bytes, validate_project_slug,
};
use corro_store::{
    CoverageStatus, FindingSuppressionRecord, ProjectRecord, ProjectSnapshotRecord,
    QualityMeasureRecord, SecretFingerprintRecord, Store, StoreError, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};

/// Errors from project and suppression services.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProjectServiceError {
    /// Wrong operation token presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Validation error on slug, git binding, or restricted source path.
    #[error(transparent)]
    Model(#[from] ProjectError),
    /// Referenced project or finding does not exist in boundary.
    #[error("not found: {0}")]
    NotFound(String),
    /// Attempted to overwrite or mutate invalid snapshot/suppression input.
    #[error("invalid project input: {0}")]
    InvalidInput(&'static str),
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Guards diff, measure, snippet, MCP, and API routes against exposing restricted
/// source files such as `.env*`, private keys, or credentials (`INV-36`).
pub fn guard_source_path(rel_path: &str) -> Result<(), ProjectError> {
    if is_restricted_source_path(rel_path) {
        return Err(ProjectError::RestrictedSource(rel_path.to_owned()));
    }
    Ok(())
}

/// Creates a long-lived `Project` independent of any `Engagement` (`INV-33`).
/// Rejects credential-bearing or non-HTTPS git URLs (`INV-34`).
pub async fn create_project<S: Store>(
    store: &S,
    auth: &Authorized,
    slug: &str,
    display_name: &str,
    git_binding: Option<&GitSourceBinding>,
    now: UtcTimestamp,
) -> Result<ProjectRecord, ProjectServiceError> {
    if auth.operation() != Operation::ProjectCreate {
        return Err(ProjectServiceError::WrongOperation {
            expected: Operation::ProjectCreate.name(),
            found: auth.operation().name(),
        });
    }
    validate_project_slug(slug)?;
    if display_name.trim().is_empty() {
        return Err(ProjectServiceError::InvalidInput(
            "display_name must not be empty",
        ));
    }
    let default_branch = git_binding
        .map(|g| g.default_branch.clone())
        .unwrap_or_else(|| "main".to_owned());
    let repo_url = git_binding.map(|g| g.repo_url.clone());
    let id = ProjectId::derive(&json!({
        "boundary": auth.boundary(),
        "slug": slug,
    }))
    .map_err(|_| ProjectServiceError::InvalidInput("cannot derive project id"))?;
    let record = ProjectRecord {
        id: id.clone(),
        slug: slug.to_owned(),
        display_name: display_name.trim().to_owned(),
        repo_url,
        default_branch,
        created_at: now,
        archived_at: None,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ProjectCreate.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("slug", slug)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutProject(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Input parameters for recording an immutable project snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotInput {
    /// Target project identifier.
    pub project: ProjectId,
    /// Git branch name.
    pub branch: String,
    /// Commit SHA or deterministic tree digest.
    pub commit_sha: String,
    /// `FullBaseline` or `ChangedLines` (never replaces a baseline).
    pub kind: ProjectSnapshotKind,
    /// Optional rating override (otherwise computed from counts).
    pub rating: QualityRating,
    /// Informational SBOM quality score (`0..=100`).
    pub sbom_quality_score: u8,
    /// Coverage disclosure status.
    pub coverage_status: CoverageStatus,
    /// Metric key/value pairs attached to this snapshot.
    pub measures: Vec<(String, i64, Option<String>)>,
    /// Redacted secret fingerprints detected (`INV-31`).
    pub secrets: Vec<SecretFingerprintRecord>,
}

/// Records an immutable branch-scoped project snapshot (`P1.5`).
/// `ChangedLines` snapshots never alter or replace existing `FullBaseline` snapshots.
pub async fn record_snapshot<S: Store>(
    store: &S,
    auth: &Authorized,
    input: SnapshotInput,
    now: UtcTimestamp,
) -> Result<ProjectSnapshotRecord, ProjectServiceError> {
    if auth.operation() != Operation::ProjectScan {
        return Err(ProjectServiceError::WrongOperation {
            expected: Operation::ProjectScan.name(),
            found: auth.operation().name(),
        });
    }
    if store
        .project(auth.boundary(), &input.project)
        .await?
        .is_none()
    {
        return Err(ProjectServiceError::NotFound(format!(
            "project {}",
            input.project
        )));
    }
    if input.branch.trim().is_empty() || input.commit_sha.trim().is_empty() {
        return Err(ProjectServiceError::InvalidInput(
            "branch and commit_sha must not be empty",
        ));
    }
    let id = ProjectSnapshotId::derive(&json!({
        "boundary": auth.boundary(),
        "project": input.project,
        "branch": input.branch,
        "commit_sha": input.commit_sha,
        "kind": input.kind.as_str(),
        "at": now.to_string(),
    }))
    .map_err(|_| ProjectServiceError::InvalidInput("cannot derive snapshot id"))?;

    let summary_val = json!({
        "branch": input.branch,
        "commit_sha": input.commit_sha,
        "coverage_status": input.coverage_status.as_str(),
        "kind": input.kind.as_str(),
        "measure_count": input.measures.len(),
        "rating": input.rating.as_str(),
        "sbom_quality_score": input.sbom_quality_score.min(100),
        "secret_count": input.secrets.len(),
    });
    let summary_jcs = String::from_utf8(
        to_canonical_value_bytes(&summary_val)
            .map_err(|_| ProjectServiceError::InvalidInput("cannot canonicalize summary"))?,
    )
    .map_err(|_| ProjectServiceError::InvalidInput("non-UTF-8 summary"))?;

    let snapshot = ProjectSnapshotRecord {
        id: id.clone(),
        project: input.project.clone(),
        branch: input.branch.trim().to_owned(),
        commit_sha: input.commit_sha.trim().to_owned(),
        kind: input.kind.as_str().to_owned(),
        quality_profile: None,
        rating: input.rating,
        sbom_quality_score: input.sbom_quality_score.min(100),
        coverage_status: input.coverage_status,
        summary_jcs,
        created_at: now,
    };
    let measures: Vec<QualityMeasureRecord> = input
        .measures
        .into_iter()
        .map(|(metric_key, metric_value, rating)| QualityMeasureRecord {
            snapshot: id.clone(),
            metric_key,
            metric_value,
            rating,
        })
        .collect();
    let mut work = UnitOfWork::new().with(Write::PutProjectSnapshot {
        snapshot: snapshot.clone(),
        measures,
    });
    if !input.secrets.is_empty() {
        work.push(Write::PutSecretFingerprints(input.secrets));
    }
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ProjectScan.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("project_id", input.project.as_str())
    .detail("kind", input.kind.as_str())
    .detail("rating", input.rating.as_str())
    .build();
    store.commit(auth.boundary(), work, audit).await?;
    Ok(snapshot)
}

/// Returns the latest `FullBaseline` snapshot for `(project, branch)`, ignoring `ChangedLines`.
pub fn latest_full_baseline<'a>(
    snapshots: &'a [ProjectSnapshotRecord],
    branch: &str,
) -> Option<&'a ProjectSnapshotRecord> {
    snapshots
        .iter()
        .rev()
        .find(|s| s.branch == branch && s.kind == ProjectSnapshotKind::FullBaseline.as_str())
}

/// Creates a keep-and-flag suppression (`INV-32`): exempts CI gate exit 4 only
/// while keeping the finding persisted in DB, outputs, and evidence chain.
pub async fn create_suppression<S: Store>(
    store: &S,
    auth: &Authorized,
    finding: &FindingId,
    reason: &str,
    expires_at: Option<UtcTimestamp>,
    now: UtcTimestamp,
) -> Result<FindingSuppressionRecord, ProjectServiceError> {
    if auth.operation() != Operation::SuppressionManage {
        return Err(ProjectServiceError::WrongOperation {
            expected: Operation::SuppressionManage.name(),
            found: auth.operation().name(),
        });
    }
    if reason.trim().is_empty() {
        return Err(ProjectServiceError::InvalidInput(
            "suppression reason required",
        ));
    }
    if let Some(exp) = expires_at
        && exp <= now
    {
        return Err(ProjectServiceError::InvalidInput(
            "suppression expiry must be in the future",
        ));
    }
    if store.finding(auth.boundary(), finding).await?.is_none() {
        return Err(ProjectServiceError::NotFound(format!("finding {finding}")));
    }
    let id = SuppressionId::derive(&json!({
        "boundary": auth.boundary(),
        "finding": finding,
        "reason_sha256": sha256(reason.trim().as_bytes()).to_string(),
        "at": now.to_string(),
    }))
    .map_err(|_| ProjectServiceError::InvalidInput("cannot derive suppression id"))?;
    let record = FindingSuppressionRecord {
        id: id.clone(),
        finding: finding.clone(),
        reason: reason.trim().to_owned(),
        created_by: auth.principal().clone(),
        created_at: now,
        expires_at,
        revoked_at: None,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::SuppressionManage.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("finding_id", finding.as_str())
    .detail("mode", "keep-and-flag")
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutFindingSuppression(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}

/// Revokes an active keep-and-flag suppression (`INV-32`).
pub async fn revoke_suppression<S: Store>(
    store: &S,
    auth: &Authorized,
    id: &SuppressionId,
    now: UtcTimestamp,
) -> Result<(), ProjectServiceError> {
    if auth.operation() != Operation::SuppressionManage {
        return Err(ProjectServiceError::WrongOperation {
            expected: Operation::SuppressionManage.name(),
            found: auth.operation().name(),
        });
    }
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::SuppressionManage.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("revoked", true)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::RevokeFindingSuppression {
                id: id.clone(),
                at: now,
            }),
            audit,
        )
        .await?;
    Ok(())
}
