//! Evidence-verified deterministic report generation service (`P1.8`, `INV-53`, `INV-54`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{AuditOutcome, ConfidenceBars, EngagementId, ReportId, UtcTimestamp, sha256};
use corro_store::{
    CoverageStatus, RenderedReportRecord, ScanStatus, Store, StoreError, UnitOfWork, Write,
};
use serde_json::json;

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::evidence::{self, VerifyOptions};
use crate::finding::ConfirmationGate;
use crate::notifications::emit_mandatory_custody_alert;

/// Errors from report preparation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportServiceError {
    /// Wrong operation token presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Evidence custody chain failed verification (`INV-54`, exit code `6`).
    #[error("evidence custody is not intact for engagement {0}")]
    CustodyNotIntact(EngagementId),
    /// Referenced engagement missing.
    #[error("engagement {0} not found")]
    NotFound(EngagementId),
    /// Evidence verification error.
    #[error("evidence verification failed: {0}")]
    Verify(String),
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Verified publishable snapshot extracted from persisted records before rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishableReportData {
    /// Verified publishable findings (confirmed/remediated with human signer only).
    pub findings: Vec<corro_store::FindingRecord>,
    /// Verified local-sealed evidence exhibits.
    pub exhibits: Vec<corro_model::EvidenceLink>,
    /// Aggregate coverage status string (`complete` or `partial`).
    pub coverage_status: String,
}

/// Verifies the engagement evidence chain and returns strictly publishable findings
/// (enforcing [`ConfirmationGate::is_publishable_with_bars`]) and all paginated verified
/// exhibits (`INV-39`, `INV-47`, `INV-54`, `INV-86`, `P5-F04`).
/// Fails closed and records tamper audit + mandatory custody alert on any break.
pub async fn collect_verified_report_data<S: Store>(
    store: &S,
    auth: &Authorized,
    engagement: &EngagementId,
) -> Result<PublishableReportData, ReportServiceError> {
    if auth.operation() != Operation::ReportRender && auth.operation() != Operation::ReportRead {
        return Err(ReportServiceError::WrongOperation {
            expected: Operation::ReportRender.name(),
            found: auth.operation().name(),
        });
    }
    if store
        .get_engagement(auth.boundary(), engagement)
        .await?
        .is_none()
    {
        return Err(ReportServiceError::NotFound(engagement.clone()));
    }
    let check = evidence::verify_and_record(
        store,
        auth.boundary(),
        auth.principal(),
        engagement,
        &VerifyOptions::default(),
        auth.decided_at(),
    )
    .await
    .map_err(|e| ReportServiceError::Verify(e.to_string()))?;
    if let Some(broken) = &check.broken {
        let _ = emit_mandatory_custody_alert(
            store,
            auth.boundary(),
            auth.principal(),
            engagement,
            broken.0,
            broken.1.as_str(),
            auth.decided_at(),
        )
        .await;
        return Err(ReportServiceError::CustodyNotIntact(engagement.clone()));
    }
    let bars = store
        .confidence_bar_audits(auth.boundary())
        .await?
        .last()
        .and_then(|entry| {
            ConfidenceBars::validate(entry.standard_bps, entry.proof_bps, entry.deterministic_bps)
                .ok()
        })
        .unwrap_or_default();
    let all_findings = store.findings(auth.boundary(), engagement).await?;
    let findings = all_findings
        .into_iter()
        .filter(|f| ConfirmationGate::is_publishable_with_bars(f, bars))
        .collect();
    let mut exhibits = Vec::new();
    let mut next_seq = 1_u64;
    loop {
        let page = store
            .evidence_links(auth.boundary(), engagement, next_seq, 1_000)
            .await?;
        let Some(last) = page.last() else {
            break;
        };
        next_seq = last.seq + 1;
        exhibits.extend(page);
    }
    let runs = store.scan_runs(auth.boundary(), engagement).await?;
    let coverage_status = if runs
        .iter()
        .rev()
        .find(|r| r.status == ScanStatus::Completed)
        .and_then(|r| r.coverage_status)
        == Some(CoverageStatus::Complete)
    {
        "complete".to_owned()
    } else {
        "partial".to_owned()
    };
    Ok(PublishableReportData {
        findings,
        exhibits,
        coverage_status,
    })
}

/// Records rendered report metadata + SHA-256 hash atomically with audit.
#[allow(clippy::too_many_arguments)]
pub async fn record_rendered_report<S: Store>(
    store: &S,
    auth: &Authorized,
    engagement: &EngagementId,
    format: &str,
    locale: &str,
    tz_offset: &str,
    bytes: &[u8],
    finding_count: u64,
    exhibit_count: u64,
    now: UtcTimestamp,
) -> Result<RenderedReportRecord, ReportServiceError> {
    if auth.operation() != Operation::ReportRender {
        return Err(ReportServiceError::WrongOperation {
            expected: Operation::ReportRender.name(),
            found: auth.operation().name(),
        });
    }
    let content_sha256 = sha256(bytes);
    let id = ReportId::derive(&json!({
        "boundary": auth.boundary(),
        "engagement": engagement,
        "format": format,
        "locale": locale,
        "tz_offset": tz_offset,
        "content_sha256": content_sha256.to_string(),
    }))
    .map_err(|e| StoreError::Integrity(e.to_string()))?;
    if let Some(existing) = store
        .rendered_reports(auth.boundary(), Some(engagement))
        .await?
        .into_iter()
        .find(|r| r.id == id && r.content_sha256 == content_sha256)
    {
        return Ok(existing);
    }
    let record = RenderedReportRecord {
        id: id.clone(),
        engagement: engagement.clone(),
        format: format.to_owned(),
        locale: locale.to_owned(),
        tz_offset: tz_offset.to_owned(),
        content_sha256,
        finding_count,
        exhibit_count,
        rendered_by: auth.principal().clone(),
        rendered_at: now,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        Operation::ReportRender.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("engagement_id", engagement.as_str())
    .detail("format", format)
    .detail("content_sha256", content_sha256.to_string())
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new().with(Write::PutRenderedReport(record.clone())),
            audit,
        )
        .await?;
    Ok(record)
}
