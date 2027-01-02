//! Conversions between PostgreSQL columns and Corroborant model types.

use corro_model::{
    Blake3Digest, BoundaryId, ClaimId, Digest32, EngagementId, EngagementStatus, FindingCommentId,
    FindingId, FindingRetestId, JobId, OidcLinkId, PrincipalId, ProjectId, ProjectSnapshotId, Purl,
    QualityProfileId, ReachabilityVerdictId, ReportId, RetentionClass, RiskAcceptanceId, ScanRunId,
    SuppressionId, SyncEventId, SyncRunId, UtcTimestamp,
};
use corro_store::{StoreError, StoreResult};
use sqlx::Row;
use sqlx::postgres::PgRow;

/// Maps a PostgreSQL driver error to a [`StoreError`].
pub(crate) fn db_error(error: sqlx::Error) -> StoreError {
    if let sqlx::Error::Database(ref db) = error {
        return match db.code().as_deref() {
            Some("23505") => StoreError::Conflict {
                entity: db.message().to_owned(),
                expected: "absent".to_owned(),
                found: "present".to_owned(),
            },
            Some("23503") => {
                StoreError::Rejected(format!("missing referenced record ({})", db.message()))
            }
            Some("23514") => StoreError::Integrity(db.message().to_owned()),
            Some("42501") => StoreError::Rejected(format!(
                "row-level security or privilege denied: {}",
                db.message()
            )),
            _ => StoreError::Unavailable(error.to_string()),
        };
    }
    StoreError::Unavailable(error.to_string())
}

fn integrity(column: &str, detail: impl std::fmt::Display) -> StoreError {
    StoreError::Integrity(format!("column {column}: {detail}"))
}

pub(crate) fn text(row: &PgRow, column: &str) -> StoreResult<String> {
    row.try_get::<String, _>(column)
        .map_err(|e| integrity(column, e))
}

pub(crate) fn opt_text(row: &PgRow, column: &str) -> StoreResult<Option<String>> {
    row.try_get::<Option<String>, _>(column)
        .map_err(|e| integrity(column, e))
}

pub(crate) fn bytes(row: &PgRow, column: &str) -> StoreResult<Vec<u8>> {
    row.try_get::<Vec<u8>, _>(column)
        .map_err(|e| integrity(column, e))
}

pub(crate) fn opt_bytes(row: &PgRow, column: &str) -> StoreResult<Option<Vec<u8>>> {
    row.try_get::<Option<Vec<u8>>, _>(column)
        .map_err(|e| integrity(column, e))
}

pub(crate) fn uint(row: &PgRow, column: &str) -> StoreResult<u64> {
    let value = row
        .try_get::<i64, _>(column)
        .map_err(|e| integrity(column, e))?;
    u64::try_from(value).map_err(|e| integrity(column, e))
}

pub(crate) fn uint32(row: &PgRow, column: &str) -> StoreResult<u32> {
    u32::try_from(uint(row, column)?).map_err(|e| integrity(column, e))
}

pub(crate) fn opt_u16(row: &PgRow, column: &str) -> StoreResult<Option<u16>> {
    row.try_get::<Option<i64>, _>(column)
        .map_err(|e| integrity(column, e))?
        .map(|v| u16::try_from(v).map_err(|e| integrity(column, e)))
        .transpose()
}

pub(crate) fn opt_u64(row: &PgRow, column: &str) -> StoreResult<Option<u64>> {
    row.try_get::<Option<i64>, _>(column)
        .map_err(|e| integrity(column, e))?
        .map(|v| u64::try_from(v).map_err(|e| integrity(column, e)))
        .transpose()
}

pub(crate) fn int(value: u64) -> StoreResult<i64> {
    i64::try_from(value).map_err(|_| StoreError::Integrity(format!("{value} exceeds 2^63-1")))
}

pub(crate) fn timestamp(row: &PgRow, column: &str) -> StoreResult<UtcTimestamp> {
    UtcTimestamp::parse_canonical(&text(row, column)?).map_err(|e| integrity(column, e))
}

pub(crate) fn opt_timestamp(row: &PgRow, column: &str) -> StoreResult<Option<UtcTimestamp>> {
    opt_text(row, column)?
        .map(|value| UtcTimestamp::parse_canonical(&value).map_err(|e| integrity(column, e)))
        .transpose()
}

pub(crate) fn digest(row: &PgRow, column: &str) -> StoreResult<Digest32> {
    Digest32::parse(&text(row, column)?).map_err(|e| integrity(column, e))
}

pub(crate) fn opt_digest(row: &PgRow, column: &str) -> StoreResult<Option<Digest32>> {
    opt_text(row, column)?
        .map(|value| Digest32::parse(&value).map_err(|e| integrity(column, e)))
        .transpose()
}

pub(crate) fn blake3(row: &PgRow, column: &str) -> StoreResult<Blake3Digest> {
    Blake3Digest::parse(&text(row, column)?).map_err(|e| integrity(column, e))
}

pub(crate) fn purl(row: &PgRow, column: &str) -> StoreResult<Purl> {
    Purl::parse(&text(row, column)?).map_err(|e| integrity(column, e))
}

pub(crate) fn retention(row: &PgRow, column: &str) -> StoreResult<RetentionClass> {
    RetentionClass::parse(&text(row, column)?).map_err(|e| integrity(column, e))
}

pub(crate) fn engagement_status(row: &PgRow, column: &str) -> StoreResult<EngagementStatus> {
    let value = text(row, column)?;
    EngagementStatus::ALL
        .into_iter()
        .find(|status| status.as_str() == value)
        .ok_or_else(|| integrity(column, format!("unknown status {value:?}")))
}

pub(crate) fn named<T>(row: &PgRow, column: &str, parse: fn(&str) -> Option<T>) -> StoreResult<T> {
    let value = text(row, column)?;
    parse(&value).ok_or_else(|| integrity(column, format!("unknown value {value:?}")))
}

pub(crate) fn string_list(row: &PgRow, column: &str) -> StoreResult<Vec<String>> {
    let value = jcs_value(row, column)?;
    serde_json::from_value(value).map_err(|e| integrity(column, e))
}

pub(crate) fn jcs_value(row: &PgRow, column: &str) -> StoreResult<serde_json::Value> {
    let value = text(row, column)?;
    corro_model::value_from_slice_strict(value.as_bytes()).map_err(|e| integrity(column, e))
}

pub(crate) fn jcs_text(row: &PgRow, column: &str) -> StoreResult<String> {
    let value = text(row, column)?;
    corro_model::value_from_slice_strict(value.as_bytes()).map_err(|e| integrity(column, e))?;
    Ok(value)
}

pub(crate) fn opt_jcs_text(row: &PgRow, column: &str) -> StoreResult<Option<String>> {
    let value = opt_text(row, column)?;
    if let Some(text) = &value {
        corro_model::value_from_slice_strict(text.as_bytes()).map_err(|e| integrity(column, e))?;
    }
    Ok(value)
}

pub(crate) fn encode_list(values: &[String]) -> StoreResult<String> {
    let bytes = corro_model::to_canonical_bytes(values)
        .map_err(|e| StoreError::Integrity(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| StoreError::Integrity(e.to_string()))
}

macro_rules! id_decoder {
    ($fn_name:ident, $opt_name:ident, $ty:ty) => {
        pub(crate) fn $fn_name(row: &PgRow, column: &str) -> StoreResult<$ty> {
            <$ty>::parse(&text(row, column)?).map_err(|e| integrity(column, e))
        }

        #[allow(dead_code)]
        pub(crate) fn $opt_name(row: &PgRow, column: &str) -> StoreResult<Option<$ty>> {
            opt_text(row, column)?
                .map(|value| <$ty>::parse(&value).map_err(|e| integrity(column, e)))
                .transpose()
        }
    };
}

id_decoder!(boundary_id, opt_boundary_id, BoundaryId);
id_decoder!(principal_id, opt_principal_id, PrincipalId);
id_decoder!(engagement_id, opt_engagement_id, EngagementId);
id_decoder!(scan_run_id, opt_scan_run_id, ScanRunId);
id_decoder!(finding_id, opt_finding_id, FindingId);
id_decoder!(finding_comment_id, opt_finding_comment_id, FindingCommentId);
id_decoder!(finding_retest_id, opt_finding_retest_id, FindingRetestId);
id_decoder!(job_id, opt_job_id, JobId);
id_decoder!(sync_run_id, opt_sync_run_id, SyncRunId);
id_decoder!(oidc_link_id, opt_oidc_link_id, OidcLinkId);
id_decoder!(sync_event_id, opt_sync_event_id, SyncEventId);
id_decoder!(project_id, opt_project_id, ProjectId);
id_decoder!(
    project_snapshot_id,
    opt_project_snapshot_id,
    ProjectSnapshotId
);
id_decoder!(quality_profile_id, opt_quality_profile_id, QualityProfileId);
id_decoder!(suppression_id, opt_suppression_id, SuppressionId);
id_decoder!(
    reachability_verdict_id,
    opt_reachability_verdict_id,
    ReachabilityVerdictId
);
id_decoder!(claim_id, opt_claim_id, ClaimId);
id_decoder!(report_id, opt_report_id, ReportId);
id_decoder!(risk_acceptance_id, opt_risk_acceptance_id, RiskAcceptanceId);
