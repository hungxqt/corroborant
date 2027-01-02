//! Phase P1.5–P1.8 PostgreSQL read queries (scoped transaction + RLS + deterministic order).

use corro_model::{
    BoundaryId, ClaimClass, ClaimId, ClaimStatus, Digest32, EngagementId, FindingId, ProjectId,
    ProjectSnapshotId, QualityRating, ReachabilityVerdictStatus, ScanRunId, SlaTier,
    UndecidedReason, UtcTimestamp,
};
use corro_store::{
    ClaimRecord, ClaimVerdictRecord, ConfidenceBarAuditRecord, CoverageStatus,
    FindingSuppressionRecord, LicenceFindingRecord, ProjectRecord, ProjectSnapshotRecord,
    QualityMeasureRecord, QualityProfileRecord, ReachabilityCacheRecord, ReachabilityVerdictRecord,
    RenderedReportRecord, RiskAcceptanceRecord, SbomImportRecord, SecretFingerprintRecord,
    SlaStateRecord, StoreError, StoreResult,
};
use sqlx::Row;
use sqlx::postgres::{PgConnection, PgRow};

use crate::codec::{self, db_error};

fn u8_col(row: &PgRow, col: &str) -> StoreResult<u8> {
    u8::try_from(codec::uint(row, col)?).map_err(|e| StoreError::Integrity(format!("{col}: {e}")))
}

fn u16_col(row: &PgRow, col: &str) -> StoreResult<u16> {
    u16::try_from(codec::uint(row, col)?).map_err(|e| StoreError::Integrity(format!("{col}: {e}")))
}

fn project_row(row: &PgRow) -> StoreResult<ProjectRecord> {
    Ok(ProjectRecord {
        id: codec::project_id(row, "id")?,
        slug: codec::text(row, "slug")?,
        display_name: codec::text(row, "display_name")?,
        repo_url: codec::opt_text(row, "repo_url")?,
        default_branch: codec::text(row, "default_branch")?,
        created_at: codec::timestamp(row, "created_at")?,
        archived_at: codec::opt_timestamp(row, "archived_at")?,
    })
}

pub(crate) async fn projects(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ProjectRecord>> {
    let rows = sqlx::query(
        "SELECT id, slug, display_name, repo_url, default_branch, created_at, archived_at \
         FROM project WHERE boundary_id = $1 ORDER BY slug, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter().map(project_row).collect()
}

pub(crate) async fn project(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    id: &ProjectId,
) -> StoreResult<Option<ProjectRecord>> {
    let row = sqlx::query(
        "SELECT id, slug, display_name, repo_url, default_branch, created_at, archived_at \
         FROM project WHERE boundary_id = $1 AND id = $2",
    )
    .bind(boundary.as_str())
    .bind(id.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(project_row).transpose()
}

pub(crate) async fn quality_profiles(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<QualityProfileRecord>> {
    let rows = sqlx::query(
        "SELECT id, name, rules_jcs, rules_sha256, created_at \
         FROM quality_profile WHERE boundary_id = $1 ORDER BY name, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(QualityProfileRecord {
                id: codec::quality_profile_id(row, "id")?,
                name: codec::text(row, "name")?,
                rules_jcs: codec::jcs_text(row, "rules_jcs")?,
                rules_sha256: codec::digest(row, "rules_sha256")?,
                created_at: codec::timestamp(row, "created_at")?,
            })
        })
        .collect()
}

fn snapshot_row(row: &PgRow) -> StoreResult<ProjectSnapshotRecord> {
    Ok(ProjectSnapshotRecord {
        id: codec::project_snapshot_id(row, "id")?,
        project: codec::project_id(row, "project_id")?,
        branch: codec::text(row, "branch")?,
        commit_sha: codec::text(row, "commit_sha")?,
        kind: codec::text(row, "kind")?,
        quality_profile: codec::opt_quality_profile_id(row, "quality_profile_id")?,
        rating: codec::named(row, "rating", QualityRating::parse)?,
        sbom_quality_score: u8_col(row, "sbom_quality_score")?,
        coverage_status: codec::named(row, "coverage_status", CoverageStatus::parse)?,
        summary_jcs: codec::jcs_text(row, "summary_jcs")?,
        created_at: codec::timestamp(row, "created_at")?,
    })
}

pub(crate) async fn project_snapshots(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    project: &ProjectId,
    branch: Option<&str>,
) -> StoreResult<Vec<ProjectSnapshotRecord>> {
    let rows = match branch {
        Some(br) => sqlx::query(
            "SELECT id, project_id, branch, commit_sha, kind, quality_profile_id, rating, \
                 sbom_quality_score, coverage_status, summary_jcs, created_at \
                 FROM project_snapshot WHERE boundary_id = $1 AND project_id = $2 AND branch = $3 \
                 ORDER BY created_at, id",
        )
        .bind(boundary.as_str())
        .bind(project.as_str())
        .bind(br)
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
        None => sqlx::query(
            "SELECT id, project_id, branch, commit_sha, kind, quality_profile_id, rating, \
                 sbom_quality_score, coverage_status, summary_jcs, created_at \
                 FROM project_snapshot WHERE boundary_id = $1 AND project_id = $2 \
                 ORDER BY created_at, id",
        )
        .bind(boundary.as_str())
        .bind(project.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
    };
    rows.iter().map(snapshot_row).collect()
}

pub(crate) async fn quality_measures(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    snapshot: &ProjectSnapshotId,
) -> StoreResult<Vec<QualityMeasureRecord>> {
    let rows = sqlx::query(
        "SELECT snapshot_id, metric_key, metric_value, rating \
         FROM quality_measure WHERE boundary_id = $1 AND snapshot_id = $2 ORDER BY metric_key",
    )
    .bind(boundary.as_str())
    .bind(snapshot.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(QualityMeasureRecord {
                snapshot: codec::project_snapshot_id(row, "snapshot_id")?,
                metric_key: codec::text(row, "metric_key")?,
                metric_value: row
                    .try_get::<i64, _>("metric_value")
                    .map_err(|e| StoreError::Integrity(e.to_string()))?,
                rating: codec::opt_text(row, "rating")?,
            })
        })
        .collect()
}

pub(crate) async fn secret_fingerprints(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    project: Option<&ProjectId>,
) -> StoreResult<Vec<SecretFingerprintRecord>> {
    let rows = match project {
        Some(p) => sqlx::query(
            "SELECT id, project_id, engagement_id, rule_id, fingerprint_sha256, rel_path, \
                 line_no, redacted_preview, detected_at FROM secret_fingerprint \
                 WHERE boundary_id = $1 AND project_id = $2 ORDER BY detected_at, id",
        )
        .bind(boundary.as_str())
        .bind(p.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
        None => sqlx::query(
            "SELECT id, project_id, engagement_id, rule_id, fingerprint_sha256, rel_path, \
                 line_no, redacted_preview, detected_at FROM secret_fingerprint \
                 WHERE boundary_id = $1 ORDER BY detected_at, id",
        )
        .bind(boundary.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
    };
    rows.iter()
        .map(|row| {
            Ok(SecretFingerprintRecord {
                id: codec::text(row, "id")?,
                project: codec::opt_project_id(row, "project_id")?,
                engagement: codec::opt_engagement_id(row, "engagement_id")?,
                rule_id: codec::text(row, "rule_id")?,
                fingerprint_sha256: codec::digest(row, "fingerprint_sha256")?,
                rel_path: codec::text(row, "rel_path")?,
                line_no: codec::uint32(row, "line_no")?,
                redacted_preview: codec::text(row, "redacted_preview")?,
                detected_at: codec::timestamp(row, "detected_at")?,
            })
        })
        .collect()
}

pub(crate) async fn licence_findings(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Vec<LicenceFindingRecord>> {
    let rows = sqlx::query(
        "SELECT id, scan_run_id, purl, spdx_licence, risk_category, source_path \
         FROM licence_finding WHERE boundary_id = $1 AND scan_run_id = $2 ORDER BY purl, id",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(LicenceFindingRecord {
                id: codec::text(row, "id")?,
                scan_run: codec::scan_run_id(row, "scan_run_id")?,
                purl: codec::text(row, "purl")?,
                spdx_licence: codec::text(row, "spdx_licence")?,
                risk_category: codec::text(row, "risk_category")?,
                source_path: codec::text(row, "source_path")?,
            })
        })
        .collect()
}

pub(crate) async fn sbom_imports(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<SbomImportRecord>> {
    let rows = sqlx::query(
        "SELECT id, project_id, format, spec_version, doc_sha256, component_count, \
         sbom_quality_score, imported_at FROM sbom_import \
         WHERE boundary_id = $1 ORDER BY imported_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(SbomImportRecord {
                id: codec::text(row, "id")?,
                project: codec::opt_project_id(row, "project_id")?,
                format: codec::text(row, "format")?,
                spec_version: codec::text(row, "spec_version")?,
                doc_sha256: codec::digest(row, "doc_sha256")?,
                component_count: codec::uint(row, "component_count")?,
                sbom_quality_score: u8_col(row, "sbom_quality_score")?,
                imported_at: codec::timestamp(row, "imported_at")?,
            })
        })
        .collect()
}

fn suppression_row(row: &PgRow) -> StoreResult<FindingSuppressionRecord> {
    Ok(FindingSuppressionRecord {
        id: codec::suppression_id(row, "id")?,
        finding: codec::finding_id(row, "finding_id")?,
        reason: codec::text(row, "reason")?,
        created_by: codec::principal_id(row, "created_by")?,
        created_at: codec::timestamp(row, "created_at")?,
        expires_at: codec::opt_timestamp(row, "expires_at")?,
        revoked_at: codec::opt_timestamp(row, "revoked_at")?,
    })
}

pub(crate) async fn finding_suppressions(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<FindingSuppressionRecord>> {
    let rows = sqlx::query(
        "SELECT id, finding_id, reason, created_by, created_at, expires_at, revoked_at \
         FROM finding_suppression WHERE boundary_id = $1 AND finding_id = $2 \
         ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter().map(suppression_row).collect()
}

pub(crate) async fn active_suppressions(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    now: UtcTimestamp,
) -> StoreResult<Vec<FindingSuppressionRecord>> {
    let rows = sqlx::query(
        "SELECT id, finding_id, reason, created_by, created_at, expires_at, revoked_at \
         FROM finding_suppression WHERE boundary_id = $1 AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > $2) ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .bind(now.to_string())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter().map(suppression_row).collect()
}

pub(crate) async fn reachability_verdicts(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<ReachabilityVerdictRecord>> {
    let rows = sqlx::query(
        "SELECT id, finding_id, purl, status, undecided_reason, evidence_sha256, \
         cache_key_sha256, supersedes_id, withdrawn_reason, recorded_by, recorded_at \
         FROM reachability_verdict WHERE boundary_id = $1 AND finding_id = $2 \
         ORDER BY recorded_at, id",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            let undecided_reason = codec::opt_text(row, "undecided_reason")?
                .map(|s| {
                    UndecidedReason::parse(&s)
                        .ok_or_else(|| StoreError::Integrity(format!("unknown reason {s:?}")))
                })
                .transpose()?;
            Ok(ReachabilityVerdictRecord {
                id: codec::reachability_verdict_id(row, "id")?,
                finding: codec::finding_id(row, "finding_id")?,
                purl: codec::text(row, "purl")?,
                status: codec::named(row, "status", ReachabilityVerdictStatus::parse)?,
                undecided_reason,
                evidence_sha256: codec::opt_digest(row, "evidence_sha256")?,
                cache_key_sha256: codec::digest(row, "cache_key_sha256")?,
                supersedes_id: codec::opt_reachability_verdict_id(row, "supersedes_id")?,
                withdrawn_reason: codec::opt_text(row, "withdrawn_reason")?,
                recorded_by: codec::principal_id(row, "recorded_by")?,
                recorded_at: codec::timestamp(row, "recorded_at")?,
            })
        })
        .collect()
}

pub(crate) async fn reachability_cache(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    cache_key_sha256: &Digest32,
) -> StoreResult<Option<ReachabilityCacheRecord>> {
    let row = sqlx::query(
        "SELECT cache_key_sha256, status, undecided_reason, detail_jcs, engine_version, \
         computed_at FROM reachability_cache WHERE boundary_id = $1 AND cache_key_sha256 = $2",
    )
    .bind(boundary.as_str())
    .bind(cache_key_sha256.to_string())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| {
            let undecided_reason = codec::opt_text(row, "undecided_reason")?
                .map(|s| {
                    UndecidedReason::parse(&s)
                        .ok_or_else(|| StoreError::Integrity(format!("unknown reason {s:?}")))
                })
                .transpose()?;
            Ok(ReachabilityCacheRecord {
                cache_key_sha256: codec::digest(row, "cache_key_sha256")?,
                status: codec::named(row, "status", ReachabilityVerdictStatus::parse)?,
                undecided_reason,
                detail_jcs: codec::jcs_text(row, "detail_jcs")?,
                engine_version: codec::text(row, "engine_version")?,
                computed_at: codec::timestamp(row, "computed_at")?,
            })
        })
        .transpose()
}

fn claim_row(row: &PgRow) -> StoreResult<ClaimRecord> {
    let claim_class = match codec::text(row, "claim_class")?.as_str() {
        "standard" => ClaimClass::Standard,
        "proof" => ClaimClass::Proof,
        "deterministic-proof" => ClaimClass::DeterministicProof,
        other => {
            return Err(StoreError::Integrity(format!(
                "unknown claim_class {other:?}"
            )));
        }
    };
    Ok(ClaimRecord {
        id: codec::claim_id(row, "id")?,
        engagement: codec::engagement_id(row, "engagement_id")?,
        kind: codec::text(row, "kind")?,
        claim_class,
        payload_jcs: codec::jcs_text(row, "payload_jcs")?,
        proposer: codec::principal_id(row, "proposer_id")?,
        proposer_is_machine: codec::uint(row, "proposer_is_machine")? != 0,
        status: codec::named(row, "status", ClaimStatus::parse)?,
        created_at: codec::timestamp(row, "created_at")?,
    })
}

pub(crate) async fn claims(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<ClaimRecord>> {
    let rows = sqlx::query(
        "SELECT id, engagement_id, kind, claim_class, payload_jcs, proposer_id, \
         proposer_is_machine, status, created_at FROM claim \
         WHERE boundary_id = $1 AND engagement_id = $2 ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter().map(claim_row).collect()
}

pub(crate) async fn claim(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    id: &ClaimId,
) -> StoreResult<Option<ClaimRecord>> {
    let row = sqlx::query(
        "SELECT id, engagement_id, kind, claim_class, payload_jcs, proposer_id, \
         proposer_is_machine, status, created_at FROM claim WHERE boundary_id = $1 AND id = $2",
    )
    .bind(boundary.as_str())
    .bind(id.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(claim_row).transpose()
}

pub(crate) async fn claim_verdicts(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    claim: &ClaimId,
) -> StoreResult<Vec<ClaimVerdictRecord>> {
    let rows = sqlx::query(
        "SELECT claim_id, seq, verifier_id, decision, confidence_bps, applied_threshold_bps, \
         rationale, decided_at FROM claim_verdict WHERE boundary_id = $1 AND claim_id = $2 \
         ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(claim.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(ClaimVerdictRecord {
                claim: codec::claim_id(row, "claim_id")?,
                seq: codec::uint(row, "seq")?,
                verifier: codec::principal_id(row, "verifier_id")?,
                decision: codec::named(row, "decision", ClaimStatus::parse)?,
                confidence_bps: u16_col(row, "confidence_bps")?,
                applied_threshold_bps: u16_col(row, "applied_threshold_bps")?,
                rationale: codec::text(row, "rationale")?,
                decided_at: codec::timestamp(row, "decided_at")?,
            })
        })
        .collect()
}

pub(crate) async fn confidence_bar_audits(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<ConfidenceBarAuditRecord>> {
    let rows = sqlx::query(
        "SELECT seq, standard_bps, proof_bps, deterministic_bps, changed_by, reason, changed_at \
         FROM confidence_bar_audit WHERE boundary_id = $1 ORDER BY seq",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(ConfidenceBarAuditRecord {
                seq: codec::uint(row, "seq")?,
                standard_bps: u16_col(row, "standard_bps")?,
                proof_bps: u16_col(row, "proof_bps")?,
                deterministic_bps: u16_col(row, "deterministic_bps")?,
                changed_by: codec::principal_id(row, "changed_by")?,
                reason: codec::text(row, "reason")?,
                changed_at: codec::timestamp(row, "changed_at")?,
            })
        })
        .collect()
}

fn sla_row(row: &PgRow) -> StoreResult<SlaStateRecord> {
    Ok(SlaStateRecord {
        finding: codec::finding_id(row, "finding_id")?,
        score: u8_col(row, "score")?,
        tier: codec::named(row, "tier", SlaTier::parse)?,
        anchor_detected_at: codec::timestamp(row, "anchor_detected_at")?,
        deadline_at: codec::timestamp(row, "deadline_at")?,
        overridden_by: codec::opt_principal_id(row, "overridden_by")?,
        override_reason: codec::opt_text(row, "override_reason")?,
        updated_at: codec::timestamp(row, "updated_at")?,
    })
}

pub(crate) async fn sla_state(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Option<SlaStateRecord>> {
    let row = sqlx::query(
        "SELECT finding_id, score, tier, anchor_detected_at, deadline_at, overridden_by, \
         override_reason, updated_at FROM sla_state WHERE boundary_id = $1 AND finding_id = $2",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(sla_row).transpose()
}

pub(crate) async fn sla_states(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
) -> StoreResult<Vec<SlaStateRecord>> {
    let rows = sqlx::query(
        "SELECT finding_id, score, tier, anchor_detected_at, deadline_at, overridden_by, \
         override_reason, updated_at FROM sla_state WHERE boundary_id = $1 \
         ORDER BY deadline_at, finding_id",
    )
    .bind(boundary.as_str())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    rows.iter().map(sla_row).collect()
}

pub(crate) async fn risk_acceptances(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    finding: Option<&FindingId>,
) -> StoreResult<Vec<RiskAcceptanceRecord>> {
    let rows = match finding {
        Some(f) => sqlx::query(
            "SELECT id, finding_id, owner_id, reason, compensating_control, accepted_at, \
                 expires_at, expired_at FROM risk_acceptance \
                 WHERE boundary_id = $1 AND finding_id = $2 ORDER BY accepted_at, id",
        )
        .bind(boundary.as_str())
        .bind(f.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
        None => sqlx::query(
            "SELECT id, finding_id, owner_id, reason, compensating_control, accepted_at, \
                 expires_at, expired_at FROM risk_acceptance \
                 WHERE boundary_id = $1 ORDER BY accepted_at, id",
        )
        .bind(boundary.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
    };
    rows.iter()
        .map(|row| {
            Ok(RiskAcceptanceRecord {
                id: codec::risk_acceptance_id(row, "id")?,
                finding: codec::finding_id(row, "finding_id")?,
                owner: codec::principal_id(row, "owner_id")?,
                reason: codec::text(row, "reason")?,
                compensating_control: codec::text(row, "compensating_control")?,
                accepted_at: codec::timestamp(row, "accepted_at")?,
                expires_at: codec::timestamp(row, "expires_at")?,
                expired_at: codec::opt_timestamp(row, "expired_at")?,
            })
        })
        .collect()
}

pub(crate) async fn rendered_reports(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    engagement: Option<&EngagementId>,
) -> StoreResult<Vec<RenderedReportRecord>> {
    let rows = match engagement {
        Some(e) => sqlx::query(
            "SELECT id, engagement_id, format, locale, tz_offset, content_sha256, \
                 finding_count, exhibit_count, rendered_by, rendered_at FROM rendered_report \
                 WHERE boundary_id = $1 AND engagement_id = $2 ORDER BY rendered_at, id",
        )
        .bind(boundary.as_str())
        .bind(e.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
        None => sqlx::query(
            "SELECT id, engagement_id, format, locale, tz_offset, content_sha256, \
                 finding_count, exhibit_count, rendered_by, rendered_at FROM rendered_report \
                 WHERE boundary_id = $1 ORDER BY rendered_at, id",
        )
        .bind(boundary.as_str())
        .fetch_all(conn)
        .await
        .map_err(db_error)?,
    };
    rows.iter()
        .map(|row| {
            Ok(RenderedReportRecord {
                id: codec::report_id(row, "id")?,
                engagement: codec::engagement_id(row, "engagement_id")?,
                format: codec::text(row, "format")?,
                locale: codec::text(row, "locale")?,
                tz_offset: codec::text(row, "tz_offset")?,
                content_sha256: codec::digest(row, "content_sha256")?,
                finding_count: codec::uint(row, "finding_count")?,
                exhibit_count: codec::uint(row, "exhibit_count")?,
                rendered_by: codec::principal_id(row, "rendered_by")?,
                rendered_at: codec::timestamp(row, "rendered_at")?,
            })
        })
        .collect()
}
