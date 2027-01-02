//! Phase P1.5–P1.8 PostgreSQL write handlers (mirrors SQLite semantics under RLS).

use corro_model::{BoundaryId, ClaimStatus};
use corro_store::{StoreError, StoreResult, Write};
use sqlx::postgres::PgConnection;

use crate::codec::{self, db_error, int};
use crate::write::require_jcs;

pub(crate) async fn apply_p1(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    write: Write,
) -> StoreResult<()> {
    let b = boundary.as_str();
    match write {
        Write::PutProject(p) => {
            sqlx::query(
                "INSERT INTO project (boundary_id, id, slug, display_name, repo_url, \
                 default_branch, created_at, archived_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(b)
            .bind(p.id.as_str())
            .bind(p.slug.as_str())
            .bind(p.display_name.as_str())
            .bind(p.repo_url.as_deref())
            .bind(p.default_branch.as_str())
            .bind(p.created_at.to_string())
            .bind(p.archived_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutQualityProfile(q) => {
            require_jcs("quality_profile.rules_jcs", &q.rules_jcs)?;
            sqlx::query(
                "INSERT INTO quality_profile (boundary_id, id, name, rules_jcs, rules_sha256, \
                 created_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(b)
            .bind(q.id.as_str())
            .bind(q.name.as_str())
            .bind(q.rules_jcs.as_str())
            .bind(q.rules_sha256.to_string())
            .bind(q.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutProjectSnapshot { snapshot, measures } => {
            require_jcs("project_snapshot.summary_jcs", &snapshot.summary_jcs)?;
            sqlx::query(
                "INSERT INTO project_snapshot (boundary_id, id, project_id, branch, commit_sha, \
                 kind, quality_profile_id, rating, sbom_quality_score, coverage_status, \
                 summary_jcs, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(b)
            .bind(snapshot.id.as_str())
            .bind(snapshot.project.as_str())
            .bind(snapshot.branch.as_str())
            .bind(snapshot.commit_sha.as_str())
            .bind(snapshot.kind.as_str())
            .bind(snapshot.quality_profile.as_ref().map(|q| q.as_str()))
            .bind(snapshot.rating.as_str())
            .bind(i64::from(snapshot.sbom_quality_score))
            .bind(snapshot.coverage_status.as_str())
            .bind(snapshot.summary_jcs.as_str())
            .bind(snapshot.created_at.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            for m in measures {
                sqlx::query(
                    "INSERT INTO quality_measure (boundary_id, snapshot_id, metric_key, \
                     metric_value, rating) VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(b)
                .bind(snapshot.id.as_str())
                .bind(m.metric_key.as_str())
                .bind(m.metric_value)
                .bind(m.rating.as_deref())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutSecretFingerprints(items) => {
            for s in items {
                sqlx::query(
                    "INSERT INTO secret_fingerprint (boundary_id, id, project_id, engagement_id, \
                     rule_id, fingerprint_sha256, rel_path, line_no, redacted_preview, detected_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING",
                )
                .bind(b)
                .bind(s.id.as_str())
                .bind(s.project.as_ref().map(|p| p.as_str()))
                .bind(s.engagement.as_ref().map(|e| e.as_str()))
                .bind(s.rule_id.as_str())
                .bind(s.fingerprint_sha256.to_string())
                .bind(s.rel_path.as_str())
                .bind(i64::from(s.line_no))
                .bind(s.redacted_preview.as_str())
                .bind(s.detected_at.to_string())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutLicenceFindings(items) => {
            for l in items {
                sqlx::query(
                    "INSERT INTO licence_finding (boundary_id, id, scan_run_id, purl, \
                     spdx_licence, risk_category, source_path) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
                )
                .bind(b)
                .bind(l.id.as_str())
                .bind(l.scan_run.as_str())
                .bind(l.purl.as_str())
                .bind(l.spdx_licence.as_str())
                .bind(l.risk_category.as_str())
                .bind(l.source_path.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutSbomImport(imp) => {
            sqlx::query(
                "INSERT INTO sbom_import (boundary_id, id, project_id, format, spec_version, \
                 doc_sha256, component_count, sbom_quality_score, imported_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(b)
            .bind(imp.id.as_str())
            .bind(imp.project.as_ref().map(|p| p.as_str()))
            .bind(imp.format.as_str())
            .bind(imp.spec_version.as_str())
            .bind(imp.doc_sha256.to_string())
            .bind(int(imp.component_count)?)
            .bind(i64::from(imp.sbom_quality_score))
            .bind(imp.imported_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutFindingSuppression(sup) => {
            sqlx::query(
                "INSERT INTO finding_suppression (boundary_id, id, finding_id, reason, \
                 created_by, created_at, expires_at, revoked_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(b)
            .bind(sup.id.as_str())
            .bind(sup.finding.as_str())
            .bind(sup.reason.as_str())
            .bind(sup.created_by.as_str())
            .bind(sup.created_at.to_string())
            .bind(sup.expires_at.map(|t| t.to_string()))
            .bind(sup.revoked_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::RevokeFindingSuppression { id, at } => {
            let done = sqlx::query(
                "UPDATE finding_suppression SET revoked_at = $1 \
                 WHERE boundary_id = $2 AND id = $3 AND revoked_at IS NULL",
            )
            .bind(at.to_string())
            .bind(b)
            .bind(id.as_str())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                return Err(StoreError::NotFound(format!("suppression {id}")));
            }
        }
        Write::PutReachabilityVerdict(v) => {
            sqlx::query(
                "INSERT INTO reachability_verdict (boundary_id, id, finding_id, purl, status, \
                 undecided_reason, evidence_sha256, cache_key_sha256, supersedes_id, \
                 withdrawn_reason, recorded_by, recorded_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(b)
            .bind(v.id.as_str())
            .bind(v.finding.as_str())
            .bind(v.purl.as_str())
            .bind(v.status.as_str())
            .bind(v.undecided_reason.map(|r| r.as_str()))
            .bind(v.evidence_sha256.map(|d| d.to_string()))
            .bind(v.cache_key_sha256.to_string())
            .bind(v.supersedes_id.as_ref().map(|s| s.as_str()))
            .bind(v.withdrawn_reason.as_deref())
            .bind(v.recorded_by.as_str())
            .bind(v.recorded_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutReachabilityCache(c) => {
            require_jcs("reachability_cache.detail_jcs", &c.detail_jcs)?;
            sqlx::query(
                "INSERT INTO reachability_cache (boundary_id, cache_key_sha256, status, \
                 undecided_reason, detail_jcs, engine_version, computed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (boundary_id, cache_key_sha256) DO UPDATE SET \
                 status = EXCLUDED.status, undecided_reason = EXCLUDED.undecided_reason, \
                 detail_jcs = EXCLUDED.detail_jcs, engine_version = EXCLUDED.engine_version, \
                 computed_at = EXCLUDED.computed_at",
            )
            .bind(b)
            .bind(c.cache_key_sha256.to_string())
            .bind(c.status.as_str())
            .bind(c.undecided_reason.map(|r| r.as_str()))
            .bind(c.detail_jcs.as_str())
            .bind(c.engine_version.as_str())
            .bind(c.computed_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutClaim(claim) => {
            require_jcs("claim.payload_jcs", &claim.payload_jcs)?;
            sqlx::query(
                "INSERT INTO claim (boundary_id, id, engagement_id, kind, claim_class, \
                 payload_jcs, proposer_id, proposer_is_machine, status, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(b)
            .bind(claim.id.as_str())
            .bind(claim.engagement.as_str())
            .bind(claim.kind.as_str())
            .bind(claim.claim_class.as_str())
            .bind(claim.payload_jcs.as_str())
            .bind(claim.proposer.as_str())
            .bind(i64::from(claim.proposer_is_machine))
            .bind(claim.status.as_str())
            .bind(claim.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::RecordClaimVerdict {
            verdict,
            expected_status,
        } => {
            let row = sqlx::query(
                "SELECT status FROM claim WHERE boundary_id = $1 AND id = $2 FOR UPDATE",
            )
            .bind(b)
            .bind(verdict.claim.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?;
            let Some(row) = row else {
                return Err(StoreError::NotFound(format!("claim {}", verdict.claim)));
            };
            let found_status = codec::named(&row, "status", ClaimStatus::parse)?;
            if found_status != expected_status {
                return Err(StoreError::Conflict {
                    entity: format!("claim {}", verdict.claim),
                    expected: expected_status.as_str().to_owned(),
                    found: found_status.as_str().to_owned(),
                });
            }
            let seq_row = sqlx::query(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM claim_verdict \
                 WHERE boundary_id = $1 AND claim_id = $2",
            )
            .bind(b)
            .bind(verdict.claim.as_str())
            .fetch_one(&mut *conn)
            .await
            .map_err(db_error)?;
            let next_seq = codec::uint(&seq_row, "max_seq")? + 1;
            sqlx::query(
                "INSERT INTO claim_verdict (boundary_id, claim_id, seq, verifier_id, decision, \
                 confidence_bps, applied_threshold_bps, rationale, decided_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(b)
            .bind(verdict.claim.as_str())
            .bind(int(next_seq)?)
            .bind(verdict.verifier.as_str())
            .bind(verdict.decision.as_str())
            .bind(i64::from(verdict.confidence_bps))
            .bind(i64::from(verdict.applied_threshold_bps))
            .bind(verdict.rationale.as_str())
            .bind(verdict.decided_at.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            sqlx::query("UPDATE claim SET status = $1 WHERE boundary_id = $2 AND id = $3")
                .bind(verdict.decision.as_str())
                .bind(b)
                .bind(verdict.claim.as_str())
                .execute(conn)
                .await
                .map_err(db_error)?;
        }
        Write::PutConfidenceBarAudit(entry) => {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('corro:confbar:' || $1))")
                .bind(b)
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            let seq_row = sqlx::query(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM confidence_bar_audit \
                 WHERE boundary_id = $1",
            )
            .bind(b)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_error)?;
            let next_seq = codec::uint(&seq_row, "max_seq")? + 1;
            sqlx::query(
                "INSERT INTO confidence_bar_audit (boundary_id, seq, standard_bps, proof_bps, \
                 deterministic_bps, changed_by, reason, changed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(b)
            .bind(int(next_seq)?)
            .bind(i64::from(entry.standard_bps))
            .bind(i64::from(entry.proof_bps))
            .bind(i64::from(entry.deterministic_bps))
            .bind(entry.changed_by.as_str())
            .bind(entry.reason.as_str())
            .bind(entry.changed_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertSlaState(s) => {
            sqlx::query(
                "INSERT INTO sla_state (boundary_id, finding_id, score, tier, anchor_detected_at, \
                 deadline_at, overridden_by, override_reason, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (boundary_id, finding_id) DO UPDATE SET \
                 score = EXCLUDED.score, tier = EXCLUDED.tier, \
                 deadline_at = LEAST(sla_state.deadline_at, EXCLUDED.deadline_at), \
                 overridden_by = COALESCE(EXCLUDED.overridden_by, sla_state.overridden_by), \
                 override_reason = COALESCE(EXCLUDED.override_reason, sla_state.override_reason), \
                 updated_at = EXCLUDED.updated_at",
            )
            .bind(b)
            .bind(s.finding.as_str())
            .bind(i64::from(s.score))
            .bind(s.tier.as_str())
            .bind(s.anchor_detected_at.to_string())
            .bind(s.deadline_at.to_string())
            .bind(s.overridden_by.as_ref().map(|p| p.as_str()))
            .bind(s.override_reason.as_deref())
            .bind(s.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutRiskAcceptance(ra) => {
            sqlx::query(
                "INSERT INTO risk_acceptance (boundary_id, id, finding_id, owner_id, reason, \
                 compensating_control, accepted_at, expires_at, expired_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(b)
            .bind(ra.id.as_str())
            .bind(ra.finding.as_str())
            .bind(ra.owner.as_str())
            .bind(ra.reason.as_str())
            .bind(ra.compensating_control.as_str())
            .bind(ra.accepted_at.to_string())
            .bind(ra.expires_at.to_string())
            .bind(ra.expired_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::MarkRiskAcceptanceExpired { id, at } => {
            let res = sqlx::query(
                "UPDATE risk_acceptance SET expired_at = $1 \
                 WHERE boundary_id = $2 AND id = $3 AND expired_at IS NULL",
            )
            .bind(at.to_string())
            .bind(b)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
            if res.rows_affected() != 1 {
                return Err(StoreError::NotFound(format!("active risk acceptance {id}")));
            }
        }
        Write::PutRenderedReport(r) => {
            sqlx::query(
                "INSERT INTO rendered_report (boundary_id, id, engagement_id, format, locale, \
                 tz_offset, content_sha256, finding_count, exhibit_count, rendered_by, \
                 rendered_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .bind(b)
            .bind(r.id.as_str())
            .bind(r.engagement.as_str())
            .bind(r.format.as_str())
            .bind(r.locale.as_str())
            .bind(r.tz_offset.as_str())
            .bind(r.content_sha256.to_string())
            .bind(int(r.finding_count)?)
            .bind(int(r.exhibit_count)?)
            .bind(r.rendered_by.as_str())
            .bind(r.rendered_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        other => {
            crate::p2_write::apply_p2(conn, boundary, other).await?;
        }
    }
    Ok(())
}
