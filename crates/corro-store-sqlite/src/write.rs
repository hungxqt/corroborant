//! Write statements, applied inside the caller's transaction.

use corro_model::{
    AuditDraft, AuditLink, BoundaryId, EngagementId, EngagementStatus, EvidenceLink, FindingId,
    JobId, PrincipalId, ScanRunId, SyncRunId, TriageStatus, UtcTimestamp, sha256,
};
use corro_store::{
    AdvisoryRevisionRecord, AdvisorySourceKind, BlobWrite, ChainHead, FindingCommentRecord,
    FindingRetestRecord, ScanStatus, StoreError, StoreResult, SyncRunRecord, SyncStatus, Write,
};
use serde_json::json;
use sqlx::sqlite::SqliteConnection;

use crate::codec::{self, db_error, int};
use crate::read;

/// What earlier writes of the same unit of work created.
#[derive(Debug, Default)]
pub(crate) struct UnitState {
    /// Sync runs created by this unit; revisions may name them even when the
    /// run is created already finished (INV-21).
    pub(crate) created_sync_runs: Vec<SyncRunId>,
    /// CVEs that a `ReplaceKev` of this unit removed from the KEV catalogue.
    pub(crate) kev_removed: Vec<String>,
    /// Whether this unit purged blob content (triggers WAL truncation after commit).
    pub(crate) purged: bool,
}

impl UnitState {
    /// Adds what the store itself must record to the unit's audit entry: the
    /// CVEs removed from KEV (`kev_removed`).
    pub(crate) fn annotate(&self, mut draft: AuditDraft) -> StoreResult<AuditDraft> {
        if self.kev_removed.is_empty() {
            return Ok(draft);
        }
        let mut removed = self.kev_removed.clone();
        removed.sort();
        removed.dedup();
        let value = serde_json::Value::from(removed);
        let Some(details) = draft.details.as_object_mut() else {
            return Err(StoreError::Integrity(
                "audit details must be a JSON object".into(),
            ));
        };
        match details.get("kev_removed") {
            Some(given) if *given != value => Err(StoreError::Integrity(
                "audit details name other removed KEV entries than the store removed".into(),
            )),
            _ => {
                details.insert("kev_removed".to_owned(), value);
                Ok(draft)
            }
        }
    }
}

fn rejected(detail: impl Into<String>) -> StoreError {
    StoreError::Rejected(detail.into())
}

fn canonical_text(value: &serde_json::Value) -> StoreResult<String> {
    let bytes = corro_model::to_canonical_value_bytes(value)
        .map_err(|e| StoreError::Integrity(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| StoreError::Integrity(e.to_string()))
}

/// Checks that caller text bound for a `*_jcs` column is canonical JSON
/// (plan §2.4, INV-99): the store keeps only canonical forms.
pub(crate) fn require_jcs(field: &str, text: &str) -> StoreResult<()> {
    corro_model::value_from_slice_strict(text.as_bytes())
        .map(|_| ())
        .map_err(|e| StoreError::Integrity(format!("{field} is not canonical JSON: {e}")))
}

pub(crate) async fn insert_audit(conn: &mut SqliteConnection, link: &AuditLink) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO audit_link (boundary_id, seq, prev, at, actor, action, subject, outcome, \
         reason, details_jcs, link_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(link.boundary.as_str())
    .bind(int(link.seq)?)
    .bind(link.prev.to_string())
    .bind(link.at.to_string())
    .bind(link.actor.as_str())
    .bind(link.action.as_str())
    .bind(link.subject.as_str())
    .bind(link.outcome.as_str())
    .bind(link.reason.as_deref())
    .bind(canonical_text(&link.details)?)
    .bind(link.link_hash.to_string())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// Verifies every `Write::PutBlob` digest in `work` on a blocking thread before
/// opening the SQLite write transaction (F19).
pub(crate) async fn verify_blobs_in_unit(work: &corro_store::UnitOfWork) -> StoreResult<()> {
    for write in work.writes() {
        if let Write::PutBlob(blob) = write {
            let bytes = blob.bytes.clone();
            let expected_blake3 = blob.blake3;
            let expected_sha256 = blob.sha256;
            let ok = tokio::task::spawn_blocking(move || {
                let actual_blake3 =
                    corro_model::Blake3Digest::from_bytes(*blake3::hash(&bytes).as_bytes());
                actual_blake3 == expected_blake3 && sha256(&bytes) == expected_sha256
            })
            .await
            .map_err(|e| StoreError::Unavailable(format!("blob hash task failed: {e}")))?;
            if !ok {
                return Err(StoreError::Integrity(format!(
                    "blob {expected_blake3} does not match its digests"
                )));
            }
        }
    }
    Ok(())
}

/// Applies one write.
pub(crate) async fn apply(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    unit: &mut UnitState,
    write: Write,
) -> StoreResult<()> {
    let b = boundary.as_str();
    match write {
        Write::PutBoundary(record) => {
            if &record.id != boundary {
                return Err(rejected("boundary record does not match the boundary"));
            }
            sqlx::query(
                "INSERT INTO boundary (id, kind, install_key_fp, created_at) VALUES (?, ?, ?, ?)",
            )
            .bind(record.id.as_str())
            .bind(record.kind.as_str())
            .bind(record.install_key_fp.as_str())
            .bind(record.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutPrincipal(record) => {
            sqlx::query(
                "INSERT INTO principal (boundary_id, id, kind, display_name, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(record.id.as_str())
            .bind(record.kind.as_str())
            .bind(record.display_name.as_str())
            .bind(record.created_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutCredential(record) => {
            sqlx::query(
                "INSERT INTO credential (boundary_id, key_sha256, principal_id, kind, created_at, \
                 revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(record.key_sha256.to_string())
            .bind(record.principal.as_str())
            .bind(record.kind.as_str())
            .bind(record.created_at.to_string())
            .bind(record.revoked_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::RevokeCredential { key_sha256, at } => {
            let done = sqlx::query(
                "UPDATE credential SET revoked_at = ? WHERE boundary_id = ? AND key_sha256 = ? \
                 AND revoked_at IS NULL",
            )
            .bind(at.to_string())
            .bind(b)
            .bind(key_sha256.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                let exists = sqlx::query(
                    "SELECT 1 FROM credential WHERE boundary_id = ? AND key_sha256 = ?",
                )
                .bind(b)
                .bind(key_sha256.to_string())
                .fetch_optional(conn)
                .await
                .map_err(db_error)?;
                if exists.is_none() {
                    return Err(StoreError::NotFound(format!("credential {key_sha256}")));
                }
            }
        }
        Write::PutRoleBinding(binding) => {
            sqlx::query(
                "INSERT INTO role_binding (boundary_id, principal_id, role) \
                 VALUES (?, ?, ?) ON CONFLICT (boundary_id, principal_id, role) DO NOTHING",
            )
            .bind(b)
            .bind(binding.principal.as_str())
            .bind(binding.role.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutAupAcceptance(acceptance) => {
            let existing = sqlx::query(
                "SELECT aup_sha256 FROM aup_acceptance WHERE boundary_id = ? AND principal_id = ? \
                 AND aup_version = ?",
            )
            .bind(b)
            .bind(acceptance.principal.as_str())
            .bind(acceptance.aup_version.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?;
            match existing {
                Some(row) => {
                    if codec::digest(&row, "aup_sha256")? != acceptance.aup_sha256 {
                        return Err(StoreError::Integrity(format!(
                            "acceptable-use version {} was accepted with a different text",
                            acceptance.aup_version
                        )));
                    }
                }
                None => {
                    sqlx::query(
                        "INSERT INTO aup_acceptance (boundary_id, principal_id, aup_version, \
                         aup_sha256, accepted_at) VALUES (?, ?, ?, ?, ?)",
                    )
                    .bind(b)
                    .bind(acceptance.principal.as_str())
                    .bind(acceptance.aup_version.as_str())
                    .bind(acceptance.aup_sha256.to_string())
                    .bind(acceptance.accepted_at.to_string())
                    .execute(conn)
                    .await
                    .map_err(db_error)?;
                }
            }
        }
        Write::PutEngagement {
            record,
            expected_version,
        } => {
            require_jcs("engagement policy", &record.policy_jcs)?;
            let expected_id =
                EngagementId::derive(&json!({"boundary": boundary, "slug": record.slug}))
                    .map_err(|e| StoreError::Integrity(e.to_string()))?;
            if record.id != expected_id {
                return Err(StoreError::Integrity(format!(
                    "engagement id {} does not match natural key (expected {expected_id})",
                    record.id
                )));
            }
            if sha256(record.policy_jcs.as_bytes()) != record.policy_sha256 {
                return Err(StoreError::Integrity(format!(
                    "engagement {} policy does not match its hash",
                    record.id
                )));
            }
            let current = read::get_engagement_in(&mut *conn, boundary, &record.id).await?;
            let entity = format!("engagement {}", record.id);
            match (expected_version, current) {
                (None, None) => {
                    sqlx::query(
                        "INSERT INTO engagement (boundary_id, id, slug, status, version, \
                         policy_jcs, policy_sha256, created_at, archived_at) \
                         VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)",
                    )
                    .bind(b)
                    .bind(record.id.as_str())
                    .bind(record.slug.as_str())
                    .bind(record.status.as_str())
                    .bind(record.policy_jcs.as_str())
                    .bind(record.policy_sha256.to_string())
                    .bind(record.created_at.to_string())
                    .bind(record.archived_at.map(|t| t.to_string()))
                    .execute(conn)
                    .await
                    .map_err(db_error)?;
                }
                (Some(expected), Some(found)) if found.version == expected => {
                    sqlx::query(
                        "UPDATE engagement SET slug = ?, status = ?, version = version + 1, \
                         policy_jcs = ?, policy_sha256 = ?, archived_at = ? \
                         WHERE boundary_id = ? AND id = ? AND version = ?",
                    )
                    .bind(record.slug.as_str())
                    .bind(record.status.as_str())
                    .bind(record.policy_jcs.as_str())
                    .bind(record.policy_sha256.to_string())
                    .bind(record.archived_at.map(|t| t.to_string()))
                    .bind(b)
                    .bind(record.id.as_str())
                    .bind(int(expected)?)
                    .execute(conn)
                    .await
                    .map_err(db_error)?;
                }
                (expected, found) => {
                    return Err(StoreError::version_conflict(
                        entity,
                        expected,
                        found.map(|f| f.version),
                    ));
                }
            }
        }
        Write::SetEngagementStatus {
            engagement,
            expected_version,
            status,
            at,
        } => {
            let archived_at = (status == EngagementStatus::Archived).then(|| at.to_string());
            let done = sqlx::query(
                "UPDATE engagement SET status = ?, version = version + 1, \
                 archived_at = COALESCE(?, archived_at) \
                 WHERE boundary_id = ? AND id = ? AND version = ?",
            )
            .bind(status.as_str())
            .bind(archived_at)
            .bind(b)
            .bind(engagement.as_str())
            .bind(int(expected_version)?)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                let found = read::get_engagement_in(conn, boundary, &engagement).await?;
                return match found {
                    None => Err(StoreError::NotFound(format!("engagement {engagement}"))),
                    Some(found) => Err(StoreError::version_conflict(
                        format!("engagement {engagement}"),
                        Some(expected_version),
                        Some(found.version),
                    )),
                };
            }
        }
        Write::AssertEngagementVersion {
            engagement,
            expected_version,
        } => {
            let found = read::get_engagement_in(conn, boundary, &engagement).await?;
            match found {
                None => return Err(StoreError::NotFound(format!("engagement {engagement}"))),
                Some(found) if found.version != expected_version => {
                    return Err(StoreError::version_conflict(
                        format!("engagement {engagement}"),
                        Some(expected_version),
                        Some(found.version),
                    ));
                }
                Some(_) => {}
            }
        }
        Write::AppendEvidence {
            expected_head,
            link,
        } => append_evidence(conn, boundary, expected_head, link).await?,
        Write::PutEvidenceCheckpoint(checkpoint) => {
            // F13: checkpoint must name an existing evidence_link with the same hash.
            let link_row = sqlx::query(
                "SELECT link_hash FROM evidence_link \
                 WHERE boundary_id = ? AND engagement_id = ? AND seq = ?",
            )
            .bind(b)
            .bind(checkpoint.engagement.as_str())
            .bind(int(checkpoint.seq)?)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?
            .ok_or_else(|| {
                StoreError::Integrity(format!(
                    "checkpoint {} of {} names a missing evidence link",
                    checkpoint.seq, checkpoint.engagement
                ))
            })?;
            if codec::digest(&link_row, "link_hash")? != checkpoint.link_hash {
                return Err(StoreError::Integrity(format!(
                    "checkpoint {} of {} hash does not match evidence link",
                    checkpoint.seq, checkpoint.engagement
                )));
            }
            sqlx::query(
                "INSERT INTO evidence_checkpoint (boundary_id, engagement_id, seq, \
                 link_hash, signer_fp, signature, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, engagement_id, seq) DO NOTHING",
            )
            .bind(b)
            .bind(checkpoint.engagement.as_str())
            .bind(int(checkpoint.seq)?)
            .bind(checkpoint.link_hash.to_string())
            .bind(checkpoint.signer_fp.as_str())
            .bind(checkpoint.signature.as_slice())
            .bind(checkpoint.created_at.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            let stored = sqlx::query(
                "SELECT link_hash, signer_fp, signature FROM evidence_checkpoint \
                 WHERE boundary_id = ? AND engagement_id = ? AND seq = ?",
            )
            .bind(b)
            .bind(checkpoint.engagement.as_str())
            .bind(int(checkpoint.seq)?)
            .fetch_one(conn)
            .await
            .map_err(db_error)?;
            if codec::digest(&stored, "link_hash")? != checkpoint.link_hash {
                return Err(StoreError::Integrity(format!(
                    "checkpoint {} of {} names a different link",
                    checkpoint.seq, checkpoint.engagement
                )));
            }
            let stored_signer = codec::text(&stored, "signer_fp")?;
            let stored_sig = codec::bytes(&stored, "signature")?;
            if stored_signer != checkpoint.signer_fp || stored_sig != checkpoint.signature {
                return Err(StoreError::Conflict {
                    entity: format!(
                        "evidence checkpoint {} of {}",
                        checkpoint.seq, checkpoint.engagement
                    ),
                    expected: format!("signer {}", checkpoint.signer_fp),
                    found: format!("signer {stored_signer}"),
                });
            }
        }
        Write::PutBlob(blob) => put_blob(conn, b, blob).await?,
        Write::PutScanRun(run) => {
            let expected_id =
                ScanRunId::derive(&json!({"engagement": run.engagement, "ordinal": run.ordinal}))
                    .map_err(|e| StoreError::Integrity(e.to_string()))?;
            if run.id != expected_id {
                return Err(StoreError::Integrity(format!(
                    "scan run id {} does not match natural key (expected {expected_id})",
                    run.id
                )));
            }
            sqlx::query(
                "INSERT INTO scan_run (boundary_id, id, engagement_id, ordinal, target, status, \
                 admitted_at, finished_at, run_manifest_sha256, coverage_status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(run.id.as_str())
            .bind(run.engagement.as_str())
            .bind(int(run.ordinal)?)
            .bind(run.target.as_str())
            .bind(run.status.as_str())
            .bind(run.admitted_at.to_string())
            .bind(run.finished_at.map(|t| t.to_string()))
            .bind(run.run_manifest_sha256.map(|d| d.to_string()))
            .bind(run.coverage_status.map(|c| c.as_str()))
            .execute(conn)
            .await
            .map_err(|error| match db_error(error) {
                StoreError::Conflict { .. } => StoreError::Conflict {
                    entity: format!("scan run {} (ordinal {})", run.id, run.ordinal),
                    expected: "absent".to_owned(),
                    found: "present".to_owned(),
                },
                other => other,
            })?;
        }
        Write::FinishScanRun(run) => finish_scan_run(conn, boundary, run).await?,
        Write::PutProducerManifest { scan_run, manifest } => {
            require_jcs("producer manifest", &manifest.manifest_jcs)?;
            if sha256(manifest.manifest_jcs.as_bytes()) != manifest.sha256 {
                return Err(StoreError::Integrity(format!(
                    "producer manifest {} does not match its hash",
                    manifest.producer
                )));
            }
            sqlx::query(
                "INSERT INTO producer_manifest (boundary_id, scan_run_id, producer, manifest_jcs, \
                 sha256) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(scan_run.as_str())
            .bind(manifest.producer.as_str())
            .bind(manifest.manifest_jcs.as_str())
            .bind(manifest.sha256.to_string())
            .execute(conn)
            .await
            .map_err(|error| match db_error(error) {
                StoreError::Conflict { .. } => rejected(format!(
                    "producer {} already has a manifest for {scan_run}",
                    manifest.producer
                )),
                other => other,
            })?;
        }
        Write::PutComponents {
            scan_run,
            components,
            edges,
        } => {
            for component in components {
                sqlx::query(
                    "INSERT INTO component (boundary_id, scan_run_id, purl, ecosystem, name, \
                     version, checksum, scope, source_paths_jcs) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(b)
                .bind(scan_run.as_str())
                .bind(component.purl.as_str())
                .bind(component.purl.ecosystem().purl_type())
                .bind(component.purl.package_name())
                .bind(component.purl.version())
                .bind(component.checksum.as_deref())
                .bind(component.scope.as_deref())
                .bind(codec::encode_list(&component.source_paths)?)
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
            for edge in edges {
                sqlx::query(
                    "INSERT INTO component_edge (boundary_id, scan_run_id, parent, child) \
                     VALUES (?, ?, ?, ?) ON CONFLICT (boundary_id, scan_run_id, parent, child) DO NOTHING",
                )
                .bind(b)
                .bind(scan_run.as_str())
                .bind(edge.parent.as_str())
                .bind(edge.child.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutCoverage { scan_run, entries } => {
            for entry in entries {
                sqlx::query(
                    "INSERT INTO coverage_entry (boundary_id, scan_run_id, dimension, \
                     subject, reason, status) VALUES (?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (boundary_id, scan_run_id, dimension, subject, reason) DO NOTHING",
                )
                .bind(b)
                .bind(scan_run.as_str())
                .bind(entry.dimension.as_str())
                .bind(entry.subject.as_str())
                .bind(entry.reason.as_str())
                .bind(entry.status.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutMatches { scan_run, matches } => {
            for item in matches {
                sqlx::query(
                    "INSERT INTO vuln_match (boundary_id, scan_run_id, dedup_key, winner_id, \
                     withheld_aliases_jcs, purl, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(b)
                .bind(scan_run.as_str())
                .bind(item.dedup_key.as_str())
                .bind(item.winner_id.as_str())
                .bind(codec::encode_list(&item.withheld_aliases)?)
                .bind(item.purl.as_str())
                .bind(item.status.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::UpsertFindings {
            engagement,
            scan_run,
            findings,
        } => {
            for finding in findings {
                let expected_id = FindingId::derive(
                    &json!({"engagement": engagement, "dedup_key": finding.dedup_key}),
                )
                .map_err(|e| StoreError::Integrity(e.to_string()))?;
                if finding.id != expected_id {
                    return Err(StoreError::Integrity(format!(
                        "finding id {} does not match natural key (expected {expected_id})",
                        finding.id
                    )));
                }
                // INV-37: rescan updates only last_seen_run and priority_score, preserving
                // stable id, triage/remediation status, reopen_count, assignee, confirmation
                // fields, and optimistic-concurrency version!
                let done = sqlx::query(
                    "INSERT INTO finding (boundary_id, id, engagement_id, dedup_key, kind, status, \
                     first_seen_run, last_seen_run, version, class, remediation_status, \
                     reopen_count, proposed_by, proposed_by_machine, priority_score) \
                     VALUES (?, ?, ?, ?, ?, 'new', ?, ?, 1, ?, 'open', 0, ?, ?, ?) \
                     ON CONFLICT (boundary_id, id) DO UPDATE SET \
                     last_seen_run = excluded.last_seen_run, \
                     priority_score = excluded.priority_score \
                     WHERE finding.engagement_id = excluded.engagement_id \
                     AND finding.dedup_key = excluded.dedup_key",
                )
                .bind(b)
                .bind(finding.id.as_str())
                .bind(engagement.as_str())
                .bind(finding.dedup_key.as_str())
                .bind(finding.kind.as_str())
                .bind(scan_run.as_str())
                .bind(scan_run.as_str())
                .bind(finding.class.as_str())
                .bind(finding.proposed_by.as_ref().map(PrincipalId::as_str))
                .bind(i64::from(finding.proposed_by_machine))
                .bind(i64::from(finding.priority_score.clamp(1, 100)))
                .execute(&mut *conn)
                .await
                .map_err(|error| match db_error(error) {
                    StoreError::Conflict { .. } => StoreError::Integrity(format!(
                        "finding {} does not match its dedup key",
                        finding.id
                    )),
                    other => other,
                })?;
                if done.rows_affected() == 0 {
                    return Err(StoreError::Integrity(format!(
                        "finding {} conflicts with existing engagement or dedup key",
                        finding.id
                    )));
                }
            }
        }
        Write::PutRanking(ranking) => {
            require_jcs("ordering coverage", &ranking.ordering_coverage_jcs)?;
            for item in &ranking.items {
                require_jcs("rank explanation", &item.explanation_jcs)?;
            }
            sqlx::query(
                "INSERT INTO ranking_run (boundary_id, scan_run_id, policy_id, policy_version, \
                 policy_sha256, ordering_coverage_jcs) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(ranking.scan_run.as_str())
            .bind(ranking.policy_id.as_str())
            .bind(i64::from(ranking.policy_version))
            .bind(ranking.policy_sha256.to_string())
            .bind(ranking.ordering_coverage_jcs.as_str())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            for item in ranking.items {
                sqlx::query(
                    "INSERT INTO ranking (boundary_id, scan_run_id, finding_id, position, tier, \
                     explanation_jcs) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(b)
                .bind(ranking.scan_run.as_str())
                .bind(item.finding.as_str())
                .bind(i64::from(item.position))
                .bind(i64::from(item.tier))
                .bind(item.explanation_jcs.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutAdvisorySource(source) => {
            if let Some(existing) = read::source_in(&mut *conn, boundary, &source.id).await?
                && existing.kind != source.kind
            {
                return Err(StoreError::Integrity(format!(
                    "advisory source {} is {}, not {}",
                    source.id, existing.kind, source.kind
                )));
            }
            sqlx::query(
                "INSERT INTO advisory_source (boundary_id, id, kind, ecosystem, state) \
                 VALUES (?, ?, ?, ?, ?) ON CONFLICT (boundary_id, id) DO UPDATE SET \
                 ecosystem = excluded.ecosystem, state = excluded.state",
            )
            .bind(b)
            .bind(source.id.as_str())
            .bind(source.kind.as_str())
            .bind(source.ecosystem.as_deref())
            .bind(source.state.as_str())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutAdvisoryRevision(revision) => {
            put_revision(conn, boundary, unit, revision).await?
        }
        Write::PutKev { source_id, entries } => {
            require_live(conn, boundary, &source_id, AdvisorySourceKind::Kev).await?;
            for entry in entries {
                sqlx::query(
                    "INSERT INTO kev_entry (boundary_id, cve_id, date_added, catalog_version, \
                     source_id) VALUES (?, ?, ?, ?, ?) ON CONFLICT (boundary_id, cve_id) DO UPDATE \
                     SET date_added = excluded.date_added, \
                     catalog_version = excluded.catalog_version, source_id = excluded.source_id, \
                     removed_in = NULL \
                     WHERE excluded.catalog_version >= kev_entry.catalog_version \
                     AND (kev_entry.removed_in IS NULL \
                     OR excluded.catalog_version >= kev_entry.removed_in)",
                )
                .bind(b)
                .bind(entry.cve_id.as_str())
                .bind(entry.date_added.as_str())
                .bind(entry.catalog_version.as_str())
                .bind(source_id.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::ReplaceKev {
            source_id,
            catalog_version,
            entries,
        } => replace_kev(conn, boundary, unit, &source_id, &catalog_version, entries).await?,
        Write::PutEpss { source_id, scores } => {
            require_live(conn, boundary, &source_id, AdvisorySourceKind::Epss).await?;
            for score in scores {
                sqlx::query(
                    "INSERT INTO epss_score (boundary_id, cve_id, score_pcm, percentile_pcm, \
                     score_date, model_version, source_id) VALUES (?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (boundary_id, cve_id) DO UPDATE SET \
                     score_pcm = excluded.score_pcm, percentile_pcm = excluded.percentile_pcm, \
                     score_date = excluded.score_date, model_version = excluded.model_version, \
                     source_id = excluded.source_id \
                     WHERE excluded.score_date >= epss_score.score_date",
                )
                .bind(b)
                .bind(score.cve_id.as_str())
                .bind(i64::from(score.score.pcm()))
                .bind(i64::from(score.percentile.pcm()))
                .bind(score.score_date.as_str())
                .bind(score.model_version.as_str())
                .bind(source_id.as_str())
                .execute(&mut *conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutSyncRun(run) => {
            let expected_id = SyncRunId::derive(&json!({
                "boundary": boundary,
                "source": run.source_id,
                "input_sha256": run.input_sha256.to_string(),
            }))
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
            if run.id != expected_id {
                return Err(StoreError::Integrity(format!(
                    "sync run id {} does not match natural key (expected {expected_id})",
                    run.id
                )));
            }
            sqlx::query(
                "INSERT INTO sync_run (boundary_id, id, source_id, input_sha256, status, processed, \
                 skipped, quarantined, unattached, started_at, finished_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(run.id.as_str())
            .bind(run.source_id.as_str())
            .bind(run.input_sha256.to_string())
            .bind(run.status.as_str())
            .bind(int(run.processed)?)
            .bind(int(run.skipped)?)
            .bind(int(run.quarantined)?)
            .bind(int(run.unattached)?)
            .bind(run.started_at.to_string())
            .bind(run.finished_at.map(|t| t.to_string()))
            .execute(&mut *conn)
            .await
            .map_err(|error| match db_error(error) {
                StoreError::Conflict { .. } => StoreError::Conflict {
                    entity: format!("sync run {}", run.id),
                    expected: "absent".to_owned(),
                    found: "present".to_owned(),
                },
                other => other,
            })?;
            unit.created_sync_runs.push(run.id);
        }
        Write::AdvanceSyncRun(run) => advance_sync_run(conn, boundary, run).await?,
        Write::FinishSyncRun(run) => finish_sync_run(conn, boundary, run).await?,
        Write::EnqueueJob(job) => {
            require_jcs("job idempotency key", &job.idempotency_key)?;
            require_jcs("job payload", &job.payload_jcs)?;
            let key_value = corro_model::value_from_slice_strict(job.idempotency_key.as_bytes())
                .map_err(|e| StoreError::Integrity(format!("job idempotency key: {e}")))?;
            let expected_id = JobId::derive(&json!({
                "boundary": boundary,
                "kind": job.kind.as_str(),
                "idempotency_key": key_value,
            }))
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
            if job.id != expected_id {
                return Err(StoreError::Integrity(format!(
                    "job id {} does not match natural key (expected {expected_id})",
                    job.id
                )));
            }
            let existing = sqlx::query(
                "SELECT kind, idempotency_key, payload_jcs FROM job \
                 WHERE boundary_id = ? AND id = ?",
            )
            .bind(b)
            .bind(job.id.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?;
            if let Some(row) = existing {
                let stored_kind = codec::text(&row, "kind")?;
                let stored_key = codec::text(&row, "idempotency_key")?;
                let stored_payload = codec::text(&row, "payload_jcs")?;
                if stored_kind != job.kind.as_str()
                    || stored_key != job.idempotency_key
                    || stored_payload != job.payload_jcs
                {
                    return Err(StoreError::Conflict {
                        entity: format!("job {}", job.id),
                        expected: "matching kind, idempotency_key and payload".to_owned(),
                        found: "different payload".to_owned(),
                    });
                }
            } else {
                sqlx::query(
                    "INSERT INTO job (boundary_id, id, kind, idempotency_key, state, \
                     payload_jcs, fencing_token, attempts, not_before) \
                     VALUES (?, ?, ?, ?, 'queued', ?, 0, 0, ?)",
                )
                .bind(b)
                .bind(job.id.as_str())
                .bind(job.kind.as_str())
                .bind(job.idempotency_key.as_str())
                .bind(job.payload_jcs.as_str())
                .bind(job.not_before.to_string())
                .execute(conn)
                .await
                .map_err(db_error)?;
            }
        }
        Write::PutRetentionPolicy(policy) => {
            require_jcs("retention policy", &policy.policy_jcs)?;
            sqlx::query(
                "INSERT INTO retention_policy (boundary_id, id, policy_jcs, sha256, signature, \
                 approved_by, loaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(policy.id.as_str())
            .bind(policy.policy_jcs.as_str())
            .bind(policy.sha256.to_string())
            .bind(policy.signature.as_slice())
            .bind(policy.approved_by.as_str())
            .bind(policy.loaded_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PutLegalHold(hold) => {
            sqlx::query(
                "INSERT INTO legal_hold (boundary_id, id, subject_kind, subject_id, placed_by, \
                 reason, placed_at, released_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, id) DO UPDATE SET released_at = excluded.released_at",
            )
            .bind(b)
            .bind(hold.id.as_str())
            .bind(hold.subject_kind.as_str())
            .bind(hold.subject_id.as_str())
            .bind(hold.placed_by.as_str())
            .bind(hold.reason.as_str())
            .bind(hold.placed_at.to_string())
            .bind(hold.released_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::PurgeBlobContent { blake3, at } => {
            require_purgeable(conn, b, &blake3).await?;
            let done = sqlx::query(
                "UPDATE blob SET content = NULL, purged_at = ? WHERE boundary_id = ? \
                 AND blake3 = ? AND purged_at IS NULL",
            )
            .bind(at.to_string())
            .bind(b)
            .bind(blake3.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                let exists = sqlx::query("SELECT 1 FROM blob WHERE boundary_id = ? AND blake3 = ?")
                    .bind(b)
                    .bind(blake3.to_string())
                    .fetch_optional(conn)
                    .await
                    .map_err(db_error)?;
                if exists.is_none() {
                    return Err(StoreError::NotFound(format!("blob {blake3}")));
                }
            } else {
                unit.purged = true;
            }
        }
        Write::TransitionFindingTriage {
            finding,
            expected_version,
            status,
            reopen_count,
            confirmed_by,
            confirmed_confidence_bps,
            actor,
            event_kind,
            detail_jcs,
            at,
        } => {
            require_jcs("finding history detail", &detail_jcs)?;
            let current = read::finding_in(&mut *conn, boundary, &finding)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("finding {finding}")))?;
            if current.version != expected_version {
                return Err(StoreError::version_conflict(
                    format!("finding {finding}"),
                    Some(expected_version),
                    Some(current.version),
                ));
            }
            let done = sqlx::query(
                "UPDATE finding SET status = ?, reopen_count = ?, confirmed_by = ?, \
                 confirmed_confidence_bps = ?, version = version + 1, updated_at = ? \
                 WHERE boundary_id = ? AND id = ? AND version = ?",
            )
            .bind(status.as_str())
            .bind(i64::from(reopen_count))
            .bind(confirmed_by.as_ref().map(PrincipalId::as_str))
            .bind(confirmed_confidence_bps.map(i64::from))
            .bind(at.to_string())
            .bind(b)
            .bind(finding.as_str())
            .bind(int(expected_version)?)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                return Err(StoreError::version_conflict(
                    format!("finding {finding}"),
                    Some(expected_version),
                    None,
                ));
            }
            append_finding_history(
                conn,
                b,
                &finding,
                expected_version + 1,
                &actor,
                &event_kind,
                Some(&current.status),
                Some(status.as_str()),
                &detail_jcs,
                at,
            )
            .await?;
        }
        Write::SetFindingRemediation {
            finding,
            expected_version,
            remediation_status,
            actor,
            detail_jcs,
            at,
        } => {
            require_jcs("finding history detail", &detail_jcs)?;
            let current = read::finding_in(&mut *conn, boundary, &finding)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("finding {finding}")))?;
            if current.version != expected_version {
                return Err(StoreError::version_conflict(
                    format!("finding {finding}"),
                    Some(expected_version),
                    Some(current.version),
                ));
            }
            let done = sqlx::query(
                "UPDATE finding SET remediation_status = ?, version = version + 1, updated_at = ? \
                 WHERE boundary_id = ? AND id = ? AND version = ?",
            )
            .bind(remediation_status.as_str())
            .bind(at.to_string())
            .bind(b)
            .bind(finding.as_str())
            .bind(int(expected_version)?)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                return Err(StoreError::version_conflict(
                    format!("finding {finding}"),
                    Some(expected_version),
                    None,
                ));
            }
            append_finding_history(
                conn,
                b,
                &finding,
                expected_version + 1,
                &actor,
                "remediation.set",
                Some(current.remediation_status.as_str()),
                Some(remediation_status.as_str()),
                &detail_jcs,
                at,
            )
            .await?;
        }
        Write::AssignFinding {
            finding,
            expected_version,
            assignee,
            actor,
            at,
        } => {
            let current = read::finding_in(&mut *conn, boundary, &finding)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("finding {finding}")))?;
            if current.version != expected_version {
                return Err(StoreError::version_conflict(
                    format!("finding {finding}"),
                    Some(expected_version),
                    Some(current.version),
                ));
            }
            let done = sqlx::query(
                "UPDATE finding SET assignee_id = ?, version = version + 1, updated_at = ? \
                 WHERE boundary_id = ? AND id = ? AND version = ?",
            )
            .bind(assignee.as_ref().map(PrincipalId::as_str))
            .bind(at.to_string())
            .bind(b)
            .bind(finding.as_str())
            .bind(int(expected_version)?)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                return Err(StoreError::version_conflict(
                    format!("finding {finding}"),
                    Some(expected_version),
                    None,
                ));
            }
            let next_seq = next_finding_assignment_seq(conn, b, &finding).await?;
            sqlx::query(
                "INSERT INTO finding_assignment (boundary_id, finding_id, seq, assignee_id, \
                 assigned_by, assigned_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(finding.as_str())
            .bind(int(next_seq)?)
            .bind(assignee.as_ref().map(PrincipalId::as_str))
            .bind(actor.as_str())
            .bind(at.to_string())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            let detail = canonical_text(&json!({
                "assignee": assignee.as_ref().map(PrincipalId::as_str),
            }))?;
            append_finding_history(
                conn,
                b,
                &finding,
                expected_version + 1,
                &actor,
                "finding.assign",
                current.assignee.as_ref().map(PrincipalId::as_str),
                assignee.as_ref().map(PrincipalId::as_str),
                &detail,
                at,
            )
            .await?;
        }
        Write::AddFindingComment(comment) => {
            insert_finding_comment(conn, b, comment).await?;
        }
        Write::RecordFindingRetest {
            retest,
            expected_version,
            new_triage_status,
            new_reopen_count,
            confirmed_by,
            confirmed_confidence_bps,
            detail_jcs,
        } => {
            require_jcs("finding history detail", &detail_jcs)?;
            let current = read::finding_in(&mut *conn, boundary, &retest.finding)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("finding {}", retest.finding)))?;
            if current.version != expected_version {
                return Err(StoreError::version_conflict(
                    format!("finding {}", retest.finding),
                    Some(expected_version),
                    Some(current.version),
                ));
            }
            insert_finding_retest(conn, b, &retest).await?;
            let target_status = new_triage_status
                .map(TriageStatus::as_str)
                .unwrap_or(&current.status);
            let target_reopen = new_reopen_count.unwrap_or(current.reopen_count);
            let target_confirmed_by = confirmed_by.or(current.confirmed_by);
            let target_conf = confirmed_confidence_bps.or(current.confirmed_confidence_bps);
            let done = sqlx::query(
                "UPDATE finding SET status = ?, reopen_count = ?, confirmed_by = ?, \
                 confirmed_confidence_bps = ?, version = version + 1, updated_at = ? \
                 WHERE boundary_id = ? AND id = ? AND version = ?",
            )
            .bind(target_status)
            .bind(i64::from(target_reopen))
            .bind(target_confirmed_by.as_ref().map(PrincipalId::as_str))
            .bind(target_conf.map(i64::from))
            .bind(retest.recorded_at.to_string())
            .bind(b)
            .bind(retest.finding.as_str())
            .bind(int(expected_version)?)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                return Err(StoreError::version_conflict(
                    format!("finding {}", retest.finding),
                    Some(expected_version),
                    None,
                ));
            }
            append_finding_history(
                conn,
                b,
                &retest.finding,
                expected_version + 1,
                &retest.actor,
                "retest.record",
                Some(&current.status),
                new_triage_status.map(TriageStatus::as_str),
                &detail_jcs,
                retest.recorded_at,
            )
            .await?;
        }
        Write::PutOidcLink(link) => {
            sqlx::query(
                "INSERT INTO oidc_link (boundary_id, id, issuer, subject, principal_id, \
                 linked_by, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(link.id.as_str())
            .bind(link.issuer.as_str())
            .bind(link.subject.as_str())
            .bind(link.principal.as_str())
            .bind(link.linked_by.as_str())
            .bind(link.created_at.to_string())
            .bind(link.revoked_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::RevokeOidcLink { id, at } => {
            let done = sqlx::query(
                "UPDATE oidc_link SET revoked_at = ? WHERE boundary_id = ? AND id = ? \
                 AND revoked_at IS NULL",
            )
            .bind(at.to_string())
            .bind(b)
            .bind(id.as_str())
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if done.rows_affected() == 0 {
                let exists =
                    sqlx::query("SELECT 1 FROM oidc_link WHERE boundary_id = ? AND id = ?")
                        .bind(b)
                        .bind(id.as_str())
                        .fetch_optional(conn)
                        .await
                        .map_err(db_error)?;
                if exists.is_none() {
                    return Err(StoreError::NotFound(format!("oidc link {id}")));
                }
            }
        }
        Write::PutMembership(m) => {
            sqlx::query(
                "INSERT INTO boundary_membership (boundary_id, principal_id, status, added_by, \
                 created_at, removed_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, principal_id) DO UPDATE SET \
                 status = excluded.status, added_by = excluded.added_by, \
                 removed_at = excluded.removed_at",
            )
            .bind(b)
            .bind(m.principal.as_str())
            .bind(m.status.as_str())
            .bind(m.added_by.as_str())
            .bind(m.created_at.to_string())
            .bind(m.removed_at.map(|t| t.to_string()))
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::AppendSyncEvent {
            expected_head,
            event,
        } => {
            require_jcs("sync event payload", &event.payload_jcs)?;
            let existing = sqlx::query(
                "SELECT event_hash FROM sync_event WHERE boundary_id = ? AND event_id = ?",
            )
            .bind(b)
            .bind(event.event_id.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?;
            if let Some(row) = existing {
                let stored = codec::digest(&row, "event_hash")?;
                if stored == event.event_hash {
                    return Ok(());
                }
                return Err(StoreError::Conflict {
                    entity: format!("sync event {}", event.event_id),
                    expected: event.event_hash.to_string(),
                    found: stored.to_string(),
                });
            }
            let current = read::sync_head_in(&mut *conn, boundary).await?;
            if current != expected_head {
                return Err(StoreError::head_conflict(
                    format!("sync chain of {boundary}"),
                    expected_head.as_ref(),
                    current.as_ref(),
                ));
            }
            let expected_seq = expected_head.map_or(1, |h| h.seq + 1);
            let expected_prev = match &expected_head {
                Some(h) => h.link_hash,
                None => corro_model::framed_sha256(
                    corro_model::hash::domains::SYNC_GENESIS,
                    boundary.as_str().as_bytes(),
                ),
            };
            if event.seq != expected_seq || event.prev_hash != expected_prev {
                return Err(StoreError::Integrity(format!(
                    "sync event {} (seq {}) does not extend chain head seq {}",
                    event.event_id,
                    event.seq,
                    expected_seq.saturating_sub(1)
                )));
            }
            sqlx::query(
                "INSERT INTO sync_event (boundary_id, seq, event_id, prev_hash, event_hash, \
                 schema_version, kind, payload_jcs, signer_fp, signature, created_at, \
                 tsa_token_der) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(b)
            .bind(int(event.seq)?)
            .bind(event.event_id.as_str())
            .bind(event.prev_hash.to_string())
            .bind(event.event_hash.to_string())
            .bind(i64::from(event.schema_version))
            .bind(event.kind.as_str())
            .bind(event.payload_jcs.as_str())
            .bind(event.signer_fp.as_str())
            .bind(event.signature.as_slice())
            .bind(event.created_at.to_string())
            .bind(event.tsa_token_der.as_deref())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        Write::UpsertSyncCursor(cursor) => {
            sqlx::query(
                "INSERT INTO sync_cursor (boundary_id, peer_id, last_seq, last_event_hash, \
                 updated_at) VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT (boundary_id, peer_id) DO UPDATE SET \
                 last_seq = excluded.last_seq, last_event_hash = excluded.last_event_hash, \
                 updated_at = excluded.updated_at \
                 WHERE excluded.last_seq >= sync_cursor.last_seq",
            )
            .bind(b)
            .bind(cursor.peer_id.as_str())
            .bind(int(cursor.last_seq)?)
            .bind(cursor.last_event_hash.to_string())
            .bind(cursor.updated_at.to_string())
            .execute(conn)
            .await
            .map_err(db_error)?;
        }
        other => {
            crate::p1_write::apply_p1(conn, boundary, other).await?;
        }
    }
    Ok(())
}

async fn append_evidence(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    expected_head: Option<ChainHead>,
    link: EvidenceLink,
) -> StoreResult<()> {
    if &link.boundary != boundary {
        return Err(rejected("evidence link belongs to another boundary"));
    }
    // INV-50: a redelivered seal is recognised by its key before the head is
    // compared, so a stale head never hides an existing link.
    if let Some(existing) = read::evidence_link_by_key_in(
        &mut *conn,
        boundary,
        &link.engagement,
        &link.idempotency_key,
    )
    .await?
    {
        if existing.content_sha256 == link.content_sha256 {
            return Err(StoreError::AlreadySealed(Box::new(existing)));
        }
        return Err(StoreError::IdempotencyConflict {
            key: link.idempotency_key,
        });
    }
    let entity = format!("evidence chain of {}", link.engagement);
    let current = read::evidence_head_in(&mut *conn, boundary, &link.engagement).await?;
    if current != expected_head {
        return Err(StoreError::head_conflict(
            entity,
            expected_head.as_ref(),
            current.as_ref(),
        ));
    }
    let expected_prev = match &expected_head {
        Some(head) => head.link_hash,
        None => corro_model::chain::evidence_genesis(boundary, &link.engagement)
            .map_err(|e| StoreError::Integrity(e.to_string()))?,
    };
    let expected_seq = expected_head.map_or(1, |head| head.seq + 1);
    let hash = link
        .compute_hash()
        .map_err(|e| StoreError::Integrity(e.to_string()))?;
    if link.seq != expected_seq || link.prev != expected_prev || hash != link.link_hash {
        return Err(StoreError::Integrity(format!(
            "evidence link {} does not extend the chain of {}",
            link.seq, link.engagement
        )));
    }
    let blob_row = sqlx::query("SELECT sha256 FROM blob WHERE boundary_id = ? AND blake3 = ?")
        .bind(boundary.as_str())
        .bind(link.content_blake3.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_error)?;
    match blob_row {
        None => {
            return Err(StoreError::Integrity(format!(
                "missing backing blob {} for evidence link {} of {}",
                link.content_blake3, link.seq, link.engagement
            )));
        }
        Some(row) if codec::digest(&row, "sha256")? != link.content_sha256 => {
            return Err(StoreError::Integrity(format!(
                "backing blob {} sha256 mismatch for evidence link {} of {}",
                link.content_blake3, link.seq, link.engagement
            )));
        }
        Some(_) => {}
    }
    sqlx::query(
        "INSERT INTO evidence_link (boundary_id, engagement_id, seq, prev, content_sha256, \
         content_blake3, content_type, size, captured_at, producer, retention_class, \
         idempotency_key, link_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(boundary.as_str())
    .bind(link.engagement.as_str())
    .bind(int(link.seq)?)
    .bind(link.prev.to_string())
    .bind(link.content_sha256.to_string())
    .bind(link.content_blake3.to_string())
    .bind(link.content_type.as_str())
    .bind(int(link.size)?)
    .bind(link.captured_at.to_string())
    .bind(link.producer.as_str())
    .bind(link.retention_class.as_str())
    .bind(link.idempotency_key.as_str())
    .bind(link.link_hash.to_string())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn put_blob(conn: &mut SqliteConnection, b: &str, blob: BlobWrite) -> StoreResult<()> {
    // Digests were already verified on a blocking thread before opening the
    // transaction (F19); direct unit callers also remain safe.
    let existing = sqlx::query(
        "SELECT retention_class, created_at, purged_at FROM blob \
         WHERE boundary_id = ? AND blake3 = ?",
    )
    .bind(b)
    .bind(blob.blake3.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    if let Some(row) = existing {
        // Content-addressed: the same key is the same content, written again.
        // It is kept for the longest-lived class it was written with, counted
        // from its latest write, and purged content comes back because the
        // new write needs it (INV-104, INV-97).
        let class = codec::retention(&row, "retention_class")?.longer_lived(blob.retention_class);
        let created_at = codec::timestamp(&row, "created_at")?.max(blob.created_at);
        let purged = codec::opt_timestamp(&row, "purged_at")?.is_some();
        sqlx::query(
            "UPDATE blob SET retention_class = ?, created_at = ?, \
             content = CASE WHEN purged_at IS NULL THEN content ELSE ? END, purged_at = NULL \
             WHERE boundary_id = ? AND blake3 = ?",
        )
        .bind(class.as_str())
        .bind(created_at.to_string())
        .bind(purged.then_some(blob.bytes))
        .bind(b)
        .bind(blob.blake3.to_string())
        .execute(conn)
        .await
        .map_err(db_error)?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO blob (boundary_id, blake3, sha256, size, content, retention_class, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(b)
    .bind(blob.blake3.to_string())
    .bind(blob.sha256.to_string())
    .bind(int(blob.bytes.len() as u64)?)
    .bind(blob.bytes)
    .bind(blob.retention_class.as_str())
    .bind(blob.created_at.to_string())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn finish_scan_run(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    run: corro_store::ScanRunRecord,
) -> StoreResult<()> {
    let entity = format!("scan run {}", run.id);
    if !matches!(run.status, ScanStatus::Completed | ScanStatus::Failed)
        || run.finished_at.is_none()
    {
        return Err(rejected(format!(
            "{entity} must end completed or failed, with an end time"
        )));
    }
    let stored = read::scan_run_in(&mut *conn, boundary, &run.id)
        .await?
        .ok_or_else(|| StoreError::NotFound(entity.clone()))?;
    if (
        &stored.engagement,
        stored.ordinal,
        &stored.target,
        stored.admitted_at,
    ) != (&run.engagement, run.ordinal, &run.target, run.admitted_at)
    {
        return Err(StoreError::Integrity(format!(
            "{entity} cannot change its engagement, ordinal, target or admission time"
        )));
    }
    if stored.status != ScanStatus::Running {
        return Err(StoreError::Conflict {
            entity,
            expected: ScanStatus::Running.as_str().to_owned(),
            found: stored.status.as_str().to_owned(),
        });
    }
    sqlx::query(
        "UPDATE scan_run SET status = ?, finished_at = ?, run_manifest_sha256 = ?, \
         coverage_status = ? WHERE boundary_id = ? AND id = ? AND status = 'running'",
    )
    .bind(run.status.as_str())
    .bind(run.finished_at.map(|t| t.to_string()))
    .bind(run.run_manifest_sha256.map(|d| d.to_string()))
    .bind(run.coverage_status.map(|c| c.as_str()))
    .bind(boundary.as_str())
    .bind(run.id.as_str())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn advance_sync_run(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    run: SyncRunRecord,
) -> StoreResult<()> {
    let entity = format!("sync run {}", run.id);
    if run.finished_at.is_some() {
        return Err(rejected(format!(
            "{entity} advance must not set finished_at"
        )));
    }
    if run.status != SyncStatus::Partial {
        return Err(rejected(format!(
            "{entity} advance must keep status partial"
        )));
    }
    let stored = read::sync_run_in(&mut *conn, boundary, &run.id)
        .await?
        .ok_or_else(|| StoreError::NotFound(entity.clone()))?;
    if (&stored.source_id, stored.input_sha256, stored.started_at)
        != (&run.source_id, run.input_sha256, run.started_at)
    {
        return Err(StoreError::Integrity(format!(
            "{entity} cannot change its source, input or start time"
        )));
    }
    if stored.finished_at.is_some() {
        return Err(StoreError::Conflict {
            entity,
            expected: "open".to_owned(),
            found: "finished".to_owned(),
        });
    }
    if run.processed < stored.processed
        || run.skipped < stored.skipped
        || run.quarantined < stored.quarantined
        || run.unattached < stored.unattached
    {
        return Err(rejected(format!(
            "{entity} advance must not decrease counts"
        )));
    }
    sqlx::query(
        "UPDATE sync_run SET processed = ?, skipped = ?, quarantined = ?, unattached = ? \
         WHERE boundary_id = ? AND id = ? AND finished_at IS NULL",
    )
    .bind(int(run.processed)?)
    .bind(int(run.skipped)?)
    .bind(int(run.quarantined)?)
    .bind(int(run.unattached)?)
    .bind(boundary.as_str())
    .bind(run.id.as_str())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn finish_sync_run(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    run: SyncRunRecord,
) -> StoreResult<()> {
    let entity = format!("sync run {}", run.id);
    if run.finished_at.is_none() {
        return Err(rejected(format!("{entity} must end with an end time")));
    }
    let stored = read::sync_run_in(&mut *conn, boundary, &run.id)
        .await?
        .ok_or_else(|| StoreError::NotFound(entity.clone()))?;
    if (&stored.source_id, stored.input_sha256, stored.started_at)
        != (&run.source_id, run.input_sha256, run.started_at)
    {
        return Err(StoreError::Integrity(format!(
            "{entity} cannot change its source, input or start time"
        )));
    }
    if stored.finished_at.is_some() {
        return Err(StoreError::Conflict {
            entity,
            expected: "open".to_owned(),
            found: "finished".to_owned(),
        });
    }
    sqlx::query(
        "UPDATE sync_run SET status = ?, processed = ?, skipped = ?, quarantined = ?, \
         unattached = ?, finished_at = ? \
         WHERE boundary_id = ? AND id = ? AND finished_at IS NULL",
    )
    .bind(run.status.as_str())
    .bind(int(run.processed)?)
    .bind(int(run.skipped)?)
    .bind(int(run.quarantined)?)
    .bind(int(run.unattached)?)
    .bind(run.finished_at.map(|t| t.to_string()))
    .bind(boundary.as_str())
    .bind(run.id.as_str())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// A purge may not remove content that a longer retention floor still covers:
/// custody content is never purged in P0, and neither is content that an
/// evidence link of a longer-lived class than the blob's names (INV-104, INV-97).
async fn require_purgeable(
    conn: &mut SqliteConnection,
    b: &str,
    blake3: &corro_model::Blake3Digest,
) -> StoreResult<()> {
    let Some(row) =
        sqlx::query("SELECT retention_class FROM blob WHERE boundary_id = ? AND blake3 = ?")
            .bind(b)
            .bind(blake3.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?
    else {
        return Err(StoreError::NotFound(format!("blob {blake3}")));
    };
    let class = codec::retention(&row, "retention_class")?;
    let rows = sqlx::query(
        "SELECT DISTINCT retention_class FROM evidence_link \
         WHERE boundary_id = ? AND content_blake3 = ? ORDER BY retention_class",
    )
    .bind(b)
    .bind(blake3.to_string())
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    let mut effective = class;
    for row in &rows {
        effective = effective.longer_lived(codec::retention(row, "retention_class")?);
    }
    if effective == corro_model::RetentionClass::Custody {
        return Err(rejected(format!(
            "blob {blake3} is custody content, which is never purged in P0"
        )));
    }
    if effective != class {
        return Err(rejected(format!(
            "blob {blake3} is {class} but evidence of class {effective} still needs it"
        )));
    }
    Ok(())
}

async fn replace_kev(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    unit: &mut UnitState,
    source_id: &str,
    catalog_version: &str,
    entries: Vec<corro_store::KevRecord>,
) -> StoreResult<()> {
    let b = boundary.as_str();
    require_live(&mut *conn, boundary, source_id, AdvisorySourceKind::Kev).await?;
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.catalog_version != catalog_version)
    {
        return Err(StoreError::Integrity(format!(
            "KEV entry {} is from catalogue {}, not {catalog_version}",
            entry.cve_id, entry.catalog_version
        )));
    }
    if let Some(current) = read::kev_version_in(&mut *conn, boundary).await?
        && current.as_str() >= catalog_version
    {
        return Err(rejected(format!(
            "KEV catalogue {catalog_version} is not newer than the stored {current}"
        )));
    }
    for entry in entries {
        sqlx::query(
            "INSERT INTO kev_entry (boundary_id, cve_id, date_added, catalog_version, source_id) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (boundary_id, cve_id) DO UPDATE \
             SET date_added = excluded.date_added, catalog_version = excluded.catalog_version, \
             source_id = excluded.source_id, removed_in = NULL",
        )
        .bind(b)
        .bind(entry.cve_id.as_str())
        .bind(entry.date_added.as_str())
        .bind(catalog_version)
        .bind(source_id)
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    }
    // Every listed row the new catalogue did not refresh has left it.
    let removed = sqlx::query(
        "UPDATE kev_entry SET removed_in = ? WHERE boundary_id = ? AND removed_in IS NULL \
         AND catalog_version < ? RETURNING cve_id",
    )
    .bind(catalog_version)
    .bind(b)
    .bind(catalog_version)
    .fetch_all(conn)
    .await
    .map_err(db_error)?;
    for row in &removed {
        unit.kev_removed.push(codec::text(row, "cve_id")?);
    }
    Ok(())
}

async fn require_live(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    source_id: &str,
    kind: AdvisorySourceKind,
) -> StoreResult<()> {
    let source = read::source_in(conn, boundary, source_id)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("advisory source {source_id}")))?;
    if source.kind != kind {
        return Err(rejected(format!(
            "advisory source {source_id} is {}, not {kind}",
            source.kind
        )));
    }
    if source.state != corro_store::SourceState::Live {
        return Err(rejected(format!(
            "advisory source {source_id} is {}; only live sources accept writes",
            source.state
        )));
    }
    Ok(())
}

async fn put_revision(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    unit: &UnitState,
    revision: AdvisoryRevisionRecord,
) -> StoreResult<()> {
    let b = boundary.as_str();
    require_live(
        &mut *conn,
        boundary,
        &revision.source_id,
        AdvisorySourceKind::Osv,
    )
    .await?;
    require_jcs("advisory document", &revision.doc_jcs)?;
    for affected in &revision.affected {
        require_jcs("affected ranges", &affected.ranges_jcs)?;
        require_jcs("affected versions", &affected.versions_jcs)?;
    }
    if sha256(revision.doc_jcs.as_bytes()) != revision.doc_sha256 {
        return Err(StoreError::Integrity(format!(
            "advisory {} does not match its hash",
            revision.advisory_id
        )));
    }
    // INV-21: the run that imports the revision reads the same source and has
    // not ended before this unit of work.
    let run = read::sync_run_in(&mut *conn, boundary, &revision.sync_run)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("sync run {}", revision.sync_run)))?;
    if run.source_id != revision.source_id {
        return Err(rejected(format!(
            "sync run {} imports source {}, not {}",
            run.id, run.source_id, revision.source_id
        )));
    }
    if run.finished_at.is_some() && !unit.created_sync_runs.contains(&run.id) {
        return Err(rejected(format!("sync run {} has ended", run.id)));
    }
    let existing = sqlx::query(
        "SELECT doc_sha256 FROM advisory_revision WHERE boundary_id = ? AND advisory_id = ? \
         AND modified = ?",
    )
    .bind(b)
    .bind(revision.advisory_id.as_str())
    .bind(revision.modified.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    if let Some(row) = existing {
        let found = codec::digest(&row, "doc_sha256")?;
        if found == revision.doc_sha256 {
            return Ok(());
        }
        return Err(StoreError::Conflict {
            entity: format!(
                "advisory {} modified {}",
                revision.advisory_id, revision.modified
            ),
            expected: revision.doc_sha256.to_string(),
            found: found.to_string(),
        });
    }
    // INV-23: a revision older than the newest stored one is refused here,
    // inside the write lock, whatever the importer read before.
    let newest = sqlx::query(
        "SELECT MAX(modified) AS newest FROM advisory_revision \
         WHERE boundary_id = ? AND advisory_id = ?",
    )
    .bind(b)
    .bind(revision.advisory_id.as_str())
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    if let Some(newest) = codec::opt_timestamp(&newest, "newest")?
        && revision.modified < newest
    {
        return Err(rejected(format!(
            "stale revision: advisory {} modified {} is older than the stored {newest}",
            revision.advisory_id, revision.modified
        )));
    }
    sqlx::query(
        "INSERT INTO advisory_revision (boundary_id, advisory_id, modified, source_id, doc_sha256, \
         doc_jcs, sync_run_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(b)
    .bind(revision.advisory_id.as_str())
    .bind(revision.modified.to_string())
    .bind(revision.source_id.as_str())
    .bind(revision.doc_sha256.to_string())
    .bind(revision.doc_jcs.as_str())
    .bind(revision.sync_run.as_str())
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    for affected in &revision.affected {
        sqlx::query(
            "INSERT INTO advisory_affected (boundary_id, advisory_id, doc_sha256, \
             ecosystem, package, ranges_jcs, versions_jcs) VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (boundary_id, advisory_id, doc_sha256, ecosystem, package) DO NOTHING",
        )
        .bind(b)
        .bind(revision.advisory_id.as_str())
        .bind(revision.doc_sha256.to_string())
        .bind(affected.ecosystem.as_str())
        .bind(affected.package.as_str())
        .bind(affected.ranges_jcs.as_str())
        .bind(affected.versions_jcs.as_str())
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    }
    for alias in &revision.aliases {
        sqlx::query(
            "INSERT INTO advisory_alias (boundary_id, advisory_id, alias) VALUES (?, ?, ?) \
             ON CONFLICT (boundary_id, advisory_id, alias) DO NOTHING",
        )
        .bind(b)
        .bind(revision.advisory_id.as_str())
        .bind(alias.as_str())
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn append_finding_history(
    conn: &mut SqliteConnection,
    boundary: &str,
    finding: &FindingId,
    version: u64,
    actor: &PrincipalId,
    event_kind: &str,
    from_status: Option<&str>,
    to_status: Option<&str>,
    detail_jcs: &str,
    at: UtcTimestamp,
) -> StoreResult<()> {
    let row = sqlx::query(
        "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM finding_history \
         WHERE boundary_id = ? AND finding_id = ?",
    )
    .bind(boundary)
    .bind(finding.as_str())
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    let next_seq = codec::uint(&row, "max_seq")? + 1;
    sqlx::query(
        "INSERT INTO finding_history (boundary_id, finding_id, seq, version, actor_id, \
         event_kind, from_status, to_status, detail_jcs, at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(boundary)
    .bind(finding.as_str())
    .bind(int(next_seq)?)
    .bind(int(version)?)
    .bind(actor.as_str())
    .bind(event_kind)
    .bind(from_status)
    .bind(to_status)
    .bind(detail_jcs)
    .bind(at.to_string())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn next_finding_assignment_seq(
    conn: &mut SqliteConnection,
    boundary: &str,
    finding: &FindingId,
) -> StoreResult<u64> {
    let row = sqlx::query(
        "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM finding_assignment \
         WHERE boundary_id = ? AND finding_id = ?",
    )
    .bind(boundary)
    .bind(finding.as_str())
    .fetch_one(conn)
    .await
    .map_err(db_error)?;
    Ok(codec::uint(&row, "max_seq")? + 1)
}

async fn insert_finding_comment(
    conn: &mut SqliteConnection,
    boundary: &str,
    comment: FindingCommentRecord,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO finding_comment (boundary_id, id, finding_id, author_id, body, created_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(boundary)
    .bind(comment.id.as_str())
    .bind(comment.finding.as_str())
    .bind(comment.author.as_str())
    .bind(comment.body.as_str())
    .bind(comment.created_at.to_string())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn insert_finding_retest(
    conn: &mut SqliteConnection,
    boundary: &str,
    retest: &FindingRetestRecord,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO finding_retest (boundary_id, id, finding_id, actor_id, outcome, \
         confidence_bps, evidence_seq, note, recorded_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(boundary)
    .bind(retest.id.as_str())
    .bind(retest.finding.as_str())
    .bind(retest.actor.as_str())
    .bind(retest.outcome.as_str())
    .bind(retest.confidence_bps.map(i64::from))
    .bind(retest.evidence_seq.map(int).transpose()?)
    .bind(retest.note.as_deref())
    .bind(retest.recorded_at.to_string())
    .execute(conn)
    .await
    .map_err(db_error)?;
    Ok(())
}
