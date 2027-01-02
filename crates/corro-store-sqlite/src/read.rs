//! Read queries. Every query filters on `boundary_id` and has an explicit
//! `ORDER BY`, so results never depend on physical row order.

use corro_model::{
    AuditLink, AuditOutcome, Blake3Digest, BoundaryId, ChainHead, Digest32, EngagementId, EpssPcm,
    EvidenceLink, FindingClass, FindingId, JobId, PrincipalId, RemediationStatus, RetentionClass,
    RetestOutcome, ScanRunId, SyncRunId, UtcTimestamp,
};
use corro_store::{
    AdvisoryAffected, AdvisoryRevisionRecord, AdvisorySourceKind, AdvisorySourceRecord,
    AffectedRevision, AupAcceptance, Blob, BoundaryMembershipRecord, BoundaryRecord,
    CatalogueVersions, ComponentEdge, ComponentRecord, CoverageEntry, CoverageStatus,
    CredentialKind, CredentialRecord, EngagementRecord, EpssRecord, EvidenceCheckpoint,
    FindingAssignmentRecord, FindingCommentRecord, FindingHistoryRecord, FindingRecord,
    FindingRetestRecord, FindingsCursor, FindingsPage, FindingsPageQuery, FindingsSort, JobKind,
    JobRecord, JobState, KevEntry, KevRecord, LegalHoldRecord, MatchStatus, MembershipStatus,
    OidcLinkRecord, PrincipalKind, PrincipalRecord, ProducerManifestRecord, RankingItem,
    RankingRecord, RetentionPolicyRecord, RevisionHead, Role, ScanRunRecord, ScanStatus,
    SourceState, SourceStatus, StoreError, StoreResult, SyncCursorRecord, SyncEventRecord,
    SyncRunRecord, SyncStatus, VulnMatch,
};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnection, SqlitePool, SqliteRow};

use crate::codec::{self, db_error};

fn integrity(detail: impl std::fmt::Display) -> StoreError {
    StoreError::Integrity(detail.to_string())
}

pub(crate) fn boundary_row(row: &SqliteRow) -> StoreResult<BoundaryRecord> {
    Ok(BoundaryRecord {
        id: codec::boundary_id(row, "id")?,
        kind: codec::text(row, "kind")?,
        install_key_fp: codec::text(row, "install_key_fp")?,
        created_at: codec::timestamp(row, "created_at")?,
    })
}

pub(crate) async fn list_boundaries(pool: &SqlitePool) -> StoreResult<Vec<BoundaryRecord>> {
    let rows = sqlx::query("SELECT id, kind, install_key_fp, created_at FROM boundary ORDER BY id")
        .fetch_all(pool)
        .await
        .map_err(db_error)?;
    rows.iter().map(boundary_row).collect()
}

pub(crate) async fn get_boundary(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Option<BoundaryRecord>> {
    let row = sqlx::query("SELECT id, kind, install_key_fp, created_at FROM boundary WHERE id = ?")
        .bind(boundary.as_str())
        .fetch_optional(pool)
        .await
        .map_err(db_error)?;
    row.as_ref().map(boundary_row).transpose()
}

fn head_row(row: &SqliteRow) -> StoreResult<ChainHead> {
    Ok(ChainHead {
        seq: codec::uint(row, "seq")?,
        link_hash: codec::digest(row, "link_hash")?,
    })
}

pub(crate) async fn audit_head_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
) -> StoreResult<Option<ChainHead>> {
    let row = sqlx::query(
        "SELECT seq, link_hash FROM audit_link WHERE boundary_id = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(boundary.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(head_row).transpose()
}

fn audit_row(row: &SqliteRow) -> StoreResult<AuditLink> {
    let details = codec::jcs_value(row, "details_jcs")?;
    Ok(AuditLink {
        boundary: codec::boundary_id(row, "boundary_id")?,
        seq: codec::uint(row, "seq")?,
        prev: codec::digest(row, "prev")?,
        at: codec::timestamp(row, "at")?,
        actor: codec::principal_id(row, "actor")?,
        action: codec::text(row, "action")?,
        subject: codec::text(row, "subject")?,
        outcome: codec::named(row, "outcome", AuditOutcome::parse)?,
        reason: codec::opt_text(row, "reason")?,
        details,
        link_hash: codec::digest(row, "link_hash")?,
    })
}

pub(crate) async fn audit_links(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    from_seq: u64,
    limit: u32,
) -> StoreResult<Vec<AuditLink>> {
    let rows = sqlx::query(
        "SELECT boundary_id, seq, prev, at, actor, action, subject, outcome, reason, details_jcs, \
         link_hash FROM audit_link WHERE boundary_id = ? AND seq >= ? ORDER BY seq LIMIT ?",
    )
    .bind(boundary.as_str())
    .bind(codec::int(from_seq)?)
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(audit_row).collect()
}

pub(crate) async fn audit_links_by_action(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    action: &str,
) -> StoreResult<Vec<AuditLink>> {
    let rows = sqlx::query(
        "SELECT boundary_id, seq, prev, at, actor, action, subject, outcome, reason, details_jcs, \
         link_hash FROM audit_link WHERE boundary_id = ? AND action = ? ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(action)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(audit_row).collect()
}

pub(crate) async fn checkpoint_audit_seq(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    seq: u64,
    link_hash: &Digest32,
) -> StoreResult<Option<u64>> {
    let rows = sqlx::query(
        "SELECT seq, details_jcs FROM audit_link \
         WHERE boundary_id = ? AND action = 'evidence.checkpoint' AND subject = ? \
         ORDER BY seq DESC",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let expected_hash = link_hash.to_string();
    for row in &rows {
        let details = codec::jcs_value(row, "details_jcs")?;
        if details["seq"].as_u64() == Some(seq)
            && details["link_hash"].as_str() == Some(expected_hash.as_str())
        {
            return Ok(Some(codec::uint(row, "seq")?));
        }
    }
    Ok(None)
}

pub(crate) async fn evidence_head_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Option<ChainHead>> {
    let row = sqlx::query(
        "SELECT seq, link_hash FROM evidence_link WHERE boundary_id = ? AND engagement_id = ? \
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(head_row).transpose()
}

macro_rules! evidence_columns {
    () => {
        "boundary_id, engagement_id, seq, prev, content_sha256, \
    content_blake3, content_type, size, captured_at, producer, retention_class, idempotency_key, \
    link_hash"
    };
}

fn evidence_row(row: &SqliteRow) -> StoreResult<EvidenceLink> {
    Ok(EvidenceLink {
        boundary: codec::boundary_id(row, "boundary_id")?,
        engagement: codec::engagement_id(row, "engagement_id")?,
        seq: codec::uint(row, "seq")?,
        prev: codec::digest(row, "prev")?,
        content_sha256: codec::digest(row, "content_sha256")?,
        content_blake3: codec::blake3(row, "content_blake3")?,
        content_type: codec::text(row, "content_type")?,
        size: codec::uint(row, "size")?,
        captured_at: codec::timestamp(row, "captured_at")?,
        producer: codec::text(row, "producer")?,
        retention_class: codec::retention(row, "retention_class")?,
        idempotency_key: codec::text(row, "idempotency_key")?,
        link_hash: codec::digest(row, "link_hash")?,
    })
}

pub(crate) async fn evidence_links(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    from_seq: u64,
    limit: u32,
) -> StoreResult<Vec<EvidenceLink>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        evidence_columns!(),
        " FROM evidence_link WHERE boundary_id = ? AND engagement_id = ? \
         AND seq >= ? ORDER BY seq LIMIT ?"
    ))
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .bind(codec::int(from_seq)?)
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(evidence_row).collect()
}

pub(crate) async fn evidence_link_by_key(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    idempotency_key: &str,
) -> StoreResult<Option<EvidenceLink>> {
    let mut conn = pool.acquire().await.map_err(db_error)?;
    evidence_link_by_key_in(&mut conn, boundary, engagement, idempotency_key).await
}

pub(crate) async fn evidence_link_by_key_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
    idempotency_key: &str,
) -> StoreResult<Option<EvidenceLink>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        evidence_columns!(),
        " FROM evidence_link WHERE boundary_id = ? AND engagement_id = ? \
         AND idempotency_key = ?"
    ))
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .bind(idempotency_key)
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(evidence_row).transpose()
}

fn checkpoint_row(row: &SqliteRow) -> StoreResult<EvidenceCheckpoint> {
    Ok(EvidenceCheckpoint {
        engagement: codec::engagement_id(row, "engagement_id")?,
        seq: codec::uint(row, "seq")?,
        link_hash: codec::digest(row, "link_hash")?,
        signer_fp: codec::text(row, "signer_fp")?,
        signature: codec::bytes(row, "signature")?,
        created_at: codec::timestamp(row, "created_at")?,
    })
}

pub(crate) async fn latest_evidence_checkpoint(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Option<EvidenceCheckpoint>> {
    let row = sqlx::query(
        "SELECT engagement_id, seq, link_hash, signer_fp, signature, created_at \
         FROM evidence_checkpoint WHERE boundary_id = ? AND engagement_id = ? \
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref().map(checkpoint_row).transpose()
}

pub(crate) async fn evidence_checkpoints(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<EvidenceCheckpoint>> {
    let rows = sqlx::query(
        "SELECT engagement_id, seq, link_hash, signer_fp, signature, created_at \
         FROM evidence_checkpoint WHERE boundary_id = ? AND engagement_id = ? \
         ORDER BY seq DESC",
    )
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(checkpoint_row).collect()
}

pub(crate) async fn evidence_links_for_blob(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    blake3: &Blake3Digest,
) -> StoreResult<Vec<(EngagementId, u64)>> {
    let rows = sqlx::query(
        "SELECT engagement_id, seq FROM evidence_link \
         WHERE boundary_id = ? AND content_blake3 = ? ORDER BY engagement_id, seq",
    )
    .bind(boundary.as_str())
    .bind(blake3.to_string())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok((
                codec::engagement_id(row, "engagement_id")?,
                codec::uint(row, "seq")?,
            ))
        })
        .collect()
}

pub(crate) async fn get_blob(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    blake3: &Blake3Digest,
) -> StoreResult<Option<Blob>> {
    let row = sqlx::query(
        "SELECT blake3, sha256, size, content, retention_class, created_at, purged_at \
         FROM blob WHERE boundary_id = ? AND blake3 = ?",
    )
    .bind(boundary.as_str())
    .bind(blake3.to_string())
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| {
            Ok(Blob {
                blake3: codec::blake3(row, "blake3")?,
                sha256: codec::digest(row, "sha256")?,
                size: codec::uint(row, "size")?,
                content: codec::opt_bytes(row, "content")?,
                retention_class: codec::retention(row, "retention_class")?,
                created_at: codec::timestamp(row, "created_at")?,
                purged_at: codec::opt_timestamp(row, "purged_at")?,
            })
        })
        .transpose()
}

pub(crate) async fn retention_due(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    class: RetentionClass,
    created_before: UtcTimestamp,
) -> StoreResult<Vec<Blake3Digest>> {
    // Content that an evidence link of a longer-lived class names is not due
    // under this class's floor (INV-104).
    let longer: Vec<RetentionClass> = RetentionClass::ALL
        .into_iter()
        .filter(|other| other.floor_rank() > class.floor_rank())
        .collect();
    let mut sql = String::from(
        "SELECT blake3 FROM blob WHERE boundary_id = ? AND retention_class = ? \
         AND created_at < ? AND purged_at IS NULL",
    );
    if !longer.is_empty() {
        let placeholders = vec!["?"; longer.len()].join(", ");
        sql.push_str(&format!(
            " AND NOT EXISTS (SELECT 1 FROM evidence_link l WHERE l.boundary_id = blob.boundary_id \
             AND l.content_blake3 = blob.blake3 AND l.retention_class IN ({placeholders}))"
        ));
    }
    sql.push_str(" ORDER BY blake3");
    // The text is fixed fragments and `?` placeholders only; every value is bound.
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(boundary.as_str())
        .bind(class.as_str())
        .bind(created_before.to_string());
    for other in &longer {
        query = query.bind(other.as_str());
    }
    let rows = query.fetch_all(pool).await.map_err(db_error)?;
    rows.iter()
        .map(|row| codec::blake3(row, "blake3"))
        .collect()
}

pub(crate) async fn principals(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<PrincipalRecord>> {
    let rows = sqlx::query(
        "SELECT id, kind, display_name, created_at FROM principal WHERE boundary_id = ? ORDER BY id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(PrincipalRecord {
                id: codec::principal_id(row, "id")?,
                kind: codec::named(row, "kind", PrincipalKind::parse)?,
                display_name: codec::text(row, "display_name")?,
                created_at: codec::timestamp(row, "created_at")?,
            })
        })
        .collect()
}

pub(crate) async fn credential(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    key_sha256: &Digest32,
) -> StoreResult<Option<CredentialRecord>> {
    let row = sqlx::query(
        "SELECT key_sha256, principal_id, kind, created_at, revoked_at FROM credential \
         WHERE boundary_id = ? AND key_sha256 = ?",
    )
    .bind(boundary.as_str())
    .bind(key_sha256.to_string())
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| {
            Ok(CredentialRecord {
                key_sha256: codec::digest(row, "key_sha256")?,
                principal: codec::principal_id(row, "principal_id")?,
                kind: codec::named(row, "kind", CredentialKind::parse)?,
                created_at: codec::timestamp(row, "created_at")?,
                revoked_at: codec::opt_timestamp(row, "revoked_at")?,
            })
        })
        .transpose()
}

pub(crate) async fn role_bindings(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    principal: &PrincipalId,
) -> StoreResult<Vec<Role>> {
    let rows = sqlx::query(
        "SELECT role FROM role_binding WHERE boundary_id = ? AND principal_id = ? ORDER BY role",
    )
    .bind(boundary.as_str())
    .bind(principal.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let mut roles = rows
        .iter()
        .map(|row| codec::named(row, "role", Role::parse))
        .collect::<StoreResult<Vec<Role>>>()?;
    roles.sort();
    Ok(roles)
}

pub(crate) async fn aup_acceptances(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    principal: &PrincipalId,
) -> StoreResult<Vec<AupAcceptance>> {
    let rows = sqlx::query(
        "SELECT principal_id, aup_version, aup_sha256, accepted_at FROM aup_acceptance \
         WHERE boundary_id = ? AND principal_id = ? ORDER BY aup_version",
    )
    .bind(boundary.as_str())
    .bind(principal.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(AupAcceptance {
                principal: codec::principal_id(row, "principal_id")?,
                aup_version: codec::text(row, "aup_version")?,
                aup_sha256: codec::digest(row, "aup_sha256")?,
                accepted_at: codec::timestamp(row, "accepted_at")?,
            })
        })
        .collect()
}

macro_rules! engagement_columns {
    () => {
        "id, slug, status, version, policy_jcs, policy_sha256, created_at, archived_at"
    };
}

fn engagement_row(row: &SqliteRow) -> StoreResult<EngagementRecord> {
    Ok(EngagementRecord {
        id: codec::engagement_id(row, "id")?,
        slug: codec::text(row, "slug")?,
        status: codec::engagement_status(row, "status")?,
        version: codec::uint(row, "version")?,
        policy_jcs: codec::jcs_text(row, "policy_jcs")?,
        policy_sha256: codec::digest(row, "policy_sha256")?,
        created_at: codec::timestamp(row, "created_at")?,
        archived_at: codec::opt_timestamp(row, "archived_at")?,
    })
}

pub(crate) async fn get_engagement_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Option<EngagementRecord>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        engagement_columns!(),
        " FROM engagement WHERE boundary_id = ? AND id = ?"
    ))
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(engagement_row).transpose()
}

pub(crate) async fn list_engagements(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<EngagementRecord>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        engagement_columns!(),
        " FROM engagement WHERE boundary_id = ? ORDER BY slug"
    ))
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(engagement_row).collect()
}

macro_rules! scan_run_columns {
    () => {
        "id, engagement_id, ordinal, target, status, admitted_at, \
    finished_at, run_manifest_sha256, coverage_status"
    };
}

fn scan_run_row(row: &SqliteRow) -> StoreResult<ScanRunRecord> {
    Ok(ScanRunRecord {
        id: codec::scan_run_id(row, "id")?,
        engagement: codec::engagement_id(row, "engagement_id")?,
        ordinal: codec::uint(row, "ordinal")?,
        target: codec::text(row, "target")?,
        status: codec::named(row, "status", ScanStatus::parse)?,
        admitted_at: codec::timestamp(row, "admitted_at")?,
        finished_at: codec::opt_timestamp(row, "finished_at")?,
        run_manifest_sha256: codec::opt_digest(row, "run_manifest_sha256")?,
        coverage_status: codec::opt_text(row, "coverage_status")?
            .map(|text| {
                CoverageStatus::parse(&text)
                    .ok_or_else(|| integrity(format!("coverage status {text:?}")))
            })
            .transpose()?,
    })
}

pub(crate) async fn scan_run(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Option<ScanRunRecord>> {
    let mut conn = pool.acquire().await.map_err(db_error)?;
    scan_run_in(&mut conn, boundary, scan_run).await
}

pub(crate) async fn scan_run_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Option<ScanRunRecord>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        scan_run_columns!(),
        " FROM scan_run WHERE boundary_id = ? AND id = ?"
    ))
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(scan_run_row).transpose()
}

pub(crate) async fn scan_runs(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<ScanRunRecord>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        scan_run_columns!(),
        " FROM scan_run WHERE boundary_id = ? AND engagement_id = ? \
         ORDER BY ordinal"
    ))
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(scan_run_row).collect()
}

pub(crate) async fn producer_manifests(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Vec<ProducerManifestRecord>> {
    let rows = sqlx::query(
        "SELECT producer, manifest_jcs, sha256 FROM producer_manifest \
         WHERE boundary_id = ? AND scan_run_id = ? ORDER BY producer",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(ProducerManifestRecord {
                producer: codec::text(row, "producer")?,
                manifest_jcs: codec::jcs_text(row, "manifest_jcs")?,
                sha256: codec::digest(row, "sha256")?,
            })
        })
        .collect()
}

pub(crate) async fn components(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Vec<ComponentRecord>> {
    let rows = sqlx::query(
        "SELECT purl, checksum, scope, source_paths_jcs FROM component \
         WHERE boundary_id = ? AND scan_run_id = ? ORDER BY purl",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(ComponentRecord {
                purl: codec::purl(row, "purl")?,
                checksum: codec::opt_text(row, "checksum")?,
                scope: codec::opt_text(row, "scope")?,
                source_paths: codec::string_list(row, "source_paths_jcs")?,
            })
        })
        .collect()
}

pub(crate) async fn component_edges(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Vec<ComponentEdge>> {
    let rows = sqlx::query(
        "SELECT parent, child FROM component_edge WHERE boundary_id = ? AND scan_run_id = ? \
         ORDER BY parent, child",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(ComponentEdge {
                parent: codec::purl(row, "parent")?,
                child: codec::purl(row, "child")?,
            })
        })
        .collect()
}

pub(crate) async fn coverage(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Vec<CoverageEntry>> {
    let rows = sqlx::query(
        "SELECT dimension, subject, reason, status FROM coverage_entry \
         WHERE boundary_id = ? AND scan_run_id = ? ORDER BY dimension, subject, reason",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(CoverageEntry {
                dimension: codec::text(row, "dimension")?,
                subject: codec::text(row, "subject")?,
                reason: codec::text(row, "reason")?,
                status: codec::text(row, "status")?,
            })
        })
        .collect()
}

pub(crate) async fn matches(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Vec<VulnMatch>> {
    let rows = sqlx::query(
        "SELECT dedup_key, winner_id, withheld_aliases_jcs, purl, status FROM vuln_match \
         WHERE boundary_id = ? AND scan_run_id = ? ORDER BY dedup_key",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(VulnMatch {
                dedup_key: codec::text(row, "dedup_key")?,
                winner_id: codec::text(row, "winner_id")?,
                withheld_aliases: codec::string_list(row, "withheld_aliases_jcs")?,
                purl: codec::purl(row, "purl")?,
                status: codec::named(row, "status", MatchStatus::parse)?,
            })
        })
        .collect()
}

macro_rules! finding_columns {
    () => {
        "id, engagement_id, dedup_key, kind, status, first_seen_run, last_seen_run, version, \
         class, remediation_status, reopen_count, assignee_id, proposed_by, proposed_by_machine, \
         confirmed_by, confirmed_confidence_bps, priority_score, updated_at"
    };
}

fn finding_row(row: &SqliteRow) -> StoreResult<FindingRecord> {
    let bps = row
        .try_get::<Option<i64>, _>("confirmed_confidence_bps")
        .map_err(|e| integrity(format!("confirmed_confidence_bps: {e}")))?
        .map(|v| u16::try_from(v).map_err(|e| integrity(format!("confirmed_confidence_bps: {e}"))))
        .transpose()?;
    let proposed_by_machine = codec::uint(row, "proposed_by_machine")? != 0;
    let reopen_count = codec::uint32(row, "reopen_count")?;
    let priority_score = u8::try_from(codec::uint(row, "priority_score")?).map_err(integrity)?;
    Ok(FindingRecord {
        id: codec::finding_id(row, "id")?,
        engagement: codec::engagement_id(row, "engagement_id")?,
        dedup_key: codec::text(row, "dedup_key")?,
        kind: codec::text(row, "kind")?,
        status: codec::text(row, "status")?,
        first_seen_run: codec::scan_run_id(row, "first_seen_run")?,
        last_seen_run: codec::scan_run_id(row, "last_seen_run")?,
        version: codec::uint(row, "version")?,
        class: codec::named(row, "class", FindingClass::parse)?,
        remediation_status: codec::named(row, "remediation_status", RemediationStatus::parse)?,
        reopen_count,
        assignee: codec::opt_principal_id(row, "assignee_id")?,
        proposed_by: codec::opt_principal_id(row, "proposed_by")?,
        proposed_by_machine,
        confirmed_by: codec::opt_principal_id(row, "confirmed_by")?,
        confirmed_confidence_bps: bps,
        priority_score,
        updated_at: codec::opt_timestamp(row, "updated_at")?,
    })
}

pub(crate) async fn findings(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> StoreResult<Vec<FindingRecord>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        finding_columns!(),
        " FROM finding WHERE boundary_id = ? AND engagement_id = ? \
         ORDER BY dedup_key"
    ))
    .bind(boundary.as_str())
    .bind(engagement.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(finding_row).collect()
}

pub(crate) async fn list_findings_page(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    query: &FindingsPageQuery,
) -> StoreResult<FindingsPage> {
    let limit = query.limit.clamp(1, 200);
    let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(concat!(
        "SELECT ",
        finding_columns!(),
        " FROM finding WHERE boundary_id = "
    ));
    qb.push_bind(boundary.as_str());
    if let Some(eng) = &query.engagement {
        qb.push(" AND engagement_id = ").push_bind(eng.as_str());
    }
    if let Some(st) = &query.status {
        qb.push(" AND status = ").push_bind(st.as_str());
    }
    if let Some(rem) = &query.remediation_status {
        qb.push(" AND remediation_status = ")
            .push_bind(rem.as_str());
    }
    if let Some(assignee) = &query.assignee {
        qb.push(" AND assignee_id = ").push_bind(assignee.as_str());
    }
    if let Some(cursor) = &query.cursor {
        match cursor {
            FindingsCursor::Priority { priority_score, id } => {
                let p = i64::from(*priority_score);
                qb.push(" AND (priority_score < ")
                    .push_bind(p)
                    .push(" OR (priority_score = ")
                    .push_bind(p)
                    .push(" AND id > ")
                    .push_bind(id.as_str())
                    .push("))");
            }
            FindingsCursor::Status { status, id } => {
                qb.push(" AND (status > ")
                    .push_bind(status.as_str())
                    .push(" OR (status = ")
                    .push_bind(status.as_str())
                    .push(" AND id > ")
                    .push_bind(id.as_str())
                    .push("))");
            }
            FindingsCursor::Id(id) => {
                qb.push(" AND id > ").push_bind(id.as_str());
            }
        }
    }
    match query.sort {
        FindingsSort::Priority => qb.push(" ORDER BY priority_score DESC, id ASC"),
        FindingsSort::Status => qb.push(" ORDER BY status ASC, id ASC"),
        FindingsSort::Id => qb.push(" ORDER BY id ASC"),
    };
    qb.push(" LIMIT ").push_bind((limit + 1) as i64);

    let rows = qb.build().fetch_all(pool).await.map_err(db_error)?;
    let mut items: Vec<FindingRecord> = rows.iter().map(finding_row).collect::<StoreResult<_>>()?;
    let has_more = items.len() > limit;
    items.truncate(limit);
    Ok(FindingsPage { items, has_more })
}

pub(crate) async fn finding_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Option<FindingRecord>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        finding_columns!(),
        " FROM finding WHERE boundary_id = ? AND id = ?"
    ))
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(finding_row).transpose()
}

pub(crate) async fn finding(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Option<FindingRecord>> {
    let mut conn = pool.acquire().await.map_err(db_error)?;
    finding_in(&mut conn, boundary, finding).await
}

pub(crate) async fn finding_history(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<FindingHistoryRecord>> {
    let rows = sqlx::query(
        "SELECT finding_id, seq, version, actor_id, event_kind, from_status, to_status, \
         detail_jcs, at FROM finding_history \
         WHERE boundary_id = ? AND finding_id = ? ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(FindingHistoryRecord {
                finding: codec::finding_id(row, "finding_id")?,
                seq: codec::uint(row, "seq")?,
                version: codec::uint(row, "version")?,
                actor: codec::principal_id(row, "actor_id")?,
                event_kind: codec::text(row, "event_kind")?,
                from_status: codec::opt_text(row, "from_status")?,
                to_status: codec::opt_text(row, "to_status")?,
                detail_jcs: codec::jcs_text(row, "detail_jcs")?,
                at: codec::timestamp(row, "at")?,
            })
        })
        .collect()
}

pub(crate) async fn finding_comments(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<FindingCommentRecord>> {
    let rows = sqlx::query(
        "SELECT id, finding_id, author_id, body, created_at FROM finding_comment \
         WHERE boundary_id = ? AND finding_id = ? ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(FindingCommentRecord {
                id: codec::finding_comment_id(row, "id")?,
                finding: codec::finding_id(row, "finding_id")?,
                author: codec::principal_id(row, "author_id")?,
                body: codec::text(row, "body")?,
                created_at: codec::timestamp(row, "created_at")?,
            })
        })
        .collect()
}

pub(crate) async fn finding_retests(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<FindingRetestRecord>> {
    let rows = sqlx::query(
        "SELECT id, finding_id, actor_id, outcome, confidence_bps, evidence_seq, note, recorded_at \
         FROM finding_retest WHERE boundary_id = ? AND finding_id = ? ORDER BY recorded_at, id",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            let confidence_bps = row
                .try_get::<Option<i64>, _>("confidence_bps")
                .map_err(|e| integrity(format!("confidence_bps: {e}")))?
                .map(|v| u16::try_from(v).map_err(|e| integrity(format!("confidence_bps: {e}"))))
                .transpose()?;
            let evidence_seq = row
                .try_get::<Option<i64>, _>("evidence_seq")
                .map_err(|e| integrity(format!("evidence_seq: {e}")))?
                .map(|v| u64::try_from(v).map_err(|e| integrity(format!("evidence_seq: {e}"))))
                .transpose()?;
            Ok(FindingRetestRecord {
                id: codec::finding_retest_id(row, "id")?,
                finding: codec::finding_id(row, "finding_id")?,
                actor: codec::principal_id(row, "actor_id")?,
                outcome: codec::named(row, "outcome", RetestOutcome::parse)?,
                confidence_bps,
                evidence_seq,
                note: codec::opt_text(row, "note")?,
                recorded_at: codec::timestamp(row, "recorded_at")?,
            })
        })
        .collect()
}

pub(crate) async fn finding_assignments(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    finding: &FindingId,
) -> StoreResult<Vec<FindingAssignmentRecord>> {
    let rows = sqlx::query(
        "SELECT finding_id, seq, assignee_id, assigned_by, assigned_at FROM finding_assignment \
         WHERE boundary_id = ? AND finding_id = ? ORDER BY seq",
    )
    .bind(boundary.as_str())
    .bind(finding.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(FindingAssignmentRecord {
                finding: codec::finding_id(row, "finding_id")?,
                seq: codec::uint(row, "seq")?,
                assignee: codec::opt_principal_id(row, "assignee_id")?,
                assigned_by: codec::principal_id(row, "assigned_by")?,
                assigned_at: codec::timestamp(row, "assigned_at")?,
            })
        })
        .collect()
}

pub(crate) async fn ranking(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    scan_run: &ScanRunId,
) -> StoreResult<Option<RankingRecord>> {
    // F20: read head and items from one snapshot.
    let mut tx = pool.begin().await.map_err(db_error)?;
    let Some(head) = sqlx::query(
        "SELECT scan_run_id, policy_id, policy_version, policy_sha256, ordering_coverage_jcs \
         FROM ranking_run WHERE boundary_id = ? AND scan_run_id = ?",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    else {
        tx.commit().await.map_err(db_error)?;
        return Ok(None);
    };
    let rows = sqlx::query(
        "SELECT finding_id, position, tier, explanation_jcs FROM ranking \
         WHERE boundary_id = ? AND scan_run_id = ? ORDER BY position",
    )
    .bind(boundary.as_str())
    .bind(scan_run.as_str())
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let items = rows
        .iter()
        .map(|row| {
            Ok(RankingItem {
                finding: codec::finding_id(row, "finding_id")?,
                position: codec::uint32(row, "position")?,
                tier: u8::try_from(codec::uint(row, "tier")?).map_err(integrity)?,
                explanation_jcs: codec::jcs_text(row, "explanation_jcs")?,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    Ok(Some(RankingRecord {
        scan_run: codec::scan_run_id(&head, "scan_run_id")?,
        policy_id: codec::text(&head, "policy_id")?,
        policy_version: codec::uint32(&head, "policy_version")?,
        policy_sha256: codec::digest(&head, "policy_sha256")?,
        ordering_coverage_jcs: codec::jcs_text(&head, "ordering_coverage_jcs")?,
        items,
    }))
}

fn source_row(row: &SqliteRow) -> StoreResult<AdvisorySourceRecord> {
    Ok(AdvisorySourceRecord {
        id: codec::text(row, "id")?,
        kind: codec::named(row, "kind", AdvisorySourceKind::parse)?,
        ecosystem: codec::opt_text(row, "ecosystem")?,
        state: codec::named(row, "state", SourceState::parse)?,
    })
}

pub(crate) async fn advisory_sources(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<AdvisorySourceRecord>> {
    let rows = sqlx::query(
        "SELECT id, kind, ecosystem, state FROM advisory_source WHERE boundary_id = ? ORDER BY id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(source_row).collect()
}

pub(crate) async fn source_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    source_id: &str,
) -> StoreResult<Option<AdvisorySourceRecord>> {
    let row = sqlx::query(
        "SELECT id, kind, ecosystem, state FROM advisory_source WHERE boundary_id = ? AND id = ?",
    )
    .bind(boundary.as_str())
    .bind(source_id)
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(source_row).transpose()
}

fn affected_row(row: &SqliteRow) -> StoreResult<AdvisoryAffected> {
    Ok(AdvisoryAffected {
        ecosystem: codec::text(row, "ecosystem")?,
        package: codec::text(row, "package")?,
        ranges_jcs: codec::jcs_text(row, "ranges_jcs")?,
        versions_jcs: codec::jcs_text(row, "versions_jcs")?,
    })
}

pub(crate) async fn advisory_affected(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    ecosystem: &str,
    package: &str,
) -> StoreResult<Vec<AffectedRevision>> {
    let rows = sqlx::query(
        "SELECT r.advisory_id, r.modified, r.source_id, r.doc_sha256, \
         a.ecosystem, a.package, a.ranges_jcs, a.versions_jcs \
         FROM advisory_affected a JOIN advisory_revision r \
         ON r.boundary_id = a.boundary_id AND r.advisory_id = a.advisory_id \
         AND r.doc_sha256 = a.doc_sha256 \
         WHERE a.boundary_id = ? AND a.ecosystem = ? AND a.package = ? \
         ORDER BY r.advisory_id, r.modified, r.doc_sha256",
    )
    .bind(boundary.as_str())
    .bind(ecosystem)
    .bind(package)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(AffectedRevision {
                advisory_id: codec::text(row, "advisory_id")?,
                modified: codec::timestamp(row, "modified")?,
                source_id: codec::text(row, "source_id")?,
                doc_sha256: codec::digest(row, "doc_sha256")?,
                affected: affected_row(row)?,
            })
        })
        .collect()
}

pub(crate) async fn advisory_revisions(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    advisory_id: &str,
) -> StoreResult<Vec<AdvisoryRevisionRecord>> {
    // F20: read revisions, advisory-wide alias union, and affected rows from one snapshot.
    let mut tx = pool.begin().await.map_err(db_error)?;
    let rows = sqlx::query(
        "SELECT advisory_id, modified, source_id, doc_sha256, doc_jcs, sync_run_id \
         FROM advisory_revision WHERE boundary_id = ? AND advisory_id = ? ORDER BY modified",
    )
    .bind(boundary.as_str())
    .bind(advisory_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    let alias_rows = sqlx::query(
        "SELECT alias FROM advisory_alias WHERE boundary_id = ? AND advisory_id = ? ORDER BY alias",
    )
    .bind(boundary.as_str())
    .bind(advisory_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    let aliases: Vec<String> = alias_rows
        .iter()
        .map(|row| codec::text(row, "alias"))
        .collect::<StoreResult<_>>()?;
    let mut revisions = Vec::with_capacity(rows.len());
    for row in &rows {
        let doc_sha256 = codec::digest(row, "doc_sha256")?;
        let affected_rows = sqlx::query(
            "SELECT ecosystem, package, ranges_jcs, versions_jcs FROM advisory_affected \
             WHERE boundary_id = ? AND advisory_id = ? AND doc_sha256 = ? \
             ORDER BY ecosystem, package",
        )
        .bind(boundary.as_str())
        .bind(advisory_id)
        .bind(doc_sha256.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        revisions.push(AdvisoryRevisionRecord {
            advisory_id: codec::text(row, "advisory_id")?,
            modified: codec::timestamp(row, "modified")?,
            source_id: codec::text(row, "source_id")?,
            doc_sha256,
            doc_jcs: codec::jcs_text(row, "doc_jcs")?,
            sync_run: codec::sync_run_id(row, "sync_run_id")?,
            affected: affected_rows
                .iter()
                .map(affected_row)
                .collect::<StoreResult<_>>()?,
            aliases: aliases.clone(),
        });
    }
    tx.commit().await.map_err(db_error)?;
    Ok(revisions)
}

pub(crate) async fn advisory_aliases(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    advisory_id: &str,
) -> StoreResult<Vec<String>> {
    let rows = sqlx::query(
        "SELECT alias FROM advisory_alias WHERE boundary_id = ? AND advisory_id = ? ORDER BY alias",
    )
    .bind(boundary.as_str())
    .bind(advisory_id)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(|row| codec::text(row, "alias")).collect()
}

pub(crate) async fn kev(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    cve_id: &str,
) -> StoreResult<Option<KevRecord>> {
    let row = sqlx::query(
        "SELECT cve_id, date_added, catalog_version FROM kev_entry \
         WHERE boundary_id = ? AND cve_id = ? AND removed_in IS NULL",
    )
    .bind(boundary.as_str())
    .bind(cve_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref().map(kev_row).transpose()
}

fn kev_row(row: &SqliteRow) -> StoreResult<KevRecord> {
    Ok(KevRecord {
        cve_id: codec::text(row, "cve_id")?,
        date_added: codec::text(row, "date_added")?,
        catalog_version: codec::text(row, "catalog_version")?,
    })
}

pub(crate) async fn kev_entries(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<KevEntry>> {
    let rows = sqlx::query(
        "SELECT cve_id, date_added, catalog_version, removed_in FROM kev_entry \
         WHERE boundary_id = ? ORDER BY cve_id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(KevEntry {
                record: kev_row(row)?,
                removed_in: codec::opt_text(row, "removed_in")?,
            })
        })
        .collect()
}

/// The newest KEV catalogue version stored, counting versions that only removed entries.
pub(crate) async fn kev_version_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
) -> StoreResult<Option<String>> {
    let row = sqlx::query(
        "SELECT MAX(version) AS version FROM ( \
         SELECT catalog_version AS version FROM kev_entry WHERE boundary_id = ? \
         UNION ALL SELECT removed_in FROM kev_entry WHERE boundary_id = ? AND removed_in IS NOT NULL)",
    )
    .bind(boundary.as_str())
    .bind(boundary.as_str())
    .fetch_one(conn)
    .await
    .map_err(db_error)?;
    codec::opt_text(&row, "version")
}

pub(crate) async fn catalogue_versions(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<CatalogueVersions> {
    // One read transaction, so both values come from the same snapshot.
    let mut tx = pool.begin().await.map_err(db_error)?;
    let kev_catalog_version = kev_version_in(&mut tx, boundary).await?;
    let row = sqlx::query("SELECT MAX(score_date) AS date FROM epss_score WHERE boundary_id = ?")
        .bind(boundary.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
    let epss_score_date = codec::opt_text(&row, "date")?;
    tx.commit().await.map_err(db_error)?;
    Ok(CatalogueVersions {
        kev_catalog_version,
        epss_score_date,
    })
}

pub(crate) async fn newest_revisions(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    source_id: &str,
) -> StoreResult<Vec<RevisionHead>> {
    let rows = sqlx::query(
        "SELECT r.advisory_id, r.modified, r.doc_sha256 FROM advisory_revision r \
         WHERE r.boundary_id = ? AND r.advisory_id IN ( \
           SELECT advisory_id FROM advisory_revision WHERE boundary_id = ? AND source_id = ?) \
         AND r.modified = (SELECT MAX(m.modified) FROM advisory_revision m \
           WHERE m.boundary_id = r.boundary_id AND m.advisory_id = r.advisory_id) \
         ORDER BY r.advisory_id",
    )
    .bind(boundary.as_str())
    .bind(boundary.as_str())
    .bind(source_id)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(RevisionHead {
                advisory_id: codec::text(row, "advisory_id")?,
                modified: codec::timestamp(row, "modified")?,
                doc_sha256: codec::digest(row, "doc_sha256")?,
            })
        })
        .collect()
}

pub(crate) async fn epss(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    cve_id: &str,
) -> StoreResult<Option<EpssRecord>> {
    let row = sqlx::query(
        "SELECT cve_id, score_pcm, percentile_pcm, score_date, model_version FROM epss_score \
         WHERE boundary_id = ? AND cve_id = ?",
    )
    .bind(boundary.as_str())
    .bind(cve_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| {
            let pcm = |column| EpssPcm::from_pcm(codec::uint32(row, column)?).map_err(integrity);
            Ok(EpssRecord {
                cve_id: codec::text(row, "cve_id")?,
                score: pcm("score_pcm")?,
                percentile: pcm("percentile_pcm")?,
                score_date: codec::text(row, "score_date")?,
                model_version: codec::text(row, "model_version")?,
            })
        })
        .transpose()
}

macro_rules! sync_run_columns {
    () => {
        "id, source_id, input_sha256, status, processed, skipped, \
    quarantined, unattached, started_at, finished_at"
    };
}

fn sync_run_row(row: &SqliteRow) -> StoreResult<SyncRunRecord> {
    Ok(SyncRunRecord {
        id: codec::sync_run_id(row, "id")?,
        source_id: codec::text(row, "source_id")?,
        input_sha256: codec::digest(row, "input_sha256")?,
        status: codec::named(row, "status", SyncStatus::parse)?,
        processed: codec::uint(row, "processed")?,
        skipped: codec::uint(row, "skipped")?,
        quarantined: codec::uint(row, "quarantined")?,
        unattached: codec::uint(row, "unattached")?,
        started_at: codec::timestamp(row, "started_at")?,
        finished_at: codec::opt_timestamp(row, "finished_at")?,
    })
}

pub(crate) async fn sync_run(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    sync_run: &SyncRunId,
) -> StoreResult<Option<SyncRunRecord>> {
    let mut conn = pool.acquire().await.map_err(db_error)?;
    sync_run_in(&mut conn, boundary, sync_run).await
}

pub(crate) async fn sync_run_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    sync_run: &SyncRunId,
) -> StoreResult<Option<SyncRunRecord>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        sync_run_columns!(),
        " FROM sync_run WHERE boundary_id = ? AND id = ?"
    ))
    .bind(boundary.as_str())
    .bind(sync_run.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(sync_run_row).transpose()
}

pub(crate) async fn catalogue_status(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<SourceStatus>> {
    // F20: read sources and each latest sync run from one snapshot.
    let mut tx = pool.begin().await.map_err(db_error)?;
    let source_rows = sqlx::query(
        "SELECT id, kind, ecosystem, state FROM advisory_source WHERE boundary_id = ? ORDER BY id",
    )
    .bind(boundary.as_str())
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    let sources: Vec<AdvisorySourceRecord> = source_rows
        .iter()
        .map(source_row)
        .collect::<StoreResult<_>>()?;
    let mut statuses = Vec::with_capacity(sources.len());
    for source in sources {
        let row = sqlx::query(concat!(
            "SELECT ",
            sync_run_columns!(),
            " FROM sync_run WHERE boundary_id = ? AND source_id = ? \
             ORDER BY started_at DESC, id DESC LIMIT 1"
        ))
        .bind(boundary.as_str())
        .bind(source.id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        statuses.push(SourceStatus {
            latest_sync: row.as_ref().map(sync_run_row).transpose()?,
            source,
        });
    }
    tx.commit().await.map_err(db_error)?;
    Ok(statuses)
}

pub(crate) async fn job(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    job: &JobId,
) -> StoreResult<Option<JobRecord>> {
    let row = sqlx::query(
        "SELECT id, kind, idempotency_key, state, payload_jcs, lease_owner, lease_expires_at, \
         fencing_token, attempts, not_before, result_jcs FROM job WHERE boundary_id = ? AND id = ?",
    )
    .bind(boundary.as_str())
    .bind(job.as_str())
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| {
            Ok(JobRecord {
                id: codec::job_id(row, "id")?,
                kind: codec::named(row, "kind", JobKind::parse)?,
                idempotency_key: codec::jcs_text(row, "idempotency_key")?,
                state: codec::named(row, "state", JobState::parse)?,
                payload_jcs: codec::jcs_text(row, "payload_jcs")?,
                lease_owner: codec::opt_text(row, "lease_owner")?,
                lease_expires_at: codec::opt_timestamp(row, "lease_expires_at")?,
                fencing_token: codec::uint(row, "fencing_token")?,
                attempts: codec::uint32(row, "attempts")?,
                not_before: codec::timestamp(row, "not_before")?,
                result_jcs: codec::opt_jcs_text(row, "result_jcs")?,
            })
        })
        .transpose()
}

pub(crate) async fn retention_policies(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<RetentionPolicyRecord>> {
    let rows = sqlx::query(
        "SELECT id, policy_jcs, sha256, signature, approved_by, loaded_at FROM retention_policy \
         WHERE boundary_id = ? ORDER BY loaded_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(RetentionPolicyRecord {
                id: codec::text(row, "id")?,
                policy_jcs: codec::jcs_text(row, "policy_jcs")?,
                sha256: codec::digest(row, "sha256")?,
                signature: codec::bytes(row, "signature")?,
                approved_by: codec::principal_id(row, "approved_by")?,
                loaded_at: codec::timestamp(row, "loaded_at")?,
            })
        })
        .collect()
}

pub(crate) async fn legal_holds(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<LegalHoldRecord>> {
    let rows = sqlx::query(
        "SELECT id, subject_kind, subject_id, placed_by, reason, placed_at, released_at \
         FROM legal_hold WHERE boundary_id = ? ORDER BY placed_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(LegalHoldRecord {
                id: codec::text(row, "id")?,
                subject_kind: codec::text(row, "subject_kind")?,
                subject_id: codec::text(row, "subject_id")?,
                placed_by: codec::principal_id(row, "placed_by")?,
                reason: codec::text(row, "reason")?,
                placed_at: codec::timestamp(row, "placed_at")?,
                released_at: codec::opt_timestamp(row, "released_at")?,
            })
        })
        .collect()
}

pub(crate) async fn credentials(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<CredentialRecord>> {
    let rows = sqlx::query(
        "SELECT key_sha256, principal_id, kind, created_at, revoked_at FROM credential \
         WHERE boundary_id = ? ORDER BY created_at, key_sha256",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(CredentialRecord {
                key_sha256: codec::digest(row, "key_sha256")?,
                principal: codec::principal_id(row, "principal_id")?,
                kind: codec::named(row, "kind", CredentialKind::parse)?,
                created_at: codec::timestamp(row, "created_at")?,
                revoked_at: codec::opt_timestamp(row, "revoked_at")?,
            })
        })
        .collect()
}

fn oidc_link_row(row: &SqliteRow) -> StoreResult<OidcLinkRecord> {
    Ok(OidcLinkRecord {
        id: codec::oidc_link_id(row, "id")?,
        issuer: codec::text(row, "issuer")?,
        subject: codec::text(row, "subject")?,
        principal: codec::principal_id(row, "principal_id")?,
        linked_by: codec::principal_id(row, "linked_by")?,
        created_at: codec::timestamp(row, "created_at")?,
        revoked_at: codec::opt_timestamp(row, "revoked_at")?,
    })
}

pub(crate) async fn oidc_links(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<OidcLinkRecord>> {
    let rows = sqlx::query(
        "SELECT id, issuer, subject, principal_id, linked_by, created_at, revoked_at \
         FROM oidc_link WHERE boundary_id = ? ORDER BY created_at, id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(oidc_link_row).collect()
}

pub(crate) async fn oidc_link_by_subject(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    issuer: &str,
    subject: &str,
) -> StoreResult<Option<OidcLinkRecord>> {
    let row = sqlx::query(
        "SELECT id, issuer, subject, principal_id, linked_by, created_at, revoked_at \
         FROM oidc_link WHERE boundary_id = ? AND issuer = ? AND subject = ?",
    )
    .bind(boundary.as_str())
    .bind(issuer)
    .bind(subject)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref().map(oidc_link_row).transpose()
}

pub(crate) async fn memberships(
    pool: &SqlitePool,
    boundary: &BoundaryId,
) -> StoreResult<Vec<BoundaryMembershipRecord>> {
    let rows = sqlx::query(
        "SELECT principal_id, status, added_by, created_at, removed_at \
         FROM boundary_membership WHERE boundary_id = ? ORDER BY principal_id",
    )
    .bind(boundary.as_str())
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(BoundaryMembershipRecord {
                principal: codec::principal_id(row, "principal_id")?,
                status: codec::named(row, "status", MembershipStatus::parse)?,
                added_by: codec::principal_id(row, "added_by")?,
                created_at: codec::timestamp(row, "created_at")?,
                removed_at: codec::opt_timestamp(row, "removed_at")?,
            })
        })
        .collect()
}

pub(crate) async fn sync_head_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
) -> StoreResult<Option<ChainHead>> {
    let row = sqlx::query(
        "SELECT seq, event_hash AS link_hash FROM sync_event \
         WHERE boundary_id = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(boundary.as_str())
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_ref().map(head_row).transpose()
}

pub(crate) async fn sync_events(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    from_seq: u64,
    limit: u32,
) -> StoreResult<Vec<SyncEventRecord>> {
    let rows = sqlx::query(
        "SELECT seq, event_id, prev_hash, event_hash, schema_version, kind, payload_jcs, \
         signer_fp, signature, created_at, tsa_token_der \
         FROM sync_event WHERE boundary_id = ? AND seq >= ? ORDER BY seq LIMIT ?",
    )
    .bind(boundary.as_str())
    .bind(codec::int(from_seq)?)
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            Ok(SyncEventRecord {
                seq: codec::uint(row, "seq")?,
                event_id: codec::sync_event_id(row, "event_id")?,
                prev_hash: codec::digest(row, "prev_hash")?,
                event_hash: codec::digest(row, "event_hash")?,
                schema_version: codec::uint32(row, "schema_version")?,
                kind: codec::text(row, "kind")?,
                payload_jcs: codec::jcs_text(row, "payload_jcs")?,
                signer_fp: codec::text(row, "signer_fp")?,
                signature: codec::bytes(row, "signature")?,
                created_at: codec::timestamp(row, "created_at")?,
                tsa_token_der: codec::opt_bytes(row, "tsa_token_der")?,
            })
        })
        .collect()
}

pub(crate) async fn sync_cursor(
    pool: &SqlitePool,
    boundary: &BoundaryId,
    peer_id: &str,
) -> StoreResult<Option<SyncCursorRecord>> {
    let row = sqlx::query(
        "SELECT peer_id, last_seq, last_event_hash, updated_at \
         FROM sync_cursor WHERE boundary_id = ? AND peer_id = ?",
    )
    .bind(boundary.as_str())
    .bind(peer_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| {
            Ok(SyncCursorRecord {
                peer_id: codec::text(row, "peer_id")?,
                last_seq: codec::uint(row, "last_seq")?,
                last_event_hash: codec::digest(row, "last_event_hash")?,
                updated_at: codec::timestamp(row, "updated_at")?,
            })
        })
        .transpose()
}
