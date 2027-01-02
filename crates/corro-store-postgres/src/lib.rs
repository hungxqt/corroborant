//! PostgreSQL backend of the shared Corroborant store (R-13, INV-95).
//!
//! Every tenant-scoped operation begins a transaction and sets
//! `set_config('app.boundary_id', $1, true)` (transaction-local) so pooled
//! connections never carry boundary context across requests. Connections using
//! a superuser, `BYPASSRLS`, or table-owning role are refused at startup.

mod codec;
mod migrate;
mod p1_read;
mod p1_write;
mod p2_read;
mod p2_write;
mod p3_read;
mod p3_write;
mod p4_read;
mod p4_write;
mod queue;
mod read;
mod write;

use std::time::Duration;

use corro_model::{
    AuditDraft, AuditLink, Blake3Digest, BoundaryId, ClaimId, Digest32, EngagementId, FindingId,
    JobId, PrincipalId, ProjectId, ProjectSnapshotId, RetentionClass, ScanRunId, SyncRunId,
    UtcTimestamp,
};
use corro_store::{
    AdvisoryRevisionRecord, AdvisorySourceRecord, AffectedRevision, AupAcceptance, Blob,
    BoundaryMembershipRecord, BoundaryRecord, CatalogueVersions, ChainHead, ClaimRecord,
    ClaimVerdictRecord, CommitReceipt, ComponentEdge, ComponentRecord, ConfidenceBarAuditRecord,
    CoverageEntry, CredentialRecord, EngagementRecord, EpssRecord, EvidenceCheckpoint,
    EvidenceLink, FindingAssignmentRecord, FindingCommentRecord, FindingHistoryRecord,
    FindingRecord, FindingRetestRecord, FindingSuppressionRecord, JobRecord, KevEntry, KevRecord,
    LegalHoldRecord, LicenceFindingRecord, OidcLinkRecord, PrincipalRecord, ProducerManifestRecord,
    ProjectRecord, ProjectSnapshotRecord, QualityMeasureRecord, QualityProfileRecord,
    RankingRecord, ReachabilityCacheRecord, ReachabilityVerdictRecord, RenderedReportRecord,
    RetentionPolicyRecord, RevisionHead, RiskAcceptanceRecord, Role, SbomImportRecord,
    ScanRunRecord, SecretFingerprintRecord, SlaStateRecord, SourceStatus, Statement, Store,
    StoreError, StoreResult, SyncCursorRecord, SyncEventRecord, SyncRunRecord, UnitOfWork,
    VulnMatch,
};
use sqlx::postgres::{PgConnection, PgPool, PgPoolOptions};

pub use migrate::{MIGRATIONS, Migration, MigrationError, check_migration_sequence};

/// Pool settings for PostgreSQL connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresSettings {
    /// Maximum pool connections.
    pub max_connections: u32,
    /// Acquire timeout in milliseconds.
    pub acquire_timeout_ms: u64,
}

impl Default for PostgresSettings {
    fn default() -> Self {
        Self {
            max_connections: 16,
            acquire_timeout_ms: 10_000,
        }
    }
}

/// Errors raised while migrating or opening a PostgreSQL store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// Database connection or query failed.
    #[error("cannot open PostgreSQL store: {0}")]
    Unavailable(String),
    /// Invalid application role identifier supplied to migrator.
    #[error("invalid PostgreSQL role name {0:?}")]
    InvalidRoleName(String),
    /// Connecting application role has excessive privileges (INV-95 fail-closed startup).
    #[error(
        "refusing privileged PostgreSQL role {role:?} (superuser={superuser}, bypass_rls={bypass_rls}, owns_tables={owns_tables})"
    )]
    PrivilegedRole {
        /// Role name.
        role: String,
        /// `rolsuper`.
        superuser: bool,
        /// `rolbypassrls`.
        bypass_rls: bool,
        /// Owns any table in `current_schema()`.
        owns_tables: bool,
    },
    /// Database has migrations newer than this binary.
    #[error(
        "the PostgreSQL store has schema version {database}, newer than this binary's {binary}"
    )]
    NewerSchema {
        /// Highest applied version.
        database: u32,
        /// Highest embedded version.
        binary: u32,
    },
    /// Database is missing migrations embedded in this binary (run migrator role first).
    #[error("the PostgreSQL store is at schema version {database}, expected {binary}")]
    MissingMigrations {
        /// Highest applied version.
        database: u32,
        /// Highest embedded version.
        binary: u32,
    },
    /// Applied migration text/checksum differs from embedded SQL.
    #[error("migration {version} ({name}) was modified after it was applied")]
    MigrationModified {
        /// Version.
        version: u32,
        /// Name.
        name: String,
    },
    /// Malformed migration sequence.
    #[error(transparent)]
    Sequence(#[from] MigrationError),
}

/// PostgreSQL implementation of [`Store`] and [`corro_store::WorkQueue`].
#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    /// Runs forward-only migrations as the schema-owning migrator role and grants
    /// DML-only access (plus narrow `corro_claim_job` execute) to `app_role`.
    pub async fn migrate(
        migrator_url: &str,
        app_role: &str,
        now: UtcTimestamp,
    ) -> Result<(), OpenError> {
        Self::migrate_with(migrator_url, app_role, MIGRATIONS, now).await
    }

    /// Runs explicit migrations (used by P0->P1 upgrade tests).
    pub async fn migrate_with(
        migrator_url: &str,
        app_role: &str,
        migrations: &'static [Migration],
        now: UtcTimestamp,
    ) -> Result<(), OpenError> {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(10))
            .connect(migrator_url)
            .await
            .map_err(|e| OpenError::Unavailable(e.to_string()))?;
        let res = migrate::apply(&pool, migrations, app_role, now).await;
        pool.close().await;
        res
    }

    /// Connects as the non-privileged application role. Fails closed if the role
    /// is superuser, has `BYPASSRLS`, owns tables, or schema versions mismatch.
    pub async fn connect(app_url: &str, settings: &PostgresSettings) -> Result<Self, OpenError> {
        let pool = PgPoolOptions::new()
            .max_connections(settings.max_connections)
            .acquire_timeout(Duration::from_millis(settings.acquire_timeout_ms))
            .connect(app_url)
            .await
            .map_err(|e| OpenError::Unavailable(e.to_string()))?;
        if let Err(err) = migrate::verify_app_role_unprivileged(&pool).await {
            pool.close().await;
            return Err(err);
        }
        if let Err(err) = migrate::verify_schema_current(&pool, MIGRATIONS).await {
            pool.close().await;
            return Err(err);
        }
        Ok(Self { pool })
    }

    /// Closes every pooled connection.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Begins a transaction and sets transaction-local `app.boundary_id` (INV-95).
    pub(crate) async fn begin_scoped(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self.pool.begin().await.map_err(codec::db_error)?;
        sqlx::query("SELECT set_config('app.boundary_id', $1, true)")
            .bind(boundary.as_str())
            .execute(&mut *tx)
            .await
            .map_err(codec::db_error)?;
        Ok(tx)
    }

    /// Begins a `REPEATABLE READ` snapshot transaction scoped to `boundary` for
    /// multi-statement reads, matching SQLite WAL snapshot consistency (P5-F27).
    pub(crate) async fn begin_scoped_repeatable(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self.pool.begin().await.map_err(codec::db_error)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await
            .map_err(codec::db_error)?;
        sqlx::query("SELECT set_config('app.boundary_id', $1, true)")
            .bind(boundary.as_str())
            .execute(&mut *tx)
            .await
            .map_err(codec::db_error)?;
        Ok(tx)
    }
}

/// Appends an audit link inside the active transaction, serializing per boundary (R-10).
async fn append_audit_in(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    draft: AuditDraft,
) -> StoreResult<CommitReceipt> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('corro:audit:' || $1))")
        .bind(boundary.as_str())
        .execute(&mut *conn)
        .await
        .map_err(codec::db_error)?;
    let head = read::audit_head_in(conn, boundary).await?;
    let link = AuditLink::build(boundary, head.as_ref(), draft)
        .map_err(|e| StoreError::Integrity(format!("audit entry: {e}")))?;
    write::insert_audit(conn, &link).await?;
    Ok(CommitReceipt {
        audit_seq: link.seq,
        audit_hash: link.link_hash,
    })
}

/// Applies every statement of a unit of work; audit append is always last (INV-52).
pub(crate) async fn apply_unit(
    conn: &mut PgConnection,
    boundary: &BoundaryId,
    work: UnitOfWork,
    audit: AuditDraft,
) -> StoreResult<CommitReceipt> {
    let mut receipt = None;
    let mut unit = write::UnitState::default();
    for statement in work.into_statements(audit) {
        match statement {
            Statement::Write(item) => write::apply(conn, boundary, &mut unit, item).await?,
            Statement::AppendAudit(draft) => {
                let draft = unit.annotate(draft)?;
                receipt = Some(append_audit_in(conn, boundary, draft).await?);
            }
        }
    }
    receipt.ok_or_else(|| StoreError::Integrity("no audit statement".into()))
}

impl Store for PostgresStore {
    async fn commit(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        write::verify_blobs_in_unit(&work).await?;
        let mut tx = self.begin_scoped(boundary).await?;
        let receipt = apply_unit(&mut tx, boundary, work, audit).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(receipt)
    }

    async fn append_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        self.commit(boundary, UnitOfWork::new(), audit).await
    }

    async fn list_boundaries(&self) -> StoreResult<Vec<BoundaryRecord>> {
        Err(StoreError::Rejected(
            "list_boundaries is local-only on PostgreSQL (INV-95)".to_owned(),
        ))
    }

    async fn get_boundary(&self, boundary: &BoundaryId) -> StoreResult<Option<BoundaryRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::get_boundary(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn audit_head(&self, boundary: &BoundaryId) -> StoreResult<Option<ChainHead>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::audit_head_in(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn audit_links(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> StoreResult<Vec<AuditLink>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::audit_links(&mut tx, boundary, from_seq, limit).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn evidence_head(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<ChainHead>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::evidence_head_in(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn evidence_links(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        from_seq: u64,
        limit: u32,
    ) -> StoreResult<Vec<EvidenceLink>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::evidence_links(&mut tx, boundary, engagement, from_seq, limit).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn evidence_link_by_key(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        idempotency_key: &str,
    ) -> StoreResult<Option<EvidenceLink>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res =
            read::evidence_link_by_key_in(&mut tx, boundary, engagement, idempotency_key).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn latest_evidence_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<EvidenceCheckpoint>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::latest_evidence_checkpoint(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn evidence_checkpoints(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<EvidenceCheckpoint>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::evidence_checkpoints(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn evidence_links_for_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &Blake3Digest,
    ) -> StoreResult<Vec<(EngagementId, u64)>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::evidence_links_for_blob(&mut tx, boundary, blake3).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn checkpoint_audit_seq(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        seq: u64,
        link_hash: &Digest32,
    ) -> StoreResult<Option<u64>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::checkpoint_audit_seq(&mut tx, boundary, engagement, seq, link_hash).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn audit_links_by_action(
        &self,
        boundary: &BoundaryId,
        action: &str,
    ) -> StoreResult<Vec<AuditLink>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::audit_links_by_action(&mut tx, boundary, action).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn get_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &Blake3Digest,
    ) -> StoreResult<Option<Blob>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::get_blob(&mut tx, boundary, blake3).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn retention_due(
        &self,
        boundary: &BoundaryId,
        class: RetentionClass,
        created_before: UtcTimestamp,
    ) -> StoreResult<Vec<Blake3Digest>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::retention_due(&mut tx, boundary, class, created_before).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn principals(&self, boundary: &BoundaryId) -> StoreResult<Vec<PrincipalRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::principals(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn credential(
        &self,
        boundary: &BoundaryId,
        key_sha256: &Digest32,
    ) -> StoreResult<Option<CredentialRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::credential(&mut tx, boundary, key_sha256).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn role_bindings(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> StoreResult<Vec<Role>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::role_bindings(&mut tx, boundary, principal).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn aup_acceptances(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> StoreResult<Vec<AupAcceptance>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::aup_acceptances(&mut tx, boundary, principal).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn get_engagement(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<EngagementRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::get_engagement_in(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn list_engagements(&self, boundary: &BoundaryId) -> StoreResult<Vec<EngagementRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::list_engagements(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn scan_run(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Option<ScanRunRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::scan_run_in(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn scan_runs(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<ScanRunRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::scan_runs(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn producer_manifests(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<ProducerManifestRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::producer_manifests(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn components(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<ComponentRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::components(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn component_edges(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<ComponentEdge>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::component_edges(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn coverage(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<CoverageEntry>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::coverage(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn matches(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<VulnMatch>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::matches(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn findings(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<FindingRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::findings(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn list_findings_page(
        &self,
        boundary: &BoundaryId,
        query: &corro_store::FindingsPageQuery,
    ) -> StoreResult<corro_store::FindingsPage> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::list_findings_page(&mut tx, boundary, query).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Option<FindingRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::finding_in(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding_history(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingHistoryRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::finding_history(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding_comments(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingCommentRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::finding_comments(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding_retests(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingRetestRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::finding_retests(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding_assignments(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingAssignmentRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::finding_assignments(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn ranking(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Option<RankingRecord>> {
        let mut tx = self.begin_scoped_repeatable(boundary).await?;
        let res = read::ranking(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn advisory_sources(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<AdvisorySourceRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::advisory_sources(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn advisory_affected(
        &self,
        boundary: &BoundaryId,
        ecosystem: &str,
        package: &str,
    ) -> StoreResult<Vec<AffectedRevision>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::advisory_affected(&mut tx, boundary, ecosystem, package).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn advisory_revisions(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> StoreResult<Vec<AdvisoryRevisionRecord>> {
        let mut tx = self.begin_scoped_repeatable(boundary).await?;
        let res = read::advisory_revisions(&mut tx, boundary, advisory_id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn advisory_aliases(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> StoreResult<Vec<String>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::advisory_aliases(&mut tx, boundary, advisory_id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn kev(&self, boundary: &BoundaryId, cve_id: &str) -> StoreResult<Option<KevRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::kev(&mut tx, boundary, cve_id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn kev_entries(&self, boundary: &BoundaryId) -> StoreResult<Vec<KevEntry>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::kev_entries(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn catalogue_versions(&self, boundary: &BoundaryId) -> StoreResult<CatalogueVersions> {
        let mut tx = self.begin_scoped_repeatable(boundary).await?;
        let res = read::catalogue_versions(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn newest_revisions(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> StoreResult<Vec<RevisionHead>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::newest_revisions(&mut tx, boundary, source_id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn epss(&self, boundary: &BoundaryId, cve_id: &str) -> StoreResult<Option<EpssRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::epss(&mut tx, boundary, cve_id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sync_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &SyncRunId,
    ) -> StoreResult<Option<SyncRunRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::sync_run_in(&mut tx, boundary, sync_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn catalogue_status(&self, boundary: &BoundaryId) -> StoreResult<Vec<SourceStatus>> {
        let mut tx = self.begin_scoped_repeatable(boundary).await?;
        let res = read::catalogue_status(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn job(&self, boundary: &BoundaryId, job: &JobId) -> StoreResult<Option<JobRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::job(&mut tx, boundary, job).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn retention_policies(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<RetentionPolicyRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::retention_policies(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn legal_holds(&self, boundary: &BoundaryId) -> StoreResult<Vec<LegalHoldRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::legal_holds(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn credentials(&self, boundary: &BoundaryId) -> StoreResult<Vec<CredentialRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::credentials(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn oidc_links(&self, boundary: &BoundaryId) -> StoreResult<Vec<OidcLinkRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::oidc_links(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn oidc_link_by_subject(
        &self,
        boundary: &BoundaryId,
        issuer: &str,
        subject: &str,
    ) -> StoreResult<Option<OidcLinkRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::oidc_link_by_subject(&mut tx, boundary, issuer, subject).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn memberships(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<BoundaryMembershipRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::memberships(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sync_head(&self, boundary: &BoundaryId) -> StoreResult<Option<ChainHead>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::sync_head_in(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sync_events(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> StoreResult<Vec<SyncEventRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::sync_events(&mut tx, boundary, from_seq, limit).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sync_cursor(
        &self,
        boundary: &BoundaryId,
        peer_id: &str,
    ) -> StoreResult<Option<SyncCursorRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = read::sync_cursor(&mut tx, boundary, peer_id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn projects(&self, boundary: &BoundaryId) -> StoreResult<Vec<ProjectRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::projects(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn project(
        &self,
        boundary: &BoundaryId,
        id: &ProjectId,
    ) -> StoreResult<Option<ProjectRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::project(&mut tx, boundary, id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn quality_profiles(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<QualityProfileRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::quality_profiles(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn project_snapshots(
        &self,
        boundary: &BoundaryId,
        project: &ProjectId,
        branch: Option<&str>,
    ) -> StoreResult<Vec<ProjectSnapshotRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::project_snapshots(&mut tx, boundary, project, branch).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn quality_measures(
        &self,
        boundary: &BoundaryId,
        snapshot: &ProjectSnapshotId,
    ) -> StoreResult<Vec<QualityMeasureRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::quality_measures(&mut tx, boundary, snapshot).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn secret_fingerprints(
        &self,
        boundary: &BoundaryId,
        project: Option<&ProjectId>,
    ) -> StoreResult<Vec<SecretFingerprintRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::secret_fingerprints(&mut tx, boundary, project).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn licence_findings(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<LicenceFindingRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::licence_findings(&mut tx, boundary, scan_run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sbom_imports(&self, boundary: &BoundaryId) -> StoreResult<Vec<SbomImportRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::sbom_imports(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding_suppressions(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingSuppressionRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::finding_suppressions(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn active_suppressions(
        &self,
        boundary: &BoundaryId,
        now: UtcTimestamp,
    ) -> StoreResult<Vec<FindingSuppressionRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::active_suppressions(&mut tx, boundary, now).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn reachability_verdicts(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<ReachabilityVerdictRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::reachability_verdicts(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn reachability_cache(
        &self,
        boundary: &BoundaryId,
        cache_key_sha256: &Digest32,
    ) -> StoreResult<Option<ReachabilityCacheRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::reachability_cache(&mut tx, boundary, cache_key_sha256).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn claims(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<ClaimRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::claims(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn get_claim(
        &self,
        boundary: &BoundaryId,
        id: &ClaimId,
    ) -> StoreResult<Option<ClaimRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::claim(&mut tx, boundary, id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn claim_verdicts(
        &self,
        boundary: &BoundaryId,
        claim: &ClaimId,
    ) -> StoreResult<Vec<ClaimVerdictRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::claim_verdicts(&mut tx, boundary, claim).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn confidence_bar_audits(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<ConfidenceBarAuditRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::confidence_bar_audits(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sla_state(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Option<SlaStateRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::sla_state(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sla_states(&self, boundary: &BoundaryId) -> StoreResult<Vec<SlaStateRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::sla_states(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn risk_acceptances(
        &self,
        boundary: &BoundaryId,
        finding: Option<&FindingId>,
    ) -> StoreResult<Vec<RiskAcceptanceRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::risk_acceptances(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn rendered_reports(
        &self,
        boundary: &BoundaryId,
        engagement: Option<&EngagementId>,
    ) -> StoreResult<Vec<RenderedReportRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p1_read::rendered_reports(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn advisory_retractions(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::AdvisoryRetractionRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::advisory_retractions(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn advisory_hits(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::AdvisoryHitRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::advisory_hits(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn sync_schedules(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::SyncScheduleRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::sync_schedules(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn campaigns(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::CampaignRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::campaigns(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn campaign_engagements(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignEngagementRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::campaign_engagements(&mut tx, boundary, campaign).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn campaign_snapshots(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignSnapshotRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::campaign_snapshots(&mut tx, boundary, campaign).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn campaign_deltas(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignDeltaRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::campaign_deltas(&mut tx, boundary, campaign).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn campaign_signoffs(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignSignoffRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::campaign_signoffs(&mut tx, boundary, campaign).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn finding_mentions(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<corro_store::FindingMentionRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::finding_mentions(&mut tx, boundary, finding).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn outbox_events(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::OutboxEventRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::outbox_events(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn notification_rules(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::NotificationRuleRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::notification_rules(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn publish_destinations(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::PublishDestinationRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::publish_destinations(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn remote_writes(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::RemoteWriteJournalRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::remote_writes(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn acquire_leader_lease(
        &self,
        boundary: &BoundaryId,
        lease_name: &str,
        holder_id: &str,
        ttl_seconds: i64,
        now: UtcTimestamp,
    ) -> StoreResult<Option<corro_store::LeaderLeaseRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::acquire_leader_lease(
            &mut tx,
            boundary,
            lease_name,
            holder_id,
            ttl_seconds,
            now,
        )
        .await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn scheduler_cursor(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Option<corro_store::SchedulerCursorRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p2_read::scheduler_cursor(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn gov_policy_entries(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::GovPolicyEntryRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::gov_policy_entries(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn legal_templates(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::LegalTemplateRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::legal_templates(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn legal_signoffs(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::LegalSignoffRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::legal_signoffs(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn clearances(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ClearanceRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::clearances(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn gov_proposals(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::GovProposalRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::gov_proposals(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn gov_approvals(
        &self,
        boundary: &BoundaryId,
        proposal: &corro_model::GovProposalId,
    ) -> StoreResult<Vec<corro_store::GovApprovalRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::gov_approvals(&mut tx, boundary, proposal).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn halt_events(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::HaltEventRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::halt_events(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn resume_auths(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ResumeAuthRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::resume_auths(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn simulation_runs(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::SimulationRunRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::simulation_runs(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn simulation_events(
        &self,
        boundary: &BoundaryId,
        run: &corro_model::SimulationRunId,
    ) -> StoreResult<Vec<corro_store::SimulationEventRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p3_read::simulation_events(&mut tx, boundary, run).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn agent_enrollment_token_by_hash(
        &self,
        boundary: &BoundaryId,
        token_sha256: &Digest32,
    ) -> StoreResult<Option<corro_store::AgentEnrollmentTokenRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::agent_enrollment_token_by_hash(&mut tx, boundary, token_sha256).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn agents(&self, boundary: &BoundaryId) -> StoreResult<Vec<corro_store::AgentRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::agents(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn agent(
        &self,
        boundary: &BoundaryId,
        id: &corro_model::AgentId,
    ) -> StoreResult<Option<corro_store::AgentRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::agent(&mut tx, boundary, id).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn agent_revocations(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::AgentCertRevocationRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::agent_revocations(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn agent_telemetry(
        &self,
        boundary: &BoundaryId,
        agent: &corro_model::AgentId,
    ) -> StoreResult<Vec<corro_store::AgentTelemetryRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::agent_telemetry(&mut tx, boundary, agent).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn update_manifests(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::UpdateManifestRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::update_manifests(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn rollout_plans(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::RolloutPlanRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::rollout_plans(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn detections(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<corro_store::DetectionRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::detections(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn correlation_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<corro_store::CorrelationCheckpointRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::correlation_checkpoint(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn correlation_dlq(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<corro_store::CorrelationDlqRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::correlation_dlq(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn incidents(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<corro_store::IncidentProjectionRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::incidents(&mut tx, boundary, engagement).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn incident_events(
        &self,
        boundary: &BoundaryId,
        incident: &corro_model::IncidentId,
    ) -> StoreResult<Vec<corro_store::IncidentEventRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::incident_events(&mut tx, boundary, incident).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn response_operations(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ResponseOperationRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::response_operations(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn response_journal(
        &self,
        boundary: &BoundaryId,
        operation: &corro_model::ResponseOpId,
    ) -> StoreResult<Vec<corro_store::ResponseJournalRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::response_journal(&mut tx, boundary, operation).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn response_halt_fences(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ResponseHaltFenceRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::response_halt_fences(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn cloud_snapshots(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::CloudSnapshotRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::cloud_snapshots(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn cloud_posture_results(
        &self,
        boundary: &BoundaryId,
        snapshot: &corro_model::CloudSnapshotId,
    ) -> StoreResult<Vec<corro_store::CloudPostureResultRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::cloud_posture_results(&mut tx, boundary, snapshot).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn erasure_records(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ErasureRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::erasure_records(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn data_export_jobs(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::DataExportJobRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::data_export_jobs(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn chain_tombstones(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ChainTombstoneRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::chain_tombstones(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }

    async fn expiry_checkpoints(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ExpiryCheckpointRecord>> {
        let mut tx = self.begin_scoped(boundary).await?;
        let res = p4_read::expiry_checkpoints(&mut tx, boundary).await?;
        tx.commit().await.map_err(codec::db_error)?;
        Ok(res)
    }
}
