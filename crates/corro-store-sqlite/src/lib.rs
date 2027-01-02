//! SQLite backend of the local store (WAL, single file).
//!
//! Every commit runs in a `BEGIN IMMEDIATE` transaction: the writes in order,
//! then the audit link, computed from the boundary's current audit head inside
//! the same transaction (INV-52). Queries are runtime `sqlx::query` calls on
//! static SQL text with bound parameters.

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

use std::path::Path;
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
    StoreResult, SyncCursorRecord, SyncEventRecord, SyncRunRecord, UnitOfWork, VulnMatch,
};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};

pub use migrate::{MIGRATIONS, Migration, MigrationError, check_migration_sequence};

/// Connection settings applied to every SQLite connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSettings {
    /// Busy timeout in milliseconds.
    pub busy_timeout_ms: u32,
    /// Size of the connection pool.
    pub max_connections: u32,
}

impl Default for SqliteSettings {
    fn default() -> Self {
        Self {
            busy_timeout_ms: 5_000,
            max_connections: 4,
        }
    }
}

impl SqliteSettings {
    /// PRAGMA statements, in the order they are applied.
    pub fn pragmas(&self) -> Vec<String> {
        vec![
            "PRAGMA journal_mode = WAL".to_owned(),
            "PRAGMA synchronous = FULL".to_owned(),
            "PRAGMA foreign_keys = ON".to_owned(),
            format!("PRAGMA busy_timeout = {}", self.busy_timeout_ms),
            "PRAGMA trusted_schema = OFF".to_owned(),
            "PRAGMA secure_delete = ON".to_owned(),
        ]
    }

    fn connect_options(&self, path: &Path) -> SqliteConnectOptions {
        SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(u64::from(self.busy_timeout_ms)))
            .pragma("trusted_schema", "OFF")
            .pragma("secure_delete", "ON")
    }
}

/// Errors raised while opening a store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// The database cannot be opened or read.
    #[error("cannot open the store: {0}")]
    Unavailable(String),
    /// The database has migrations this binary does not know (fail-closed).
    #[error(
        "the store has schema version {database}, newer than this binary's {binary}; use a newer corro"
    )]
    NewerSchema {
        /// Highest version applied to the database.
        database: u32,
        /// Highest version embedded in this binary.
        binary: u32,
    },
    /// An applied migration differs from the embedded one (edited after release).
    #[error("migration {version} ({name}) was modified after it was applied")]
    MigrationModified {
        /// Version.
        version: u32,
        /// Name.
        name: String,
    },
    /// The embedded or applied migration list is malformed.
    #[error(transparent)]
    Sequence(#[from] MigrationError),
}

/// How the command line reports a failure, named as in its stable exit-code
/// table (`corro exit-codes`, plan §2.9, INV-94).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitClass {
    /// `runtime-error`, exit code 1.
    Runtime,
    /// `usage-error`, exit code 2.
    Usage,
}

impl ExitClass {
    /// The numeric exit code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Runtime => 1,
            Self::Usage => 2,
        }
    }

    /// The stable exit-code name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Runtime => "runtime-error",
            Self::Usage => "usage-error",
        }
    }
}

impl OpenError {
    /// The exit class of an open failure. A schema this binary must not use
    /// (newer, edited after it was applied, or out of sequence) refuses to open
    /// with `usage-error` (exit 2, plan §3.3); a file that cannot be opened or
    /// read is a `runtime-error` (exit 1).
    pub const fn exit_class(&self) -> ExitClass {
        match self {
            Self::Unavailable(_) => ExitClass::Runtime,
            Self::NewerSchema { .. } | Self::MigrationModified { .. } | Self::Sequence(_) => {
                ExitClass::Usage
            }
        }
    }
}

/// The SQLite store.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// Opens (creating if needed) the store at `path` and applies missing migrations.
    pub async fn open(path: &Path, now: UtcTimestamp) -> Result<Self, OpenError> {
        Self::open_with(path, &SqliteSettings::default(), MIGRATIONS, now).await
    }

    /// Opens the store with explicit settings and migrations (used by tests).
    pub async fn open_with(
        path: &Path,
        settings: &SqliteSettings,
        migrations: &'static [Migration],
        now: UtcTimestamp,
    ) -> Result<Self, OpenError> {
        let pool = SqlitePoolOptions::new()
            .max_connections(settings.max_connections)
            .connect_with(settings.connect_options(path))
            .await
            .map_err(|e| OpenError::Unavailable(e.to_string()))?;
        migrate::apply(&pool, migrations, now).await?;
        Ok(Self { pool })
    }

    /// Closes every connection.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    async fn begin(&self) -> StoreResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
        self.pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(codec::db_error)
    }

    pub(crate) async fn truncate_wal(&self) -> StoreResult<()> {
        // Overwrite-on-delete is on per connection; truncate the WAL so
        // purged bytes do not linger in old frames (M4 m9).
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_optional(&self.pool)
            .await
            .map_err(codec::db_error)?;
        Ok(())
    }
}

/// Appends the audit link for `draft` inside the current transaction.
async fn append_audit_in(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    draft: AuditDraft,
) -> StoreResult<CommitReceipt> {
    let head = read::audit_head_in(conn, boundary).await?;
    let link = AuditLink::build(boundary, head.as_ref(), draft)
        .map_err(|e| corro_store::StoreError::Integrity(format!("audit entry: {e}")))?;
    write::insert_audit(conn, &link).await?;
    Ok(CommitReceipt {
        audit_seq: link.seq,
        audit_hash: link.link_hash,
    })
}

/// Applies every statement of a unit of work; the audit append is last.
async fn apply_unit(
    conn: &mut SqliteConnection,
    boundary: &BoundaryId,
    work: UnitOfWork,
    audit: AuditDraft,
) -> StoreResult<(CommitReceipt, bool)> {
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
    let receipt =
        receipt.ok_or_else(|| corro_store::StoreError::Integrity("no audit statement".into()))?;
    Ok((receipt, unit.purged))
}

impl Store for SqliteStore {
    async fn commit(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        write::verify_blobs_in_unit(&work).await?;
        let mut tx = self.begin().await?;
        let (receipt, purged) = apply_unit(&mut tx, boundary, work, audit).await?;
        tx.commit().await.map_err(codec::db_error)?;
        if purged {
            self.truncate_wal().await?;
        }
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
        read::list_boundaries(&self.pool).await
    }

    async fn get_boundary(&self, boundary: &BoundaryId) -> StoreResult<Option<BoundaryRecord>> {
        read::get_boundary(&self.pool, boundary).await
    }

    async fn audit_head(&self, boundary: &BoundaryId) -> StoreResult<Option<ChainHead>> {
        let mut conn = self.pool.acquire().await.map_err(codec::db_error)?;
        read::audit_head_in(&mut conn, boundary).await
    }

    async fn audit_links(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> StoreResult<Vec<AuditLink>> {
        read::audit_links(&self.pool, boundary, from_seq, limit).await
    }

    async fn evidence_head(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<ChainHead>> {
        let mut conn = self.pool.acquire().await.map_err(codec::db_error)?;
        read::evidence_head_in(&mut conn, boundary, engagement).await
    }

    async fn evidence_links(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        from_seq: u64,
        limit: u32,
    ) -> StoreResult<Vec<EvidenceLink>> {
        read::evidence_links(&self.pool, boundary, engagement, from_seq, limit).await
    }

    async fn evidence_link_by_key(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        idempotency_key: &str,
    ) -> StoreResult<Option<EvidenceLink>> {
        read::evidence_link_by_key(&self.pool, boundary, engagement, idempotency_key).await
    }

    async fn latest_evidence_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<EvidenceCheckpoint>> {
        read::latest_evidence_checkpoint(&self.pool, boundary, engagement).await
    }

    async fn evidence_checkpoints(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<EvidenceCheckpoint>> {
        read::evidence_checkpoints(&self.pool, boundary, engagement).await
    }

    async fn evidence_links_for_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &Blake3Digest,
    ) -> StoreResult<Vec<(EngagementId, u64)>> {
        read::evidence_links_for_blob(&self.pool, boundary, blake3).await
    }

    async fn checkpoint_audit_seq(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        seq: u64,
        link_hash: &Digest32,
    ) -> StoreResult<Option<u64>> {
        read::checkpoint_audit_seq(&self.pool, boundary, engagement, seq, link_hash).await
    }

    async fn audit_links_by_action(
        &self,
        boundary: &BoundaryId,
        action: &str,
    ) -> StoreResult<Vec<AuditLink>> {
        read::audit_links_by_action(&self.pool, boundary, action).await
    }

    async fn get_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &Blake3Digest,
    ) -> StoreResult<Option<Blob>> {
        read::get_blob(&self.pool, boundary, blake3).await
    }

    async fn retention_due(
        &self,
        boundary: &BoundaryId,
        class: RetentionClass,
        created_before: UtcTimestamp,
    ) -> StoreResult<Vec<Blake3Digest>> {
        read::retention_due(&self.pool, boundary, class, created_before).await
    }

    async fn principals(&self, boundary: &BoundaryId) -> StoreResult<Vec<PrincipalRecord>> {
        read::principals(&self.pool, boundary).await
    }

    async fn credential(
        &self,
        boundary: &BoundaryId,
        key_sha256: &Digest32,
    ) -> StoreResult<Option<CredentialRecord>> {
        read::credential(&self.pool, boundary, key_sha256).await
    }

    async fn role_bindings(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> StoreResult<Vec<Role>> {
        read::role_bindings(&self.pool, boundary, principal).await
    }

    async fn aup_acceptances(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> StoreResult<Vec<AupAcceptance>> {
        read::aup_acceptances(&self.pool, boundary, principal).await
    }

    async fn get_engagement(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<EngagementRecord>> {
        let mut conn = self.pool.acquire().await.map_err(codec::db_error)?;
        read::get_engagement_in(&mut conn, boundary, engagement).await
    }

    async fn list_engagements(&self, boundary: &BoundaryId) -> StoreResult<Vec<EngagementRecord>> {
        read::list_engagements(&self.pool, boundary).await
    }

    async fn scan_run(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Option<ScanRunRecord>> {
        read::scan_run(&self.pool, boundary, scan_run).await
    }

    async fn scan_runs(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<ScanRunRecord>> {
        read::scan_runs(&self.pool, boundary, engagement).await
    }

    async fn producer_manifests(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<ProducerManifestRecord>> {
        read::producer_manifests(&self.pool, boundary, scan_run).await
    }

    async fn components(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<ComponentRecord>> {
        read::components(&self.pool, boundary, scan_run).await
    }

    async fn component_edges(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<ComponentEdge>> {
        read::component_edges(&self.pool, boundary, scan_run).await
    }

    async fn coverage(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<CoverageEntry>> {
        read::coverage(&self.pool, boundary, scan_run).await
    }

    async fn matches(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<VulnMatch>> {
        read::matches(&self.pool, boundary, scan_run).await
    }

    async fn findings(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<FindingRecord>> {
        read::findings(&self.pool, boundary, engagement).await
    }

    async fn list_findings_page(
        &self,
        boundary: &BoundaryId,
        query: &corro_store::FindingsPageQuery,
    ) -> StoreResult<corro_store::FindingsPage> {
        read::list_findings_page(&self.pool, boundary, query).await
    }

    async fn finding(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Option<FindingRecord>> {
        read::finding(&self.pool, boundary, finding).await
    }

    async fn finding_history(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingHistoryRecord>> {
        read::finding_history(&self.pool, boundary, finding).await
    }

    async fn finding_comments(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingCommentRecord>> {
        read::finding_comments(&self.pool, boundary, finding).await
    }

    async fn finding_retests(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingRetestRecord>> {
        read::finding_retests(&self.pool, boundary, finding).await
    }

    async fn finding_assignments(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingAssignmentRecord>> {
        read::finding_assignments(&self.pool, boundary, finding).await
    }

    async fn ranking(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Option<RankingRecord>> {
        read::ranking(&self.pool, boundary, scan_run).await
    }

    async fn advisory_sources(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<AdvisorySourceRecord>> {
        read::advisory_sources(&self.pool, boundary).await
    }

    async fn advisory_affected(
        &self,
        boundary: &BoundaryId,
        ecosystem: &str,
        package: &str,
    ) -> StoreResult<Vec<AffectedRevision>> {
        read::advisory_affected(&self.pool, boundary, ecosystem, package).await
    }

    async fn advisory_revisions(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> StoreResult<Vec<AdvisoryRevisionRecord>> {
        read::advisory_revisions(&self.pool, boundary, advisory_id).await
    }

    async fn advisory_aliases(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> StoreResult<Vec<String>> {
        read::advisory_aliases(&self.pool, boundary, advisory_id).await
    }

    async fn kev(&self, boundary: &BoundaryId, cve_id: &str) -> StoreResult<Option<KevRecord>> {
        read::kev(&self.pool, boundary, cve_id).await
    }

    async fn kev_entries(&self, boundary: &BoundaryId) -> StoreResult<Vec<KevEntry>> {
        read::kev_entries(&self.pool, boundary).await
    }

    async fn catalogue_versions(&self, boundary: &BoundaryId) -> StoreResult<CatalogueVersions> {
        read::catalogue_versions(&self.pool, boundary).await
    }

    async fn newest_revisions(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> StoreResult<Vec<RevisionHead>> {
        read::newest_revisions(&self.pool, boundary, source_id).await
    }

    async fn epss(&self, boundary: &BoundaryId, cve_id: &str) -> StoreResult<Option<EpssRecord>> {
        read::epss(&self.pool, boundary, cve_id).await
    }

    async fn sync_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &SyncRunId,
    ) -> StoreResult<Option<SyncRunRecord>> {
        read::sync_run(&self.pool, boundary, sync_run).await
    }

    async fn catalogue_status(&self, boundary: &BoundaryId) -> StoreResult<Vec<SourceStatus>> {
        read::catalogue_status(&self.pool, boundary).await
    }

    async fn job(&self, boundary: &BoundaryId, job: &JobId) -> StoreResult<Option<JobRecord>> {
        read::job(&self.pool, boundary, job).await
    }

    async fn retention_policies(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<RetentionPolicyRecord>> {
        read::retention_policies(&self.pool, boundary).await
    }

    async fn legal_holds(&self, boundary: &BoundaryId) -> StoreResult<Vec<LegalHoldRecord>> {
        read::legal_holds(&self.pool, boundary).await
    }

    async fn credentials(&self, boundary: &BoundaryId) -> StoreResult<Vec<CredentialRecord>> {
        read::credentials(&self.pool, boundary).await
    }

    async fn oidc_links(&self, boundary: &BoundaryId) -> StoreResult<Vec<OidcLinkRecord>> {
        read::oidc_links(&self.pool, boundary).await
    }

    async fn oidc_link_by_subject(
        &self,
        boundary: &BoundaryId,
        issuer: &str,
        subject: &str,
    ) -> StoreResult<Option<OidcLinkRecord>> {
        read::oidc_link_by_subject(&self.pool, boundary, issuer, subject).await
    }

    async fn memberships(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<BoundaryMembershipRecord>> {
        read::memberships(&self.pool, boundary).await
    }

    async fn sync_head(&self, boundary: &BoundaryId) -> StoreResult<Option<ChainHead>> {
        let mut conn = self.pool.acquire().await.map_err(codec::db_error)?;
        read::sync_head_in(&mut conn, boundary).await
    }

    async fn sync_events(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> StoreResult<Vec<SyncEventRecord>> {
        read::sync_events(&self.pool, boundary, from_seq, limit).await
    }

    async fn sync_cursor(
        &self,
        boundary: &BoundaryId,
        peer_id: &str,
    ) -> StoreResult<Option<SyncCursorRecord>> {
        read::sync_cursor(&self.pool, boundary, peer_id).await
    }

    async fn projects(&self, boundary: &BoundaryId) -> StoreResult<Vec<ProjectRecord>> {
        p1_read::projects(&self.pool, boundary).await
    }

    async fn project(
        &self,
        boundary: &BoundaryId,
        id: &ProjectId,
    ) -> StoreResult<Option<ProjectRecord>> {
        p1_read::project(&self.pool, boundary, id).await
    }

    async fn quality_profiles(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<QualityProfileRecord>> {
        p1_read::quality_profiles(&self.pool, boundary).await
    }

    async fn project_snapshots(
        &self,
        boundary: &BoundaryId,
        project: &ProjectId,
        branch: Option<&str>,
    ) -> StoreResult<Vec<ProjectSnapshotRecord>> {
        p1_read::project_snapshots(&self.pool, boundary, project, branch).await
    }

    async fn quality_measures(
        &self,
        boundary: &BoundaryId,
        snapshot: &ProjectSnapshotId,
    ) -> StoreResult<Vec<QualityMeasureRecord>> {
        p1_read::quality_measures(&self.pool, boundary, snapshot).await
    }

    async fn secret_fingerprints(
        &self,
        boundary: &BoundaryId,
        project: Option<&ProjectId>,
    ) -> StoreResult<Vec<SecretFingerprintRecord>> {
        p1_read::secret_fingerprints(&self.pool, boundary, project).await
    }

    async fn licence_findings(
        &self,
        boundary: &BoundaryId,
        scan_run: &ScanRunId,
    ) -> StoreResult<Vec<LicenceFindingRecord>> {
        p1_read::licence_findings(&self.pool, boundary, scan_run).await
    }

    async fn sbom_imports(&self, boundary: &BoundaryId) -> StoreResult<Vec<SbomImportRecord>> {
        p1_read::sbom_imports(&self.pool, boundary).await
    }

    async fn finding_suppressions(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<FindingSuppressionRecord>> {
        p1_read::finding_suppressions(&self.pool, boundary, finding).await
    }

    async fn active_suppressions(
        &self,
        boundary: &BoundaryId,
        now: UtcTimestamp,
    ) -> StoreResult<Vec<FindingSuppressionRecord>> {
        p1_read::active_suppressions(&self.pool, boundary, now).await
    }

    async fn reachability_verdicts(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<ReachabilityVerdictRecord>> {
        p1_read::reachability_verdicts(&self.pool, boundary, finding).await
    }

    async fn reachability_cache(
        &self,
        boundary: &BoundaryId,
        cache_key_sha256: &Digest32,
    ) -> StoreResult<Option<ReachabilityCacheRecord>> {
        p1_read::reachability_cache(&self.pool, boundary, cache_key_sha256).await
    }

    async fn claims(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<ClaimRecord>> {
        p1_read::claims(&self.pool, boundary, engagement).await
    }

    async fn get_claim(
        &self,
        boundary: &BoundaryId,
        id: &ClaimId,
    ) -> StoreResult<Option<ClaimRecord>> {
        p1_read::claim(&self.pool, boundary, id).await
    }

    async fn claim_verdicts(
        &self,
        boundary: &BoundaryId,
        claim: &ClaimId,
    ) -> StoreResult<Vec<ClaimVerdictRecord>> {
        p1_read::claim_verdicts(&self.pool, boundary, claim).await
    }

    async fn confidence_bar_audits(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<ConfidenceBarAuditRecord>> {
        p1_read::confidence_bar_audits(&self.pool, boundary).await
    }

    async fn sla_state(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Option<SlaStateRecord>> {
        p1_read::sla_state(&self.pool, boundary, finding).await
    }

    async fn sla_states(&self, boundary: &BoundaryId) -> StoreResult<Vec<SlaStateRecord>> {
        p1_read::sla_states(&self.pool, boundary).await
    }

    async fn risk_acceptances(
        &self,
        boundary: &BoundaryId,
        finding: Option<&FindingId>,
    ) -> StoreResult<Vec<RiskAcceptanceRecord>> {
        p1_read::risk_acceptances(&self.pool, boundary, finding).await
    }

    async fn rendered_reports(
        &self,
        boundary: &BoundaryId,
        engagement: Option<&EngagementId>,
    ) -> StoreResult<Vec<RenderedReportRecord>> {
        p1_read::rendered_reports(&self.pool, boundary, engagement).await
    }

    async fn advisory_retractions(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::AdvisoryRetractionRecord>> {
        p2_read::advisory_retractions(&self.pool, boundary).await
    }

    async fn advisory_hits(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::AdvisoryHitRecord>> {
        p2_read::advisory_hits(&self.pool, boundary).await
    }

    async fn sync_schedules(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::SyncScheduleRecord>> {
        p2_read::sync_schedules(&self.pool, boundary).await
    }

    async fn campaigns(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::CampaignRecord>> {
        p2_read::campaigns(&self.pool, boundary).await
    }

    async fn campaign_engagements(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignEngagementRecord>> {
        p2_read::campaign_engagements(&self.pool, boundary, campaign).await
    }

    async fn campaign_snapshots(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignSnapshotRecord>> {
        p2_read::campaign_snapshots(&self.pool, boundary, campaign).await
    }

    async fn campaign_deltas(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignDeltaRecord>> {
        p2_read::campaign_deltas(&self.pool, boundary, campaign).await
    }

    async fn campaign_signoffs(
        &self,
        boundary: &BoundaryId,
        campaign: &corro_model::CampaignId,
    ) -> StoreResult<Vec<corro_store::CampaignSignoffRecord>> {
        p2_read::campaign_signoffs(&self.pool, boundary, campaign).await
    }

    async fn finding_mentions(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Vec<corro_store::FindingMentionRecord>> {
        p2_read::finding_mentions(&self.pool, boundary, finding).await
    }

    async fn outbox_events(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::OutboxEventRecord>> {
        p2_read::outbox_events(&self.pool, boundary).await
    }

    async fn notification_rules(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::NotificationRuleRecord>> {
        p2_read::notification_rules(&self.pool, boundary).await
    }

    async fn publish_destinations(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::PublishDestinationRecord>> {
        p2_read::publish_destinations(&self.pool, boundary).await
    }

    async fn remote_writes(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::RemoteWriteJournalRecord>> {
        p2_read::remote_writes(&self.pool, boundary).await
    }

    async fn acquire_leader_lease(
        &self,
        boundary: &BoundaryId,
        lease_name: &str,
        holder_id: &str,
        ttl_seconds: i64,
        now: UtcTimestamp,
    ) -> StoreResult<Option<corro_store::LeaderLeaseRecord>> {
        let mut tx = self.begin().await?;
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
        p2_read::scheduler_cursor(&self.pool, boundary).await
    }

    async fn gov_policy_entries(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::GovPolicyEntryRecord>> {
        p3_read::gov_policy_entries(&self.pool, boundary).await
    }

    async fn legal_templates(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::LegalTemplateRecord>> {
        p3_read::legal_templates(&self.pool, boundary).await
    }

    async fn legal_signoffs(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::LegalSignoffRecord>> {
        p3_read::legal_signoffs(&self.pool, boundary).await
    }

    async fn clearances(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ClearanceRecord>> {
        p3_read::clearances(&self.pool, boundary).await
    }

    async fn gov_proposals(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::GovProposalRecord>> {
        p3_read::gov_proposals(&self.pool, boundary).await
    }

    async fn gov_approvals(
        &self,
        boundary: &BoundaryId,
        proposal: &corro_model::GovProposalId,
    ) -> StoreResult<Vec<corro_store::GovApprovalRecord>> {
        p3_read::gov_approvals(&self.pool, boundary, proposal).await
    }

    async fn halt_events(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::HaltEventRecord>> {
        p3_read::halt_events(&self.pool, boundary).await
    }

    async fn resume_auths(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ResumeAuthRecord>> {
        p3_read::resume_auths(&self.pool, boundary).await
    }

    async fn simulation_runs(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::SimulationRunRecord>> {
        p3_read::simulation_runs(&self.pool, boundary).await
    }

    async fn simulation_events(
        &self,
        boundary: &BoundaryId,
        run: &corro_model::SimulationRunId,
    ) -> StoreResult<Vec<corro_store::SimulationEventRecord>> {
        p3_read::simulation_events(&self.pool, boundary, run).await
    }

    async fn agent_enrollment_token_by_hash(
        &self,
        boundary: &BoundaryId,
        token_sha256: &Digest32,
    ) -> StoreResult<Option<corro_store::AgentEnrollmentTokenRecord>> {
        p4_read::agent_enrollment_token_by_hash(&self.pool, boundary, token_sha256).await
    }

    async fn agents(&self, boundary: &BoundaryId) -> StoreResult<Vec<corro_store::AgentRecord>> {
        p4_read::agents(&self.pool, boundary).await
    }

    async fn agent(
        &self,
        boundary: &BoundaryId,
        id: &corro_model::AgentId,
    ) -> StoreResult<Option<corro_store::AgentRecord>> {
        p4_read::agent(&self.pool, boundary, id).await
    }

    async fn agent_revocations(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::AgentCertRevocationRecord>> {
        p4_read::agent_revocations(&self.pool, boundary).await
    }

    async fn agent_telemetry(
        &self,
        boundary: &BoundaryId,
        agent: &corro_model::AgentId,
    ) -> StoreResult<Vec<corro_store::AgentTelemetryRecord>> {
        p4_read::agent_telemetry(&self.pool, boundary, agent).await
    }

    async fn update_manifests(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::UpdateManifestRecord>> {
        p4_read::update_manifests(&self.pool, boundary).await
    }

    async fn rollout_plans(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::RolloutPlanRecord>> {
        p4_read::rollout_plans(&self.pool, boundary).await
    }

    async fn detections(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<corro_store::DetectionRecord>> {
        p4_read::detections(&self.pool, boundary, engagement).await
    }

    async fn correlation_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Option<corro_store::CorrelationCheckpointRecord>> {
        p4_read::correlation_checkpoint(&self.pool, boundary, engagement).await
    }

    async fn correlation_dlq(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<corro_store::CorrelationDlqRecord>> {
        p4_read::correlation_dlq(&self.pool, boundary, engagement).await
    }

    async fn incidents(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> StoreResult<Vec<corro_store::IncidentProjectionRecord>> {
        p4_read::incidents(&self.pool, boundary, engagement).await
    }

    async fn incident_events(
        &self,
        boundary: &BoundaryId,
        incident: &corro_model::IncidentId,
    ) -> StoreResult<Vec<corro_store::IncidentEventRecord>> {
        p4_read::incident_events(&self.pool, boundary, incident).await
    }

    async fn response_operations(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ResponseOperationRecord>> {
        p4_read::response_operations(&self.pool, boundary).await
    }

    async fn response_journal(
        &self,
        boundary: &BoundaryId,
        operation: &corro_model::ResponseOpId,
    ) -> StoreResult<Vec<corro_store::ResponseJournalRecord>> {
        p4_read::response_journal(&self.pool, boundary, operation).await
    }

    async fn response_halt_fences(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ResponseHaltFenceRecord>> {
        p4_read::response_halt_fences(&self.pool, boundary).await
    }

    async fn cloud_snapshots(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::CloudSnapshotRecord>> {
        p4_read::cloud_snapshots(&self.pool, boundary).await
    }

    async fn cloud_posture_results(
        &self,
        boundary: &BoundaryId,
        snapshot: &corro_model::CloudSnapshotId,
    ) -> StoreResult<Vec<corro_store::CloudPostureResultRecord>> {
        p4_read::cloud_posture_results(&self.pool, boundary, snapshot).await
    }

    async fn erasure_records(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ErasureRecord>> {
        p4_read::erasure_records(&self.pool, boundary).await
    }

    async fn data_export_jobs(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::DataExportJobRecord>> {
        p4_read::data_export_jobs(&self.pool, boundary).await
    }

    async fn chain_tombstones(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ChainTombstoneRecord>> {
        p4_read::chain_tombstones(&self.pool, boundary).await
    }

    async fn expiry_checkpoints(
        &self,
        boundary: &BoundaryId,
    ) -> StoreResult<Vec<corro_store::ExpiryCheckpointRecord>> {
        p4_read::expiry_checkpoints(&self.pool, boundary).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_is_the_first_pragma() {
        let pragmas = SqliteSettings::default().pragmas();
        assert_eq!(
            pragmas.first().map(String::as_str),
            Some("PRAGMA journal_mode = WAL")
        );
        assert!(pragmas.contains(&"PRAGMA busy_timeout = 5000".to_owned()));
    }

    #[test]
    fn a_malformed_migration_list_is_a_usage_error() {
        let error = OpenError::from(MigrationError::OutOfSequence {
            expected: 1,
            found: 2,
        });
        assert_eq!(error.exit_class(), ExitClass::Usage);
    }

    #[tokio::test]
    async fn live_connection_enforces_required_pragmas() {
        // F21: verify the actual pooled connection rather than SqliteSettings::pragmas().
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("pragmas.sqlite"), UtcTimestamp::EPOCH)
            .await
            .unwrap();
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let sync: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(sync, 2); // FULL
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(fk, 1);
        let trusted: i64 = sqlx::query_scalar("PRAGMA trusted_schema")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(trusted, 0);
        let timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(timeout, 5000);
        store.close().await;
    }
}
