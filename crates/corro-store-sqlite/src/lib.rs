//! SQLite backend of the local store (WAL, single file).
//!
//! Every commit runs in a `BEGIN IMMEDIATE` transaction: the writes in order,
//! then the audit link, computed from the boundary's current audit head inside
//! the same transaction (INV-52). Queries are runtime `sqlx::query` calls on
//! static SQL text with bound parameters.

mod codec;
mod migrate;
mod queue;
mod read;
mod write;

use std::path::Path;
use std::time::Duration;

use corro_model::{
    AuditDraft, AuditLink, Blake3Digest, BoundaryId, Digest32, EngagementId, FindingId, JobId,
    PrincipalId, RetentionClass, ScanRunId, SyncRunId, UtcTimestamp,
};
use corro_store::{
    AdvisoryRevisionRecord, AdvisorySourceRecord, AffectedRevision, AupAcceptance, Blob,
    BoundaryRecord, CatalogueVersions, ChainHead, CommitReceipt, ComponentEdge, ComponentRecord,
    CoverageEntry, CredentialRecord, EngagementRecord, EpssRecord, EvidenceCheckpoint,
    EvidenceLink, FindingRecord, JobRecord, KevEntry, KevRecord, LegalHoldRecord, PrincipalRecord,
    ProducerManifestRecord, RankingRecord, RetentionPolicyRecord, RevisionHead, Role,
    ScanRunRecord, SourceStatus, Statement, Store, StoreResult, SyncRunRecord, UnitOfWork,
    VulnMatch,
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

    async fn finding(
        &self,
        boundary: &BoundaryId,
        finding: &FindingId,
    ) -> StoreResult<Option<FindingRecord>> {
        read::finding(&self.pool, boundary, finding).await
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
