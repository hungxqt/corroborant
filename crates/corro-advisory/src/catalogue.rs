//! The advisory catalogue in the store (M6 6.1, 6.4, 6.5).
//!
//! Imports write through [`Store::commit`], each unit of work closed by its audit entry:
//!
//! - an import is identified by `SyncRunId = H({boundary, source, input_sha256})`, so importing
//!   the same input again is a no-op that returns the stored run;
//! - a source that is not `live` is refused before anything is written (INV-21), and the store
//!   refuses such writes as well;
//! - OSV revisions follow [`OsvImport`]: older or identical revisions are skipped (INV-23),
//!   invalid documents are quarantined, and the run is `partial` when anything was quarantined
//!   or unattached (INV-22).
//!
//! An OSV import reads its input twice at most (the digest, then the documents) and commits in
//! batches bounded by [`ImportLimits`], so its memory does not grow with the size of the dump.
//! Every batch but the last is written with the run marked `partial` and unfinished
//! (`finished_at` unset) and the counts so far, under the audit action `advisory.import-batch`;
//! the last batch finishes the run under `advisory.import`. An unfinished run never counts as an
//! imported catalogue. Importing the same input again resumes an interrupted run after the
//! documents its counts cover, so the finished counts equal those of an uninterrupted import.
//!
//! Matching and ranking read the stored catalogue: every revision of every advisory that names
//! the component's package (INV-18), the KEV and EPSS records of its CVEs, and whether each
//! catalogue was ever imported.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use corro_model::risk_order::{CatalogueState, Catalogues, EpssScore, KevListing, Ranking};
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, CanonError, Digest32, Ecosystem, IdError, PrincipalId,
    Purl, SyncRunId, UtcTimestamp, sha256, to_canonical_value_bytes, value_from_slice_strict,
};
use corro_store::{
    AdvisoryAffected, AdvisoryRevisionRecord, AdvisorySourceKind, AdvisorySourceRecord,
    CatalogueVersions, CommitReceipt, EpssRecord, KevRecord, RevisionHead,
    SourceState as StoredSourceState, Store, StoreError, StoreResult, SyncRunRecord,
    SyncStatus as StoredSyncStatus, UnitOfWork, Write,
};
use serde_json::json;

use crate::document::OsvDocument;
use crate::epss::{EpssCatalogue, EpssError, parse_epss};
use crate::import::{
    ImportRefusal, OsvImport, SourceState, StoredRevision, SyncCounts, SyncStatus,
    prepare_for_import,
};
use crate::input::{InputError, OsvInput, snapshot_file, survey, survey_with_digest};
use crate::kev::{KevCatalogue, KevError, parse_kev};
use crate::matching::{AdvisoryMatch, match_component};
use crate::osv::OsvRecord;
use crate::ranking::{Finding, cve_ids, rank};
use crate::{from_osv_ecosystem, osv_ecosystem};

/// Source id of the KEV catalogue.
pub const KEV_SOURCE: &str = "kev";
/// Source id of the EPSS scores.
pub const EPSS_SOURCE: &str = "epss";
/// Source id of OSV imports that span several ecosystems.
pub const OSV_MIXED_SOURCE: &str = "osv";
/// Audit action of every finished import.
pub const IMPORT_ACTION: &str = "advisory.import";
/// Audit action of every batch of an OSV import but the last.
pub const IMPORT_BATCH_ACTION: &str = "advisory.import-batch";
/// Audit action of every failed download or sync refusal.
pub const SYNC_ACTION: &str = "advisory.sync";

/// Source id of the OSV catalogue of one ecosystem: `osv-<Package-URL type>`.
pub fn osv_source_id(ecosystem: Ecosystem) -> String {
    format!("osv-{}", ecosystem.purl_type())
}

/// Catalogue errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogueError {
    /// The import was refused before anything was written.
    #[error(transparent)]
    Refused(#[from] ImportRefusal),
    /// The OSV input could not be read.
    #[error(transparent)]
    Input(#[from] InputError),
    /// The KEV feed could not be read.
    #[error(transparent)]
    Kev(#[from] KevError),
    /// The EPSS file could not be read.
    #[error(transparent)]
    Epss(#[from] EpssError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A stored document no longer parses.
    #[error("stored advisory {advisory_id} is not a valid OSV document: {message}")]
    Corrupt {
        /// The advisory.
        advisory_id: String,
        /// The parse error.
        message: String,
    },
    /// Canonical encoding failed.
    #[error("canonical encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// A sync-run identifier could not be derived.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// The store calls an import needs; every [`Store`] provides them.
pub trait CatalogueStore: Send + Sync {
    /// See [`Store::advisory_sources`].
    fn import_sources(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AdvisorySourceRecord>>> + Send;
    /// See [`Store::sync_run`].
    fn import_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &SyncRunId,
    ) -> impl Future<Output = StoreResult<Option<SyncRunRecord>>> + Send;
    /// See [`Store::newest_revisions`].
    fn import_newest(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<RevisionHead>>> + Send;
    /// See [`Store::catalogue_versions`].
    fn import_versions(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<CatalogueVersions>> + Send;
    /// See [`Store::commit`].
    fn commit_import(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send;
    /// See [`Store::append_audit`].
    fn append_import_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send;
}

impl<S: Store> CatalogueStore for S {
    fn import_sources(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AdvisorySourceRecord>>> + Send {
        self.advisory_sources(boundary)
    }

    fn import_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &SyncRunId,
    ) -> impl Future<Output = StoreResult<Option<SyncRunRecord>>> + Send {
        self.sync_run(boundary, sync_run)
    }

    fn import_newest(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<RevisionHead>>> + Send {
        self.newest_revisions(boundary, source_id)
    }

    fn import_versions(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<CatalogueVersions>> + Send {
        self.catalogue_versions(boundary)
    }

    fn commit_import(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send {
        self.commit(boundary, work, audit)
    }

    fn append_import_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send {
        self.append_audit(boundary, audit)
    }
}

/// Who imports, where and when.
#[derive(Debug, Clone, Copy)]
pub struct ImportContext<'a, S> {
    /// The store.
    pub store: &'a S,
    /// The boundary written to.
    pub boundary: &'a BoundaryId,
    /// The acting principal, recorded in the audit entry.
    pub actor: &'a PrincipalId,
    /// Import time.
    pub now: UtcTimestamp,
}

/// Bounds of the batches of one OSV import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    /// Most documents held in one batch.
    pub batch_documents: usize,
    /// Most canonical document bytes held in one batch; a single larger document forms a
    /// batch of its own (documents are capped at [`crate::input::MAX_DOCUMENT_BYTES`]).
    pub batch_bytes: usize,
}

impl ImportLimits {
    /// 1 000 documents or 32 MiB per batch.
    pub const DEFAULT: Self = Self {
        batch_documents: 1_000,
        batch_bytes: 32 << 20,
    };
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The result of an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportOutcome {
    /// The source written to.
    pub source_id: String,
    /// The run, as stored.
    pub sync_run: SyncRunRecord,
    /// True when the same input had been imported before, so nothing was written.
    pub already_imported: bool,
    /// Units of work this call committed.
    pub batches: u64,
    /// Largest number of canonical document bytes held in one batch.
    pub peak_batch_bytes: u64,
}

fn stored_state(state: StoredSourceState) -> SourceState {
    match state {
        StoredSourceState::Live => SourceState::Live,
        StoredSourceState::Disabled => SourceState::Disabled,
        StoredSourceState::Archived => SourceState::Archived,
    }
}

const fn import_status(status: StoredSyncStatus) -> SyncStatus {
    match status {
        StoredSyncStatus::Complete => SyncStatus::Complete,
        StoredSyncStatus::Partial => SyncStatus::Partial,
        StoredSyncStatus::Failed => SyncStatus::Failed,
    }
}

const fn stored_status(counts: &SyncCounts) -> StoredSyncStatus {
    match counts.status() {
        SyncStatus::Complete => StoredSyncStatus::Complete,
        SyncStatus::Partial => StoredSyncStatus::Partial,
        SyncStatus::Failed => StoredSyncStatus::Failed,
    }
}

/// The SHA-256 of an import input: the plain digest of a file, or for a directory the digest of
/// the canonical list `[[name, "sha256:…"], …]` of its documents in name order.
pub fn input_sha256(path: &Path) -> Result<Digest32, InputError> {
    survey(path, false).map(|surveyed| surveyed.sha256)
}

fn sync_run_id(
    boundary: &BoundaryId,
    source_id: &str,
    input: Digest32,
) -> Result<SyncRunId, CatalogueError> {
    SyncRunId::derive(&json!({
        "boundary": boundary,
        "source": source_id,
        "input_sha256": input.to_string(),
    }))
    .map_err(CatalogueError::from)
}

/// The stored source, or a new live one to create with the import, together with all existing
/// OSV source ids so the importer can preload revision heads without loading document JSON.
async fn source<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    id: &str,
    kind: AdvisorySourceKind,
    ecosystem: Option<Ecosystem>,
) -> Result<(AdvisorySourceRecord, bool, Vec<String>), CatalogueError> {
    let sources = context.store.import_sources(context.boundary).await?;
    let osv_sources = sources
        .iter()
        .filter(|s| s.kind == AdvisorySourceKind::Osv)
        .map(|s| s.id.clone())
        .collect();
    if let Some(existing) = sources.into_iter().find(|s| s.id == id) {
        return Ok((existing, false, osv_sources));
    }
    Ok((
        AdvisorySourceRecord {
            id: id.to_owned(),
            kind,
            ecosystem: ecosystem.map(|e| osv_ecosystem(e).to_owned()),
            state: StoredSourceState::Live,
        },
        true,
        osv_sources,
    ))
}

async fn require_live<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    source: &AdvisorySourceRecord,
) -> Result<(), CatalogueError> {
    match stored_state(source.state) {
        SourceState::Live => Ok(()),
        state => {
            // m12: audit INV-21 refusals best-effort without failing differently if audit errors.
            let mut audit = AuditDraft::new(
                context.actor.clone(),
                IMPORT_ACTION,
                source.id.clone(),
                AuditOutcome::Refused,
                context.now,
            )
            .with_details(json!({"source_state": state.as_str()}));
            audit.reason = Some("source-not-live".to_owned());
            let _ = context
                .store
                .append_import_audit(context.boundary, audit)
                .await;
            Err(ImportRefusal::SourceNotLive(state).into())
        }
    }
}

/// Audits a failed sync download best-effort, and when `input_sha256` is known and the source
/// already exists (and is live), also records a `failed` sync run (m12).
pub(crate) async fn record_sync_failure<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    source_id: &str,
    reason: &str,
    redacted_url: &str,
    input_sha256: Option<Digest32>,
) {
    let details = json!({
        "url": redacted_url,
        "status": StoredSyncStatus::Failed.as_str(),
    });
    if let Some(input) = input_sha256
        && let Ok(sources) = context.store.import_sources(context.boundary).await
        && sources
            .iter()
            .any(|s| s.id == source_id && s.state == StoredSourceState::Live)
        && let Ok(run_id) = sync_run_id(context.boundary, source_id, input)
        && matches!(
            context.store.import_run(context.boundary, &run_id).await,
            Ok(None)
        )
    {
        let failed = SyncRunRecord {
            id: run_id.clone(),
            source_id: source_id.to_owned(),
            input_sha256: input,
            status: StoredSyncStatus::Failed,
            processed: 0,
            skipped: 0,
            quarantined: 1,
            unattached: 0,
            started_at: context.now,
            finished_at: Some(context.now),
        };
        let mut audit = AuditDraft::new(
            context.actor.clone(),
            SYNC_ACTION,
            source_id.to_owned(),
            AuditOutcome::Recorded,
            context.now,
        )
        .with_details(json!({
            "sync_run": run_id,
            "input_sha256": input.to_string(),
            "url": redacted_url,
            "status": StoredSyncStatus::Failed.as_str(),
        }));
        audit.reason = Some(reason.to_owned());
        let _ = context
            .store
            .commit_import(
                context.boundary,
                UnitOfWork::new().with(Write::PutSyncRun(failed)),
                audit,
            )
            .await;
        return;
    }
    let mut audit = AuditDraft::new(
        context.actor.clone(),
        SYNC_ACTION,
        source_id.to_owned(),
        AuditOutcome::Recorded,
        context.now,
    )
    .with_details(details);
    audit.reason = Some(reason.to_owned());
    let _ = context
        .store
        .append_import_audit(context.boundary, audit)
        .await;
}

/// Runs a blocking closure on Tokio's blocking pool (m10).
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, CatalogueError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| InputError::Io(format!("blocking task failed: {error}")).into())
}

/// The package key of an affected row: the ecosystem-native name, normalised as in the
/// component's Package-URL (PEP 503 for PyPI), so lookups by `Purl::package_name` find it.
pub fn package_key(osv_ecosystem_name: &str, name: &str) -> String {
    match from_osv_ecosystem(osv_ecosystem_name) {
        Some(ecosystem) => Purl::new(ecosystem, name, None)
            .map_or_else(|_| name.to_owned(), |purl| purl.package_name()),
        None => name.to_owned(),
    }
}

/// The affected rows of a document: one per (ecosystem, package), with the ranges and versions
/// of every entry that names it, in document order.
fn affected_rows(document: &OsvDocument) -> Result<Vec<AdvisoryAffected>, CatalogueError> {
    let value = value_from_slice_strict(document.canonical())?;
    let mut rows: BTreeMap<(String, String), (Vec<serde_json::Value>, Vec<serde_json::Value>)> =
        BTreeMap::new();
    let entries = value
        .get("affected")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for entry in entries {
        let Some(package) = entry.get("package") else {
            continue;
        };
        let (Some(ecosystem), Some(name)) = (
            package.get("ecosystem").and_then(serde_json::Value::as_str),
            package.get("name").and_then(serde_json::Value::as_str),
        ) else {
            continue;
        };
        let key = (ecosystem.to_owned(), package_key(ecosystem, name));
        let (ranges, versions) = rows.entry(key).or_default();
        for (field, out) in [("ranges", ranges), ("versions", versions)] {
            if let Some(list) = entry.get(field).and_then(serde_json::Value::as_array) {
                out.extend(list.iter().cloned());
            }
        }
    }
    rows.into_iter()
        .map(|((ecosystem, package), (ranges, versions))| {
            Ok(AdvisoryAffected {
                ecosystem,
                package,
                ranges_jcs: jcs_text(&serde_json::Value::Array(ranges))?,
                versions_jcs: jcs_text(&serde_json::Value::Array(versions))?,
            })
        })
        .collect()
}

fn jcs_text(value: &serde_json::Value) -> Result<String, CatalogueError> {
    let bytes = to_canonical_value_bytes(value)?;
    // Canonical JSON is UTF-8 by construction.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn revision_record(
    document: &OsvDocument,
    source_id: &str,
    sync_run: &SyncRunId,
) -> Result<AdvisoryRevisionRecord, CatalogueError> {
    let record = document.record();
    let mut aliases = record.aliases.clone();
    aliases.sort();
    aliases.dedup();
    Ok(AdvisoryRevisionRecord {
        advisory_id: record.id.clone(),
        modified: record.modified,
        source_id: source_id.to_owned(),
        doc_sha256: document.sha256(),
        doc_jcs: String::from_utf8_lossy(document.canonical()).into_owned(),
        sync_run: sync_run.clone(),
        affected: affected_rows(document)?,
        aliases,
    })
}

/// A run as written after a batch: finished with its final status, or unfinished and partial.
fn sync_record(
    id: SyncRunId,
    source_id: &str,
    input: Digest32,
    counts: SyncCounts,
    started_at: UtcTimestamp,
    finished_at: Option<UtcTimestamp>,
) -> SyncRunRecord {
    let status = if finished_at.is_some() {
        stored_status(&counts)
    } else {
        StoredSyncStatus::Partial
    };
    SyncRunRecord {
        id,
        source_id: source_id.to_owned(),
        input_sha256: input,
        status,
        processed: counts.processed,
        skipped: counts.skipped,
        quarantined: counts.quarantined,
        unattached: counts.unattached,
        started_at,
        finished_at,
    }
}

/// One unit of work of an import: the source when it is new, the run, then the writes; the
/// audit entry closes it.
#[allow(clippy::too_many_arguments)]
async fn commit_batch<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    source: Option<&AdvisorySourceRecord>,
    sync_run: &SyncRunRecord,
    run_exists: bool,
    writes: Vec<Write>,
    batch: u64,
    extra_details: Option<serde_json::Map<String, serde_json::Value>>,
) -> Result<(), CatalogueError> {
    let mut work = UnitOfWork::new();
    if let Some(source) = source {
        work.push(Write::PutAdvisorySource(source.clone()));
    }
    let finish_after = run_exists && sync_run.finished_at.is_some();
    if !run_exists {
        work.push(Write::PutSyncRun(sync_run.clone()));
    } else if !finish_after {
        work.push(Write::AdvanceSyncRun(sync_run.clone()));
    }
    for write in writes {
        work.push(write);
    }
    if finish_after {
        work.push(Write::FinishSyncRun(sync_run.clone()));
    }
    let action = if sync_run.finished_at.is_some() {
        IMPORT_ACTION
    } else {
        IMPORT_BATCH_ACTION
    };
    let mut details = serde_json::Map::new();
    details.insert("sync_run".into(), json!(sync_run.id));
    details.insert(
        "input_sha256".into(),
        json!(sync_run.input_sha256.to_string()),
    );
    details.insert("status".into(), json!(sync_run.status.as_str()));
    details.insert("processed".into(), json!(sync_run.processed));
    details.insert("skipped".into(), json!(sync_run.skipped));
    details.insert("quarantined".into(), json!(sync_run.quarantined));
    details.insert("unattached".into(), json!(sync_run.unattached));
    details.insert("batch".into(), json!(batch));
    if let Some(extra) = extra_details {
        details.extend(extra);
    }
    let audit = AuditDraft::new(
        context.actor.clone(),
        action,
        sync_run.source_id.clone(),
        AuditOutcome::Recorded,
        context.now,
    )
    .with_details(serde_json::Value::Object(details));
    context
        .store
        .commit_import(context.boundary, work, audit)
        .await?;
    Ok(())
}

/// Commits a whole import (KEV, EPSS) in one unit of work.
async fn commit_import<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    source: &AdvisorySourceRecord,
    create_source: bool,
    sync_run: SyncRunRecord,
    writes: Vec<Write>,
    extra_details: Option<serde_json::Map<String, serde_json::Value>>,
) -> Result<ImportOutcome, CatalogueError> {
    commit_batch(
        context,
        create_source.then_some(source),
        &sync_run,
        false,
        writes,
        1,
        extra_details,
    )
    .await?;
    Ok(ImportOutcome {
        source_id: source.id.clone(),
        sync_run,
        already_imported: false,
        batches: 1,
        peak_batch_bytes: 0,
    })
}

fn already_imported(source_id: &str, sync_run: SyncRunRecord) -> ImportOutcome {
    ImportOutcome {
        source_id: source_id.to_owned(),
        sync_run,
        already_imported: true,
        batches: 0,
        peak_batch_bytes: 0,
    }
}

/// The stored run of a whole-input import (KEV, EPSS), which is never left unfinished.
async fn previous_run<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    source_id: &str,
    id: &SyncRunId,
) -> Result<Option<ImportOutcome>, CatalogueError> {
    Ok(context
        .store
        .import_run(context.boundary, id)
        .await?
        .map(|sync_run| already_imported(source_id, sync_run)))
}

/// Imports OSV advisories from an `all.zip`, a directory or one JSON file, in batches bounded
/// by [`ImportLimits::DEFAULT`].
///
/// `ecosystem` names the source's ecosystem. Without it, the source is inferred from the
/// documents: `osv-<type>` when they name exactly one P0 ecosystem, otherwise the mixed source
/// `osv`, which counts as a catalogue for no ecosystem.
pub async fn import_osv<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    ecosystem: Option<Ecosystem>,
    path: &Path,
) -> Result<ImportOutcome, CatalogueError> {
    import_osv_with(context, ecosystem, path, ImportLimits::DEFAULT).await
}

/// [`import_osv`] with explicit batch bounds.
pub async fn import_osv_with<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    ecosystem: Option<Ecosystem>,
    path: &Path,
    limits: ImportLimits,
) -> Result<ImportOutcome, CatalogueError> {
    let owned_path = path.to_path_buf();
    let (is_dir, snapshot) = blocking(
        move || -> Result<(bool, Option<(tempfile::NamedTempFile, Digest32)>), InputError> {
            let is_dir = std::fs::metadata(&owned_path)
                .map_err(|error| InputError::Io(error.to_string()))?
                .is_dir();
            if is_dir {
                Ok((true, None))
            } else {
                // m6: snapshot a file input once into a private temp file so digest and reads match.
                Ok((false, Some(snapshot_file(&owned_path)?)))
            }
        },
    )
    .await??;
    if is_dir {
        import_osv_inner(context, ecosystem, path, None, limits).await
    } else if let Some((snapshot, digest)) = snapshot {
        import_osv_inner(context, ecosystem, snapshot.path(), Some(digest), limits).await
    } else {
        Err(InputError::Io("missing file snapshot".to_owned()).into())
    }
}

/// Imports an already-snapshotted private file (used by `sync_osv` to avoid copying twice).
pub(crate) async fn import_osv_snapshot<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    ecosystem: Option<Ecosystem>,
    path: &Path,
) -> Result<ImportOutcome, CatalogueError> {
    import_osv_inner(context, ecosystem, path, None, ImportLimits::DEFAULT).await
}

async fn import_osv_inner<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    ecosystem: Option<Ecosystem>,
    path: &Path,
    known_sha256: Option<Digest32>,
    limits: ImportLimits,
) -> Result<ImportOutcome, CatalogueError> {
    // First read: the input digest, and the ecosystems when the caller named none (m10).
    let survey_path = path.to_path_buf();
    let want_ecosystems = ecosystem.is_none();
    let surveyed =
        blocking(move || survey_with_digest(&survey_path, want_ecosystems, known_sha256)).await??;
    let expected_digests = std::sync::Arc::new(surveyed.file_digests);
    let ecosystem = ecosystem.or_else(|| {
        let mut iter = surveyed.ecosystems.iter();
        match (iter.next(), iter.next()) {
            (Some(only), None) => Some(*only),
            _ => None,
        }
    });
    let source_id = ecosystem.map_or_else(|| OSV_MIXED_SOURCE.to_owned(), osv_source_id);
    let (source, create, osv_sources) =
        source(context, &source_id, AdvisorySourceKind::Osv, ecosystem).await?;
    require_live(context, &source).await?;
    let input = surveyed.sha256;
    let run_id = sync_run_id(context.boundary, &source_id, input)?;
    let (counts, started_at, mut run_exists) =
        match context.store.import_run(context.boundary, &run_id).await? {
            Some(run) if run.finished_at.is_some() => return Ok(already_imported(&source_id, run)),
            // An interrupted run of the same input: resume after the documents it counted.
            Some(run) => (
                SyncCounts {
                    processed: run.processed,
                    skipped: run.skipped,
                    quarantined: run.quarantined,
                    unattached: run.unattached,
                },
                run.started_at,
                true,
            ),
            None => (SyncCounts::default(), context.now, false),
        };

    // Preload the newest stored revision across every OSV source without loading document JSON.
    let mut preloaded: BTreeMap<String, StoredRevision> = BTreeMap::new();
    for existing_source in osv_sources {
        for head in context
            .store
            .import_newest(context.boundary, &existing_source)
            .await?
        {
            let candidate = StoredRevision {
                modified: head.modified,
                sha256: head.doc_sha256,
            };
            preloaded
                .entry(head.advisory_id)
                .and_modify(|current| {
                    if candidate.modified > current.modified {
                        *current = candidate;
                    }
                })
                .or_insert(candidate);
        }
    }

    // Second read: the documents, in name order, one batch at a time (m10).
    let open_path = path.to_path_buf();
    let skip = counts.processed + counts.skipped + counts.quarantined + counts.unattached;
    let mut documents = Some(
        blocking(move || -> Result<OsvInput, InputError> {
            let mut input = OsvInput::open(&open_path)?;
            input.skip_documents(skip);
            Ok(input)
        })
        .await??,
    );
    let newest: RefCell<BTreeMap<String, StoredRevision>> = RefCell::new(preloaded);
    let mut plan = OsvImport::new(stored_state(source.state), ecosystem, |id: &str| {
        newest.borrow().get(id).copied()
    })?
    .starting_from(counts);
    let mut create_source = create.then_some(&source);
    let mut pending: Option<(OsvDocument, Vec<&'static str>)> = None;
    let mut batches = 0_u64;
    let mut peak_batch_bytes = 0_u64;
    loop {
        let mut reader = documents
            .take()
            .ok_or_else(|| InputError::Io("input reader closed unexpectedly".to_owned()))?;
        let digests = std::sync::Arc::clone(&expected_digests);
        let mut carried = pending.take();
        let (returned, next_pending, batch, rejects, held, exhausted) =
            blocking(move || -> Result<_, CatalogueError> {
                let mut batch: Vec<(OsvDocument, Vec<&'static str>)> = Vec::new();
                let mut rejects = Vec::new();
                let mut held = 0_usize;
                let mut exhausted = false;
                loop {
                    let (parsed, dropped) = match carried.take() {
                        Some(pair) => pair,
                        None => match reader.next() {
                            None => {
                                exhausted = true;
                                break;
                            }
                            Some(document) => {
                                // m6: verify directory entries did not change since survey.
                                if let Some(expected) = digests.get(&document.name) {
                                    let actual = match &document.content {
                                        Ok(bytes) => sha256(bytes).to_string(),
                                        Err(error) => format!("unreadable:{error}"),
                                    };
                                    if &actual != expected {
                                        return Err(InputError::Io(
                                            "input directory changed while it was read".to_owned(),
                                        )
                                        .into());
                                    }
                                } else if !digests.is_empty() {
                                    return Err(InputError::Io(
                                        "input directory changed while it was read".to_owned(),
                                    )
                                    .into());
                                }
                                match prepare_for_import(document) {
                                    Ok(pair) => pair,
                                    Err(disposition) => {
                                        rejects.push(disposition);
                                        continue;
                                    }
                                }
                            }
                        },
                    };
                    let size = parsed.canonical().len();
                    let full = batch.len() >= limits.batch_documents
                        || held.saturating_add(size) > limits.batch_bytes;
                    if !batch.is_empty() && full {
                        carried = Some((parsed, dropped));
                        break;
                    }
                    held += size;
                    batch.push((parsed, dropped));
                }
                Ok((reader, carried, batch, rejects, held, exhausted))
            })
            .await??;
        documents = Some(returned);
        pending = next_pending;
        for disposition in rejects {
            plan.reject(disposition);
        }
        peak_batch_bytes = peak_batch_bytes.max(held as u64);

        for (parsed, dropped) in batch {
            plan.add_parsed_with_drops(parsed, &dropped);
        }
        let revisions = plan.take_revisions();
        if revisions.is_empty() && !exhausted {
            // Nothing to write: the next commit carries these counts.
            continue;
        }
        let heads: Vec<(String, StoredRevision)> = revisions
            .iter()
            .map(|doc| {
                (
                    doc.record().id.clone(),
                    StoredRevision {
                        modified: doc.record().modified,
                        sha256: doc.sha256(),
                    },
                )
            })
            .collect();
        let src_id = source_id.clone();
        let r_id = run_id.clone();
        let writes = blocking(move || {
            revisions
                .iter()
                .map(|document| {
                    revision_record(document, &src_id, &r_id).map(Write::PutAdvisoryRevision)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .await??;
        let mut sync_run = sync_record(
            run_id.clone(),
            &source_id,
            input,
            plan.counts(),
            started_at,
            exhausted.then_some(context.now),
        );
        let mut extra = None;
        if plan.partial_documents() > 0 {
            if exhausted && (sync_run.processed > 0 || sync_run.skipped > 0) {
                sync_run.status = StoredSyncStatus::Partial;
            }
            let reasons: Vec<&str> = plan.partial_reasons().iter().copied().collect();
            let mut map = serde_json::Map::new();
            map.insert("partial_documents".into(), json!(plan.partial_documents()));
            map.insert("partial_reasons".into(), json!(reasons));
            extra = Some(map);
        }
        batches += 1;
        commit_batch(
            context,
            create_source.take(),
            &sync_run,
            run_exists,
            writes,
            batches,
            extra,
        )
        .await?;
        {
            let mut map = newest.borrow_mut();
            for (id, head) in heads {
                map.entry(id)
                    .and_modify(|current| {
                        if head.modified > current.modified {
                            *current = head;
                        }
                    })
                    .or_insert(head);
            }
        }
        run_exists = true;
        if exhausted {
            return Ok(ImportOutcome {
                source_id,
                sync_run,
                already_imported: false,
                batches,
                peak_batch_bytes,
            });
        }
    }
}

/// Imports the KEV catalogue from the bytes of its JSON feed.
///
/// `processed` counts the valid entries written when replacing with a newer `catalogVersion`,
/// or `0` when an older or equal version is skipped (in which case every entry is counted in
/// `skipped` and nothing is replaced). Replaced catalogues use [`Write::ReplaceKev`], so CVEs
/// removed from the feed stop counting as listed while remaining readable in history.
pub async fn import_kev<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    bytes: &[u8],
) -> Result<ImportOutcome, CatalogueError> {
    let (source, create, _) = source(context, KEV_SOURCE, AdvisorySourceKind::Kev, None).await?;
    require_live(context, &source).await?;
    let owned = bytes.to_vec();
    let input = blocking(move || sha256(&owned)).await?;
    let run_id = sync_run_id(context.boundary, KEV_SOURCE, input)?;
    if let Some(outcome) = previous_run(context, KEV_SOURCE, &run_id).await? {
        return Ok(outcome);
    }
    let owned = bytes.to_vec();
    let catalogue: KevCatalogue = blocking(move || parse_kev(&owned)).await??;
    let stored_version = context
        .store
        .import_versions(context.boundary)
        .await?
        .kev_catalog_version;
    let is_stale = stored_version
        .as_deref()
        .is_some_and(|stored| catalogue.catalog_version.as_str() <= stored);
    let mut extra = serde_json::Map::new();
    extra.insert("catalog_version".into(), json!(catalogue.catalog_version));
    if let Some((declared, read)) = catalogue.count_mismatch() {
        extra.insert(
            "count_mismatch".into(),
            json!({
                "declared": declared,
                "read": read,
                "shortfall": declared.saturating_sub(read),
            }),
        );
    }
    let (counts, writes) = if is_stale {
        extra.insert("skipped_reason".into(), json!("older-or-equal-version"));
        extra.insert("stored_catalog_version".into(), json!(stored_version));
        (
            SyncCounts {
                processed: 0,
                skipped: (catalogue.entries.len() + catalogue.skipped) as u64,
                quarantined: catalogue.quarantined as u64,
                unattached: 0,
            },
            Vec::new(),
        )
    } else {
        let counts = SyncCounts {
            processed: catalogue.entries.len() as u64,
            skipped: catalogue.skipped as u64,
            quarantined: catalogue.quarantined as u64,
            unattached: 0,
        };
        let writes = if counts.processed == 0 && counts.skipped == 0 {
            Vec::new()
        } else {
            let entries = catalogue
                .entries
                .iter()
                .map(|entry| KevRecord {
                    cve_id: entry.cve_id.clone(),
                    date_added: entry.date_added.to_string(),
                    catalog_version: catalogue.catalog_version.clone(),
                })
                .collect();
            vec![Write::ReplaceKev {
                source_id: KEV_SOURCE.to_owned(),
                catalog_version: catalogue.catalog_version.clone(),
                entries,
            }]
        };
        (counts, writes)
    };
    let mut sync_run = sync_record(
        run_id,
        KEV_SOURCE,
        input,
        counts,
        context.now,
        Some(context.now),
    );
    sync_run.status = if counts.processed == 0 && counts.skipped == 0 {
        StoredSyncStatus::Failed
    } else if catalogue.is_complete() {
        StoredSyncStatus::Complete
    } else {
        StoredSyncStatus::Partial
    };
    commit_import(context, &source, create, sync_run, writes, Some(extra)).await
}

/// Imports EPSS scores from the bytes of a CSV or CSV.gz file.
///
/// `processed` counts the valid scores written, or `0` when a file whose `score_date` is older
/// than the stored one is skipped (in which case every score is counted in `skipped` and no
/// row is written).
pub async fn import_epss<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    bytes: &[u8],
) -> Result<ImportOutcome, CatalogueError> {
    let (source, create, _) = source(context, EPSS_SOURCE, AdvisorySourceKind::Epss, None).await?;
    require_live(context, &source).await?;
    let owned = bytes.to_vec();
    let input = blocking(move || sha256(&owned)).await?;
    let run_id = sync_run_id(context.boundary, EPSS_SOURCE, input)?;
    if let Some(outcome) = previous_run(context, EPSS_SOURCE, &run_id).await? {
        return Ok(outcome);
    }
    let owned = bytes.to_vec();
    let catalogue: EpssCatalogue = blocking(move || parse_epss(&owned)).await??;
    let stored_date = context
        .store
        .import_versions(context.boundary)
        .await?
        .epss_score_date;
    let is_stale = stored_date
        .as_deref()
        .is_some_and(|stored| catalogue.score_date.as_str() < stored);
    let mut extra = serde_json::Map::new();
    extra.insert("score_date".into(), json!(catalogue.score_date.as_str()));
    let (counts, writes) = if is_stale {
        extra.insert("skipped_reason".into(), json!("older-score-date"));
        extra.insert("stored_score_date".into(), json!(stored_date));
        (
            SyncCounts {
                processed: 0,
                skipped: (catalogue.scores.len() + catalogue.skipped) as u64,
                quarantined: catalogue.quarantined as u64,
                unattached: 0,
            },
            Vec::new(),
        )
    } else {
        let counts = SyncCounts {
            processed: catalogue.scores.len() as u64,
            skipped: catalogue.skipped as u64,
            quarantined: catalogue.quarantined as u64,
            unattached: 0,
        };
        let writes = if counts.processed == 0 && counts.skipped == 0 {
            Vec::new()
        } else {
            let scores = catalogue
                .scores
                .iter()
                .map(|(cve, score)| EpssRecord {
                    cve_id: cve.clone(),
                    score: score.score,
                    percentile: score.percentile,
                    score_date: catalogue.score_date.to_string(),
                    model_version: catalogue.model_version.clone(),
                })
                .collect();
            vec![Write::PutEpss {
                source_id: EPSS_SOURCE.to_owned(),
                scores,
            }]
        };
        (counts, writes)
    };
    let mut sync_run = sync_record(
        run_id,
        EPSS_SOURCE,
        input,
        counts,
        context.now,
        Some(context.now),
    );
    sync_run.status = if counts.processed == 0 && counts.skipped == 0 {
        StoredSyncStatus::Failed
    } else if catalogue.is_complete() {
        StoredSyncStatus::Complete
    } else {
        StoredSyncStatus::Partial
    };
    commit_import(context, &source, create, sync_run, writes, Some(extra)).await
}

/// Disclosed status of one stored catalogue (OSV ecosystem, KEV or EPSS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogueDetail {
    /// The catalogue's own version or date: newest stored `modified` for OSV,
    /// `catalogVersion` for KEV, `score_date` for EPSS.
    pub as_of: String,
    /// Completion time of the latest finished sync run.
    pub imported_at: UtcTimestamp,
    /// State of the advisory source (`live`, `disabled`, `archived`).
    pub source_state: SourceState,
    /// Final status of the latest sync run.
    pub latest_status: SyncStatus,
    /// Records processed by the latest sync run.
    pub processed: u64,
    /// Records skipped by the latest sync run.
    pub skipped: u64,
    /// Records quarantined by the latest sync run.
    pub quarantined: u64,
    /// Documents unattached to the ecosystem in the latest sync run.
    pub unattached: u64,
}

/// What the stored catalogue covers, including partial counts and source state (M1, M3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueCoverage {
    /// Ecosystems with at least one stored OSV revision from a finished import.
    pub osv: BTreeMap<Ecosystem, CatalogueDetail>,
    /// KEV catalogue state, when a KEV catalogue version is stored.
    pub kev: Option<CatalogueDetail>,
    /// EPSS catalogue state, when an EPSS score date is stored.
    pub epss: Option<CatalogueDetail>,
}

impl CatalogueCoverage {
    /// The ecosystems with a populated OSV catalogue.
    pub fn imported_ecosystems(&self) -> BTreeSet<Ecosystem> {
        self.osv.keys().copied().collect()
    }

    /// The KEV and EPSS catalogue states the ranking policy reads; `as_of` is the catalogue's
    /// own version or score date, matching the in-memory catalogues.
    pub fn catalogues(&self) -> Catalogues {
        let state = |detail: Option<&CatalogueDetail>| {
            detail.map_or(CatalogueState::NotImported, |detail| {
                CatalogueState::Imported {
                    as_of: detail.as_of.clone(),
                }
            })
        };
        Catalogues {
            kev: state(self.kev.as_ref()),
            epss: state(self.epss.as_ref()),
        }
    }
}

/// Reads which catalogues are stored and discloses their version/date, import clock, latest
/// run status/counts and source state (B1, M1, M3).
///
/// An unfinished (interrupted or running) import never counts. An OSV ecosystem counts only
/// when its per-ecosystem source holds at least one stored revision (so empty, HTML or foreign
/// imports never credit it); the mixed OSV source counts for no ecosystem (decision 0003).
pub async fn coverage<S: Store>(
    store: &S,
    boundary: &BoundaryId,
) -> Result<CatalogueCoverage, CatalogueError> {
    let mut out = CatalogueCoverage::default();
    let versions = store.catalogue_versions(boundary).await?;
    for status in store.catalogue_status(boundary).await? {
        let Some(latest) = status.latest_sync else {
            continue;
        };
        let Some(imported_at) = latest.finished_at else {
            continue;
        };
        let make_detail = |as_of: String| CatalogueDetail {
            as_of,
            imported_at,
            source_state: stored_state(status.source.state),
            latest_status: import_status(latest.status),
            processed: latest.processed,
            skipped: latest.skipped,
            quarantined: latest.quarantined,
            unattached: latest.unattached,
        };
        match status.source.kind {
            AdvisorySourceKind::Osv => {
                if let Some(ecosystem) = status
                    .source
                    .ecosystem
                    .as_deref()
                    .and_then(from_osv_ecosystem)
                {
                    let heads = store.newest_revisions(boundary, &status.source.id).await?;
                    let Some(newest_modified) = heads.iter().map(|h| h.modified).max() else {
                        // B1: never credit an ecosystem with zero stored revisions.
                        continue;
                    };
                    let detail = make_detail(newest_modified.to_string());
                    let replace = out
                        .osv
                        .get(&ecosystem)
                        .is_none_or(|existing| detail.as_of >= existing.as_of);
                    if replace {
                        out.osv.insert(ecosystem, detail);
                    }
                }
            }
            AdvisorySourceKind::Kev => {
                if let Some(version) = &versions.kev_catalog_version {
                    out.kev = Some(make_detail(version.clone()));
                }
            }
            AdvisorySourceKind::Epss => {
                if let Some(date) = &versions.epss_score_date {
                    out.epss = Some(make_detail(date.clone()));
                }
            }
        }
    }
    Ok(out)
}

/// Matches `component` against every stored revision of every advisory that names its package.
pub async fn match_stored<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    component: &Purl,
) -> Result<Vec<AdvisoryMatch>, CatalogueError> {
    let rows = store
        .advisory_affected(
            boundary,
            osv_ecosystem(component.ecosystem()),
            &component.package_name(),
        )
        .await?;
    let ids: BTreeSet<String> = rows.into_iter().map(|row| row.advisory_id).collect();
    let mut records = Vec::new();
    for id in &ids {
        for revision in store.advisory_revisions(boundary, id).await? {
            let record = OsvRecord::from_json(revision.doc_jcs.as_bytes()).map_err(|error| {
                CatalogueError::Corrupt {
                    advisory_id: id.clone(),
                    message: error.to_string(),
                }
            })?;
            records.push(record);
        }
    }
    Ok(match_component(component, &records))
}

/// Ranks `findings` with policy v1, reading the KEV and EPSS records of their CVEs and the
/// catalogue states from the store.
pub async fn rank_stored<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    findings: &[Finding<'_>],
) -> Result<Ranking, CatalogueError> {
    let catalogues = coverage(store, boundary).await?.catalogues();
    let cves: BTreeSet<&str> = findings.iter().flat_map(|f| cve_ids(f.matched)).collect();
    let mut kev = BTreeMap::new();
    let mut epss = BTreeMap::new();
    for cve in cves {
        if let Some(record) = store.kev(boundary, cve).await? {
            kev.insert(
                cve.to_owned(),
                KevListing {
                    date_added: record.date_added,
                },
            );
        }
        if let Some(record) = store.epss(boundary, cve).await? {
            epss.insert(
                cve.to_owned(),
                EpssScore {
                    score: record.score,
                    score_date: record.score_date,
                },
            );
        }
    }
    Ok(rank(
        &catalogues,
        findings,
        |cve| kev.get(cve).cloned(),
        |cve| epss.get(cve).cloned(),
    ))
}
