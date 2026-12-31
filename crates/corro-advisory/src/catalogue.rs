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
    CommitReceipt, EpssRecord, KevRecord, SourceState as StoredSourceState, Store, StoreError,
    StoreResult, SyncRunRecord, SyncStatus as StoredSyncStatus, UnitOfWork, Write,
};
use serde_json::json;

use crate::document::OsvDocument;
use crate::epss::{EpssCatalogue, EpssError, parse_epss};
use crate::import::{ImportRefusal, OsvImport, SourceState, StoredRevision, SyncCounts, prepare};
use crate::input::{InputError, OsvInput, survey};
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
    /// See [`Store::advisory_revisions`].
    fn import_revisions(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<AdvisoryRevisionRecord>>> + Send;
    /// See [`Store::commit`].
    fn commit_import(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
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

    fn import_revisions(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<AdvisoryRevisionRecord>>> + Send {
        self.advisory_revisions(boundary, advisory_id)
    }

    fn commit_import(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send {
        self.commit(boundary, work, audit)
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

const fn stored_status(counts: &SyncCounts) -> StoredSyncStatus {
    match counts.status() {
        crate::import::SyncStatus::Complete => StoredSyncStatus::Complete,
        crate::import::SyncStatus::Partial => StoredSyncStatus::Partial,
        crate::import::SyncStatus::Failed => StoredSyncStatus::Failed,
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

/// The stored source, or a new live one to create with the import.
async fn source<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    id: &str,
    kind: AdvisorySourceKind,
    ecosystem: Option<Ecosystem>,
) -> Result<(AdvisorySourceRecord, bool), CatalogueError> {
    let sources = context.store.import_sources(context.boundary).await?;
    if let Some(existing) = sources.into_iter().find(|s| s.id == id) {
        return Ok((existing, false));
    }
    Ok((
        AdvisorySourceRecord {
            id: id.to_owned(),
            kind,
            ecosystem: ecosystem.map(|e| osv_ecosystem(e).to_owned()),
            state: StoredSourceState::Live,
        },
        true,
    ))
}

fn require_live(source: &AdvisorySourceRecord) -> Result<(), CatalogueError> {
    match stored_state(source.state) {
        SourceState::Live => Ok(()),
        state => Err(ImportRefusal::SourceNotLive(state).into()),
    }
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
async fn commit_batch<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    source: Option<&AdvisorySourceRecord>,
    sync_run: &SyncRunRecord,
    run_exists: bool,
    writes: Vec<Write>,
    batch: u64,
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
    let audit = AuditDraft::new(
        context.actor.clone(),
        action,
        sync_run.source_id.clone(),
        AuditOutcome::Recorded,
        context.now,
    )
    .with_details(json!({
        "sync_run": sync_run.id,
        "input_sha256": sync_run.input_sha256.to_string(),
        "status": sync_run.status.as_str(),
        "processed": sync_run.processed,
        "skipped": sync_run.skipped,
        "quarantined": sync_run.quarantined,
        "unattached": sync_run.unattached,
        "batch": batch,
    }));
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
) -> Result<ImportOutcome, CatalogueError> {
    commit_batch(
        context,
        create_source.then_some(source),
        &sync_run,
        false,
        writes,
        1,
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
    // First read: the input digest, and the ecosystems when the caller named none.
    let surveyed = survey(path, ecosystem.is_none())?;
    let ecosystem = ecosystem.or_else(|| {
        let mut iter = surveyed.ecosystems.iter();
        match (iter.next(), iter.next()) {
            (Some(only), None) => Some(*only),
            _ => None,
        }
    });
    let source_id = ecosystem.map_or_else(|| OSV_MIXED_SOURCE.to_owned(), osv_source_id);
    let (source, create) = source(context, &source_id, AdvisorySourceKind::Osv, ecosystem).await?;
    require_live(&source)?;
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

    // Second read: the documents, in name order, one batch at a time.
    let mut documents = OsvInput::open(path)?;
    documents
        .skip_documents(counts.processed + counts.skipped + counts.quarantined + counts.unattached);
    let newest: RefCell<BTreeMap<String, StoredRevision>> = RefCell::new(BTreeMap::new());
    let mut plan = OsvImport::new(stored_state(source.state), ecosystem, |id: &str| {
        newest.borrow().get(id).copied()
    })?
    .starting_from(counts);
    let mut create_source = create.then_some(&source);
    let mut pending: Option<OsvDocument> = None;
    let mut batches = 0_u64;
    let mut peak_batch_bytes = 0_u64;
    loop {
        let mut batch: Vec<OsvDocument> = Vec::new();
        let mut held = 0_usize;
        let mut exhausted = false;
        loop {
            let parsed = match pending.take() {
                Some(parsed) => parsed,
                None => match documents.next() {
                    None => {
                        exhausted = true;
                        break;
                    }
                    Some(document) => match prepare(document) {
                        Ok(parsed) => parsed,
                        Err(disposition) => {
                            plan.reject(disposition);
                            continue;
                        }
                    },
                },
            };
            let size = parsed.canonical().len();
            let full = batch.len() >= limits.batch_documents
                || held.saturating_add(size) > limits.batch_bytes;
            if !batch.is_empty() && full {
                pending = Some(parsed);
                break;
            }
            held += size;
            batch.push(parsed);
        }
        peak_batch_bytes = peak_batch_bytes.max(held as u64);

        // The newest stored revision of every advisory in the batch; earlier batches are
        // committed, so the store holds them.
        let ids: BTreeSet<String> = batch.iter().map(|doc| doc.record().id.clone()).collect();
        let mut found = BTreeMap::new();
        for id in ids {
            let revisions = context
                .store
                .import_revisions(context.boundary, &id)
                .await?;
            if let Some(last) = revisions.last() {
                found.insert(
                    id,
                    StoredRevision {
                        modified: last.modified,
                        sha256: last.doc_sha256,
                    },
                );
            }
        }
        *newest.borrow_mut() = found;
        for parsed in batch {
            plan.add_parsed(parsed);
        }
        let revisions = plan.take_revisions();
        if revisions.is_empty() && !exhausted {
            // Nothing to write: the next commit carries these counts.
            continue;
        }
        let writes = revisions
            .iter()
            .map(|document| {
                revision_record(document, &source_id, &run_id).map(Write::PutAdvisoryRevision)
            })
            .collect::<Result<Vec<_>, _>>()?;
        drop(revisions);
        let sync_run = sync_record(
            run_id.clone(),
            &source_id,
            input,
            plan.counts(),
            started_at,
            exhausted.then_some(context.now),
        );
        batches += 1;
        commit_batch(
            context,
            create_source.take(),
            &sync_run,
            run_exists,
            writes,
            batches,
        )
        .await?;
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
pub async fn import_kev<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    bytes: &[u8],
) -> Result<ImportOutcome, CatalogueError> {
    let (source, create) = source(context, KEV_SOURCE, AdvisorySourceKind::Kev, None).await?;
    require_live(&source)?;
    let input = sha256(bytes);
    let run_id = sync_run_id(context.boundary, KEV_SOURCE, input)?;
    if let Some(outcome) = previous_run(context, KEV_SOURCE, &run_id).await? {
        return Ok(outcome);
    }
    let catalogue: KevCatalogue = parse_kev(bytes)?;
    let counts = SyncCounts {
        processed: catalogue.entries.len() as u64,
        skipped: catalogue.skipped as u64,
        quarantined: catalogue.quarantined as u64,
        unattached: 0,
    };
    let entries = catalogue
        .entries
        .iter()
        .map(|entry| KevRecord {
            cve_id: entry.cve_id.clone(),
            date_added: entry.date_added.to_string(),
            catalog_version: catalogue.catalog_version.clone(),
        })
        .collect();
    let mut sync_run = sync_record(
        run_id,
        KEV_SOURCE,
        input,
        counts,
        context.now,
        Some(context.now),
    );
    sync_run.status = if catalogue.is_complete() {
        StoredSyncStatus::Complete
    } else {
        StoredSyncStatus::Partial
    };
    let write = Write::PutKev {
        source_id: KEV_SOURCE.to_owned(),
        entries,
    };
    commit_import(context, &source, create, sync_run, vec![write]).await
}

/// Imports EPSS scores from the bytes of a CSV or CSV.gz file.
pub async fn import_epss<S: CatalogueStore>(
    context: &ImportContext<'_, S>,
    bytes: &[u8],
) -> Result<ImportOutcome, CatalogueError> {
    let (source, create) = source(context, EPSS_SOURCE, AdvisorySourceKind::Epss, None).await?;
    require_live(&source)?;
    let input = sha256(bytes);
    let run_id = sync_run_id(context.boundary, EPSS_SOURCE, input)?;
    if let Some(outcome) = previous_run(context, EPSS_SOURCE, &run_id).await? {
        return Ok(outcome);
    }
    let catalogue: EpssCatalogue = parse_epss(bytes)?;
    let counts = SyncCounts {
        processed: catalogue.scores.len() as u64,
        skipped: catalogue.skipped as u64,
        quarantined: catalogue.quarantined as u64,
        unattached: 0,
    };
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
    let mut sync_run = sync_record(
        run_id,
        EPSS_SOURCE,
        input,
        counts,
        context.now,
        Some(context.now),
    );
    sync_run.status = if catalogue.is_complete() {
        StoredSyncStatus::Complete
    } else {
        StoredSyncStatus::Partial
    };
    let write = Write::PutEpss {
        source_id: EPSS_SOURCE.to_owned(),
        scores,
    };
    commit_import(context, &source, create, sync_run, vec![write]).await
}

/// What the stored catalogue covers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueCoverage {
    /// Ecosystems with an OSV catalogue, and the end time of its latest import.
    pub osv: BTreeMap<Ecosystem, UtcTimestamp>,
    /// End time of the latest KEV import, when one exists.
    pub kev: Option<UtcTimestamp>,
    /// End time of the latest EPSS import, when one exists.
    pub epss: Option<UtcTimestamp>,
}

impl CatalogueCoverage {
    /// The ecosystems with an OSV catalogue.
    pub fn imported_ecosystems(&self) -> BTreeSet<Ecosystem> {
        self.osv.keys().copied().collect()
    }

    /// The KEV and EPSS catalogue states the ranking policy reads; `as_of` is the end time of
    /// the latest import.
    pub fn catalogues(&self) -> Catalogues {
        let state = |at: Option<UtcTimestamp>| {
            at.map_or(CatalogueState::NotImported, |at| CatalogueState::Imported {
                as_of: at.to_string(),
            })
        };
        Catalogues {
            kev: state(self.kev),
            epss: state(self.epss),
        }
    }
}

/// Reads which catalogues were ever imported. An import counts when its latest run finished
/// and did not fail; an unfinished (interrupted or running) import does not count, and the
/// mixed OSV source counts for no ecosystem.
pub async fn coverage<S: Store>(
    store: &S,
    boundary: &BoundaryId,
) -> Result<CatalogueCoverage, CatalogueError> {
    let mut out = CatalogueCoverage::default();
    for status in store.catalogue_status(boundary).await? {
        let Some(at) = status
            .latest_sync
            .filter(|run| run.status != StoredSyncStatus::Failed)
            .and_then(|run| run.finished_at)
        else {
            continue;
        };
        match status.source.kind {
            AdvisorySourceKind::Osv => {
                if let Some(ecosystem) = status
                    .source
                    .ecosystem
                    .as_deref()
                    .and_then(from_osv_ecosystem)
                {
                    let entry = out.osv.entry(ecosystem).or_insert(at);
                    *entry = (*entry).max(at);
                }
            }
            AdvisorySourceKind::Kev => out.kev = out.kev.max(Some(at)),
            AdvisorySourceKind::Epss => out.epss = out.epss.max(Some(at)),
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
