//! The advisory catalogue in the store (M6 6.1, 6.4, 6.5).
//!
//! Imports write through [`Store::commit`] in one unit of work, with the audit
//! entry `advisory.import` last:
//!
//! - an import is identified by `SyncRunId = H({boundary, source, input_sha256})`, so importing
//!   the same input again is a no-op that returns the stored run;
//! - a source that is not `live` is refused before anything is written (INV-21), and the store
//!   refuses such writes as well;
//! - OSV revisions follow [`OsvImport`]: older or identical revisions are skipped (INV-23),
//!   invalid documents are quarantined, and the run is `partial` when anything was quarantined
//!   or unattached (INV-22).
//!
//! Matching and ranking read the stored catalogue: every revision of every advisory that names
//! the component's package (INV-18), the KEV and EPSS records of its CVEs, and whether each
//! catalogue was ever imported.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use corro_model::risk_order::{CatalogueState, Catalogues, EpssScore, KevListing, Ranking};
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, CanonError, Digest32, Ecosystem, IdError, PrincipalId,
    Purl, SyncRunId, UtcTimestamp, sha256, to_canonical_value_bytes, value_from_slice_strict,
};
use corro_store::{
    AdvisoryAffected, AdvisoryRevisionRecord, AdvisorySourceKind, AdvisorySourceRecord, EpssRecord,
    KevRecord, SourceState as StoredSourceState, Store, StoreError, SyncRunRecord,
    SyncStatus as StoredSyncStatus, UnitOfWork, Write,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::document::OsvDocument;
use crate::epss::{EpssCatalogue, EpssError, parse_epss};
use crate::import::{ImportRefusal, OsvImport, SourceState, StoredRevision, SyncCounts};
use crate::input::{InputError, read_osv_input};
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
/// Audit action of every import.
pub const IMPORT_ACTION: &str = "advisory.import";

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

/// The result of an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportOutcome {
    /// The source written to.
    pub source_id: String,
    /// The run, as stored.
    pub sync_run: SyncRunRecord,
    /// True when the same input had been imported before, so nothing was written.
    pub already_imported: bool,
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
    let io = |error: std::io::Error| InputError::Io(error.to_string());
    if std::fs::metadata(path).map_err(io)?.is_dir() {
        let mut entries = Vec::new();
        read_osv_input(path, |document| {
            let digest = match &document.content {
                Ok(bytes) => sha256(bytes).to_string(),
                Err(error) => format!("unreadable:{error}"),
            };
            entries.push(json!([document.name, digest]));
        })?;
        let canonical = to_canonical_value_bytes(&Value::Array(entries))
            .map_err(|error| InputError::Io(error.to_string()))?;
        return Ok(sha256(&canonical));
    }
    let mut file = File::open(path).map_err(io)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&hasher.finalize()[..]);
    Ok(Digest32::from_bytes(digest))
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
async fn source<S: Store>(
    context: &ImportContext<'_, S>,
    id: &str,
    kind: AdvisorySourceKind,
    ecosystem: Option<Ecosystem>,
) -> Result<(AdvisorySourceRecord, bool), CatalogueError> {
    let sources = context.store.advisory_sources(context.boundary).await?;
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
    let mut rows: BTreeMap<(String, String), (Vec<Value>, Vec<Value>)> = BTreeMap::new();
    let entries = value
        .get("affected")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for entry in entries {
        let Some(package) = entry.get("package") else {
            continue;
        };
        let (Some(ecosystem), Some(name)) = (
            package.get("ecosystem").and_then(Value::as_str),
            package.get("name").and_then(Value::as_str),
        ) else {
            continue;
        };
        let key = (ecosystem.to_owned(), package_key(ecosystem, name));
        let (ranges, versions) = rows.entry(key).or_default();
        for (field, out) in [("ranges", ranges), ("versions", versions)] {
            if let Some(list) = entry.get(field).and_then(Value::as_array) {
                out.extend(list.iter().cloned());
            }
        }
    }
    rows.into_iter()
        .map(|((ecosystem, package), (ranges, versions))| {
            Ok(AdvisoryAffected {
                ecosystem,
                package,
                ranges_jcs: jcs_text(&Value::Array(ranges))?,
                versions_jcs: jcs_text(&Value::Array(versions))?,
            })
        })
        .collect()
}

fn jcs_text(value: &Value) -> Result<String, CatalogueError> {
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

fn sync_record(
    id: SyncRunId,
    source_id: &str,
    input: Digest32,
    counts: SyncCounts,
    status: StoredSyncStatus,
    now: UtcTimestamp,
) -> SyncRunRecord {
    SyncRunRecord {
        id,
        source_id: source_id.to_owned(),
        input_sha256: input,
        status,
        processed: counts.processed,
        skipped: counts.skipped,
        quarantined: counts.quarantined,
        unattached: counts.unattached,
        started_at: now,
        finished_at: Some(now),
    }
}

async fn commit_import<S: Store>(
    context: &ImportContext<'_, S>,
    source: &AdvisorySourceRecord,
    create_source: bool,
    sync_run: SyncRunRecord,
    writes: Vec<Write>,
) -> Result<ImportOutcome, CatalogueError> {
    let mut work = UnitOfWork::new();
    if create_source {
        work.push(Write::PutAdvisorySource(source.clone()));
    }
    work.push(Write::PutSyncRun(sync_run.clone()));
    for write in writes {
        work.push(write);
    }
    let audit = AuditDraft::new(
        context.actor.clone(),
        IMPORT_ACTION,
        source.id.clone(),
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
    }));
    context.store.commit(context.boundary, work, audit).await?;
    Ok(ImportOutcome {
        source_id: source.id.clone(),
        sync_run,
        already_imported: false,
    })
}

async fn previous_run<S: Store>(
    context: &ImportContext<'_, S>,
    source_id: &str,
    id: &SyncRunId,
) -> Result<Option<ImportOutcome>, CatalogueError> {
    Ok(context
        .store
        .sync_run(context.boundary, id)
        .await?
        .map(|sync_run| ImportOutcome {
            source_id: source_id.to_owned(),
            sync_run,
            already_imported: true,
        }))
}

/// Imports OSV advisories from an `all.zip`, a directory or one JSON file.
///
/// `ecosystem` names the source's ecosystem. Without it, the source is inferred from the
/// documents: `osv-<type>` when they name exactly one P0 ecosystem, otherwise the mixed source
/// `osv`, which counts as a catalogue for no ecosystem.
pub async fn import_osv<S: Store>(
    context: &ImportContext<'_, S>,
    ecosystem: Option<Ecosystem>,
    path: &Path,
) -> Result<ImportOutcome, CatalogueError> {
    // First pass: the advisory ids and the ecosystems the input names.
    let mut ids = BTreeSet::new();
    let mut named = BTreeSet::new();
    read_osv_input(path, |document| {
        if let Ok(parsed) = document.content.as_deref().map(OsvRecord::from_json)
            && let Ok(record) = parsed
        {
            for entry in &record.affected {
                if let Some(e) = entry
                    .package
                    .as_ref()
                    .and_then(|p| from_osv_ecosystem(&p.ecosystem))
                {
                    named.insert(e);
                }
            }
            ids.insert(record.id);
        }
    })?;
    let ecosystem = ecosystem.or_else(|| {
        let mut iter = named.iter();
        match (iter.next(), iter.next()) {
            (Some(only), None) => Some(*only),
            _ => None,
        }
    });
    let source_id = ecosystem.map_or_else(|| OSV_MIXED_SOURCE.to_owned(), osv_source_id);
    let (source, create) = source(context, &source_id, AdvisorySourceKind::Osv, ecosystem).await?;
    require_live(&source)?;
    let input = input_sha256(path)?;
    let run_id = sync_run_id(context.boundary, &source_id, input)?;
    if let Some(outcome) = previous_run(context, &source_id, &run_id).await? {
        return Ok(outcome);
    }
    let mut newest: BTreeMap<String, StoredRevision> = BTreeMap::new();
    for id in &ids {
        let revisions = context
            .store
            .advisory_revisions(context.boundary, id)
            .await?;
        if let Some(last) = revisions.last() {
            newest.insert(
                id.clone(),
                StoredRevision {
                    modified: last.modified,
                    sha256: last.doc_sha256,
                },
            );
        }
    }
    // Second pass: plan every document against the stored revisions.
    let mut plan = OsvImport::new(stored_state(source.state), ecosystem, |id: &str| {
        newest.get(id).copied()
    })?;
    read_osv_input(path, |document| {
        plan.add(document);
    })?;
    let (counts, revisions) = plan.finish();
    let writes = revisions
        .iter()
        .map(|document| {
            revision_record(document, &source_id, &run_id).map(Write::PutAdvisoryRevision)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let sync_run = sync_record(
        run_id,
        &source_id,
        input,
        counts,
        stored_status(&counts),
        context.now,
    );
    commit_import(context, &source, create, sync_run, writes).await
}

/// Imports the KEV catalogue from the bytes of its JSON feed.
pub async fn import_kev<S: Store>(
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
    let status = if catalogue.is_complete() {
        StoredSyncStatus::Complete
    } else {
        StoredSyncStatus::Partial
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
    let sync_run = sync_record(run_id, KEV_SOURCE, input, counts, status, context.now);
    let write = Write::PutKev {
        source_id: KEV_SOURCE.to_owned(),
        entries,
    };
    commit_import(context, &source, create, sync_run, vec![write]).await
}

/// Imports EPSS scores from the bytes of a CSV or CSV.gz file.
pub async fn import_epss<S: Store>(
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
    let status = if catalogue.is_complete() {
        StoredSyncStatus::Complete
    } else {
        StoredSyncStatus::Partial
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
    let sync_run = sync_record(run_id, EPSS_SOURCE, input, counts, status, context.now);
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

/// Reads which catalogues were ever imported. An import counts when its run did not fail; the
/// mixed OSV source counts for no ecosystem.
pub async fn coverage<S: Store>(
    store: &S,
    boundary: &BoundaryId,
) -> Result<CatalogueCoverage, CatalogueError> {
    let mut out = CatalogueCoverage::default();
    for status in store.catalogue_status(boundary).await? {
        let Some(run) = status
            .latest_sync
            .filter(|run| run.status != StoredSyncStatus::Failed)
        else {
            continue;
        };
        let at = run.finished_at.unwrap_or(run.started_at);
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
