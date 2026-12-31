//! Batched OSV imports: a large dump is committed in bounded batches, the counts and the stored
//! catalogue equal those of a single-batch import, and an interrupted import resumes with honest
//! counts (fault injection).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use corro_advisory::catalogue::{
    CatalogueError, CatalogueStore, IMPORT_ACTION, IMPORT_BATCH_ACTION, ImportContext,
    ImportLimits, coverage, import_osv_with, osv_source_id,
};
use corro_advisory::document::OsvDocument;
use corro_model::{AuditDraft, AuditOutcome, BoundaryId, Ecosystem, PrincipalId, SyncRunId};
use corro_store::{
    AdvisoryRevisionRecord, AdvisorySourceRecord, BoundaryRecord, CatalogueVersions, CommitReceipt,
    PrincipalKind, PrincipalRecord, RevisionHead, Store, StoreError, StoreResult, SyncRunRecord,
    SyncStatus, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;
use serde_json::json;

/// Synthetic advisories in the dump.
const ADVISORIES: usize = 2_000;

struct Fixture {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    boundary: BoundaryId,
    actor: PrincipalId,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("store.sqlite"), at_seconds(0))
            .await
            .unwrap();
        let boundary = BoundaryId::derive(&json!({"install_key": "batches"})).unwrap();
        let actor = PrincipalId::derive(&json!({"boundary": boundary, "kind": "human"})).unwrap();
        let work = UnitOfWork::new()
            .with(Write::PutBoundary(BoundaryRecord {
                id: boundary.clone(),
                kind: "local".into(),
                install_key_fp: "fp".into(),
                created_at: at_seconds(0),
            }))
            .with(Write::PutPrincipal(PrincipalRecord {
                id: actor.clone(),
                kind: PrincipalKind::DeploymentOperator,
                display_name: "Operator".into(),
                created_at: at_seconds(0),
            }));
        let audit = AuditDraft::new(
            actor.clone(),
            "boundary.init",
            "test",
            AuditOutcome::Recorded,
            at_seconds(0),
        );
        store.commit(&boundary, work, audit).await.unwrap();
        Self {
            _dir: dir,
            store,
            boundary,
            actor,
        }
    }

    fn context<'a, S>(&'a self, store: &'a S, seconds: i64) -> ImportContext<'a, S> {
        ImportContext {
            store,
            boundary: &self.boundary,
            actor: &self.actor,
            now: at_seconds(seconds),
        }
    }

    /// Audit actions after the initial entry, in order.
    async fn import_actions(&self) -> Vec<String> {
        self.store
            .audit_links(&self.boundary, 2, 10_000)
            .await
            .unwrap()
            .into_iter()
            .map(|link| link.action)
            .collect()
    }

    async fn latest_run(&self) -> SyncRunRecord {
        self.store
            .catalogue_status(&self.boundary)
            .await
            .unwrap()
            .into_iter()
            .find(|status| status.source.id == osv_source_id(Ecosystem::Npm))
            .and_then(|status| status.latest_sync)
            .unwrap()
    }
}

fn advisory(id: &str, modified: &str, package: &str, ecosystem: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": id,
        "modified": modified,
        "summary": format!("synthetic advisory {id}"),
        "affected": [{
            "package": {"ecosystem": ecosystem, "name": package},
            "versions": ["1.0.0", "1.0.1"],
        }],
    }))
    .unwrap()
}

/// A synthetic npm dump: `ADVISORIES` new advisories, then (by name) an older revision of one
/// of them, an identical copy of another, an invalid document and a PyPI advisory.
fn dump(dir: &Path) -> (PathBuf, usize) {
    let path = dir.join("all.zip");
    let mut writer = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let mut canonical_bytes = 0;
    let mut add = |name: &str, body: &[u8]| {
        if let Ok(document) = OsvDocument::parse(body) {
            canonical_bytes += document.canonical().len();
        }
        writer.start_file(name, options).unwrap();
        writer.write_all(body).unwrap();
    };
    for i in 1..=ADVISORIES {
        let id = format!("GHSA-syn{i:04}");
        add(
            &format!("npm/{id}.json"),
            &advisory(&id, "2026-06-01T00:00:00Z", &format!("pkg-{i:04}"), "npm"),
        );
    }
    add(
        "z-1-older.json",
        &advisory("GHSA-syn0005", "2026-01-01T00:00:00Z", "pkg-0005", "npm"),
    );
    add(
        "z-2-copy.json",
        &advisory("GHSA-syn0010", "2026-06-01T00:00:00Z", "pkg-0010", "npm"),
    );
    add("z-3-broken.json", b"{\"id\":");
    add(
        "z-4-pypi.json",
        &advisory("PYSEC-syn1", "2026-06-01T00:00:00Z", "tool", "PyPI"),
    );
    writer.finish().unwrap();
    (path, canonical_bytes)
}

fn assert_final_counts(run: &SyncRunRecord) {
    assert_eq!(
        (run.processed, run.skipped, run.quarantined, run.unattached),
        (ADVISORIES as u64, 2, 1, 1)
    );
    assert_eq!(run.status, SyncStatus::Partial);
    assert!(run.finished_at.is_some());
}

async fn newest(store: &SqliteStore, boundary: &BoundaryId, id: &str) -> AdvisoryRevisionRecord {
    store
        .advisory_revisions(boundary, id)
        .await
        .unwrap()
        .pop()
        .unwrap()
}

#[tokio::test]
async fn a_large_dump_is_committed_in_bounded_batches() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = dump(dir.path());
    let limits = ImportLimits {
        batch_documents: 128,
        batch_bytes: usize::MAX,
    };
    let batched = Fixture::new().await;
    let outcome = import_osv_with(
        &batched.context(&batched.store, 10),
        Some(Ecosystem::Npm),
        &path,
        limits,
    )
    .await
    .unwrap();
    // 2 003 parsed documents (the broken one is counted, not held) in batches of 128.
    assert_eq!(outcome.batches, 16);
    assert_final_counts(&outcome.sync_run);
    let actions = batched.import_actions().await;
    assert_eq!(
        actions.iter().filter(|a| *a == IMPORT_BATCH_ACTION).count(),
        15
    );
    assert_eq!(actions.last().map(String::as_str), Some(IMPORT_ACTION));

    // One batch writes the same run counts and the same catalogue.
    let single = Fixture::new().await;
    let whole = import_osv_with(
        &single.context(&single.store, 10),
        Some(Ecosystem::Npm),
        &path,
        ImportLimits {
            batch_documents: usize::MAX,
            batch_bytes: usize::MAX,
        },
    )
    .await
    .unwrap();
    assert_eq!(whole.batches, 1);
    assert_eq!(whole.sync_run, outcome.sync_run);
    for id in [
        "GHSA-syn0001",
        "GHSA-syn0005",
        "GHSA-syn0010",
        "GHSA-syn2000",
    ] {
        let (a, b) = (
            newest(&batched.store, &batched.boundary, id).await,
            newest(&single.store, &single.boundary, id).await,
        );
        assert_eq!(a, b, "{id}");
        assert_eq!(
            batched
                .store
                .advisory_revisions(&batched.boundary, id)
                .await
                .unwrap()
                .len(),
            1,
            "{id}: the older revision and the copy were skipped"
        );
    }

    let again = import_osv_with(
        &batched.context(&batched.store, 20),
        Some(Ecosystem::Npm),
        &path,
        limits,
    )
    .await
    .unwrap();
    assert!(again.already_imported);
    assert_eq!(again.batches, 0);
}

#[tokio::test]
async fn the_bytes_held_per_batch_stay_within_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (path, canonical_bytes) = dump(dir.path());
    let bound = 8 * 1024;
    let f = Fixture::new().await;
    let outcome = import_osv_with(
        &f.context(&f.store, 10),
        Some(Ecosystem::Npm),
        &path,
        ImportLimits {
            batch_documents: usize::MAX,
            batch_bytes: bound,
        },
    )
    .await
    .unwrap();
    assert!(outcome.peak_batch_bytes > 0);
    assert!(
        outcome.peak_batch_bytes <= bound as u64,
        "held {} bytes",
        outcome.peak_batch_bytes
    );
    assert!(outcome.batches >= (canonical_bytes / bound) as u64);
    assert_final_counts(&outcome.sync_run);
}

/// A store whose commits fail once `commits` of them have succeeded.
struct Interrupted<'a> {
    inner: &'a SqliteStore,
    commits: Mutex<u32>,
}

impl CatalogueStore for Interrupted<'_> {
    fn import_sources(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<AdvisorySourceRecord>>> + Send {
        self.inner.advisory_sources(boundary)
    }

    fn import_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &SyncRunId,
    ) -> impl Future<Output = StoreResult<Option<SyncRunRecord>>> + Send {
        self.inner.sync_run(boundary, sync_run)
    }

    fn import_newest(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<RevisionHead>>> + Send {
        self.inner.newest_revisions(boundary, source_id)
    }

    fn import_versions(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<CatalogueVersions>> + Send {
        self.inner.catalogue_versions(boundary)
    }

    fn commit_import(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send {
        let allowed = {
            let mut left = self.commits.lock().unwrap_or_else(PoisonError::into_inner);
            let allowed = *left > 0;
            *left = left.saturating_sub(1);
            allowed
        };
        let (inner, boundary) = (self.inner, boundary.clone());
        async move {
            if allowed {
                inner.commit(&boundary, work, audit).await
            } else {
                Err(StoreError::Unavailable("injected commit failure".into()))
            }
        }
    }

    fn append_import_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send {
        self.inner.append_audit(boundary, audit)
    }
}

#[tokio::test]
async fn an_interrupted_import_resumes_with_honest_counts() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = dump(dir.path());
    let limits = ImportLimits {
        batch_documents: 128,
        batch_bytes: usize::MAX,
    };
    let f = Fixture::new().await;
    let failing = Interrupted {
        inner: &f.store,
        commits: Mutex::new(3),
    };
    let error = import_osv_with(
        &f.context(&failing, 10),
        Some(Ecosystem::Npm),
        &path,
        limits,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        CatalogueError::Store(StoreError::Unavailable(_))
    ));

    // Three batches are stored; the run says so and is neither finished nor complete.
    let interrupted = f.latest_run().await;
    assert_eq!(interrupted.finished_at, None);
    assert_eq!(interrupted.status, SyncStatus::Partial);
    assert_eq!(interrupted.processed, 3 * 128);
    assert!(
        !coverage(&f.store, &f.boundary)
            .await
            .unwrap()
            .imported_ecosystems()
            .contains(&Ecosystem::Npm),
        "an unfinished import is not a catalogue"
    );

    // The same input again resumes after the counted documents.
    let resumed = import_osv_with(
        &f.context(&f.store, 20),
        Some(Ecosystem::Npm),
        &path,
        limits,
    )
    .await
    .unwrap();
    assert!(!resumed.already_imported);
    assert_eq!(resumed.batches, 13);
    assert_final_counts(&resumed.sync_run);
    assert_eq!(resumed.sync_run.id, interrupted.id);
    assert_eq!(resumed.sync_run.started_at, at_seconds(10));
    assert!(
        coverage(&f.store, &f.boundary)
            .await
            .unwrap()
            .imported_ecosystems()
            .contains(&Ecosystem::Npm)
    );
    let actions = f.import_actions().await;
    assert_eq!(
        actions.iter().filter(|a| *a == IMPORT_BATCH_ACTION).count(),
        15
    );
    assert_eq!(actions.iter().filter(|a| *a == IMPORT_ACTION).count(), 1);

    let again = import_osv_with(
        &f.context(&f.store, 30),
        Some(Ecosystem::Npm),
        &path,
        limits,
    )
    .await
    .unwrap();
    assert!(again.already_imported);
}
