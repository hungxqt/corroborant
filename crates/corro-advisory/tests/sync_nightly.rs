//! Nightly real-URL sync check (M6 6.2, M4).
//!
//! Exercises the real HTTPS path (rustls + ring + platform trust verifier) against the default
//! OSV, KEV and EPSS URLs configured in `corro-config::sources`. Ignored during normal test runs
//! so CI stays offline and deterministic; `.github/workflows/sync-nightly.yml` runs it nightly.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_advisory::catalogue::{ImportContext, coverage};
use corro_advisory::sync::{SyncClient, sync_epss, sync_kev, sync_osv};
use corro_model::{AuditDraft, AuditOutcome, BoundaryId, Ecosystem, PrincipalId, UtcTimestamp};
use corro_store::{BoundaryRecord, PrincipalKind, PrincipalRecord, Store, UnitOfWork, Write};
use corro_store_sqlite::SqliteStore;
use serde_json::json;

// Kept equal to corro-config::sources::{DEFAULT_OSV_URL, DEFAULT_KEV_URL, DEFAULT_EPSS_URL}
// (corro-advisory does not depend on corro-config per arch/layering.toml).
const DEFAULT_OSV_URL: &str = "https://storage.googleapis.com/osv-vulnerabilities";
const DEFAULT_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DEFAULT_EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "hits live advisory URLs; run by .github/workflows/sync-nightly.yml"]
async fn nightly_sync_default_urls_over_https() {
    let dir = tempfile::tempdir().unwrap();
    let now = UtcTimestamp::parse_lenient("2026-12-31T00:00:00Z").unwrap();
    let store = SqliteStore::open(&dir.path().join("store.sqlite"), now)
        .await
        .unwrap();
    let boundary = BoundaryId::derive(&json!({"install_key": "sync-nightly"})).unwrap();
    let actor = PrincipalId::derive(&json!({"boundary": boundary, "kind": "human"})).unwrap();
    let work = UnitOfWork::new()
        .with(Write::PutBoundary(BoundaryRecord {
            id: boundary.clone(),
            kind: "local".into(),
            install_key_fp: "fp".into(),
            created_at: now,
        }))
        .with(Write::PutPrincipal(PrincipalRecord {
            id: actor.clone(),
            kind: PrincipalKind::DeploymentOperator,
            display_name: "Nightly".into(),
            created_at: now,
        }));
    let audit = AuditDraft::new(
        actor.clone(),
        "boundary.init",
        "nightly",
        AuditOutcome::Recorded,
        now,
    );
    store.commit(&boundary, work, audit).await.unwrap();

    let client = SyncClient::new().unwrap();
    let context = ImportContext {
        store: &store,
        boundary: &boundary,
        actor: &actor,
        now,
    };

    for ecosystem in Ecosystem::ALL {
        let outcome = sync_osv(&context, &client, DEFAULT_OSV_URL, ecosystem, dir.path())
            .await
            .unwrap_or_else(|err| panic!("OSV sync failed for {ecosystem:?}: {err}"));
        assert!(
            outcome.sync_run.processed > 0,
            "OSV {ecosystem:?} synced 0 advisories: {:?}",
            outcome.sync_run
        );
    }

    let kev = sync_kev(&context, &client, DEFAULT_KEV_URL)
        .await
        .unwrap_or_else(|err| panic!("KEV sync failed: {err}"));
    assert!(kev.sync_run.processed > 0, "KEV synced 0 entries");

    let epss = sync_epss(&context, &client, DEFAULT_EPSS_URL)
        .await
        .unwrap_or_else(|err| panic!("EPSS sync failed: {err}"));
    assert!(epss.sync_run.processed > 0, "EPSS synced 0 scores");

    let covered = coverage(&store, &boundary).await.unwrap();
    assert_eq!(covered.imported_ecosystems().len(), Ecosystem::ALL.len());
    assert!(covered.kev.is_some());
    assert!(covered.epss.is_some());
}
