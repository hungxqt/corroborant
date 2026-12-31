//! The advisory catalogue in the SQLite store (M6 6.1, 6.4, 6.5): imports, their idempotency
//! and refusals, and matching and ranking read back from the store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

// Shares the fixture helpers of the golden tests; ssert_golden is not used here.
#[allow(dead_code)]
mod common;

use std::collections::BTreeSet;

use common::{osv_fixtures, purl, test_path};
use corro_advisory::catalogue::{
    CatalogueError, ImportContext, KEV_SOURCE, OSV_MIXED_SOURCE, coverage, import_epss, import_kev,
    import_osv, match_stored, osv_source_id, rank_stored,
};
use corro_advisory::epss::parse_epss;
use corro_advisory::import::{ImportRefusal, SourceState};
use corro_advisory::kev::parse_kev;
use corro_advisory::matching::{MatchStatus, match_component};
use corro_advisory::ranking::{Finding, rank};
use corro_model::risk_order::{CatalogueState, Catalogues};
use corro_model::{AuditDraft, AuditOutcome, BoundaryId, Ecosystem, PrincipalId, Purl};
use corro_store::{
    AdvisorySourceKind, AdvisorySourceRecord, BoundaryRecord, PrincipalKind, PrincipalRecord,
    SourceState as StoredSourceState, Store, StoreError, SyncStatus, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;
use serde_json::json;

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
        let boundary = BoundaryId::derive(&json!({"install_key": "catalogue"})).unwrap();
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

    fn context(&self, seconds: i64) -> ImportContext<'_, SqliteStore> {
        ImportContext {
            store: &self.store,
            boundary: &self.boundary,
            actor: &self.actor,
            now: at_seconds(seconds),
        }
    }

    async fn audit_seq(&self) -> u64 {
        self.store
            .audit_head(&self.boundary)
            .await
            .unwrap()
            .map_or(0, |head| head.seq)
    }
}

const COMPONENTS: &[(Ecosystem, &str, &str)] = &[
    (Ecosystem::Cargo, "acme-parser", "1.1.0"),
    (Ecosystem::Cargo, "acme-parser", "1.1.9"),
    (Ecosystem::Cargo, "acme-parser", "1.2.0"),
    (Ecosystem::Npm, "left-widget", "1.8.0"),
    (Ecosystem::Npm, "left-widget", "2.0.0"),
    (Ecosystem::Npm, "odd-pkg", "1.0.0"),
    (Ecosystem::Go, "example.com/mod", "v1.4.1"),
    (Ecosystem::Go, "example.com/mod", "v1.5.0"),
    (Ecosystem::PyPi, "data-tool", "1.0.0"),
    (Ecosystem::PyPi, "Data_Tool", "2.9"),
    (Ecosystem::PyPi, "unrelated", "1.0"),
];

#[tokio::test]
async fn stored_matches_equal_the_union_of_every_revision() {
    let f = Fixture::new().await;
    let outcome = import_osv(&f.context(10), None, &test_path("fixtures/osv"))
        .await
        .unwrap();
    // The fixtures name four ecosystems, so they go to the mixed source.
    assert_eq!(outcome.source_id, OSV_MIXED_SOURCE);
    assert_eq!(outcome.sync_run.status, SyncStatus::Complete);
    assert_eq!(
        (outcome.sync_run.processed, outcome.sync_run.skipped),
        (8, 0)
    );
    let records = osv_fixtures();
    for (ecosystem, name, version) in COMPONENTS {
        let component = purl(*ecosystem, name, version);
        let stored = match_stored(&f.store, &f.boundary, &component)
            .await
            .unwrap();
        assert_eq!(
            stored,
            match_component(&component, &records),
            "{}",
            component.as_str()
        );
    }
}

#[tokio::test]
async fn importing_the_same_input_again_is_a_no_op() {
    let f = Fixture::new().await;
    let path = test_path("fixtures/osv/GHSA-dddd-0004-0004.json");
    let first = import_osv(&f.context(10), None, &path).await.unwrap();
    assert_eq!(first.source_id, osv_source_id(Ecosystem::Npm));
    assert!(!first.already_imported);
    let seq = f.audit_seq().await;
    let again = import_osv(&f.context(20), None, &path).await.unwrap();
    assert!(again.already_imported);
    assert_eq!(again.sync_run, first.sync_run);
    assert_eq!(f.audit_seq().await, seq, "nothing was written");
}

#[tokio::test]
async fn an_older_revision_is_skipped_and_the_run_stays_complete() {
    let f = Fixture::new().await;
    let newer = test_path("fixtures/osv/GHSA-bbbb-0002-0002.r2.json");
    let older = test_path("fixtures/osv/GHSA-bbbb-0002-0002.r1.json");
    import_osv(&f.context(10), Some(Ecosystem::Npm), &newer)
        .await
        .unwrap();
    let outcome = import_osv(&f.context(20), Some(Ecosystem::Npm), &older)
        .await
        .unwrap();
    assert_eq!(
        (outcome.sync_run.processed, outcome.sync_run.skipped),
        (0, 1)
    );
    assert_eq!(outcome.sync_run.status, SyncStatus::Complete);
    let revisions = f
        .store
        .advisory_revisions(&f.boundary, "GHSA-bbbb-0002-0002")
        .await
        .unwrap();
    assert_eq!(
        revisions.len(),
        1,
        "INV-23: the older revision is not stored"
    );
}

#[tokio::test]
async fn quarantined_and_unattached_documents_make_the_run_partial() {
    let f = Fixture::new().await;
    let dir = tempfile::tempdir().unwrap();
    let good = std::fs::read(test_path("fixtures/osv/GHSA-dddd-0004-0004.json")).unwrap();
    std::fs::write(dir.path().join("a.json"), good).unwrap();
    std::fs::write(dir.path().join("b.json"), b"{\"id\":").unwrap();
    let foreign = std::fs::read(test_path("fixtures/osv/GO-2026-0003.json")).unwrap();
    std::fs::write(dir.path().join("c.json"), foreign).unwrap();
    let outcome = import_osv(&f.context(10), Some(Ecosystem::Npm), dir.path())
        .await
        .unwrap();
    let run = &outcome.sync_run;
    assert_eq!((run.processed, run.quarantined, run.unattached), (1, 1, 1));
    assert_eq!(run.status, SyncStatus::Partial);

    // M1: coverage discloses the partial status, quarantined/unattached counts, source state,
    // and catalogue's own modified timestamp (M3), not just the import clock.
    let covered = coverage(&f.store, &f.boundary).await.unwrap();
    let npm = covered.osv.get(&Ecosystem::Npm).unwrap();
    assert_eq!(
        npm.latest_status,
        corro_advisory::import::SyncStatus::Partial
    );
    assert_eq!((npm.processed, npm.quarantined, npm.unattached), (1, 1, 1));
    assert_eq!(npm.source_state, SourceState::Live);
    assert_eq!(npm.imported_at, at_seconds(10));
    assert_ne!(npm.as_of, at_seconds(10).to_string());
}

#[tokio::test]
async fn a_disabled_source_refuses_the_import_and_nothing_is_written() {
    let f = Fixture::new().await;
    let disabled = Write::PutAdvisorySource(AdvisorySourceRecord {
        id: osv_source_id(Ecosystem::Npm),
        kind: AdvisorySourceKind::Osv,
        ecosystem: Some("npm".into()),
        state: StoredSourceState::Disabled,
    });
    let audit = AuditDraft::new(
        f.actor.clone(),
        "advisory.source",
        "osv-npm",
        AuditOutcome::Recorded,
        at_seconds(5),
    );
    f.store
        .commit(&f.boundary, UnitOfWork::new().with(disabled), audit)
        .await
        .unwrap();
    let seq = f.audit_seq().await;
    let refused = import_osv(
        &f.context(10),
        Some(Ecosystem::Npm),
        &test_path("fixtures/osv/GHSA-dddd-0004-0004.json"),
    )
    .await;
    assert_eq!(
        refused,
        Err(CatalogueError::Refused(ImportRefusal::SourceNotLive(
            SourceState::Disabled
        )))
    );
    // m12: the refusal is audited while no sync run or revision is written.
    assert_eq!(f.audit_seq().await, seq + 1);
    let audit = f.store.audit_links(&f.boundary, seq + 1, 1).await.unwrap();
    assert_eq!(audit[0].outcome, AuditOutcome::Refused);
    assert_eq!(audit[0].reason.as_deref(), Some("source-not-live"));
    let status = f.store.catalogue_status(&f.boundary).await.unwrap();
    assert!(status.iter().all(|s| s.latest_sync.is_none()));
    assert!(
        f.store
            .advisory_revisions(&f.boundary, "GHSA-dddd-0004-0004")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn coverage_counts_per_ecosystem_sources_only() {
    let f = Fixture::new().await;
    assert!(
        coverage(&f.store, &f.boundary)
            .await
            .unwrap()
            .imported_ecosystems()
            .is_empty()
    );
    import_osv(&f.context(10), None, &test_path("fixtures/osv"))
        .await
        .unwrap();
    // Mixed source alone still credits no ecosystem (decision 0003 item 6).
    assert!(
        coverage(&f.store, &f.boundary)
            .await
            .unwrap()
            .imported_ecosystems()
            .is_empty()
    );
    // An npm-only advisory that is not already stored under the mixed source credits npm.
    let dir = tempfile::tempdir().unwrap();
    let npm_only = dir.path().join("GHSA-npm-only.json");
    std::fs::write(
        &npm_only,
        br#"{"id":"GHSA-npm0-0000-0001","modified":"2026-08-01T00:00:00Z",
            "affected":[{"package":{"ecosystem":"npm","name":"only-npm"},"versions":["1.0.0"]}]}"#,
    )
    .unwrap();
    import_osv(&f.context(20), None, &npm_only).await.unwrap();
    let covered = coverage(&f.store, &f.boundary).await.unwrap();
    assert_eq!(
        covered.imported_ecosystems(),
        BTreeSet::from([Ecosystem::Npm])
    );
    assert_eq!(
        covered.catalogues(),
        Catalogues {
            kev: CatalogueState::NotImported,
            epss: CatalogueState::NotImported,
        }
    );
}

#[tokio::test]
async fn stored_rankings_order_like_the_in_memory_catalogues() {
    let f = Fixture::new().await;
    import_osv(&f.context(10), None, &test_path("fixtures/osv"))
        .await
        .unwrap();
    let kev_bytes = std::fs::read(test_path("fixtures/demo-app/kev.json")).unwrap();
    let epss_bytes = std::fs::read(test_path("fixtures/demo-app/epss.csv")).unwrap();
    let kev_run = import_kev(&f.context(20), &kev_bytes).await.unwrap();
    assert_eq!(kev_run.source_id, KEV_SOURCE);
    import_epss(&f.context(30), &epss_bytes).await.unwrap();
    assert!(
        import_kev(&f.context(40), &kev_bytes)
            .await
            .unwrap()
            .already_imported
    );

    let demo: Vec<Purl> = [
        (Ecosystem::Cargo, "acme-parser", "1.1.0"),
        (Ecosystem::Npm, "left-widget", "1.8.0"),
        (Ecosystem::Npm, "small-lib", "2.0.1"),
        (Ecosystem::Go, "example.com/mod", "v1.4.1"),
        (Ecosystem::PyPi, "data-tool", "2.9"),
    ]
    .iter()
    .map(|(e, n, v)| purl(*e, n, v))
    .collect();
    let mut matches = Vec::new();
    for component in &demo {
        for m in match_stored(&f.store, &f.boundary, component)
            .await
            .unwrap()
        {
            if m.status() == MatchStatus::Affected {
                matches.push((component.clone(), m));
            }
        }
    }
    let findings: Vec<Finding<'_>> = matches
        .iter()
        .map(|(component, matched)| Finding { component, matched })
        .collect();
    let stored = rank_stored(&f.store, &f.boundary, &findings).await.unwrap();
    assert!(stored.ordering_coverage.is_complete());

    let (kev, epss) = (
        parse_kev(&kev_bytes).unwrap(),
        parse_epss(&epss_bytes).unwrap(),
    );
    let in_memory = rank(
        &Catalogues {
            kev: kev.state(),
            epss: epss.state(),
        },
        &findings,
        |cve| kev.lookup(cve),
        |cve| epss.lookup(cve),
    );
    let order = |ranking: &corro_model::risk_order::Ranking| -> Vec<(u32, u8, String)> {
        ranking
            .items
            .iter()
            .map(|i| (i.position, i.tier.number(), i.dedup_key.clone()))
            .collect()
    };
    assert_eq!(order(&stored), order(&in_memory));
    assert_eq!(stored.items.len(), 5);
    assert_eq!(
        stored.items[1].explanation.as_value()["kev"]["catalogue_as_of"],
        "2026.12.29"
    );
}

fn write_zip(path: &std::path::Path, entries: &[(&str, &[u8])]) {
    use std::io::Write as _;
    let mut writer = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, body) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(body).unwrap();
    }
    writer.finish().unwrap();
}

#[tokio::test]
async fn empty_html_and_foreign_imports_fail_and_never_credit_the_ecosystem() {
    let f = Fixture::new().await;
    let dir = tempfile::tempdir().unwrap();

    // Empty archive.
    let empty_zip = dir.path().join("empty.zip");
    write_zip(&empty_zip, &[]);
    let empty = import_osv(&f.context(10), Some(Ecosystem::Cargo), &empty_zip)
        .await
        .unwrap();
    assert_eq!(empty.sync_run.status, SyncStatus::Failed);
    assert_eq!((empty.sync_run.processed, empty.sync_run.skipped), (0, 0));

    // HTML error page served as a file.
    let html = dir.path().join("error.zip");
    std::fs::write(&html, b"<html><body>503</body></html>").unwrap();
    let html_run = import_osv(&f.context(20), Some(Ecosystem::Npm), &html)
        .await
        .unwrap();
    assert_eq!(html_run.sync_run.status, SyncStatus::Failed);
    assert_eq!(
        (html_run.sync_run.processed, html_run.sync_run.quarantined),
        (0, 1)
    );

    // Foreign ecosystem dump (Go advisory imported into PyPI).
    let foreign = import_osv(
        &f.context(30),
        Some(Ecosystem::PyPi),
        &test_path("fixtures/osv/GO-2026-0003.json"),
    )
    .await
    .unwrap();
    assert_eq!(foreign.sync_run.status, SyncStatus::Failed);
    assert_eq!(
        (foreign.sync_run.processed, foreign.sync_run.unattached),
        (0, 1)
    );

    assert!(
        coverage(&f.store, &f.boundary)
            .await
            .unwrap()
            .imported_ecosystems()
            .is_empty(),
        "B1: none of these stored an advisory"
    );
}

#[tokio::test]
async fn older_kev_and_epss_feeds_are_skipped_and_removed_kevs_stop_counting() {
    let f = Fixture::new().await;
    let kev_v1 = br#"{
        "catalogVersion": "2026.12.20",
        "dateReleased": "2026-12-20T12:00:00Z",
        "count": 2,
        "vulnerabilities": [
            {"cveID": "CVE-2026-1001", "dateAdded": "2026-04-15"},
            {"cveID": "CVE-2026-2002", "dateAdded": "2026-05-01"}
        ]
    }"#;
    let kev_v2 = br#"{
        "catalogVersion": "2026.12.29",
        "dateReleased": "2026-12-29T12:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {"cveID": "CVE-2026-1001", "dateAdded": "2026-04-15"}
        ]
    }"#;
    import_kev(&f.context(10), kev_v1).await.unwrap();
    let replaced = import_kev(&f.context(20), kev_v2).await.unwrap();
    assert_eq!(replaced.sync_run.processed, 1);
    assert_eq!(
        f.store.kev(&f.boundary, "CVE-2026-2002").await.unwrap(),
        None
    );
    let history = f.store.kev_entries(&f.boundary).await.unwrap();
    let removed = history
        .iter()
        .find(|e| e.record.cve_id == "CVE-2026-2002")
        .unwrap();
    assert_eq!(removed.removed_in.as_deref(), Some("2026.12.29"));

    // Importing a previously unseen older KEV feed skips every row and keeps the newer version.
    let kev_v0 = br#"{
        "catalogVersion": "2026.12.10",
        "dateReleased": "2026-12-10T12:00:00Z",
        "count": 2,
        "vulnerabilities": [
            {"cveID": "CVE-2026-1001", "dateAdded": "2026-04-15"},
            {"cveID": "CVE-2026-2002", "dateAdded": "2026-05-01"}
        ]
    }"#;
    let older_kev = import_kev(&f.context(30), kev_v0).await.unwrap();
    assert!(!older_kev.already_imported);
    assert_eq!(
        (older_kev.sync_run.processed, older_kev.sync_run.skipped),
        (0, 2)
    );
    assert_eq!(
        f.store
            .catalogue_versions(&f.boundary)
            .await
            .unwrap()
            .kev_catalog_version
            .as_deref(),
        Some("2026.12.29")
    );
    assert_eq!(
        f.store.kev(&f.boundary, "CVE-2026-2002").await.unwrap(),
        None
    );

    // EPSS: newer then older.
    let epss_new = b"#model_version:v2025.03.14,score_date:2026-12-29T00:00:00+0000\n\
cve,epss,percentile\n\
CVE-2026-1001,0.50000,0.99000\n";
    let epss_old = b"#model_version:v2025.03.14,score_date:2026-12-20T00:00:00+0000\n\
cve,epss,percentile\n\
CVE-2026-1001,0.01000,0.10000\n\
CVE-2026-9999,0.02000,0.20000\n";
    import_epss(&f.context(40), epss_new).await.unwrap();
    let older_epss = import_epss(&f.context(50), epss_old).await.unwrap();
    assert!(!older_epss.already_imported);
    assert_eq!(
        (older_epss.sync_run.processed, older_epss.sync_run.skipped),
        (0, 2)
    );
    let score = f
        .store
        .epss(&f.boundary, "CVE-2026-1001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(score.score.pcm(), 50_000);
    assert_eq!(score.score_date, "2026-12-29");
    assert!(
        f.store
            .epss(&f.boundary, "CVE-2026-9999")
            .await
            .unwrap()
            .is_none(),
        "an older EPSS feed must not insert rows either"
    );
}

#[tokio::test]
async fn concurrent_imports_preserve_monotonic_revisions() {
    // m5: r1 and r2 imported concurrently never leave r1 stored once r2 landed.
    let f = Fixture::new().await;
    let older = test_path("fixtures/osv/GHSA-bbbb-0002-0002.r1.json");
    let newer = test_path("fixtures/osv/GHSA-bbbb-0002-0002.r2.json");
    let ctx_a = f.context(10);
    let ctx_b = f.context(11);
    let (a, b) = tokio::join!(
        import_osv(&ctx_a, Some(Ecosystem::Npm), &newer),
        import_osv(&ctx_b, Some(Ecosystem::Npm), &older),
    );
    assert!(a.is_ok() || b.is_ok(), "at least one import succeeds");
    let revisions = f
        .store
        .advisory_revisions(&f.boundary, "GHSA-bbbb-0002-0002")
        .await
        .unwrap();
    assert!(
        revisions
            .iter()
            .any(|r| r.modified.to_string().starts_with("2026-06-10")),
        "newer revision must be stored: {revisions:?}"
    );
    // If either call failed, it must only be a monotonic rejection or concurrent conflict.
    for res in [a, b] {
        if let Err(err) = res {
            assert!(
                matches!(
                    err,
                    CatalogueError::Store(StoreError::Rejected(_) | StoreError::Conflict { .. })
                ),
                "unexpected error: {err:?}"
            );
        }
    }
}

#[tokio::test]
async fn partial_documents_and_non_json_entries_are_disclosed_as_partial() {
    let f = Fixture::new().await;
    let dir = tempfile::tempdir().unwrap();
    // m7: valid entry survives alongside a malformed entry and a free-form float.
    std::fs::write(
        dir.path().join("a.json"),
        br#"{
            "id": "GHSA-part-0002-0002",
            "modified": "2026-06-01T00:00:00Z",
            "database_specific": {"cvss": 7.5},
            "affected": [
                {"package": {"ecosystem": "npm", "name": ""}, "versions": ["1.0.0"]},
                {"package": {"ecosystem": "npm", "name": "kept-pkg"}, "versions": ["1.0.0"]}
            ]
        }"#,
    )
    .unwrap();
    // m8: non-.json file is counted as quarantined rather than silently ignored.
    std::fs::write(dir.path().join("NOTES.TXT"), b"left out").unwrap();
    let outcome = import_osv(&f.context(10), Some(Ecosystem::Npm), dir.path())
        .await
        .unwrap();
    assert_eq!(outcome.sync_run.processed, 1);
    assert_eq!(outcome.sync_run.quarantined, 1);
    assert_eq!(outcome.sync_run.status, SyncStatus::Partial);
    let stored = match_stored(
        &f.store,
        &f.boundary,
        &purl(Ecosystem::Npm, "kept-pkg", "1.0.0"),
    )
    .await
    .unwrap();
    assert_eq!(stored.len(), 1);
    let links = f.store.audit_links(&f.boundary, 2, 10).await.unwrap();
    let details = &links.last().unwrap().details;
    assert_eq!(details["partial_documents"], 1);
}
