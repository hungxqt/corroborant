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
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, Ecosystem, PrincipalId, Purl, UtcTimestamp,
};
use corro_store::{
    AdvisorySourceKind, AdvisorySourceRecord, BoundaryRecord, PrincipalKind, PrincipalRecord,
    SourceState as StoredSourceState, Store, SyncStatus, UnitOfWork, Write,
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
    assert_eq!(f.audit_seq().await, seq);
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
    import_osv(
        &f.context(20),
        None,
        &test_path("fixtures/osv/GHSA-dddd-0004-0004.json"),
    )
    .await
    .unwrap();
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
    let as_of = UtcTimestamp::to_string(&at_seconds(20));
    assert_eq!(
        stored.items[1].explanation.as_value()["kev"]["catalogue_as_of"],
        as_of
    );
}
