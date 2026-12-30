//! The shared store conformance suite on SQLite (M2 2.3, 2.4).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_store_conformance::{CASES, run_case};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_conformance_case_passes_on_sqlite() {
    let mut failures = Vec::new();
    for case in CASES {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("store.sqlite"), at_seconds(0))
            .await
            .unwrap();
        if let Err(message) = run_case(&store, case).await {
            failures.push(format!("{case}: {message}"));
        }
        store.close().await;
    }
    assert!(
        failures.is_empty(),
        "failed cases:\n{}",
        failures.join("\n")
    );
}
