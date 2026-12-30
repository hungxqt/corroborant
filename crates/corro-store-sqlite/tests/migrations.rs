//! Migrator behaviour (M2 2.2): forward-only, fail-closed on edited or newer schemas.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_store_sqlite::{MIGRATIONS, Migration, OpenError, SqliteSettings, SqliteStore};
use corro_testkit::at_seconds;

const ORIGINAL: &[Migration] = &[Migration {
    version: 1,
    name: "first",
    sql: "CREATE TABLE t1 (x INTEGER) STRICT;",
}];

const EDITED: &[Migration] = &[Migration {
    version: 1,
    name: "first",
    sql: "CREATE TABLE t1 (x INTEGER, y INTEGER) STRICT;",
}];

const EXTENDED: &[Migration] = &[
    Migration {
        version: 1,
        name: "first",
        sql: "CREATE TABLE t1 (x INTEGER) STRICT;",
    },
    Migration {
        version: 2,
        name: "second",
        sql: "CREATE TABLE t2 (y INTEGER) STRICT;",
    },
];

async fn open(
    path: &std::path::Path,
    migrations: &'static [Migration],
) -> Result<SqliteStore, OpenError> {
    SqliteStore::open_with(path, &SqliteSettings::default(), migrations, at_seconds(0)).await
}

#[tokio::test]
async fn the_embedded_schema_applies_once_and_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let store = SqliteStore::open(&path, at_seconds(0)).await.unwrap();
    store.close().await;
    let again = SqliteStore::open(&path, at_seconds(10)).await.unwrap();
    again.close().await;
    assert_eq!(MIGRATIONS.len(), 1);
    assert_eq!(MIGRATIONS[0].name, "p0");
}

#[tokio::test]
async fn an_edited_migration_refuses_to_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    open(&path, ORIGINAL).await.unwrap().close().await;
    let error = open(&path, EDITED).await.unwrap_err();
    assert_eq!(
        error,
        OpenError::MigrationModified {
            version: 1,
            name: "first".into()
        }
    );
}

#[tokio::test]
async fn a_newer_database_refuses_to_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    open(&path, EXTENDED).await.unwrap().close().await;
    let error = open(&path, ORIGINAL).await.unwrap_err();
    assert_eq!(
        error,
        OpenError::NewerSchema {
            database: 2,
            binary: 1
        }
    );
    assert!(error.to_string().contains("newer than this binary"));
}

#[tokio::test]
async fn missing_migrations_are_applied_forward() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    open(&path, ORIGINAL).await.unwrap().close().await;
    open(&path, EXTENDED).await.unwrap().close().await;
    // Reopening with the full list is a no-op.
    open(&path, EXTENDED).await.unwrap().close().await;
}

#[test]
fn the_migration_budget_holds() {
    // arch/layering.toml: [budget] migrations_per_backend = 12 (R-19).
    assert!(MIGRATIONS.len() <= 12);
}
