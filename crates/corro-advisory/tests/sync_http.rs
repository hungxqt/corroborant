//! `vuln sync` against a local HTTP server serving the fixtures (M6 6.2): a sync writes exactly
//! what an import of the same file writes, and a failed download writes nothing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use corro_advisory::catalogue::{ImportContext, import_kev, import_osv, osv_source_id};
use corro_advisory::sync::{SyncClient, SyncError, sync_epss, sync_kev, sync_osv};
use corro_model::{AuditDraft, AuditOutcome, BoundaryId, Ecosystem, PrincipalId};
use corro_store::{
    BoundaryRecord, PrincipalKind, PrincipalRecord, Store, SyncStatus, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;
use serde_json::json;

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(relative)
}

/// Serves `files` by path on a loopback port, one request per connection; other paths are 404.
fn serve(files: BTreeMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let path = request_line.split(' ').nth(1).unwrap_or_default();
            let (status, body) = match files.get(path) {
                Some(body) => ("200 OK", body.clone()),
                None => ("404 Not Found", Vec::new()),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    format!("http://{address}")
}

/// An OSV archive of the given fixture files, uncompressed.
fn archive(names: &[&str]) -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut out);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for name in names {
            zip.start_file(*name, options).unwrap();
            zip.write_all(&std::fs::read(fixture(&format!("osv/{name}"))).unwrap())
                .unwrap();
        }
        zip.finish().unwrap();
    }
    out.into_inner()
}

async fn store() -> (tempfile::TempDir, SqliteStore, BoundaryId, PrincipalId) {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("store.sqlite"), at_seconds(0))
        .await
        .unwrap();
    let boundary = BoundaryId::derive(&json!({"install_key": "sync"})).unwrap();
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
    (dir, store, boundary, actor)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_writes_what_an_import_of_the_same_file_writes() {
    let (dir, store, boundary, actor) = store().await;
    let zip = archive(&["GHSA-bbbb-0002-0002.r2.json", "GHSA-dddd-0004-0004.json"]);
    let kev = std::fs::read(fixture("demo-app/kev.json")).unwrap();
    let epss = std::fs::read(fixture("demo-app/epss.csv")).unwrap();
    let base = serve(BTreeMap::from([
        ("/osv/npm/all.zip".to_owned(), zip.clone()),
        ("/kev.json".to_owned(), kev.clone()),
        ("/epss.csv".to_owned(), epss),
    ]));
    let client = SyncClient::allowing_loopback_http().unwrap();
    let context = ImportContext {
        store: &store,
        boundary: &boundary,
        actor: &actor,
        now: at_seconds(10),
    };

    let synced = sync_osv(
        &context,
        &client,
        &format!("{base}/osv/"),
        Ecosystem::Npm,
        dir.path(),
    )
    .await
    .unwrap();
    assert_eq!(synced.source_id, osv_source_id(Ecosystem::Npm));
    assert_eq!(synced.sync_run.status, SyncStatus::Complete);
    assert_eq!(synced.sync_run.processed, 2);
    let local = dir.path().join("npm-all.zip");
    std::fs::write(&local, &zip).unwrap();
    let imported = import_osv(&context, Some(Ecosystem::Npm), &local)
        .await
        .unwrap();
    assert!(imported.already_imported);
    assert_eq!(imported.sync_run, synced.sync_run);

    let synced = sync_kev(&context, &client, &format!("{base}/kev.json"))
        .await
        .unwrap();
    let imported = import_kev(&context, &kev).await.unwrap();
    assert!(imported.already_imported);
    assert_eq!(imported.sync_run.id, synced.sync_run.id);
    assert!(
        store
            .kev(&boundary, "CVE-2026-1001")
            .await
            .unwrap()
            .is_some()
    );

    sync_epss(&context, &client, &format!("{base}/epss.csv"))
        .await
        .unwrap();
    assert!(
        store
            .epss(&boundary, "CVE-2026-1003")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_download_writes_nothing() {
    let (dir, store, boundary, actor) = store().await;
    let base = serve(BTreeMap::new());
    let client = SyncClient::allowing_loopback_http().unwrap();
    let context = ImportContext {
        store: &store,
        boundary: &boundary,
        actor: &actor,
        now: at_seconds(10),
    };
    let seq = store.audit_head(&boundary).await.unwrap().map(|h| h.seq);
    let missing = sync_osv(&context, &client, &base, Ecosystem::PyPi, dir.path()).await;
    assert!(
        matches!(missing, Err(SyncError::Status { status: 404, .. })),
        "{missing:?}"
    );
    let missing = sync_kev(&context, &client, &format!("{base}/kev.json")).await;
    assert!(matches!(
        missing,
        Err(SyncError::Status { status: 404, .. })
    ));
    // m12: failed downloads append audit entries (redacted URL) without creating sources.
    assert_eq!(
        store.audit_head(&boundary).await.unwrap().map(|h| h.seq),
        seq.map(|s| s + 2)
    );
    assert!(store.advisory_sources(&boundary).await.unwrap().is_empty());
    // The temporary download is removed.
    let leftovers: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("osv-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_html_200_page_for_osv_is_rejected_and_never_credits_the_ecosystem() {
    let (dir, store, boundary, actor) = store().await;
    let base = serve(BTreeMap::from([(
        "/osv/npm/all.zip".to_owned(),
        b"<html><body>gateway page</body></html>".to_vec(),
    )]));
    let client = SyncClient::allowing_loopback_http().unwrap();
    let context = ImportContext {
        store: &store,
        boundary: &boundary,
        actor: &actor,
        now: at_seconds(10),
    };
    let result = sync_osv(
        &context,
        &client,
        &format!("{base}/osv"),
        Ecosystem::Npm,
        dir.path(),
    )
    .await;
    assert!(
        result.is_err(),
        "expected HTML body to fail, got {result:?}"
    );
    let covered = corro_advisory::catalogue::coverage(&store, &boundary)
        .await
        .unwrap();
    assert!(
        covered.imported_ecosystems().is_empty(),
        "B1: HTML 200 must never credit npm"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_client_does_not_follow_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let response = "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/kev.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes());
        }
    });
    let (dir, store, boundary, actor) = store().await;
    let _ = dir;
    let client = SyncClient::allowing_loopback_http().unwrap();
    let context = ImportContext {
        store: &store,
        boundary: &boundary,
        actor: &actor,
        now: at_seconds(10),
    };
    let err = sync_kev(&context, &client, &format!("http://{address}/kev.json"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SyncError::Status { status: 302, .. }),
        "expected redirect refusal (302), got {err:?}"
    );
}
