//! SQLite write semantics beyond the shared conformance cases (M2 2.3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_model::{
    AuditDraft, AuditOutcome, Blake3Digest, BoundaryId, EngagementId, EngagementStatus, EpssPcm,
    FindingId, PrincipalId, RetentionClass, ScanRunId, SyncRunId, UtcTimestamp, sha256,
};
use corro_store::{
    AdvisoryAffected, AdvisoryRevisionRecord, AdvisorySourceKind, AdvisorySourceRecord, BlobWrite,
    BoundaryRecord, CredentialKind, CredentialRecord, EngagementRecord, EpssRecord, FindingUpsert,
    KevRecord, PrincipalKind, PrincipalRecord, RankingItem, RankingRecord, ScanRunRecord,
    ScanStatus, SourceState, Store, StoreError, SyncRunRecord, SyncStatus, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;
use serde_json::json;

struct Fixture {
    dir: tempfile::TempDir,
    store: SqliteStore,
    boundary: BoundaryId,
    actor: PrincipalId,
}

fn audit(fixture: &Fixture, action: &str) -> AuditDraft {
    AuditDraft::new(
        fixture.actor.clone(),
        action,
        "test",
        AuditOutcome::Recorded,
        at_seconds(100),
    )
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("store.sqlite"), at_seconds(0))
        .await
        .unwrap();
    let boundary = BoundaryId::derive(&json!({"install_key": "writes"})).unwrap();
    let actor = PrincipalId::derive(&json!({"boundary": boundary, "kind": "human"})).unwrap();
    let fixture = Fixture {
        dir,
        store,
        boundary: boundary.clone(),
        actor: actor.clone(),
    };
    let work = UnitOfWork::new()
        .with(Write::PutBoundary(BoundaryRecord {
            id: boundary,
            kind: "local".into(),
            install_key_fp: "fp".into(),
            created_at: at_seconds(0),
        }))
        .with(Write::PutPrincipal(PrincipalRecord {
            id: actor,
            kind: PrincipalKind::DeploymentOperator,
            display_name: "Operator".into(),
            created_at: at_seconds(0),
        }));
    fixture
        .store
        .commit(&fixture.boundary, work, audit(&fixture, "boundary.init"))
        .await
        .unwrap();
    fixture
}

async fn commit(fixture: &Fixture, write: Write) -> Result<(), StoreError> {
    fixture
        .store
        .commit(
            &fixture.boundary,
            UnitOfWork::new().with(write),
            audit(fixture, "test.write"),
        )
        .await
        .map(|_| ())
}

fn source(id: &str, kind: AdvisorySourceKind, state: SourceState) -> Write {
    Write::PutAdvisorySource(AdvisorySourceRecord {
        id: id.into(),
        kind,
        ecosystem: (kind == AdvisorySourceKind::Osv).then(|| "npm".to_owned()),
        state,
    })
}

/// An open sync run of `source_id`.
fn sync_run(fixture: &Fixture, source_id: &str) -> SyncRunRecord {
    let input_sha256 = sha256(source_id.as_bytes());
    SyncRunRecord {
        id: SyncRunId::derive(&json!({
            "boundary": fixture.boundary,
            "source": source_id,
            "input_sha256": input_sha256.to_string(),
        }))
        .unwrap(),
        source_id: source_id.into(),
        input_sha256,
        status: SyncStatus::Complete,
        processed: 1,
        skipped: 0,
        quarantined: 0,
        unattached: 0,
        started_at: at_seconds(50),
        finished_at: None,
    }
}

fn revision(run: &SyncRunRecord, modified: i64, doc: &str) -> AdvisoryRevisionRecord {
    AdvisoryRevisionRecord {
        advisory_id: "GHSA-aaaa-bbbb-cccc".into(),
        modified: at_seconds(modified),
        source_id: run.source_id.clone(),
        doc_sha256: sha256(doc.as_bytes()),
        doc_jcs: doc.into(),
        sync_run: run.id.clone(),
        affected: vec![AdvisoryAffected {
            ecosystem: "npm".into(),
            package: "left-pad".into(),
            ranges_jcs: "[]".into(),
            versions_jcs: "[\"1.0.0\"]".into(),
        }],
        aliases: vec!["CVE-2026-0001".into()],
    }
}

#[tokio::test]
async fn only_live_sources_accept_advisory_writes() {
    let f = fixture().await;
    commit(
        &f,
        source("osv-npm", AdvisorySourceKind::Osv, SourceState::Live),
    )
    .await
    .unwrap();
    let run = sync_run(&f, "osv-npm");
    commit(&f, Write::PutSyncRun(run.clone())).await.unwrap();
    commit(
        &f,
        Write::PutAdvisoryRevision(revision(&run, 10, "{\"v\":1}")),
    )
    .await
    .unwrap();
    // Identical content is a no-op; a different document for the same revision conflicts.
    commit(
        &f,
        Write::PutAdvisoryRevision(revision(&run, 10, "{\"v\":1}")),
    )
    .await
    .unwrap();
    let changed = commit(
        &f,
        Write::PutAdvisoryRevision(revision(&run, 10, "{\"v\":2}")),
    )
    .await;
    assert!(
        matches!(changed, Err(StoreError::Conflict { .. })),
        "{changed:?}"
    );
    commit(
        &f,
        Write::PutAdvisoryRevision(revision(&run, 20, "{\"v\":2}")),
    )
    .await
    .unwrap();

    let affected = f
        .store
        .advisory_affected(&f.boundary, "npm", "left-pad")
        .await
        .unwrap();
    assert_eq!(affected.len(), 2, "every revision stays visible (INV-18)");
    assert!(affected[0].modified < affected[1].modified);
    let revisions = f
        .store
        .advisory_revisions(&f.boundary, "GHSA-aaaa-bbbb-cccc")
        .await
        .unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].aliases, ["CVE-2026-0001"]);

    commit(
        &f,
        source("osv-npm", AdvisorySourceKind::Osv, SourceState::Disabled),
    )
    .await
    .unwrap();
    let refused = commit(
        &f,
        Write::PutAdvisoryRevision(revision(&run, 30, "{\"v\":3}")),
    )
    .await;
    assert!(
        matches!(refused, Err(StoreError::Rejected(_))),
        "{refused:?}"
    );
    let wrong_kind = commit(
        &f,
        source("osv-npm", AdvisorySourceKind::Kev, SourceState::Live),
    )
    .await;
    assert!(
        matches!(wrong_kind, Err(StoreError::Integrity(_))),
        "{wrong_kind:?}"
    );
}

#[tokio::test]
async fn kev_and_epss_upsert_by_cve_and_report_catalogue_status() {
    let f = fixture().await;
    commit(
        &f,
        source("kev", AdvisorySourceKind::Kev, SourceState::Live),
    )
    .await
    .unwrap();
    commit(
        &f,
        source("epss", AdvisorySourceKind::Epss, SourceState::Live),
    )
    .await
    .unwrap();
    let kev = |version: &str| Write::PutKev {
        source_id: "kev".into(),
        entries: vec![KevRecord {
            cve_id: "CVE-2026-0001".into(),
            date_added: "2026-11-03".into(),
            catalog_version: version.into(),
        }],
    };
    commit(&f, kev("2026.12.01")).await.unwrap();
    commit(&f, kev("2026.12.29")).await.unwrap();
    // Re-importing an older catalogue does not regress the entry (INV-23).
    commit(&f, kev("2026.11.15")).await.unwrap();
    let stored = f
        .store
        .kev(&f.boundary, "CVE-2026-0001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.catalog_version, "2026.12.29");
    let epss_into_kev = commit(
        &f,
        Write::PutEpss {
            source_id: "kev".into(),
            scores: vec![],
        },
    )
    .await;
    assert!(matches!(epss_into_kev, Err(StoreError::Rejected(_))));
    let epss = |date: &str, pcm: u32| Write::PutEpss {
        source_id: "epss".into(),
        scores: vec![EpssRecord {
            cve_id: "CVE-2026-0001".into(),
            score: EpssPcm::from_pcm(pcm).unwrap(),
            percentile: EpssPcm::from_pcm(9_656).unwrap(),
            score_date: date.into(),
            model_version: "v2025.03.14".into(),
        }],
    };
    commit(&f, epss("2026-12-29", 43)).await.unwrap();
    commit(&f, epss("2026-12-01", 99)).await.unwrap();
    let score = f
        .store
        .epss(&f.boundary, "CVE-2026-0001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(score.score.pcm(), 43);
    assert!(
        f.store
            .epss(&f.boundary, "CVE-1999-0001")
            .await
            .unwrap()
            .is_none()
    );

    commit(&f, Write::PutSyncRun(sync_run(&f, "kev")))
        .await
        .unwrap();
    let status = f.store.catalogue_status(&f.boundary).await.unwrap();
    let ids: Vec<&str> = status.iter().map(|s| s.source.id.as_str()).collect();
    assert_eq!(ids, ["epss", "kev"]);
    assert!(status[0].latest_sync.is_none());
    assert_eq!(
        status[1].latest_sync.as_ref().unwrap().status,
        SyncStatus::Complete
    );
}

fn blob(bytes: &[u8], class: RetentionClass, created: i64) -> BlobWrite {
    BlobWrite {
        blake3: Blake3Digest::from_bytes(*blake3::hash(bytes).as_bytes()),
        sha256: sha256(bytes),
        bytes: bytes.to_vec(),
        retention_class: class,
        created_at: at_seconds(created),
    }
}

#[tokio::test]
async fn blobs_are_content_addressed_and_purge_keeps_hashes() {
    let f = fixture().await;
    let raw = blob(b"raw analyzer output", RetentionClass::RawOutput, 10);
    commit(&f, Write::PutBlob(raw.clone())).await.unwrap();
    commit(&f, Write::PutBlob(raw.clone())).await.unwrap();
    let mut forged = blob(b"other", RetentionClass::RawOutput, 10);
    forged.sha256 = raw.sha256;
    let refused = commit(&f, Write::PutBlob(forged)).await;
    assert!(
        matches!(refused, Err(StoreError::Integrity(_))),
        "{refused:?}"
    );

    let custody = blob(b"manifest", RetentionClass::Custody, 10);
    commit(&f, Write::PutBlob(custody)).await.unwrap();
    let due = f
        .store
        .retention_due(&f.boundary, RetentionClass::RawOutput, at_seconds(11))
        .await
        .unwrap();
    assert_eq!(due, [raw.blake3]);
    let not_yet = f
        .store
        .retention_due(&f.boundary, RetentionClass::RawOutput, at_seconds(10))
        .await
        .unwrap();
    assert!(not_yet.is_empty());

    let purge = Write::PurgeBlobContent {
        blake3: raw.blake3,
        at: at_seconds(20),
    };
    commit(&f, purge.clone()).await.unwrap();
    commit(&f, purge).await.unwrap();
    let stored = f
        .store
        .get_blob(&f.boundary, &raw.blake3)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.content, None);
    assert_eq!(stored.sha256, raw.sha256);
    assert_eq!(stored.size, 19);
    assert_eq!(stored.purged_at, Some(at_seconds(20)));
    // Writing the content again (a new seal needs it) restores it, and its
    // retention restarts from the new write.
    let again = blob(b"raw analyzer output", RetentionClass::RawOutput, 30);
    commit(&f, Write::PutBlob(again)).await.unwrap();
    let restored = f
        .store
        .get_blob(&f.boundary, &raw.blake3)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        restored.content.as_deref(),
        Some(&b"raw analyzer output"[..])
    );
    assert_eq!(restored.purged_at, None);
    assert_eq!(restored.created_at, at_seconds(30));
    let missing = commit(
        &f,
        Write::PurgeBlobContent {
            blake3: Blake3Digest::from_bytes([9; 32]),
            at: at_seconds(20),
        },
    )
    .await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

#[tokio::test]
async fn shared_content_keeps_its_longest_retention_class() {
    let f = fixture().await;
    let stored = |bytes: &'static [u8]| {
        let blake3 = blob(bytes, RetentionClass::RawOutput, 0).blake3;
        let store = f.store.clone();
        let boundary = f.boundary.clone();
        async move { store.get_blob(&boundary, &blake3).await.unwrap().unwrap() }
    };
    let purge = |bytes: &[u8]| Write::PurgeBlobContent {
        blake3: blob(bytes, RetentionClass::RawOutput, 0).blake3,
        at: at_seconds(500),
    };
    // Raw output first, then custody: custody wins and is never purged.
    commit(
        &f,
        Write::PutBlob(blob(b"[]", RetentionClass::RawOutput, 10)),
    )
    .await
    .unwrap();
    commit(&f, Write::PutBlob(blob(b"[]", RetentionClass::Custody, 20)))
        .await
        .unwrap();
    let shared = stored(b"[]").await;
    assert_eq!(shared.retention_class, RetentionClass::Custody);
    assert_eq!(shared.created_at, at_seconds(20));
    // Custody first, then raw output: custody stays.
    commit(&f, Write::PutBlob(blob(b"{}", RetentionClass::Custody, 10)))
        .await
        .unwrap();
    commit(
        &f,
        Write::PutBlob(blob(b"{}", RetentionClass::RawOutput, 20)),
    )
    .await
    .unwrap();
    assert_eq!(stored(b"{}").await.retention_class, RetentionClass::Custody);
    let due = f
        .store
        .retention_due(&f.boundary, RetentionClass::RawOutput, at_seconds(400))
        .await
        .unwrap();
    assert!(due.is_empty(), "{due:?}");
    for bytes in [&b"[]"[..], &b"{}"[..]] {
        let refused = commit(&f, purge(bytes)).await;
        assert!(
            matches!(refused, Err(StoreError::Rejected(_))),
            "{refused:?}"
        );
    }
    assert!(stored(b"[]").await.content.is_some());

    // Purged raw output written again as finding history comes back.
    commit(
        &f,
        Write::PutBlob(blob(b"x", RetentionClass::RawOutput, 10)),
    )
    .await
    .unwrap();
    commit(&f, purge(b"x")).await.unwrap();
    commit(
        &f,
        Write::PutBlob(blob(b"x", RetentionClass::FindingHistory, 600)),
    )
    .await
    .unwrap();
    let back = stored(b"x").await;
    assert_eq!(back.content.as_deref(), Some(&b"x"[..]));
    assert_eq!(back.retention_class, RetentionClass::FindingHistory);
    assert_eq!(back.purged_at, None);

    // Raw-output bytes named by a custody evidence link are neither due nor purgeable.
    let engagement = EngagementId::derive(&json!({"boundary": f.boundary, "slug": "e"})).unwrap();
    commit(
        &f,
        Write::PutEngagement {
            record: EngagementRecord {
                id: engagement.clone(),
                slug: "e".into(),
                status: EngagementStatus::Active,
                version: 0,
                policy_jcs: "{}".into(),
                policy_sha256: sha256(b"{}"),
                created_at: at_seconds(1),
                archived_at: None,
            },
            expected_version: None,
        },
    )
    .await
    .unwrap();
    let manifest = blob(b"run manifest", RetentionClass::RawOutput, 10);
    let link = corro_model::EvidenceLink::build(
        &f.boundary,
        &engagement,
        None,
        corro_model::EvidenceDraft {
            content_sha256: manifest.sha256,
            content_blake3: manifest.blake3,
            content_type: "application/json".into(),
            size: 12,
            captured_at: at_seconds(10),
            producer: "test/1".into(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "manifest".into(),
        },
    )
    .unwrap();
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new()
                .with(Write::PutBlob(manifest.clone()))
                .with(Write::AppendEvidence {
                    expected_head: None,
                    link,
                }),
            audit(&f, "evidence.seal"),
        )
        .await
        .unwrap();
    let due = f
        .store
        .retention_due(&f.boundary, RetentionClass::RawOutput, at_seconds(400))
        .await
        .unwrap();
    assert!(!due.contains(&manifest.blake3), "{due:?}");
    let refused = commit(&f, purge(b"run manifest")).await;
    assert!(
        matches!(refused, Err(StoreError::Rejected(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn credentials_revoke_and_findings_update_in_place() {
    let f = fixture().await;
    let key = sha256(b"public key");
    commit(
        &f,
        Write::PutCredential(CredentialRecord {
            key_sha256: key,
            principal: f.actor.clone(),
            kind: CredentialKind::BootstrapLocal,
            created_at: at_seconds(1),
            revoked_at: None,
        }),
    )
    .await
    .unwrap();
    commit(
        &f,
        Write::RevokeCredential {
            key_sha256: key,
            at: at_seconds(5),
        },
    )
    .await
    .unwrap();
    let credential = f
        .store
        .credential(&f.boundary, &key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.revoked_at, Some(at_seconds(5)));

    let engagement = EngagementId::derive(&json!({"boundary": f.boundary, "slug": "e"})).unwrap();
    commit(
        &f,
        Write::PutEngagement {
            record: EngagementRecord {
                id: engagement.clone(),
                slug: "e".into(),
                status: EngagementStatus::Active,
                version: 0,
                policy_jcs: "{}".into(),
                policy_sha256: sha256(b"{}"),
                created_at: at_seconds(1),
                archived_at: None,
            },
            expected_version: None,
        },
    )
    .await
    .unwrap();
    let run = |ordinal: u64| {
        ScanRunId::derive(&json!({"engagement": engagement, "ordinal": ordinal})).unwrap()
    };
    let dedup = "dependency:CVE-2026-0001:pkg:npm/left-pad@1.0.0";
    let finding =
        FindingId::derive(&json!({"engagement": engagement, "dedup_key": dedup})).unwrap();
    for ordinal in [1, 2] {
        let mut work = UnitOfWork::new();
        work.push(Write::PutScanRun(ScanRunRecord {
            id: run(ordinal),
            engagement: engagement.clone(),
            ordinal,
            target: "/src".into(),
            status: ScanStatus::Completed,
            admitted_at: at_seconds(10),
            finished_at: Some(at_seconds(11)),
            run_manifest_sha256: Some(sha256(b"manifest")),
            coverage_status: Some(corro_store::CoverageStatus::Complete),
        }))
        .push(Write::UpsertFindings {
            engagement: engagement.clone(),
            scan_run: run(ordinal),
            findings: vec![FindingUpsert::dependency(finding.clone(), dedup.into())],
        });
        f.store
            .commit(&f.boundary, work, audit(&f, "scan.completed"))
            .await
            .unwrap();
    }
    let stored = f
        .store
        .finding(&f.boundary, &finding)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.first_seen_run, run(1));
    assert_eq!(stored.last_seen_run, run(2));
    // INV-37: rescanning updates last_seen_run without bumping triage version.
    assert_eq!(stored.version, 1);
    assert_eq!(
        f.store
            .findings(&f.boundary, &engagement)
            .await
            .unwrap()
            .len(),
        1
    );

    let ranking = RankingRecord {
        scan_run: run(2),
        policy_id: "corro.risk-order".into(),
        policy_version: 1,
        policy_sha256: corro_model::risk_order::policy_sha256(),
        ordering_coverage_jcs: "{\"reasons\":[],\"status\":\"complete\"}".into(),
        items: vec![RankingItem {
            finding: finding.clone(),
            position: 1,
            tier: 4,
            explanation_jcs: "{}".into(),
        }],
    };
    commit(&f, Write::PutRanking(ranking.clone()))
        .await
        .unwrap();
    let stored = f
        .store
        .ranking(&f.boundary, &run(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, ranking);
    assert!(
        f.store
            .ranking(&f.boundary, &run(1))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_refusal_audit_is_appended_on_its_own() {
    let f = fixture().await;
    let refusal = AuditDraft::new(
        f.actor.clone(),
        "gate.admit",
        "eng-x",
        AuditOutcome::Refused,
        at_seconds(7),
    )
    .with_reason("scope-denied")
    .with_details(json!({"target": "repository:/etc"}));
    let receipt = f.store.append_audit(&f.boundary, refusal).await.unwrap();
    assert_eq!(receipt.audit_seq, 2);
    let links = f.store.audit_links(&f.boundary, 2, 1).await.unwrap();
    assert_eq!(links[0].reason.as_deref(), Some("scope-denied"));
    assert_eq!(links[0].details["target"], "repository:/etc");
    assert_eq!(
        links[0].at,
        UtcTimestamp::from_unix_micros(7_000_000).unwrap()
    );
}

/// Opens a second, raw connection to the fixture's database file.
async fn raw_connection(fixture: &Fixture) -> sqlx::sqlite::SqliteConnection {
    use sqlx::ConnectOptions;
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(fixture.dir.path().join("store.sqlite"))
        .connect()
        .await
        .unwrap()
}

#[tokio::test]
async fn stored_json_that_is_not_canonical_is_an_integrity_error() {
    let f = fixture().await;
    let draft = audit(&f, "test.details").with_details(json!({"a": 1}));
    f.store.append_audit(&f.boundary, draft).await.unwrap();
    let engagement = EngagementId::derive(&json!({"boundary": f.boundary, "slug": "e"})).unwrap();
    let run = ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).unwrap();
    let mut work = UnitOfWork::new();
    work.push(Write::PutEngagement {
        record: EngagementRecord {
            id: engagement.clone(),
            slug: "e".into(),
            status: EngagementStatus::Active,
            version: 0,
            policy_jcs: "{}".into(),
            policy_sha256: sha256(b"{}"),
            created_at: at_seconds(1),
            archived_at: None,
        },
        expected_version: None,
    })
    .push(Write::PutScanRun(ScanRunRecord {
        id: run.clone(),
        engagement: engagement.clone(),
        ordinal: 1,
        target: "/src".into(),
        status: ScanStatus::Running,
        admitted_at: at_seconds(10),
        finished_at: None,
        run_manifest_sha256: None,
        coverage_status: None,
    }))
    .push(Write::PutComponents {
        scan_run: run.clone(),
        components: vec![corro_store::ComponentRecord {
            purl: corro_model::Purl::parse("pkg:npm/left-pad@1.0.0").unwrap(),
            checksum: None,
            scope: None,
            source_paths: vec!["package-lock.json".into()],
        }],
        edges: vec![],
    });
    f.store
        .commit(&f.boundary, work, audit(&f, "scan.completed"))
        .await
        .unwrap();
    assert!(f.store.audit_links(&f.boundary, 1, 10).await.is_ok());
    assert!(f.store.components(&f.boundary, &run).await.is_ok());

    // The same values, spelled with whitespace: valid JSON, not canonical.
    let mut raw = raw_connection(&f).await;
    for statement in [
        "UPDATE audit_link SET details_jcs = '{\"a\": 1}' WHERE seq = 2",
        "UPDATE component SET source_paths_jcs = '[ \"package-lock.json\"]'",
        "UPDATE engagement SET policy_jcs = '{ }'",
    ] {
        sqlx::query(statement).execute(&mut raw).await.unwrap();
    }
    let audit_links = f.store.audit_links(&f.boundary, 1, 10).await;
    assert!(
        matches!(audit_links, Err(StoreError::Integrity(_))),
        "{audit_links:?}"
    );
    let components = f.store.components(&f.boundary, &run).await;
    assert!(
        matches!(components, Err(StoreError::Integrity(_))),
        "{components:?}"
    );
    let stored = f.store.get_engagement(&f.boundary, &engagement).await;
    assert!(
        matches!(stored, Err(StoreError::Integrity(_))),
        "{stored:?}"
    );
}

#[tokio::test]
async fn claim_does_not_drop_kinds_past_the_third() {
    // F10: passing 4 entries including duplicates must still claim the 4th kind.
    use corro_store::{JobKind, JobSpec, WorkQueue, WorkerId};
    let f = fixture().await;
    let key = json!({"k": "purge-1"});
    let key_jcs = String::from_utf8(corro_model::to_canonical_value_bytes(&key).unwrap()).unwrap();
    let job_id = corro_model::JobId::derive(&json!({
        "boundary": f.boundary,
        "kind": "purge",
        "idempotency_key": key,
    }))
    .unwrap();
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::EnqueueJob(JobSpec {
                id: job_id.clone(),
                kind: JobKind::Purge,
                idempotency_key: key_jcs,
                payload_jcs: "{}".into(),
                not_before: at_seconds(1),
            })),
            audit(&f, "job.enqueue"),
        )
        .await
        .unwrap();
    let claimed = f
        .store
        .claim(
            &WorkerId("w1".into()),
            &[JobKind::Scan, JobKind::Scan, JobKind::Scan, JobKind::Purge],
            60,
            at_seconds(2),
        )
        .await
        .unwrap();
    assert_eq!(claimed.map(|j| j.id), Some(job_id));
}

#[tokio::test]
async fn checkpoint_requires_matching_evidence_link() {
    // F13: PutEvidenceCheckpoint must reject missing or mismatched evidence_link.
    use corro_model::EvidenceDraft;
    let f = fixture().await;
    let engagement = EngagementId::derive(&json!({"boundary": f.boundary, "slug": "cp"})).unwrap();
    let cp_missing = corro_store::EvidenceCheckpoint {
        engagement: engagement.clone(),
        seq: 1,
        link_hash: sha256(b"nope"),
        signer_fp: "ed25519:test".into(),
        signature: vec![0; 64],
        created_at: at_seconds(5),
    };
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::PutEngagement {
                record: EngagementRecord {
                    id: engagement.clone(),
                    slug: "cp".into(),
                    status: EngagementStatus::Active,
                    version: 0,
                    policy_jcs: "{}".into(),
                    policy_sha256: sha256(b"{}"),
                    created_at: at_seconds(1),
                    archived_at: None,
                },
                expected_version: None,
            }),
            audit(&f, "engagement.create"),
        )
        .await
        .unwrap();
    let missing = f
        .store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::PutEvidenceCheckpoint(cp_missing)),
            audit(&f, "evidence.checkpoint"),
        )
        .await;
    assert!(
        matches!(missing, Err(StoreError::Integrity(_))),
        "{missing:?}"
    );
    let link = corro_model::EvidenceLink::build(
        &f.boundary,
        &engagement,
        None,
        EvidenceDraft {
            content_sha256: sha256(b"hello"),
            content_blake3: corro_model::Blake3Digest::from_bytes(
                *blake3::hash(b"hello").as_bytes(),
            ),
            content_type: "text/plain".into(),
            size: 5,
            captured_at: at_seconds(2),
            producer: "test".into(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "k1".into(),
        },
    )
    .unwrap();
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new()
                .with(Write::PutBlob(corro_store::BlobWrite {
                    blake3: corro_model::Blake3Digest::from_bytes(
                        *blake3::hash(b"hello").as_bytes(),
                    ),
                    sha256: sha256(b"hello"),
                    bytes: b"hello".to_vec(),
                    retention_class: RetentionClass::Custody,
                    created_at: at_seconds(2),
                }))
                .with(Write::AppendEvidence {
                    expected_head: None,
                    link: link.clone(),
                }),
            audit(&f, "evidence.seal"),
        )
        .await
        .unwrap();
    let mismatched = f
        .store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::PutEvidenceCheckpoint(
                corro_store::EvidenceCheckpoint {
                    engagement: engagement.clone(),
                    seq: 1,
                    link_hash: sha256(b"wrong"),
                    signer_fp: "ed25519:test".into(),
                    signature: vec![0; 64],
                    created_at: at_seconds(6),
                },
            )),
            audit(&f, "evidence.checkpoint"),
        )
        .await;
    assert!(
        matches!(mismatched, Err(StoreError::Integrity(_))),
        "{mismatched:?}"
    );
    // Matching link hash succeeds.
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::PutEvidenceCheckpoint(
                corro_store::EvidenceCheckpoint {
                    engagement,
                    seq: 1,
                    link_hash: link.link_hash,
                    signer_fp: "ed25519:test".into(),
                    signature: vec![0; 64],
                    created_at: at_seconds(7),
                },
            )),
            audit(&f, "evidence.checkpoint"),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn derived_ids_and_job_payload_conflicts_are_enforced() {
    // F14: bad derived ids return Integrity; same job id with different payload returns Conflict.
    use corro_store::{JobKind, JobSpec};
    let f = fixture().await;
    let bad_eng = f
        .store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::PutEngagement {
                record: EngagementRecord {
                    id: EngagementId::derive(&json!({"boundary": f.boundary, "slug": "other"}))
                        .unwrap(),
                    slug: "actual".into(),
                    status: EngagementStatus::Draft,
                    version: 0,
                    policy_jcs: "{}".into(),
                    policy_sha256: sha256(b"{}"),
                    created_at: at_seconds(1),
                    archived_at: None,
                },
                expected_version: None,
            }),
            audit(&f, "engagement.create"),
        )
        .await;
    assert!(
        matches!(bad_eng, Err(StoreError::Integrity(_))),
        "{bad_eng:?}"
    );

    let key = json!({"k": "job-1"});
    let key_jcs = String::from_utf8(corro_model::to_canonical_value_bytes(&key).unwrap()).unwrap();
    let job_id = corro_model::JobId::derive(&json!({
        "boundary": f.boundary,
        "kind": "scan",
        "idempotency_key": key,
    }))
    .unwrap();
    let spec_a = JobSpec {
        id: job_id.clone(),
        kind: JobKind::Scan,
        idempotency_key: key_jcs.clone(),
        payload_jcs: r#"{"a":1}"#.into(),
        not_before: at_seconds(1),
    };
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::EnqueueJob(spec_a.clone())),
            audit(&f, "job.enqueue"),
        )
        .await
        .unwrap();
    // Re-enqueuing the identical job is idempotent.
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::EnqueueJob(spec_a)),
            audit(&f, "job.enqueue"),
        )
        .await
        .unwrap();
    // Same id and key with a different payload must return Conflict.
    let conflict = f
        .store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::EnqueueJob(JobSpec {
                id: job_id,
                kind: JobKind::Scan,
                idempotency_key: key_jcs,
                payload_jcs: r#"{"a":2}"#.into(),
                not_before: at_seconds(1),
            })),
            audit(&f, "job.enqueue"),
        )
        .await;
    assert!(
        matches!(conflict, Err(StoreError::Conflict { .. })),
        "{conflict:?}"
    );
}

#[tokio::test]
async fn append_audit_redacts_sensitive_detail_keys_before_hashing() {
    // F15: even when callers bypass AuditBuilder, AuditLink::build redacts sensitive keys.
    let f = fixture().await;
    let draft = audit(&f, "raw.audit").with_details(json!({
        "token": "secret-x",
        "nested": {"pwd": "pw", "safe": 1},
        "authz_policy": "corro.authz",
    }));
    let receipt = f.store.append_audit(&f.boundary, draft).await.unwrap();
    let stored = f
        .store
        .audit_links(&f.boundary, receipt.audit_seq, 1)
        .await
        .unwrap();
    let link = &stored[0];
    assert_eq!(link.details["token"], "[redacted]");
    assert_eq!(link.details["nested"]["pwd"], "[redacted]");
    assert_eq!(link.details["nested"]["safe"], 1);
    assert_eq!(link.details["authz_policy"], "corro.authz");
    assert_eq!(link.compute_hash().unwrap(), link.link_hash);
}

#[tokio::test]
async fn backend_audit_insert_failure_rolls_back_domain_writes() {
    // F21: inject a SQLite trigger failure on audit_link INSERT and verify rollback.
    use corro_store_sqlite::Migration;
    static TEST_MIGRATIONS: &[Migration] = &[
        Migration {
            version: 1,
            name: "p0",
            sql: corro_store_sqlite::MIGRATIONS[0].sql,
        },
        Migration {
            version: 2,
            name: "test_audit_fail",
            sql: "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_link \
                  WHEN NEW.action = 'fail' \
                  BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
        },
    ];
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open_with(
        &dir.path().join("store.sqlite"),
        &corro_store_sqlite::SqliteSettings::default(),
        TEST_MIGRATIONS,
        at_seconds(0),
    )
    .await
    .unwrap();
    let boundary = BoundaryId::derive(&json!({"install_key": "audit-fail"})).unwrap();
    let actor = PrincipalId::derive(&json!({"boundary": boundary, "kind": "human"})).unwrap();
    store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutBoundary(BoundaryRecord {
                id: boundary.clone(),
                kind: "local".into(),
                install_key_fp: "fp".into(),
                created_at: at_seconds(0),
            })),
            AuditDraft::new(
                actor.clone(),
                "boundary.init",
                boundary.as_str(),
                AuditOutcome::Recorded,
                at_seconds(0),
            ),
        )
        .await
        .unwrap();
    let eng_id =
        EngagementId::derive(&json!({"boundary": boundary, "slug": "rolled-back"})).unwrap();
    let failed = store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutEngagement {
                record: EngagementRecord {
                    id: eng_id.clone(),
                    slug: "rolled-back".into(),
                    status: EngagementStatus::Draft,
                    version: 0,
                    policy_jcs: "{}".into(),
                    policy_sha256: sha256(b"{}"),
                    created_at: at_seconds(1),
                    archived_at: None,
                },
                expected_version: None,
            }),
            AuditDraft::new(
                actor,
                "fail",
                eng_id.as_str(),
                AuditOutcome::Recorded,
                at_seconds(1),
            ),
        )
        .await;
    assert!(failed.is_err(), "expected trigger failure, got {failed:?}");
    assert!(
        store
            .get_engagement(&boundary, &eng_id)
            .await
            .unwrap()
            .is_none()
    );
}
