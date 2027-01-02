//! Integration tests for P1.5-P1.8 `corro-server` routes:
//! - Projects, immutable snapshots, quality measures, keep-and-flag suppressions
//! - Restricted source path guard (`INV-36`: `403 restricted-source-path`)
//! - Reachability verdicts (`INV-24..27`: negative checks, tighten-only, withdrawal)
//! - Bounded AI claims (`Propose -> Verify -> Confirm`, SoD, basis-point bars)
//! - SLA risk acceptance + automatic expiry reconciliation (`INV-64`)
//! - Deterministic report rendering & evidence tamper refusal (`409 custody-not-intact`)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use corro_kernel::aup;
use corro_kernel::identity::{OperatorKey, boundary_id, principal_id};
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, EvidenceDraft,
    EvidenceLink, FindingId, PrincipalId, RetentionClass, ScanRunId, UtcTimestamp, sha256,
};
use corro_server::auth::sign_http_request;
use corro_server::{AppState, RouterOptions, build_router, listen};
use corro_store::{
    AupAcceptance, BlobWrite, BoundaryRecord, CoverageStatus, CredentialKind, CredentialRecord,
    EngagementRecord, FindingUpsert, PrincipalKind, PrincipalRecord, Role, RoleBinding,
    ScanRunRecord, ScanStatus, Store, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::oneshot;

static CLOCK_MICROS: AtomicI64 = AtomicI64::new(1_798_761_600 * 1_000_000);

fn test_clock() -> UtcTimestamp {
    UtcTimestamp::from_unix_micros(CLOCK_MICROS.load(Ordering::SeqCst)).unwrap()
}

struct World {
    _dir: tempfile::TempDir,
    db_path: std::path::PathBuf,
    base_url: String,
    boundary: BoundaryId,
    admin_key: OperatorKey,
    reviewer_key: OperatorKey,
    engagement: EngagementId,
    finding: FindingId,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn spawn_world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("p1.db");
    let now = UtcTimestamp::from_unix_micros(1_798_761_600 * 1_000_000).unwrap();
    CLOCK_MICROS.store(now.unix_micros(), Ordering::SeqCst);
    let store = SqliteStore::open(&db_path, now).await.unwrap();

    let install_key = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let reviewer_key = OperatorKey::generate().unwrap();
    let boundary = boundary_id(&install_key).unwrap();
    let admin_id: PrincipalId = principal_id(&boundary, PrincipalKind::Human, &admin_key).unwrap();
    let reviewer_id: PrincipalId =
        principal_id(&boundary, PrincipalKind::Human, &reviewer_key).unwrap();
    let engagement = EngagementId::derive(&json!({"boundary": boundary, "slug": "p1"})).unwrap();
    let run = ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).unwrap();
    let finding =
        FindingId::derive(&json!({"engagement": engagement, "dedup_key": "dep:CVE-9:pkg"}))
            .unwrap();
    let current_aup = aup::current();

    let mut uow = UnitOfWork::new();
    uow.push(Write::PutBoundary(BoundaryRecord {
        id: boundary.clone(),
        kind: "local".to_owned(),
        install_key_fp: install_key.fingerprint().to_string(),
        created_at: now,
    }));
    for (id, key, name, role) in [
        (&admin_id, &admin_key, "Admin", Role::Administrator),
        (&reviewer_id, &reviewer_key, "Reviewer", Role::Reviewer),
    ] {
        uow.push(Write::PutPrincipal(PrincipalRecord {
            id: id.clone(),
            kind: PrincipalKind::Human,
            display_name: name.to_owned(),
            created_at: now,
        }));
        uow.push(Write::PutCredential(CredentialRecord {
            key_sha256: sha256(&key.public_key()),
            principal: id.clone(),
            kind: CredentialKind::LocalKey,
            created_at: now,
            revoked_at: None,
        }));
        uow.push(Write::PutRoleBinding(RoleBinding {
            principal: id.clone(),
            role,
        }));
        uow.push(Write::PutAupAcceptance(AupAcceptance {
            principal: id.clone(),
            aup_version: current_aup.version.to_owned(),
            aup_sha256: current_aup.sha256,
            accepted_at: now,
        }));
    }
    uow.push(Write::PutEngagement {
        record: EngagementRecord {
            id: engagement.clone(),
            slug: "p1".to_owned(),
            policy_jcs: r#"{"slug":"p1"}"#.to_owned(),
            policy_sha256: sha256(br#"{"slug":"p1"}"#),
            status: EngagementStatus::Active,
            version: 1,
            created_at: now,
            archived_at: None,
        },
        expected_version: None,
    });
    uow.push(Write::PutScanRun(ScanRunRecord {
        id: run.clone(),
        engagement: engagement.clone(),
        ordinal: 1,
        target: "/work/app".to_owned(),
        status: ScanStatus::Completed,
        admitted_at: now,
        finished_at: Some(now),
        run_manifest_sha256: Some(sha256(b"m")),
        coverage_status: Some(CoverageStatus::Complete),
    }));
    uow.push(Write::UpsertFindings {
        engagement: engagement.clone(),
        scan_run: run,
        findings: vec![FindingUpsert {
            id: finding.clone(),
            dedup_key: "dep:CVE-9:pkg".to_owned(),
            kind: "dependency".to_owned(),
            class: corro_model::FindingClass::ActionableThirdParty,
            proposed_by: None,
            proposed_by_machine: false,
            priority_score: 85,
        }],
    });
    let blob = b"sealed-exhibit-data".to_vec();
    let link = EvidenceLink::build(
        &boundary,
        &engagement,
        None,
        EvidenceDraft {
            content_sha256: sha256(&blob),
            content_blake3: corro_model::Blake3Digest::from_bytes(*blake3::hash(&blob).as_bytes()),
            content_type: "application/json".to_owned(),
            size: blob.len() as u64,
            captured_at: now,
            producer: "sca".to_owned(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "ev-1".to_owned(),
        },
    )
    .unwrap();
    uow.push(Write::PutBlob(BlobWrite {
        blake3: link.content_blake3,
        sha256: link.content_sha256,
        bytes: blob,
        retention_class: RetentionClass::Custody,
        created_at: now,
    }));
    uow.push(Write::AppendEvidence {
        expected_head: None,
        link,
    });
    store
        .commit(
            &boundary,
            uow,
            AuditDraft {
                actor: admin_id,
                action: "test.seed".to_owned(),
                subject: engagement.as_str().to_owned(),
                outcome: AuditOutcome::Allowed,
                reason: None,
                details: json!({}),
                at: now,
            },
        )
        .await
        .unwrap();

    let mut state = AppState::new(store, None).unwrap();
    state.clock = test_clock;
    let router = build_router(state, &RouterOptions::default());
    let listener = listen::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    World {
        _dir: dir,
        db_path,
        base_url: format!("http://{addr}"),
        boundary,
        admin_key,
        reviewer_key,
        engagement,
        finding,
        shutdown: Some(tx),
    }
}

async fn signed_req(
    client: &Client,
    world: &World,
    key: &OperatorKey,
    method: Method,
    path_and_query: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let headers = sign_http_request(key, method.as_str(), path_and_query, test_clock(), &bytes);
    let mut rb = client
        .request(method, format!("{}{path_and_query}", world.base_url))
        .body(bytes)
        .header("content-type", "application/json");
    for (k, v) in headers {
        rb = rb.header(k, v);
    }
    let resp = rb.send().await.unwrap();
    let status = resp.status();
    let raw = resp.bytes().await.unwrap();
    let json = serde_json::from_slice::<Value>(&raw).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn p1_routes_enforce_restricted_source_reachability_claims_sla_and_tamper_refusal() {
    corro_server::auth::ensure_rustls_provider();
    let world = spawn_world().await;
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let b = world.boundary.as_str();

    // 1. P1.5 Project creation + restricted source snippet guard (INV-36).
    let (st, prj) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/projects"),
        Some(json!({
            "slug": "core-api",
            "display_name": "Core API",
            "repo_url": "https://example.org/org/core-api.git",
            "default_branch": "main"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{prj}");
    let prj_id = prj["id"].as_str().unwrap();

    for restricted in [".env", ".env.production", "certs/id_rsa", "tls/server.key"] {
        let (st, body) = signed_req(
            &client,
            &world,
            &world.admin_key,
            Method::GET,
            &format!("/v1/boundaries/{b}/projects/{prj_id}/source-snippet?path={restricted}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "path={restricted} body={body}");
        assert_eq!(body["code"], "restricted-source-path");
    }

    // 2. P1.5 keep-and-flag suppression.
    let (st, sup) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/suppressions"),
        Some(json!({
            "finding": world.finding.as_str(),
            "reason": "mitigated in staging"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sup}");

    // 3. P1.6 Reachability invariants (INV-24..27).
    let key1 = sha256(b"k1").to_string();
    let key2 = sha256(b"k2").to_string();
    let (st, _) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/findings/{}/reachability", world.finding),
        Some(json!({
            "purl": "pkg:cargo/foo@1.0.0",
            "status": "not-reachable",
            "cache_key_sha256": key1,
            "evidence_sha256": sha256(b"e").to_string(),
            "coverage_complete": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/findings/{}/reachability", world.finding),
        Some(json!({
            "purl": "pkg:cargo/foo@1.0.0",
            "status": "reachable",
            "cache_key_sha256": key1,
            "evidence_sha256": sha256(b"e").to_string(),
            "coverage_complete": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/findings/{}/reachability", world.finding),
        Some(json!({
            "purl": "pkg:cargo/foo@1.0.0",
            "status": "not-reachable",
            "cache_key_sha256": key2,
            "evidence_sha256": sha256(b"e2").to_string(),
            "coverage_complete": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!(
            "/v1/boundaries/{b}/findings/{}/reachability/withdraw",
            world.finding
        ),
        Some(json!({ "reason": "stale input" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. P1.7 Claims Propose -> self-verify refused -> reviewer verify & confirm.
    let (st, clm) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/claims"),
        Some(json!({
            "engagement": world.engagement.as_str(),
            "proposer_is_machine": true,
            "payload": {
                "kind": "investigation-note",
                "finding_id": world.finding.as_str(),
                "note": "checked lockfile"
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{clm}");
    let clm_id = clm["id"].as_str().unwrap();

    // Self-verification by proposer must be refused (403).
    let (st, body) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/claims/{clm_id}/verify"),
        Some(json!({ "confidence_bps": 9000, "rationale": "self" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Independent reviewer verifies above default standard bar (7500).
    let (st, ver) = signed_req(
        &client,
        &world,
        &world.reviewer_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/claims/{clm_id}/verify"),
        Some(json!({ "confidence_bps": 8200, "rationale": "confirmed independently" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ver}");
    assert_eq!(ver["decision"], "verified");
    assert_eq!(ver["applied_threshold_bps"], 7500);

    let (st, cnf) = signed_req(
        &client,
        &world,
        &world.reviewer_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/claims/{clm_id}/confirm"),
        Some(json!({ "rationale": "human confirmation" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cnf}");
    assert_eq!(cnf["decision"], "confirmed");

    // 5. P1.8 SLA risk acceptance + automatic expiry reconciliation (INV-64).
    let past_expiry =
        UtcTimestamp::from_unix_micros(test_clock().unix_micros() - 10_000_000).unwrap();
    let (st, _) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/sla/{}/accept-risk", world.finding),
        Some(json!({
            "reason": "short window",
            "compensating_control": "waf rule",
            "expires_at": past_expiry.to_string()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let future_expiry =
        UtcTimestamp::from_unix_micros(test_clock().unix_micros() + 60_000_000).unwrap();
    let (st, _) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/sla/{}/accept-risk", world.finding),
        Some(json!({
            "reason": "short window",
            "compensating_control": "waf rule",
            "expires_at": future_expiry.to_string()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Advance clock past expiry and reconcile.
    CLOCK_MICROS.store(future_expiry.unix_micros() + 5_000_000, Ordering::SeqCst);
    let (st, rec) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/sla/reconcile"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rec}");
    assert_eq!(rec["reopened"], 1);

    // 6. P1.8 Report determinism (INV-53, INV-99) and custody tamper refusal (INV-54).
    let fixed_gen = "2027-01-01T00:00:00.000000Z";
    let (st1, r1) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/reports/render"),
        Some(json!({
            "engagement": world.engagement.as_str(),
            "format": "html",
            "locale": "vi-VN",
            "tz_offset": "+07:00",
            "generated_at": fixed_gen
        })),
    )
    .await;
    let (st2, r2) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/reports/render"),
        Some(json!({
            "engagement": world.engagement.as_str(),
            "format": "html",
            "locale": "vi-VN",
            "tz_offset": "+07:00",
            "generated_at": fixed_gen
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED, "{r1}");
    assert_eq!(st2, StatusCode::CREATED, "{r2}");
    assert_eq!(
        r1["report"]["content_sha256"],
        r2["report"]["content_sha256"]
    );
    assert_eq!(r1["content"], r2["content"]);

    // Tamper evidence directly in SQLite via sqlx and confirm report render fails closed (409).
    {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&format!("sqlite://{}", world.db_path.display()))
            .await
            .unwrap();
        sqlx::query("UPDATE evidence_link SET producer = 'tampered' WHERE seq = 1")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }
    let (st_tamper, tamper_body) = signed_req(
        &client,
        &world,
        &world.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{b}/reports/render"),
        Some(json!({
            "engagement": world.engagement.as_str(),
            "format": "json"
        })),
    )
    .await;
    assert_eq!(st_tamper, StatusCode::CONFLICT, "{tamper_body}");
    assert_eq!(tamper_body["code"], "custody-not-intact");
}

#[tokio::test]
async fn serves_built_readonly_web_ui_with_live_persisted_api() {
    corro_server::auth::ensure_rustls_provider();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("web.db");
    let now = UtcTimestamp::from_unix_micros(1_798_761_600 * 1_000_000).unwrap();
    CLOCK_MICROS.store(now.unix_micros(), Ordering::SeqCst);
    let store = SqliteStore::open(&db_path, now).await.unwrap();
    let install_key = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let boundary = boundary_id(&install_key).unwrap();
    let admin_id = principal_id(&boundary, PrincipalKind::Human, &admin_key).unwrap();
    let engagement = EngagementId::derive(&json!({"boundary": boundary, "slug": "ui"})).unwrap();
    let run = ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).unwrap();
    let finding =
        FindingId::derive(&json!({"engagement": engagement, "dedup_key": "dep:CVE-UI:pkg"}))
            .unwrap();
    let current_aup = aup::current();
    let uow = UnitOfWork::new()
        .with(Write::PutBoundary(BoundaryRecord {
            id: boundary.clone(),
            kind: "local".to_owned(),
            install_key_fp: install_key.fingerprint().to_string(),
            created_at: now,
        }))
        .with(Write::PutPrincipal(PrincipalRecord {
            id: admin_id.clone(),
            kind: PrincipalKind::Human,
            display_name: "Admin".to_owned(),
            created_at: now,
        }))
        .with(Write::PutCredential(CredentialRecord {
            key_sha256: sha256(&admin_key.public_key()),
            principal: admin_id.clone(),
            kind: CredentialKind::LocalKey,
            created_at: now,
            revoked_at: None,
        }))
        .with(Write::PutRoleBinding(RoleBinding {
            principal: admin_id.clone(),
            role: Role::Administrator,
        }))
        .with(Write::PutAupAcceptance(AupAcceptance {
            principal: admin_id.clone(),
            aup_version: current_aup.version.to_owned(),
            aup_sha256: current_aup.sha256,
            accepted_at: now,
        }))
        .with(Write::PutEngagement {
            record: EngagementRecord {
                id: engagement.clone(),
                slug: "ui".to_owned(),
                policy_jcs: r#"{"slug":"ui"}"#.to_owned(),
                policy_sha256: sha256(br#"{"slug":"ui"}"#),
                status: EngagementStatus::Active,
                version: 1,
                created_at: now,
                archived_at: None,
            },
            expected_version: None,
        })
        .with(Write::PutScanRun(ScanRunRecord {
            id: run.clone(),
            engagement: engagement.clone(),
            ordinal: 1,
            target: "/work/ui".to_owned(),
            status: ScanStatus::Completed,
            admitted_at: now,
            finished_at: Some(now),
            run_manifest_sha256: Some(sha256(b"m")),
            coverage_status: Some(CoverageStatus::Complete),
        }))
        .with(Write::UpsertFindings {
            engagement: engagement.clone(),
            scan_run: run,
            findings: vec![FindingUpsert {
                id: finding,
                dedup_key: "dep:CVE-UI:pkg".to_owned(),
                kind: "dependency".to_owned(),
                class: corro_model::FindingClass::ActionableThirdParty,
                proposed_by: None,
                proposed_by_machine: false,
                priority_score: 77,
            }],
        });
    store
        .commit(
            &boundary,
            uow,
            AuditDraft {
                actor: admin_id,
                action: "test.seed".to_owned(),
                subject: engagement.as_str().to_owned(),
                outcome: AuditOutcome::Allowed,
                reason: None,
                details: json!({}),
                at: now,
            },
        )
        .await
        .unwrap();

    let web_dist = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    assert!(
        web_dist.join("index.html").is_file(),
        "run `npm run build` inside web/ before testing static UI serving"
    );
    let mut state = AppState::new(store, None).unwrap();
    state.clock = test_clock;
    let router = build_router(
        state,
        &RouterOptions {
            web_dist_dir: Some(web_dist),
            ..RouterOptions::default()
        },
    );
    let listener = listen::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let html_resp = client.get(format!("http://{addr}/")).send().await.unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html = html_resp.text().await.unwrap();
    assert!(html.contains("<title>Corroborant — Read-Only Security Console</title>"));

    let path = format!("/v1/boundaries/{}/summary", boundary.as_str());
    let headers = sign_http_request(&admin_key, "GET", &path, test_clock(), &[]);
    let mut rb = client.get(format!("http://{addr}{path}"));
    for (k, v) in headers {
        rb = rb.header(k, v);
    }
    let summary_resp = rb.send().await.unwrap();
    assert_eq!(summary_resp.status(), StatusCode::OK);
    let raw = summary_resp.bytes().await.unwrap();
    let summary: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(summary["engagements"], 1);
    assert_eq!(summary["total_findings"], 1);
    let _ = tx.send(());
}
