//! End-to-end HTTP integration tests for Phase P2 routes and local loopback
//! mock HTTP sinks (`P2.1`–`P2.4`, `INV-18..23`, `INV-41`, `INV-55..58`, `INV-85..88`, `INV-105`).
//!
//! Strictly uses in-process `127.0.0.1:0` `axum` mock sinks — zero external writes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use corro_kernel::aup;
use corro_kernel::authz::{Authorizer, Operation, ResourceRef};
use corro_kernel::identity::{OperatorKey, boundary_id, principal_id};
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, FindingId, PrincipalId,
    ScanRunId, UtcTimestamp, sha256,
};
use corro_server::auth::{ensure_rustls_provider, sign_http_request};
use corro_server::dispatch::{dispatch_pending_outbox, dispatch_queued_remote_writes};
use corro_server::{AppState, RouterOptions, build_router, listen};
use corro_store::{
    AupAcceptance, BoundaryRecord, CoverageStatus, CredentialKind, CredentialRecord,
    EngagementRecord, FindingUpsert, PrincipalKind, PrincipalRecord, Role, RoleBinding,
    ScanRunRecord, ScanStatus, Store, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use ed25519_dalek::{Signer, SigningKey};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use tokio::sync::{Mutex, oneshot};

static CLOCK_MICROS: AtomicI64 = AtomicI64::new(1_798_761_600 * 1_000_000);

fn test_clock() -> UtcTimestamp {
    UtcTimestamp::from_unix_micros(CLOCK_MICROS.load(Ordering::SeqCst)).unwrap()
}

struct World {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    base_url: String,
    b1: BoundaryId,
    b2: BoundaryId,
    b1_admin_key: OperatorKey,
    b2_admin_key: OperatorKey,
    b1_admin_id: PrincipalId,
    b1_reviewer_id: PrincipalId,
    eng1: EngagementId,
    eng2: EngagementId,
    run1: ScanRunId,
    run2: ScanRunId,
    finding1: FindingId,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn seed_boundary(
    store: &SqliteStore,
    slug: &str,
    now: UtcTimestamp,
) -> (
    BoundaryId,
    OperatorKey,
    PrincipalId,
    PrincipalId,
    EngagementId,
    EngagementId,
    ScanRunId,
    ScanRunId,
    FindingId,
) {
    let install_key = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let rev_key = OperatorKey::generate().unwrap();
    let bnd = boundary_id(&install_key).unwrap();
    let admin_id = principal_id(&bnd, PrincipalKind::Human, &admin_key).unwrap();
    let rev_id = principal_id(&bnd, PrincipalKind::Human, &rev_key).unwrap();
    let eng1 =
        EngagementId::derive(&json!({"boundary": bnd, "slug": format!("{slug}-e1")})).unwrap();
    let eng2 =
        EngagementId::derive(&json!({"boundary": bnd, "slug": format!("{slug}-e2")})).unwrap();
    let run1 = ScanRunId::derive(&json!({"engagement": eng1, "ordinal": 1})).unwrap();
    let run2 = ScanRunId::derive(&json!({"engagement": eng2, "ordinal": 2})).unwrap();
    let fnd = FindingId::derive(&json!({"engagement": eng1, "dedup_key": "k:p2"})).unwrap();
    let cur = aup::current();

    let mut uow = UnitOfWork::new();
    uow.push(Write::PutBoundary(BoundaryRecord {
        id: bnd.clone(),
        kind: "local".to_owned(),
        install_key_fp: install_key.fingerprint().to_string(),
        created_at: now,
    }));
    for (pid, key, role) in [
        (&admin_id, &admin_key, Role::Administrator),
        (&rev_id, &rev_key, Role::Reviewer),
    ] {
        uow.push(Write::PutPrincipal(PrincipalRecord {
            id: pid.clone(),
            kind: PrincipalKind::Human,
            display_name: role.as_str().to_owned(),
            created_at: now,
        }));
        uow.push(Write::PutCredential(CredentialRecord {
            key_sha256: sha256(&key.public_key()),
            principal: pid.clone(),
            kind: CredentialKind::LocalKey,
            created_at: now,
            revoked_at: None,
        }));
        uow.push(Write::PutRoleBinding(RoleBinding {
            principal: pid.clone(),
            role,
        }));
        uow.push(Write::PutAupAcceptance(AupAcceptance {
            principal: pid.clone(),
            aup_version: cur.version.to_owned(),
            aup_sha256: cur.sha256,
            accepted_at: now,
        }));
    }
    for (eid, s, rid, fups) in [
        (
            &eng1,
            format!("{slug}-e1"),
            &run1,
            vec![FindingUpsert {
                id: fnd.clone(),
                dedup_key: "k:p2".to_owned(),
                kind: "dependency.vuln".to_owned(),
                class: corro_model::FindingClass::ActionableThirdParty,
                proposed_by: None,
                proposed_by_machine: false,
                priority_score: 90,
            }],
        ),
        (&eng2, format!("{slug}-e2"), &run2, vec![]),
    ] {
        uow.push(Write::PutEngagement {
            record: EngagementRecord {
                id: eid.clone(),
                slug: s,
                policy_jcs: "{}".to_owned(),
                policy_sha256: sha256(b"{}"),
                status: EngagementStatus::Active,
                version: 0,
                created_at: now,
                archived_at: None,
            },
            expected_version: None,
        });
        uow.push(Write::PutScanRun(ScanRunRecord {
            id: rid.clone(),
            engagement: eid.clone(),
            ordinal: if eid == &eng1 { 1 } else { 2 },
            target: "/src".to_owned(),
            status: ScanStatus::Completed,
            admitted_at: now,
            finished_at: Some(now),
            run_manifest_sha256: Some(sha256(b"m")),
            coverage_status: Some(CoverageStatus::Complete),
        }));
        if !fups.is_empty() {
            uow.push(Write::UpsertFindings {
                engagement: eid.clone(),
                scan_run: rid.clone(),
                findings: fups,
            });
        }
    }
    let audit = AuditDraft::new(
        admin_id.clone(),
        "seed.p2",
        bnd.as_str(),
        AuditOutcome::Recorded,
        now,
    );
    uow.push(Write::PutAdvisorySource(
        corro_store::AdvisorySourceRecord {
            id: "csaf-1".to_owned(),
            kind: corro_store::AdvisorySourceKind::Osv,
            ecosystem: None,
            state: corro_store::SourceState::Live,
        },
    ));
    store.commit(&bnd, uow, audit).await.unwrap();
    (
        bnd, admin_key, admin_id, rev_id, eng1, eng2, run1, run2, fnd,
    )
}

async fn spawn_world() -> World {
    ensure_rustls_provider();
    let dir = tempfile::tempdir().unwrap();
    let now = UtcTimestamp::from_unix_micros(1_798_761_600 * 1_000_000).unwrap();
    CLOCK_MICROS.store(now.unix_micros(), Ordering::SeqCst);
    let store = SqliteStore::open(&dir.path().join("p2.db"), now)
        .await
        .unwrap();
    let (b1, b1_admin_key, b1_admin_id, b1_reviewer_id, eng1, eng2, run1, run2, finding1) =
        seed_boundary(&store, "t1", now).await;
    let (b2, b2_admin_key, ..) = seed_boundary(&store, "t2", now).await;

    let mut state = AppState::new(store.clone(), None).unwrap();
    state.allow_loopback_http = true;
    state.clock = test_clock;
    let adv_sk = SigningKey::from_bytes(&[42_u8; 32]);
    state
        .trusted_advisory_keys
        .insert("csaf-1".to_owned(), adv_sk.verifying_key().to_bytes());
    let app = build_router(state, &RouterOptions::default());
    let listener = listen::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    World {
        _dir: dir,
        store,
        base_url: format!("http://{addr}"),
        b1,
        b2,
        b1_admin_key,
        b2_admin_key,
        b1_admin_id,
        b1_reviewer_id,
        eng1,
        eng2,
        run1,
        run2,
        finding1,
        shutdown: Some(tx),
    }
}

async fn signed(
    client: &Client,
    world: &World,
    method: Method,
    pq: &str,
    key: &OperatorKey,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let raw = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let now = test_clock();
    let headers = sign_http_request(key, method.as_str(), pq, now, &raw);
    let mut req = client.request(method, format!("{}{pq}", world.base_url));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    if !raw.is_empty() {
        req = req.header("content-type", "application/json").body(raw);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let bytes = resp.bytes().await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[derive(Clone, Default)]
struct MockSinkState {
    outbox_hits: Arc<Mutex<Vec<String>>>,
    remote_hits: Arc<AtomicUsize>,
}

async fn spawn_mock_sink() -> (String, MockSinkState, oneshot::Sender<()>) {
    let st = MockSinkState::default();
    let router = Router::new()
        .route(
            "/outbox",
            post(
                |AxumState(s): AxumState<MockSinkState>, headers: HeaderMap, _b: Bytes| async move {
                    let idem = headers
                        .get("idempotency-key")
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    s.outbox_hits.lock().await.push(idem);
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/outbox-fail",
            post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route(
            "/rw-ok",
            post(|AxumState(s): AxumState<MockSinkState>| async move {
                s.remote_hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    [("x-remote-ref", "JIRA-42")],
                    Json(json!({"ok":true})),
                )
                    .into_response()
            }),
        )
        .route(
            "/rw-422",
            post(|AxumState(s): AxumState<MockSinkState>| async move {
                s.remote_hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::UNPROCESSABLE_ENTITY
            }),
        )
        .route(
            "/rw-503",
            post(|AxumState(s): AxumState<MockSinkState>| async move {
                s.remote_hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::SERVICE_UNAVAILABLE
            }),
        )
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (format!("http://{addr}"), st, tx)
}

#[tokio::test]
async fn p2_http_routes_mock_sinks_unknown_reconcile_and_cross_tenant_isolation() {
    let w = spawn_world().await;
    let (sink_url, sink_state, _sink_tx) = spawn_mock_sink().await;
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let b1 = w.b1.as_str();
    let b2 = w.b2.as_str();

    // P2.1: advisory hit + schedule + signed retraction via HTTP.
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/advisory-hits"),
        &w.b1_admin_key,
        Some(json!({
            "advisory_id": "CVE-2026-5555",
            "purl": "pkg:cargo/demo@1.0.0",
            "asset_ref": "api",
            "status": "present"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/advisory/schedules"),
        &w.b1_admin_key,
        Some(json!({"source_id": "csaf-1", "interval_seconds": 600})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sk = SigningKey::from_bytes(&[42_u8; 32]);
    let pk_b64 = B64_STD.encode(sk.verifying_key().to_bytes());
    let digest =
        corro_kernel::p2::retraction_digest("csaf-1", "CVE-2026-5555", "2", "withdrawn").unwrap();
    let sig_b64 = B64_STD.encode(sk.sign(digest.as_bytes()).to_bytes());
    // Untrusted source must fail closed even with a self-signed payload (P5-F02).
    let untrusted_sig = B64_STD.encode(
        sk.sign(
            corro_kernel::p2::retraction_digest("rogue-src", "CVE-2026-5555", "2", "withdrawn")
                .unwrap()
                .as_bytes(),
        )
        .to_bytes(),
    );
    let (st_untrusted, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/advisory/retractions"),
        &w.b1_admin_key,
        Some(json!({
            "expected_source": "rogue-src",
            "source_id": "rogue-src",
            "advisory_id": "CVE-2026-5555",
            "revision": "2",
            "reason": "withdrawn",
            "public_key_b64": pk_b64,
            "signature_b64": untrusted_sig
        })),
    )
    .await;
    assert_eq!(st_untrusted, StatusCode::FORBIDDEN);
    let (st, ret_json) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/advisory/retractions"),
        &w.b1_admin_key,
        Some(json!({
            "expected_source": "csaf-1",
            "source_id": "csaf-1",
            "advisory_id": "CVE-2026-5555",
            "revision": "2",
            "reason": "withdrawn",
            "public_key_b64": pk_b64,
            "signature_b64": sig_b64
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ret_json["retracted_hits"], 1);

    // P2.2: campaign create -> attach retest -> snapshots -> delta -> signoff.
    let (st, cmp) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/campaigns"),
        &w.b1_admin_key,
        Some(json!({"slug": "p2-cmp", "baseline_engagement": w.eng1.as_str()})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let cid = cmp["id"].as_str().unwrap().to_owned();
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/campaigns/{cid}/retest"),
        &w.b1_admin_key,
        Some(json!({"engagement": w.eng2.as_str()})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, s1) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/campaigns/{cid}/snapshots"),
        &w.b1_admin_key,
        Some(json!({"engagement": w.eng1.as_str(), "scan_run": w.run1.as_str(), "scanners": ["sca"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, s2) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/campaigns/{cid}/snapshots"),
        &w.b1_admin_key,
        Some(json!({"engagement": w.eng2.as_str(), "scan_run": w.run2.as_str(), "scanners": ["sca"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, delta) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/campaigns/{cid}/delta"),
        &w.b1_admin_key,
        Some(json!({"from_snapshot": s1["id"], "to_snapshot": s2["id"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(delta["fixed_count"], 1);
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/campaigns/{cid}/signoff"),
        &w.b1_admin_key,
        Some(json!({"snapshot": s2["id"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // P2.3: atomic comment + mention + outbox + un-mutable custody.break rule.
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/notification-rules"),
        &w.b1_admin_key,
        Some(json!({
            "event_kind": "custody.break",
            "channel_url": format!("{sink_url}/outbox"),
            "enabled": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/notification-rules"),
        &w.b1_admin_key,
        Some(json!({
            "event_kind": "finding.mention",
            "channel_url": format!("{sink_url}/outbox"),
            "enabled": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, cm) = signed(
        &client,
        &w,
        Method::POST,
        &format!(
            "/v1/boundaries/{b1}/findings/{}/comment-mentions",
            w.finding1.as_str()
        ),
        &w.b1_admin_key,
        Some(json!({"body": "please review", "mentions": [w.b1_reviewer_id.as_str()]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(cm["mention_count"], 1);

    // Dispatch pending outbox events under leader lease fence.
    let now = test_clock();
    let lease = w
        .store
        .acquire_leader_lease(&w.b1, "outbox", "worker-1", 60, now)
        .await
        .unwrap()
        .unwrap();
    let authn = corro_kernel::authn::authenticate(&w.store, &w.b1, &w.b1_admin_key, now)
        .await
        .unwrap();
    let auth = Authorizer::built_in()
        .unwrap()
        .decide_operation_audited(
            &w.store,
            &authn,
            Operation::CredentialsManage,
            &ResourceRef {
                boundary: w.b1.clone(),
            },
            now,
        )
        .await
        .unwrap();
    let obx_report = dispatch_pending_outbox(
        &w.store,
        &auth,
        corro_kernel::p2::LeaderFence {
            lease_name: "outbox",
            holder_id: "worker-1",
            fencing_token: lease.fencing_token,
        },
        10,
        true,
        now,
    )
    .await
    .unwrap();
    assert_eq!(obx_report.confirmed, 1);
    assert_eq!(sink_state.outbox_hits.lock().await.len(), 1);
    // Second pass delivers zero duplicates.
    let obx_report2 = dispatch_pending_outbox(
        &w.store,
        &auth,
        corro_kernel::p2::LeaderFence {
            lease_name: "outbox",
            holder_id: "worker-1",
            fencing_token: lease.fencing_token,
        },
        10,
        true,
        now,
    )
    .await
    .unwrap();
    assert_eq!(obx_report2.confirmed, 0);
    assert_eq!(sink_state.outbox_hits.lock().await.len(), 1);

    // Remote writes: 200 -> confirmed, 422 -> rejected, 503 -> unknown (never blind resent!).
    let mut dst_ids = Vec::new();
    for (name, suffix) in [("ok", "/rw-ok"), ("bad", "/rw-422"), ("ambig", "/rw-503")] {
        let (st, d) = signed(
            &client,
            &w,
            Method::POST,
            &format!("/v1/boundaries/{b1}/publish-destinations"),
            &w.b1_admin_key,
            Some(json!({
                "name": name,
                "kind": "ticketing",
                "endpoint_url": format!("{sink_url}{suffix}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        dst_ids.push(d["id"].as_str().unwrap().to_owned());
    }
    let mut rw_ids = Vec::new();
    for (idx, dst) in dst_ids.iter().enumerate() {
        let (st, rw) = signed(
            &client,
            &w,
            Method::POST,
            &format!("/v1/boundaries/{b1}/remote-writes"),
            &w.b1_admin_key,
            Some(json!({
                "destination": dst,
                "idempotency_key": format!("rw-k-{idx}"),
                "payload": {"idx": idx}
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        rw_ids.push(rw["id"].as_str().unwrap().to_owned());
    }
    let rw_report = dispatch_queued_remote_writes(&w.store, &auth, 10, true, now)
        .await
        .unwrap();
    assert_eq!(rw_report.confirmed, 1);
    assert_eq!(rw_report.rejected, 1);
    assert_eq!(rw_report.unknown, 1);
    assert_eq!(sink_state.remote_hits.load(Ordering::SeqCst), 3);

    // Second pass skips `unknown`, `confirmed`, `rejected` (sink hit count stays 3!).
    let rw_report2 = dispatch_queued_remote_writes(&w.store, &auth, 10, true, now)
        .await
        .unwrap();
    assert_eq!(rw_report2.confirmed, 0);
    assert_eq!(rw_report2.skipped, 3);
    assert_eq!(sink_state.remote_hits.load(Ordering::SeqCst), 3);

    // Explicit reconciliation resolves `unknown -> confirmed`.
    let (st, rec_json) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/remote-writes/{}/reconcile", rw_ids[2]),
        &w.b1_admin_key,
        Some(json!({"state": "confirmed", "remote_ref": "JIRA-RECON-9"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec_json["state"], "confirmed");
    assert_eq!(rec_json["remote_ref"], "JIRA-RECON-9");

    // Cross-tenant isolation: b2 sees zero b1 hits, campaigns, notifications, remote writes.
    for path in [
        format!("/v1/boundaries/{b2}/advisory-hits"),
        format!("/v1/boundaries/{b2}/campaigns"),
        format!("/v1/boundaries/{b2}/remote-writes"),
    ] {
        let (st, body) = signed(&client, &w, Method::GET, &path, &w.b2_admin_key, None).await;
        assert_eq!(st, StatusCode::OK, "{path}");
        assert_eq!(body["items"].as_array().unwrap().len(), 0, "{path}");
    }
    let (st, body) = signed(
        &client,
        &w,
        Method::GET,
        &format!("/v1/boundaries/{b2}/notifications"),
        &w.b2_admin_key,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body["events"].as_array().unwrap().is_empty());
    // Also verify b1 admin cannot read b2 with b1 key!
    let (st, _) = signed(
        &client,
        &w,
        Method::GET,
        &format!("/v1/boundaries/{b2}/campaigns"),
        &w.b1_admin_key,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let _ = (&w.b1_admin_id, _sink_tx);
}
