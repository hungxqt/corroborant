//! End-to-end HTTP integration tests for Phase P3 defensive governance workflow
//! and offline synthetic simulation routes (`P3.1`–`P3.3`, `INV-65..73`, `INV-83`, `R-7`, `R-18`).
//!
//! Strictly defensive: zero offensive execution paths, zero external I/O.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use corro_kernel::aup;
use corro_kernel::identity::{OperatorKey, boundary_id, principal_id};
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, PrincipalId,
    UtcTimestamp, sha256,
};
use corro_server::auth::{ensure_rustls_provider, sign_http_request};
use corro_server::{AppState, RouterOptions, build_router, listen};
use corro_store::{
    AupAcceptance, BoundaryRecord, CredentialKind, CredentialRecord, EngagementRecord,
    PrincipalKind, PrincipalRecord, Role, RoleBinding, Store, UnitOfWork, Write,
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
    base_url: String,
    b1: BoundaryId,
    b2: BoundaryId,
    b1_admin: OperatorKey,
    b1_reviewer: OperatorKey,
    b2_admin: OperatorKey,
    eng1: EngagementId,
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
) -> (BoundaryId, OperatorKey, OperatorKey, EngagementId) {
    let install_key = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let rev_key = OperatorKey::generate().unwrap();
    let bnd = boundary_id(&install_key).unwrap();
    let admin_id: PrincipalId = principal_id(&bnd, PrincipalKind::Human, &admin_key).unwrap();
    let rev_id: PrincipalId = principal_id(&bnd, PrincipalKind::Human, &rev_key).unwrap();
    let eng = EngagementId::derive(&json!({"boundary": bnd, "slug": slug})).unwrap();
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
    uow.push(Write::PutEngagement {
        record: EngagementRecord {
            id: eng.clone(),
            slug: slug.to_owned(),
            policy_jcs: "{}".to_owned(),
            policy_sha256: sha256(b"{}"),
            status: EngagementStatus::Active,
            version: 0,
            created_at: now,
            archived_at: None,
        },
        expected_version: None,
    });
    store
        .commit(
            &bnd,
            uow,
            AuditDraft::new(
                admin_id,
                "seed.p3",
                bnd.as_str(),
                AuditOutcome::Recorded,
                now,
            ),
        )
        .await
        .unwrap();
    (bnd, admin_key, rev_key, eng)
}

async fn spawn_world() -> World {
    ensure_rustls_provider();
    let dir = tempfile::tempdir().unwrap();
    let now = UtcTimestamp::from_unix_micros(1_798_761_600 * 1_000_000).unwrap();
    CLOCK_MICROS.store(now.unix_micros(), Ordering::SeqCst);
    let store = SqliteStore::open(&dir.path().join("p3.db"), now)
        .await
        .unwrap();
    let (b1, b1_admin, b1_reviewer, eng1) = seed_boundary(&store, "p3-t1", now).await;
    let (b2, b2_admin, _, _) = seed_boundary(&store, "p3-t2", now).await;
    let mut state = AppState::new(store, None).unwrap();
    state.clock = test_clock;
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
        base_url: format!("http://{addr}"),
        b1,
        b2,
        b1_admin,
        b1_reviewer,
        b2_admin,
        eng1,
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
    let headers = sign_http_request(key, method.as_str(), pq, test_clock(), &raw);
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

#[tokio::test]
async fn p3_defensive_governance_and_simulation_http_routes() {
    let w = spawn_world().await;
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let b1 = w.b1.as_str();
    let b2 = w.b2.as_str();
    let ws = UtcTimestamp::from_unix_micros((1_798_761_600 - 60) * 1_000_000)
        .unwrap()
        .to_string();
    let we = UtcTimestamp::from_unix_micros((1_798_761_600 + 3600) * 1_000_000)
        .unwrap()
        .to_string();

    // Register low-risk abstract policy entry.
    let (st, pol) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/policies"),
        &w.b1_admin,
        Some(json!({
            "code": "meta-check",
            "description": "abstract defensive check",
            "read_only": true,
            "disruption_level": "none",
            "reversible": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pol_id = pol["id"].as_str().unwrap();

    // Unreviewed legal template cannot be signed off (INV-71 fail closed).
    let (st, tpl) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/legal-templates"),
        &w.b1_admin,
        Some(json!({
            "version": "draft-1",
            "content": "unreviewed template",
            "counsel_reviewed": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/legal-signoffs"),
        &w.b1_admin,
        Some(json!({
            "template_id": tpl["id"],
            "engagement_id": w.eng1.as_str(),
            "expires_at": we
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Grant lab clearance.
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/clearances"),
        &w.b1_admin,
        Some(json!({
            "engagement_id": w.eng1.as_str(),
            "level": "lab",
            "risk_cap": "medium",
            "expires_at": we
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Bare IP refused at proposal (INV-72).
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/proposals"),
        &w.b1_admin,
        Some(json!({
            "engagement_id": w.eng1.as_str(),
            "policy_entry_id": pol_id,
            "target_ref": "192.0.2.10",
            "clearance_level": "lab",
            "window_start": ws,
            "window_end": we,
            "roe_complete": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Valid proposal carries simulated=true banner -> independent human approve -> evaluate seals evidence.
    let (st, prop) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/proposals"),
        &w.b1_admin,
        Some(json!({
            "engagement_id": w.eng1.as_str(),
            "policy_entry_id": pol_id,
            "target_ref": "synthetic-service",
            "clearance_level": "lab",
            "window_start": ws,
            "window_end": we,
            "roe_complete": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(prop["simulated"], true);
    assert_eq!(prop["banner"], "SIMULATED");
    let pid = prop["id"].as_str().unwrap();

    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/proposals/{pid}/approve"),
        &w.b1_reviewer,
        Some(json!({"expires_at": we})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, ev) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/proposals/{pid}/evaluate"),
        &w.b1_admin,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ev["status"], "approved");
    assert_eq!(ev["simulated"], true);
    assert!(ev["approval_evidence_seq"].as_u64().unwrap() >= 1);

    // Halt -> resume lifecycle (stale id rejected with 409).
    let (st, h1) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/halt"),
        &w.b1_admin,
        Some(json!({"reason": "drill 1"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, h2) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/halt"),
        &w.b1_admin,
        Some(json!({"reason": "drill 2"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/resume"),
        &w.b1_admin,
        Some(json!({"halt_event_id": h1["id"], "reason": "stale"})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/governance/resume"),
        &w.b1_admin,
        Some(json!({"halt_event_id": h2["id"], "reason": "cleared"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Offline synthetic simulation run + fetch carry SIMULATED banner.
    let (st, sim) = signed(
        &client,
        &w,
        Method::POST,
        &format!("/v1/boundaries/{b1}/simulations/run"),
        &w.b1_admin,
        Some(json!({
            "engagement_id": w.eng1.as_str(),
            "seed": 99,
            "events": [
                {"event_id": "s1", "kind": "authorize", "occurred_at": ws, "target_label": "lab-1", "approved": true},
                {"event_id": "s1", "kind": "authorize", "occurred_at": we, "target_label": "lab-1", "approved": true}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(sim["simulated"], true);
    assert_eq!(sim["banner"], "SIMULATED");
    assert_eq!(sim["report"]["replays_rejected"], 1);
    let sid = sim["id"].as_str().unwrap();
    let (st, got) = signed(
        &client,
        &w,
        Method::GET,
        &format!("/v1/boundaries/{b1}/simulations/{sid}"),
        &w.b1_admin,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["simulated"], true);
    assert_eq!(got["banner"], "SIMULATED");

    // Cross-tenant isolation: b2 cannot read b1 proposals or simulation run.
    let (st, b2_props) = signed(
        &client,
        &w,
        Method::GET,
        &format!("/v1/boundaries/{b2}/governance/proposals"),
        &w.b2_admin,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(b2_props["items"].as_array().unwrap().is_empty());
    let (st, _) = signed(
        &client,
        &w,
        Method::GET,
        &format!("/v1/boundaries/{b2}/simulations/{sid}"),
        &w.b2_admin,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}
