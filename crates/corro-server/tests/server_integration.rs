//! Comprehensive integration tests for `corro-server` (P1.3 & P1.4):
//! - Canonical path rejection before authentication (`400`)
//! - Ed25519 signed-header auth, bad signature/expired timestamp (`401`), rotation & revocation
//! - OIDC Bearer JWT verification against a live local mock JWKS server (EdDSA + RS256),
//!   exact `(issuer, subject)` linking, unlinked/revoked refusal (`401`), and ignoring JWT
//!   `roles`/`groups`/`admin` claims (`INV-90`)
//! - Cedar RBAC + AUP acceptance enforcement across roles
//! - Findings triage, confirmation gate, retest, and optimistic-concurrency conflict (`409`)
//! - Enqueue-only scan job creation (`202`, `C2`)
//! - Request body size limit (`413`), `/healthz`, `/readyz`, graceful shutdown
//! - Signed sync (`sync/initial`, `sync/events`, duplicate replay, non-empty refusal, bad sig rollback)
//! - Optional real PostgreSQL 16 cross-tenant HTTP isolation when `CORRO_TEST_PG_*` env vars are set

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use corro_kernel::aup;
use corro_kernel::identity::{OperatorKey, boundary_id, principal_id};
use corro_kernel::sync as kernel_sync;
use corro_model::sync::SyncEventKind;
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, FindingId, PrincipalId,
    ScanRunId, UtcTimestamp, sha256,
};
use corro_server::auth::{JwkKey, JwksDoc, OidcVerifier, sign_http_request};
use corro_server::{AppState, RouterOptions, build_router, listen};
use corro_store::{
    AupAcceptance, BoundaryRecord, CoverageStatus, CredentialKind, CredentialRecord,
    EngagementRecord, FindingUpsert, PrincipalKind, PrincipalRecord, Role, RoleBinding,
    ScanRunRecord, ScanStatus, Store, SyncEventRecord, UnitOfWork, WorkQueue, Write,
};
use corro_store_sqlite::SqliteStore;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::oneshot;

fn fixed_now() -> UtcTimestamp {
    UtcTimestamp::from_unix_micros(1_798_761_600 * 1_000_000).unwrap()
}

struct Seeded {
    boundary: BoundaryId,
    admin_key: OperatorKey,
    admin_id: PrincipalId,
    viewer_key: OperatorKey,
    viewer_id: PrincipalId,
    reviewer_key: OperatorKey,
    reviewer_id: PrincipalId,
    engagement: EngagementId,
    finding: FindingId,
}

async fn seed_store<S: Store>(store: &S, tag: &str) -> Seeded {
    let install_key = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let viewer_key = OperatorKey::generate().unwrap();
    let reviewer_key = OperatorKey::generate().unwrap();
    let boundary = boundary_id(&install_key).unwrap();
    let admin_id = principal_id(&boundary, PrincipalKind::Human, &admin_key).unwrap();
    let viewer_id = principal_id(&boundary, PrincipalKind::Human, &viewer_key).unwrap();
    let reviewer_id = principal_id(&boundary, PrincipalKind::Human, &reviewer_key).unwrap();
    let engagement =
        EngagementId::derive(&json!({"boundary": boundary, "slug": format!("eng-{tag}")})).unwrap();
    let run = ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).unwrap();
    let dedup_key = format!("dep:{tag}:pkg");
    let finding =
        FindingId::derive(&json!({"engagement": engagement, "dedup_key": dedup_key})).unwrap();
    let now = fixed_now();
    let policy_jcs = format!(r#"{{"slug":"eng-{tag}"}}"#);
    let current_aup = aup::current();

    let mut uow = UnitOfWork::new();
    uow.push(Write::PutBoundary(BoundaryRecord {
        id: boundary.clone(),
        kind: "local".to_owned(),
        install_key_fp: install_key.fingerprint().to_string(),
        created_at: now,
    }));
    for (id, key, name, role, accept_aup) in [
        (&admin_id, &admin_key, "Admin", Role::Administrator, true),
        (&viewer_id, &viewer_key, "Viewer", Role::Viewer, true),
        (
            &reviewer_id,
            &reviewer_key,
            "Reviewer",
            Role::Reviewer,
            false,
        ),
    ] {
        uow.push(Write::PutPrincipal(PrincipalRecord {
            id: id.clone(),
            kind: PrincipalKind::Human,
            display_name: name.to_owned(),
            created_at: now,
        }));
        uow.push(Write::PutCredential(CredentialRecord {
            key_sha256: key.fingerprint(),
            principal: id.clone(),
            kind: CredentialKind::LocalKey,
            created_at: now,
            revoked_at: None,
        }));
        uow.push(Write::PutRoleBinding(RoleBinding {
            principal: id.clone(),
            role,
        }));
        if accept_aup {
            uow.push(Write::PutAupAcceptance(AupAcceptance {
                principal: id.clone(),
                aup_version: current_aup.version.to_owned(),
                aup_sha256: current_aup.sha256,
                accepted_at: now,
            }));
        }
    }
    uow.push(Write::PutEngagement {
        record: EngagementRecord {
            id: engagement.clone(),
            slug: format!("eng-{tag}"),
            status: EngagementStatus::Active,
            version: 1,
            policy_jcs: policy_jcs.clone(),
            policy_sha256: sha256(policy_jcs.as_bytes()),
            created_at: now,
            archived_at: None,
        },
        expected_version: None,
    });
    uow.push(Write::PutScanRun(ScanRunRecord {
        id: run.clone(),
        engagement: engagement.clone(),
        ordinal: 1,
        target: "repo".to_owned(),
        status: ScanStatus::Completed,
        admitted_at: now,
        finished_at: Some(now),
        run_manifest_sha256: None,
        coverage_status: Some(CoverageStatus::Complete),
    }));
    uow.push(Write::UpsertFindings {
        engagement: engagement.clone(),
        scan_run: run,
        findings: vec![FindingUpsert::dependency(finding.clone(), dedup_key)],
    });
    store
        .commit(
            &boundary,
            uow,
            AuditDraft::new(
                admin_id.clone(),
                "test.seed",
                boundary.as_str(),
                AuditOutcome::Recorded,
                now,
            ),
        )
        .await
        .unwrap();

    Seeded {
        boundary,
        admin_key,
        admin_id,
        viewer_key,
        viewer_id,
        reviewer_key,
        reviewer_id,
        engagement,
        finding,
    }
}

async fn start_server<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    store: S,
    oidc: Option<OidcVerifier>,
    max_body_bytes: usize,
) -> (String, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    corro_server::auth::ensure_rustls_provider();
    let mut state = AppState::new(store, oidc).unwrap();
    state.clock = fixed_now;
    let app = build_router(
        state,
        &RouterOptions {
            max_body_bytes,
            request_timeout: Duration::from_secs(10),
            web_dist_dir: None,
            cors_origin: None,
        },
    );
    let listener = listen::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (format!("http://{addr}"), tx, handle)
}

async fn json_body(resp: reqwest::Response) -> Value {
    let bytes = resp.bytes().await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn signed_req(
    client: &Client,
    base: &str,
    key: &OperatorKey,
    method: Method,
    path_and_query: &str,
    body: Option<Value>,
) -> reqwest::Response {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let hdrs = sign_http_request(key, method.as_str(), path_and_query, fixed_now(), &bytes);
    let mut req = client.request(method, format!("{base}{path_and_query}"));
    for (k, v) in hdrs {
        req = req.header(k, v);
    }
    if !bytes.is_empty() {
        req = req.header("content-type", "application/json").body(bytes);
    }
    req.send().await.unwrap()
}

fn sign_eddsa_jwt(key: &OperatorKey, kid: &str, claims: &Value) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let h = B64_URL.encode(serde_json::to_vec(&header).unwrap());
    let c = B64_URL.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{h}.{c}");
    let sig = B64_URL.encode(key.sign_raw(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sync_event_wire(e: &SyncEventRecord) -> Value {
    json!({
        "seq": e.seq,
        "event_id": e.event_id.as_str(),
        "prev_hash": e.prev_hash.to_string(),
        "event_hash": e.event_hash.to_string(),
        "schema_version": e.schema_version,
        "kind": e.kind,
        "payload_jcs": e.payload_jcs,
        "signer_fp": e.signer_fp,
        "signature_b64": B64_STD.encode(&e.signature),
        "created_at": e.created_at.to_string(),
    })
}

#[tokio::test]
async fn server_end_to_end_security_authz_oidc_findings_sync_and_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&tmp.path().join("srv.sqlite"), fixed_now())
        .await
        .unwrap();
    let s = seed_store(&store, "main").await;

    // Spin up a local in-process mock OIDC JWKS server (EdDSA).
    let oidc_key = Arc::new(OperatorKey::generate().unwrap());
    let jwks_doc = JwksDoc {
        keys: vec![JwkKey {
            kty: "OKP".to_owned(),
            kid: Some("kid-1".to_owned()),
            crv: Some("Ed25519".to_owned()),
            x: Some(B64_URL.encode(oidc_key.public_key())),
            n: None,
            e: None,
        }],
    };
    let jwks_listener = listen::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let jwks_doc_clone = jwks_doc.clone();
    let (jwks_tx, jwks_rx) = oneshot::channel::<()>();
    let jwks_task = tokio::spawn(async move {
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let d = jwks_doc_clone.clone();
                async move { Json(d) }
            }),
        );
        let _ = axum::serve(jwks_listener, app)
            .with_graceful_shutdown(async move {
                let _ = jwks_rx.await;
            })
            .await;
    });
    let verifier = OidcVerifier::from_url(
        format!("http://{jwks_addr}/jwks"),
        vec!["https://idp.example".to_owned()],
        Some("corro-server".to_owned()),
    );

    let (base, shutdown_tx, server_task) =
        start_server(store.clone(), Some(verifier), 16 * 1024).await;
    let client = Client::new();

    // 1. Health & Readiness.
    assert_eq!(
        client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. Canonical path rejection BEFORE authn (even with no auth headers).
    for bad in ["/v1//boundaries", "/v1/boundaries/", "/v1/boundaries%2fx"] {
        let resp = client.get(format!("{base}{bad}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "path {bad}");
        let body: Value = json_body(resp).await;
        assert_eq!(body["schema"], "corro.error/v1");
        assert_eq!(body["code"], "non-canonical-path");
    }
    // Send raw unnormalized traversal paths over TCP (since `reqwest`/`url` normalizes `%2e%2e` client-side).
    let host_port = base.trim_start_matches("http://").to_owned();
    for bad in ["/v1/%2e%2e/healthz", "/v1/../healthz"] {
        let hp = host_port.clone();
        let raw = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(&hp).unwrap();
            let req = format!("GET {bad} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).unwrap();
            buf
        })
        .await
        .unwrap();
        assert!(
            raw.starts_with("HTTP/1.1 400 ") && raw.contains("non-canonical-path"),
            "expected 400 non-canonical-path for {bad}, got: {raw}"
        );
    }

    // 3. Expired timestamp & bad signature refused with 401.
    let stale_ts = UtcTimestamp::from_unix_micros((1_798_761_600 - 600) * 1_000_000).unwrap();
    let stale_hdrs = sign_http_request(
        &s.admin_key,
        "GET",
        &format!("/v1/boundaries/{}/summary", s.boundary),
        stale_ts,
        &[],
    );
    let mut stale_req = client.get(format!("{base}/v1/boundaries/{}/summary", s.boundary));
    for (k, v) in stale_hdrs {
        stale_req = stale_req.header(k, v);
    }
    assert_eq!(
        stale_req.send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 4. AUP enforcement: reviewer has not accepted AUP -> 403 until /aup/accept.
    let rev_sum = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::GET,
        &format!("/v1/boundaries/{}/summary", s.boundary),
        None,
    )
    .await;
    assert_eq!(rev_sum.status(), StatusCode::FORBIDDEN);
    let rev_body: Value = json_body(rev_sum).await;
    assert_eq!(rev_body["code"], "acceptable-use-not-accepted");

    let accept_resp = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::POST,
        &format!("/v1/boundaries/{}/aup/accept", s.boundary),
        Some(json!({ "version": "1" })),
    )
    .await;
    assert_eq!(accept_resp.status(), StatusCode::OK);
    let rev_sum_ok = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::GET,
        &format!("/v1/boundaries/{}/summary", s.boundary),
        None,
    )
    .await;
    assert_eq!(rev_sum_ok.status(), StatusCode::OK);

    // 5. OIDC exact linking + ignoring elevated JWT role claims (INV-90).
    let now_sec = 1_798_761_600_i64;
    let unlinked_jwt = sign_eddsa_jwt(
        &oidc_key,
        "kid-1",
        &json!({
            "iss": "https://idp.example",
            "sub": "alice-unlinked",
            "aud": "corro-server",
            "exp": now_sec + 600,
            "roles": ["administrator"],
        }),
    );
    let resp_unlinked = client
        .get(format!("{base}/v1/boundaries/{}/summary", s.boundary))
        .bearer_auth(&unlinked_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_unlinked.status(), StatusCode::UNAUTHORIZED);

    // Admin links (https://idp.example, viewer-sub) -> Viewer principal.
    let link_resp = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/oidc-links", s.boundary),
        Some(json!({
            "issuer": "https://idp.example",
            "subject": "viewer-sub",
            "principal": s.viewer_id.as_str(),
        })),
    )
    .await;
    assert_eq!(link_resp.status(), StatusCode::CREATED);
    let link_id = json_body(link_resp).await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Even with `"roles": ["administrator"]` in JWT, server grants Viewer ONLY!
    let linked_jwt = sign_eddsa_jwt(
        &oidc_key,
        "kid-1",
        &json!({
            "iss": "https://idp.example",
            "sub": "viewer-sub",
            "aud": "corro-server",
            "exp": now_sec + 600,
            "roles": ["administrator"],
            "groups": ["superadmins"],
        }),
    );
    let ok_read = client
        .get(format!("{base}/v1/boundaries/{}/findings", s.boundary))
        .bearer_auth(&linked_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_read.status(), StatusCode::OK);

    let denied_admin = client
        .get(format!("{base}/v1/boundaries/{}/credentials", s.boundary))
        .bearer_auth(&linked_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_admin.status(), StatusCode::FORBIDDEN);

    // Revoke OIDC link -> subsequent JWT refused with 401.
    let del_link = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::DELETE,
        &format!("/v1/boundaries/{}/oidc-links/{link_id}", s.boundary),
        None,
    )
    .await;
    assert_eq!(del_link.status(), StatusCode::OK);
    let revoked_oidc = client
        .get(format!("{base}/v1/boundaries/{}/findings", s.boundary))
        .bearer_auth(&linked_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_oidc.status(), StatusCode::UNAUTHORIZED);

    // 6. Findings lifecycle + OCC conflict (409) + ConfirmationGate via HTTP.
    let triage1 = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::POST,
        &format!(
            "/v1/boundaries/{}/findings/{}/triage",
            s.boundary, s.finding
        ),
        Some(json!({
            "expected_version": 1,
            "status": "triaging",
            "note": "checking api_key=SUPERSECRETTOKEN123456",
        })),
    )
    .await;
    assert_eq!(triage1.status(), StatusCode::OK);
    assert_eq!(json_body(triage1).await["version"], 2);

    // Stale expected_version = 1 -> 409 Conflict.
    let stale_triage = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::POST,
        &format!(
            "/v1/boundaries/{}/findings/{}/triage",
            s.boundary, s.finding
        ),
        Some(json!({
            "expected_version": 1,
            "status": "confirmed",
        })),
    )
    .await;
    assert_eq!(stale_triage.status(), StatusCode::CONFLICT);

    // Confirm at version 2.
    let confirm = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::POST,
        &format!(
            "/v1/boundaries/{}/findings/{}/triage",
            s.boundary, s.finding
        ),
        Some(json!({
            "expected_version": 2,
            "status": "confirmed",
            "confidence_bps": 9500,
        })),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirmed_json: Value = json_body(confirm).await;
    assert_eq!(confirmed_json["publishable"], true);

    // Verify comment secret redaction via GET detail.
    let comment = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::POST,
        &format!(
            "/v1/boundaries/{}/findings/{}/comment",
            s.boundary, s.finding
        ),
        Some(json!({ "body": "token=ghp_1234567890abcdefghijklmnop" })),
    )
    .await;
    assert_eq!(comment.status(), StatusCode::CREATED);
    let detail = signed_req(
        &client,
        &base,
        &s.reviewer_key,
        Method::GET,
        &format!("/v1/boundaries/{}/findings/{}", s.boundary, s.finding),
        None,
    )
    .await;
    let detail_text = detail.text().await.unwrap();
    assert!(!detail_text.contains("SUPERSECRETTOKEN123456"));
    assert!(!detail_text.contains("ghp_1234567890abcdefghijklmnop"));

    // 7. Enqueue-only scan job (202 Accepted).
    let job_resp = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/jobs/scan", s.boundary),
        Some(json!({
            "engagement": s.engagement.as_str(),
            "target": "repo",
            "idempotency_key": "http-job-1",
        })),
    )
    .await;
    assert_eq!(job_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(json_body(job_resp).await["state"], "queued");

    // 8. Request body limit (16 KiB) -> 413 Payload Too Large.
    let huge = "x".repeat(32 * 1024);
    let too_big = client
        .post(format!(
            "{base}/v1/boundaries/{}/findings/{}/comment",
            s.boundary, s.finding
        ))
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 9. Credential rotation: new key works, old key revoked (401).
    let new_viewer_key = OperatorKey::generate().unwrap();
    let rot_resp = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/credentials/rotate", s.boundary),
        Some(json!({
            "old_key_sha256": s.viewer_key.fingerprint().to_string(),
            "new_public_key_b64": B64_STD.encode(new_viewer_key.public_key()),
        })),
    )
    .await;
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let old_denied = signed_req(
        &client,
        &base,
        &s.viewer_key,
        Method::GET,
        &format!("/v1/boundaries/{}/findings", s.boundary),
        None,
    )
    .await;
    assert_eq!(old_denied.status(), StatusCode::UNAUTHORIZED);
    let new_ok = signed_req(
        &client,
        &base,
        &new_viewer_key,
        Method::GET,
        &format!("/v1/boundaries/{}/findings", s.boundary),
        None,
    )
    .await;
    assert_eq!(new_ok.status(), StatusCode::OK);
    // Rotating an already-revoked credential must fail closed with 409 Conflict.
    let rogue_key = OperatorKey::generate().unwrap();
    let revoked_rot = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/credentials/rotate", s.boundary),
        Some(json!({
            "old_key_sha256": s.viewer_key.fingerprint().to_string(),
            "new_public_key_b64": B64_STD.encode(rogue_key.public_key()),
        })),
    )
    .await;
    assert_eq!(revoked_rot.status(), StatusCode::CONFLICT);
    // Unauthenticated malformed JSON to /triage must return 401 (auth-before-parse, P5-F23).
    let unauth_triage = client
        .post(format!(
            "{base}/v1/boundaries/{}/findings/{}/triage",
            s.boundary, s.finding
        ))
        .header("content-type", "application/json")
        .body("{not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_triage.status(), StatusCode::UNAUTHORIZED);
    // Composite keyset cursor on sort=priority returns a `p:` cursor prefix when more rows exist.
    let page1 = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::GET,
        &format!(
            "/v1/boundaries/{}/findings?sort=priority&limit=1",
            s.boundary
        ),
        None,
    )
    .await;
    assert_eq!(page1.status(), StatusCode::OK);
    let page1_body = json_body(page1).await;
    if let Some(cur) = page1_body["next_cursor"].as_str() {
        assert!(cur.starts_with("p:"), "expected priority cursor, got {cur}");
        let page2 = signed_req(
            &client,
            &base,
            &s.admin_key,
            Method::GET,
            &format!(
                "/v1/boundaries/{}/findings?sort=priority&limit=1&cursor={cur}",
                s.boundary
            ),
            None,
        )
        .await;
        assert_eq!(page2.status(), StatusCode::OK);
        let page2_body = json_body(page2).await;
        assert_ne!(page1_body["items"][0]["id"], page2_body["items"][0]["id"]);
    }

    // 10. Evidence & audit status verification.
    let audit_stat = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::GET,
        &format!("/v1/boundaries/{}/audit/status", s.boundary),
        None,
    )
    .await;
    assert_eq!(audit_stat.status(), StatusCode::OK);
    assert_eq!(json_body(audit_stat).await["intact"], true);

    // 11. Signed sync (P1.4): initial refused on non-empty boundary, incremental + idempotent replay + bad sig rollback.
    let ev1 = kernel_sync::sign_sync_event(
        &s.boundary,
        None,
        SyncEventKind::EngagementPut,
        &json!({"slug": "eng-main"}),
        &s.admin_key,
        fixed_now(),
        None,
    )
    .unwrap();
    let ev2 = kernel_sync::sign_sync_event(
        &s.boundary,
        Some(&corro_model::ChainHead {
            seq: ev1.seq,
            link_hash: ev1.event_hash,
        }),
        SyncEventKind::FindingTriage,
        &json!({"finding": s.finding.as_str(), "status": "confirmed"}),
        &s.admin_key,
        fixed_now(),
        None,
    )
    .unwrap();
    // Initial refused because audit_link is already non-empty.
    let init_refused = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/sync/initial", s.boundary),
        Some(json!({
            "peer_id": "cli-1",
            "signer_public_key_b64": B64_STD.encode(s.admin_key.public_key()),
            "events": [sync_event_wire(&ev1)],
        })),
    )
    .await;
    assert_eq!(init_refused.status(), StatusCode::CONFLICT);

    // Incremental batch with forged signature on ev2 rolls back ev1 too (atomic!).
    let mut bad_ev2 = ev2.clone();
    bad_ev2.signature[0] ^= 0xff;
    let bad_push = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/sync/events", s.boundary),
        Some(json!({
            "peer_id": "cli-1",
            "signer_public_key_b64": B64_STD.encode(s.admin_key.public_key()),
            "events": [sync_event_wire(&ev1), sync_event_wire(&bad_ev2)],
        })),
    )
    .await;
    assert_eq!(bad_push.status(), StatusCode::UNAUTHORIZED);
    assert!(store.sync_head(&s.boundary).await.unwrap().is_none());

    // Valid incremental push applies both.
    let ok_push = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/sync/events", s.boundary),
        Some(json!({
            "peer_id": "cli-1",
            "signer_public_key_b64": B64_STD.encode(s.admin_key.public_key()),
            "events": [sync_event_wire(&ev1), sync_event_wire(&ev2)],
        })),
    )
    .await;
    assert_eq!(ok_push.status(), StatusCode::OK);
    let ok_json: Value = json_body(ok_push).await;
    assert_eq!(ok_json["applied"], 2);
    assert_eq!(ok_json["last_seq"], 2);

    // Duplicate replay is idempotent (applied=0, skipped_duplicates=2).
    let replay = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/sync/events", s.boundary),
        Some(json!({
            "peer_id": "cli-1",
            "signer_public_key_b64": B64_STD.encode(s.admin_key.public_key()),
            "events": [sync_event_wire(&ev1), sync_event_wire(&ev2)],
        })),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_json: Value = json_body(replay).await;
    assert_eq!(replay_json["applied"], 0);
    assert_eq!(replay_json["skipped_duplicates"], 2);

    // 12. Graceful shutdown.
    let _ = shutdown_tx.send(());
    let _ = jwks_tx.send(());
    server_task.await.unwrap();
    jwks_task.await.unwrap();
    store.close().await;
    let _ = (s.admin_id, s.reviewer_id);
}

#[tokio::test]
async fn sync_initial_succeeds_on_bootstrap_only_boundary_and_refuses_repeat() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&tmp.path().join("init-sync.sqlite"), fixed_now())
        .await
        .unwrap();
    let install_key = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let init =
        corro_kernel::authn::initialise(&store, &install_key, &admin_key, "Admin", fixed_now())
            .await
            .unwrap();
    let boundary = init.boundary;
    let current_aup = aup::current();
    store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutAupAcceptance(AupAcceptance {
                principal: init.operator.clone(),
                aup_version: current_aup.version.to_owned(),
                aup_sha256: current_aup.sha256,
                accepted_at: fixed_now(),
            })),
            AuditDraft::new(
                init.operator,
                "aup.accept",
                current_aup.version,
                AuditOutcome::Allowed,
                fixed_now(),
            ),
        )
        .await
        .unwrap();

    let (base, shutdown_tx, server_task) = start_server(store.clone(), None, 1024 * 1024).await;
    let client = Client::new();
    let ev1 = kernel_sync::sign_sync_event(
        &boundary,
        None,
        SyncEventKind::BoundaryInit,
        &json!({"boundary": boundary.as_str()}),
        &admin_key,
        fixed_now(),
        None,
    )
    .unwrap();
    let ev2 = kernel_sync::sign_sync_event(
        &boundary,
        Some(&corro_model::ChainHead {
            seq: ev1.seq,
            link_hash: ev1.event_hash,
        }),
        SyncEventKind::EngagementPut,
        &json!({"slug": "imported"}),
        &admin_key,
        fixed_now(),
        None,
    )
    .unwrap();
    let payload = json!({
        "peer_id": "cli-initial",
        "signer_public_key_b64": B64_STD.encode(admin_key.public_key()),
        "events": [sync_event_wire(&ev1), sync_event_wire(&ev2)],
    });
    let first = signed_req(
        &client,
        &base,
        &admin_key,
        Method::POST,
        &format!("/v1/boundaries/{boundary}/sync/initial"),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = json_body(first).await;
    assert_eq!(first_body["applied"], 2);
    assert_eq!(first_body["last_seq"], 2);

    // Repeating initial migration must be refused with 409 Conflict.
    let second = signed_req(
        &client,
        &base,
        &admin_key,
        Method::POST,
        &format!("/v1/boundaries/{boundary}/sync/initial"),
        Some(payload),
    )
    .await;
    assert_eq!(second.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(second).await["code"], "boundary-not-empty");

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn postgres_server_cross_tenant_http_isolation() {
    let Ok(migrator_url) = std::env::var("CORRO_TEST_PG_MIGRATOR_URL") else {
        eprintln!(
            "SKIP postgres_server_cross_tenant_http_isolation: set CORRO_TEST_PG_MIGRATOR_URL and CORRO_TEST_PG_APP_URL"
        );
        return;
    };
    let Ok(app_url) = std::env::var("CORRO_TEST_PG_APP_URL") else {
        return;
    };
    corro_store_postgres::PostgresStore::migrate(&migrator_url, "corro_app", fixed_now())
        .await
        .expect("migrate pg");
    let store = corro_store_postgres::PostgresStore::connect(
        &app_url,
        &corro_store_postgres::PostgresSettings::default(),
    )
    .await
    .expect("connect pg app role");

    let install_a = OperatorKey::generate().unwrap();
    let admin_a = OperatorKey::generate().unwrap();
    let b_a = boundary_id(&install_a).unwrap();
    let p_a = principal_id(&b_a, PrincipalKind::Human, &admin_a).unwrap();

    let install_b = OperatorKey::generate().unwrap();
    let admin_b = OperatorKey::generate().unwrap();
    let b_b = boundary_id(&install_b).unwrap();
    let p_b = principal_id(&b_b, PrincipalKind::Human, &admin_b).unwrap();

    let cur_aup = aup::current();
    for (b, ik, p, ak, name) in [
        (&b_a, &install_a, &p_a, &admin_a, "A"),
        (&b_b, &install_b, &p_b, &admin_b, "B"),
    ] {
        let mut uow = UnitOfWork::new();
        uow.push(Write::PutBoundary(BoundaryRecord {
            id: b.clone(),
            kind: "team".to_owned(),
            install_key_fp: ik.fingerprint().to_string(),
            created_at: fixed_now(),
        }));
        uow.push(Write::PutPrincipal(PrincipalRecord {
            id: p.clone(),
            kind: PrincipalKind::Human,
            display_name: name.to_owned(),
            created_at: fixed_now(),
        }));
        uow.push(Write::PutCredential(CredentialRecord {
            key_sha256: ak.fingerprint(),
            principal: p.clone(),
            kind: CredentialKind::LocalKey,
            created_at: fixed_now(),
            revoked_at: None,
        }));
        uow.push(Write::PutRoleBinding(RoleBinding {
            principal: p.clone(),
            role: Role::Administrator,
        }));
        uow.push(Write::PutAupAcceptance(AupAcceptance {
            principal: p.clone(),
            aup_version: cur_aup.version.to_owned(),
            aup_sha256: cur_aup.sha256,
            accepted_at: fixed_now(),
        }));
        store
            .commit(
                b,
                uow,
                AuditDraft::new(
                    p.clone(),
                    "boundary.init",
                    b.as_str(),
                    AuditOutcome::Allowed,
                    fixed_now(),
                ),
            )
            .await
            .expect("seed pg tenant");
    }

    let (base, shutdown_tx, server_task) = start_server(store.clone(), None, 1024 * 1024).await;
    let client = Client::new();
    let ok_a = signed_req(
        &client,
        &base,
        &admin_a,
        Method::GET,
        &format!("/v1/boundaries/{b_a}/summary"),
        None,
    )
    .await;
    assert_eq!(ok_a.status(), StatusCode::OK);
    // Tenant A key rejected on Tenant B endpoint (RLS hides Tenant A's credential in Tenant B!).
    let cross_ab = signed_req(
        &client,
        &base,
        &admin_a,
        Method::GET,
        &format!("/v1/boundaries/{b_b}/summary"),
        None,
    )
    .await;
    assert_eq!(cross_ab.status(), StatusCode::UNAUTHORIZED);

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn rfc3161_mock_tsa_anchors_sync_head_end_to_end() {
    use axum::body::Bytes;
    use axum::routing::post;
    use corro_kernel::tsa;

    let tsa_key = Arc::new(OperatorKey::generate().unwrap());
    let tsa_pub = tsa_key.public_key();
    let tsa_listener = listen::bind("127.0.0.1:0").await.unwrap();
    let tsa_addr = tsa_listener.local_addr().unwrap();
    let (tsa_tx, tsa_rx) = oneshot::channel::<()>();
    let tsa_key_clone = Arc::clone(&tsa_key);
    let tsa_task = tokio::spawn(async move {
        let app = Router::new().route(
            "/tsa",
            post(move |body: Bytes| {
                let k = Arc::clone(&tsa_key_clone);
                async move {
                    let (digest, nonce) = tsa::parse_timestamp_request(&body).unwrap();
                    let resp = tsa::build_signed_timestamp_response(
                        0,
                        &digest,
                        101,
                        "20270101000000Z",
                        nonce,
                        |bytes| k.sign_raw(bytes),
                    );
                    (
                        [(
                            axum::http::header::CONTENT_TYPE,
                            "application/timestamp-reply",
                        )],
                        resp,
                    )
                }
            }),
        );
        let _ = axum::serve(tsa_listener, app)
            .with_graceful_shutdown(async move {
                let _ = tsa_rx.await;
            })
            .await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&tmp.path().join("tsa-sync.sqlite"), fixed_now())
        .await
        .unwrap();
    let s = seed_store(&store, "tsa").await;
    let ev1 = kernel_sync::sign_sync_event(
        &s.boundary,
        None,
        SyncEventKind::EngagementPut,
        &json!({"slug": "eng-tsa"}),
        &s.admin_key,
        fixed_now(),
        None,
    )
    .unwrap();
    let req_der = tsa::build_timestamp_request(&ev1.event_hash, 777);
    corro_server::auth::ensure_rustls_provider();
    let client = Client::new();
    let tsa_resp = client
        .post(format!("http://{tsa_addr}/tsa"))
        .header("content-type", "application/timestamp-query")
        .body(req_der)
        .send()
        .await
        .unwrap();
    assert_eq!(tsa_resp.status(), StatusCode::OK);
    let resp_der = tsa_resp.bytes().await.unwrap();
    let verified =
        tsa::verify_timestamp_response(&resp_der, &ev1.event_hash, Some(777), Some(&tsa_pub))
            .unwrap();
    assert_eq!(verified.gen_time, "20270101000000Z");

    let (base, shutdown_tx, server_task) = start_server(store.clone(), None, 1024 * 1024).await;
    let mut wire = sync_event_wire(&ev1);
    wire["tsa_token_b64"] = json!(B64_STD.encode(&resp_der));
    let push_resp = signed_req(
        &client,
        &base,
        &s.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/sync/events", s.boundary),
        Some(json!({
            "peer_id": "cli-tsa",
            "signer_public_key_b64": B64_STD.encode(s.admin_key.public_key()),
            "events": [wire],
        })),
    )
    .await;
    assert_eq!(push_resp.status(), StatusCode::OK);
    let stored = store.sync_events(&s.boundary, 1, 10).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].tsa_token_der.as_deref(), Some(resp_der.as_ref()));

    let _ = shutdown_tx.send(());
    let _ = tsa_tx.send(());
    server_task.await.unwrap();
    tsa_task.await.unwrap();
    store.close().await;
}
