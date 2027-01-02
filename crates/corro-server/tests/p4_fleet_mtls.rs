//! Isolated end-to-end Phase P4 tests:
//! 1. Mutual TLS gRPC fleet lifecycle (`corro.fleet.v1.FleetService`) using ephemeral `rcgen` CA
//!    on `127.0.0.1:0` (one-time token, untrusted cert rejection, signed telemetry, canary
//!    isolation, auto-halt on unhealthy heartbeat, healthy promotion, revocation, version floor).
//! 2. P4 HTTP `/v1/boundaries/{bnd}/...` routes (detections custody, correlation + poison-pill DLQ,
//!    response `applied != verified` + halt fence, cloud posture allowlist, legal hold -> erasure
//!    -> 7-year tombstone signed by configured signer).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use corro_kernel::aup;
use corro_kernel::identity::{OperatorKey, boundary_id, principal_id};
use corro_kernel::p4 as kp4;
use corro_model::hash::to_hex;
use corro_model::{
    AgentId, AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, PrincipalId,
    SEVEN_YEARS_SECONDS, UtcTimestamp, sha256,
};
use corro_server::auth::{ensure_rustls_provider, sign_http_request};
use corro_server::fleet_grpc::{
    EnrollRequest, EnrollResponse, FleetGrpcState, FleetTlsConfig, HeartbeatRequest,
    HeartbeatResponse, PATH_ENROLL, PATH_FETCH_UPDATE_OFFER, PATH_HEARTBEAT, PATH_SUBMIT_TELEMETRY,
    TelemetryRequest, TelemetryResponse, UpdateOfferRequest, UpdateOfferResponse,
    serve_mtls_listener,
};
use corro_server::{AppState, RouterOptions, build_router, listen};
use corro_store::{
    AupAcceptance, BoundaryRecord, CredentialKind, CredentialRecord, EngagementRecord,
    PrincipalKind, PrincipalRecord, Role, RoleBinding, Store, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tonic::client::Grpc;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
use tonic_prost::ProstCodec;

static MTLS_CLOCK_MICROS: AtomicI64 = AtomicI64::new(1_800_000_000 * 1_000_000);
static HTTP_CLOCK_MICROS: AtomicI64 = AtomicI64::new(1_800_000_000 * 1_000_000);

fn mtls_clock() -> UtcTimestamp {
    UtcTimestamp::from_unix_micros(MTLS_CLOCK_MICROS.load(Ordering::SeqCst)).unwrap()
}

fn http_clock() -> UtcTimestamp {
    UtcTimestamp::from_unix_micros(HTTP_CLOCK_MICROS.load(Ordering::SeqCst)).unwrap()
}

struct EphemeralPki {
    ca: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    c1_cert: Vec<u8>,
    c1_key: Vec<u8>,
    c2_cert: Vec<u8>,
    c2_key: Vec<u8>,
    rogue_cert: Vec<u8>,
    rogue_key: Vec<u8>,
}

fn make_ephemeral_pki() -> EphemeralPki {
    // CA
    let mut ca_params = CertificateParams::new(vec!["corro-test-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    // Server cert
    let srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    // Canary client cert
    let c1_params = CertificateParams::new(vec!["canary-1".to_owned()]).unwrap();
    let c1_key = KeyPair::generate().unwrap();
    let c1_cert = c1_params.signed_by(&c1_key, &ca_issuer).unwrap();

    // Prod client cert
    let c2_params = CertificateParams::new(vec!["prod-1".to_owned()]).unwrap();
    let c2_key = KeyPair::generate().unwrap();
    let c2_cert = c2_params.signed_by(&c2_key, &ca_issuer).unwrap();

    // Untrusted rogue client cert (self-signed, NOT signed by CA)
    let rogue_params = CertificateParams::new(vec!["rogue".to_owned()]).unwrap();
    let rogue_key = KeyPair::generate().unwrap();
    let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();

    EphemeralPki {
        ca: ca_pem,
        srv_cert: srv_cert.pem().into_bytes(),
        srv_key: srv_key.serialize_pem().into_bytes(),
        c1_cert: c1_cert.pem().into_bytes(),
        c1_key: c1_key.serialize_pem().into_bytes(),
        c2_cert: c2_cert.pem().into_bytes(),
        c2_key: c2_key.serialize_pem().into_bytes(),
        rogue_cert: rogue_cert.pem().into_bytes(),
        rogue_key: rogue_key.serialize_pem().into_bytes(),
    }
}

async fn connect_grpc(
    url: &str,
    ca_pem: &[u8],
    client_cert: &[u8],
    client_key: &[u8],
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    let tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(ca_pem))
        .identity(Identity::from_pem(client_cert, client_key));
    Endpoint::from_shared(url.to_owned())
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
}

struct TestEnv {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    base_url: String,
    bnd: BoundaryId,
    eng: EngagementId,
    admin_id: PrincipalId,
    admin_key: OperatorKey,
    rev_key: OperatorKey,
    tombstone_signer: Arc<OperatorKey>,
    update_signer: OperatorKey,
    clock: fn() -> UtcTimestamp,
    http_tx: Option<oneshot::Sender<()>>,
    grpc_tx: Option<oneshot::Sender<()>>,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(tx) = self.http_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.grpc_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn start_env(
    ca_pem: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    clock: fn() -> UtcTimestamp,
) -> (TestEnv, String) {
    ensure_rustls_provider();
    let now = clock();
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("p4.sqlite"), now)
        .await
        .unwrap();
    let install = OperatorKey::generate().unwrap();
    let admin_key = OperatorKey::generate().unwrap();
    let rev_key = OperatorKey::generate().unwrap();
    let tombstone_signer = Arc::new(OperatorKey::generate().unwrap());
    let update_signer = OperatorKey::generate().unwrap();
    let bnd = boundary_id(&install).unwrap();
    let admin_id = principal_id(&bnd, PrincipalKind::Human, &admin_key).unwrap();
    let rev_id = principal_id(&bnd, PrincipalKind::Human, &rev_key).unwrap();
    let eng = EngagementId::derive(&json!({"boundary": bnd, "slug": "p4-eng"})).unwrap();
    let cur = aup::current();
    let mut uow = UnitOfWork::new().with(Write::PutBoundary(BoundaryRecord {
        id: bnd.clone(),
        kind: "local".to_owned(),
        install_key_fp: install.fingerprint().to_string(),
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
    uow.push(Write::PutCredential(CredentialRecord {
        key_sha256: sha256(&tombstone_signer.public_key()),
        principal: admin_id.clone(),
        kind: CredentialKind::LocalKey,
        created_at: now,
        revoked_at: None,
    }));
    uow.push(Write::PutEngagement {
        record: EngagementRecord {
            id: eng.clone(),
            slug: "p4-eng".to_owned(),
            status: EngagementStatus::Active,
            version: 1,
            policy_jcs: "{}".to_owned(),
            policy_sha256: sha256(b"{}"),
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
                admin_id.clone(),
                "test.seed",
                bnd.as_str(),
                AuditOutcome::Allowed,
                now,
            ),
        )
        .await
        .unwrap();

    let mut state = AppState::new(store.clone(), None).unwrap();
    state.clock = clock;
    state.tombstone_signer = Some(Arc::clone(&tombstone_signer));
    state
        .trusted_update_keys
        .insert("rel-1".to_owned(), to_hex(&update_signer.public_key()));
    let app = build_router(state, &RouterOptions::default());
    let http_listener = listen::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let (http_tx, http_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(http_listener, app)
            .with_graceful_shutdown(async {
                let _ = http_rx.await;
            })
            .await;
    });

    let grpc_listener = listen::bind("127.0.0.1:0").await.unwrap();
    let grpc_port = grpc_listener.local_addr().unwrap().port();
    let (grpc_tx, grpc_rx) = oneshot::channel();
    let grpc_state = FleetGrpcState {
        store: store.clone(),
        boundary: bnd.clone(),
        service_actor: admin_id.clone(),
        clock,
    };
    let tls_cfg = FleetTlsConfig {
        server_cert_pem: srv_cert,
        server_key_pem: srv_key,
        client_ca_pem: ca_pem,
    };
    tokio::spawn(async move {
        let _ = serve_mtls_listener(grpc_listener, &tls_cfg, grpc_state, async {
            let _ = grpc_rx.await;
        })
        .await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let env = TestEnv {
        _dir: dir,
        store,
        base_url: format!("http://127.0.0.1:{http_port}"),
        bnd,
        eng,
        admin_id,
        admin_key,
        rev_key,
        tombstone_signer,
        update_signer,
        clock,
        http_tx: Some(http_tx),
        grpc_tx: Some(grpc_tx),
    };
    (env, format!("https://127.0.0.1:{grpc_port}"))
}

async fn signed_http(
    client: &Client,
    env: &TestEnv,
    key: &OperatorKey,
    method: Method,
    pq: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let raw = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let hdrs = sign_http_request(key, method.as_str(), pq, (env.clock)(), &raw);
    let mut req = client
        .request(method, format!("{}{pq}", env.base_url))
        .header("content-type", "application/json");
    for (k, v) in hdrs {
        req = req.header(k, v);
    }
    let resp = req.body(raw).send().await.unwrap();
    let status = resp.status();
    let raw_bytes = resp.bytes().await.unwrap_or_default();
    let val: Value = serde_json::from_slice(&raw_bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

async fn grpc_call<Req, Resp>(
    ch: &tonic::transport::Channel,
    path: &'static str,
    req: Req,
) -> Result<Resp, tonic::Status>
where
    Req: prost::Message + Send + Sync + 'static,
    Resp: prost::Message + Default + Send + Sync + 'static,
{
    let mut g = Grpc::new(ch.clone());
    g.ready()
        .await
        .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    Ok(g.unary(
        tonic::Request::new(req),
        PathAndQuery::from_static(path),
        ProstCodec::<Req, Resp>::default(),
    )
    .await?
    .into_inner())
}

#[tokio::test]
async fn p4_mtls_fleet_lifecycle_canary_autohalt_and_revocation() {
    let EphemeralPki {
        ca,
        srv_cert: srv_c,
        srv_key: srv_k,
        c1_cert: c1_c,
        c1_key: c1_k,
        c2_cert: c2_c,
        c2_key: c2_k,
        rogue_cert: rogue_c,
        rogue_key: rogue_k,
    } = make_ephemeral_pki();
    let (env, grpc_url) = start_env(ca.clone(), srv_c, srv_k, mtls_clock).await;
    let client = Client::new();

    // 1. Rogue self-signed client cert MUST fail mTLS handshake!
    let rogue_conn = connect_grpc(&grpc_url, &ca, &rogue_c, &rogue_k).await;
    if let Ok(ch) = rogue_conn {
        let res: Result<EnrollResponse, _> = grpc_call(
            &ch,
            PATH_ENROLL,
            EnrollRequest {
                token: "nope".to_owned(),
                version: "1.0.0".to_owned(),
                cert_serial: "ff".to_owned(),
                public_key_hex: "00".repeat(32),
            },
        )
        .await;
        assert!(res.is_err(), "untrusted client cert must be refused");
    }

    // 2. Issue one-time enrollment tokens via HTTP API (canary + prod).
    let (st, tok1_val) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/enroll-tokens", env.bnd),
        Some(json!({"agent_group": "canary", "ttl_seconds": 600})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{tok1_val}");
    let tok1 = tok1_val["one_time_token"].as_str().unwrap().to_owned();

    let (st, tok2_val) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/enroll-tokens", env.bnd),
        Some(json!({"agent_group": "prod", "ttl_seconds": 600})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tok2 = tok2_val["one_time_token"].as_str().unwrap().to_owned();

    // 3. Enroll canary and prod agents over strict mTLS.
    let c1_sign = OperatorKey::generate().unwrap();
    let c2_sign = OperatorKey::generate().unwrap();
    let ch1 = connect_grpc(&grpc_url, &ca, &c1_c, &c1_k).await.unwrap();
    let ch2 = connect_grpc(&grpc_url, &ca, &c2_c, &c2_k).await.unwrap();

    let e1: EnrollResponse = grpc_call(
        &ch1,
        PATH_ENROLL,
        EnrollRequest {
            token: tok1.clone(),
            version: "1.0.0".to_owned(),
            cert_serial: "01".to_owned(),
            public_key_hex: to_hex(&c1_sign.public_key()),
        },
    )
    .await
    .unwrap();
    assert_eq!(e1.agent_group, "canary");

    // Token replay MUST fail.
    let replay: Result<EnrollResponse, _> = grpc_call(
        &ch1,
        PATH_ENROLL,
        EnrollRequest {
            token: tok1,
            version: "1.0.0".to_owned(),
            cert_serial: "01b".to_owned(),
            public_key_hex: to_hex(&c1_sign.public_key()),
        },
    )
    .await;
    assert!(replay.is_err());

    let e2: EnrollResponse = grpc_call(
        &ch2,
        PATH_ENROLL,
        EnrollRequest {
            token: tok2,
            version: "1.0.0".to_owned(),
            cert_serial: "02".to_owned(),
            public_key_hex: to_hex(&c2_sign.public_key()),
        },
    )
    .await
    .unwrap();
    assert_eq!(e2.agent_group, "prod");

    // 4. Signed telemetry accepted; tampered rejected.
    let agt1 = AgentId::parse(&e1.agent_id).unwrap();
    let payload = r#"{"ok":true}"#;
    let dig = kp4::telemetry_digest(&agt1, 1, mtls_clock(), payload).unwrap();
    let sig = to_hex(&c1_sign.sign_raw(dig.as_bytes()));
    let tel: TelemetryResponse = grpc_call(
        &ch1,
        PATH_SUBMIT_TELEMETRY,
        TelemetryRequest {
            agent_id: e1.agent_id.clone(),
            seq: 1,
            payload_jcs: payload.to_owned(),
            signature_hex: sig.clone(),
            occurred_at: mtls_clock().to_string(),
        },
    )
    .await
    .unwrap();
    assert!(tel.telemetry_id.starts_with("tel-"));
    let tampered: Result<TelemetryResponse, _> = grpc_call(
        &ch1,
        PATH_SUBMIT_TELEMETRY,
        TelemetryRequest {
            agent_id: e1.agent_id.clone(),
            seq: 2,
            payload_jcs: payload.to_owned(),
            signature_hex: "00".repeat(64),
            occurred_at: mtls_clock().to_string(),
        },
    )
    .await;
    assert!(tampered.is_err());

    // 5. Register signed update manifest + reject untrusted key + create canary rollout.
    let rogue_signer = OperatorKey::generate().unwrap();
    let art = sha256(b"corro-agent-1.1.0");
    let upd_dig = kp4::update_manifest_digest("1.1.0", "rel-1", None, &art).unwrap();
    let (st_rogue, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/update-manifests", env.bnd),
        Some(json!({
            "version": "1.1.0",
            "key_id": "rogue-1",
            "artifact_sha256": art.to_string(),
            "signer_pubkey_hex": to_hex(&rogue_signer.public_key()),
            "signature_hex": to_hex(&rogue_signer.sign_raw(upd_dig.as_bytes())),
        })),
    )
    .await;
    assert_eq!(st_rogue, StatusCode::FORBIDDEN);
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/update-manifests", env.bnd),
        Some(json!({
            "version": "1.1.0",
            "key_id": "rel-1",
            "artifact_sha256": art.to_string(),
            "signer_pubkey_hex": to_hex(&env.update_signer.public_key()),
            "signature_hex": to_hex(&env.update_signer.sign_raw(upd_dig.as_bytes())),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, rol_val) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/rollouts", env.bnd),
        Some(json!({
            "current_version": "1.0.0",
            "target_version": "1.1.0",
            "version_floor": "1.0.0",
            "canary_groups": ["canary"],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let _rol_id = rol_val["id"].as_str().unwrap().to_owned();

    // Canary sees offer; prod does NOT during Canary phase!
    let o1: UpdateOfferResponse = grpc_call(
        &ch1,
        PATH_FETCH_UPDATE_OFFER,
        UpdateOfferRequest {
            agent_id: e1.agent_id.clone(),
            current_version: "1.0.0".to_owned(),
        },
    )
    .await
    .unwrap();
    assert!(o1.available && o1.version == "1.1.0");
    let o2: UpdateOfferResponse = grpc_call(
        &ch2,
        PATH_FETCH_UPDATE_OFFER,
        UpdateOfferRequest {
            agent_id: e2.agent_id.clone(),
            current_version: "1.0.0".to_owned(),
        },
    )
    .await
    .unwrap();
    assert!(!o2.available);

    // Unhealthy canary heartbeat auto-halts rollout!
    let hb: HeartbeatResponse = grpc_call(
        &ch1,
        PATH_HEARTBEAT,
        HeartbeatRequest {
            agent_id: e1.agent_id.clone(),
            version: "1.1.0".to_owned(),
            healthy: false,
            health_reason: "oom".to_owned(),
        },
    )
    .await
    .unwrap();
    assert_eq!(hb.rollout_state, "halted");

    // Version floor marks prod agent stale; canary still unhealthy so rol2 auto-halts on heartbeat.
    let (st, rol2_val) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/rollouts", env.bnd),
        Some(json!({
            "current_version": "1.0.0",
            "target_version": "1.1.0",
            "version_floor": "1.0.5",
            "canary_groups": ["canary"],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let _rol2_id = rol2_val["id"].as_str().unwrap().to_owned();
    let hb_stale: HeartbeatResponse = grpc_call(
        &ch2,
        PATH_HEARTBEAT,
        HeartbeatRequest {
            agent_id: e2.agent_id.clone(),
            version: "1.0.0".to_owned(),
            healthy: true,
            health_reason: String::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(hb_stale.status, "stale");
    assert!(!hb_stale.accepted);
    assert_eq!(hb_stale.rollout_state, "halted");

    // Advance clock 1s, report healthy canary on target version, create a fresh rollout rol3, and promote!
    MTLS_CLOCK_MICROS.fetch_add(1_000_000, Ordering::SeqCst);
    let _: HeartbeatResponse = grpc_call(
        &ch1,
        PATH_HEARTBEAT,
        HeartbeatRequest {
            agent_id: e1.agent_id.clone(),
            version: "1.1.0".to_owned(),
            healthy: true,
            health_reason: String::new(),
        },
    )
    .await
    .unwrap();
    let (st, rol3_val) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/rollouts", env.bnd),
        Some(json!({
            "current_version": "1.0.0",
            "target_version": "1.1.0",
            "version_floor": "1.0.5",
            "canary_groups": ["canary"],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let rol3_id = rol3_val["id"].as_str().unwrap().to_owned();
    let (st, prom) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!(
            "/v1/boundaries/{}/fleet/rollouts/{rol3_id}/promote",
            env.bnd
        ),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{prom}");
    assert_eq!(prom["state"], "promoted");

    // 6. Revoke canary cert -> subsequent heartbeat fails closed.
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/fleet/revocations", env.bnd),
        Some(json!({"agent_id": e1.agent_id, "reason": "rotate"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let revoked_hb: Result<HeartbeatResponse, _> = grpc_call(
        &ch1,
        PATH_HEARTBEAT,
        HeartbeatRequest {
            agent_id: e1.agent_id,
            version: "1.1.0".to_owned(),
            healthy: true,
            health_reason: String::new(),
        },
    )
    .await;
    assert!(revoked_hb.is_err());
}

#[tokio::test]
async fn p4_http_detections_response_cloud_and_data_governance() {
    let EphemeralPki {
        ca,
        srv_cert: srv_c,
        srv_key: srv_k,
        ..
    } = make_ephemeral_pki();
    let (env, _grpc_url) = start_env(ca, srv_c, srv_k, http_clock).await;
    let client = Client::new();

    // Detection + poison pill + correlation.
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/detections", env.bnd),
        Some(json!({
            "engagement_id": env.eng.as_str(),
            "source_event_id": "d1",
            "event_kind": "process.anomaly",
            "severity": "high",
            "payload": {"correlation_key": "k1"},
            "occurred_at": http_clock().to_string(),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/detections", env.bnd),
        Some(json!({
            "engagement_id": env.eng.as_str(),
            "source_event_id": "d-poison",
            "event_kind": "poison.malformed",
            "severity": "low",
            "payload": {},
            "occurred_at": http_clock().to_string(),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, corr) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/incidents", env.bnd),
        Some(json!({"engagement_id": env.eng.as_str(), "storm_limit": 50})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{corr}");
    assert_eq!(corr["processed"], 1);
    assert_eq!(corr["dead_lettered"], 1);

    // Response propose -> reviewer approve -> apply (`verified: false`) -> verify -> confirmed.
    let (st, prop) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/responses", env.bnd),
        Some(json!({
            "engagement_id": env.eng.as_str(),
            "action_kind": "quarantine-artifact-fixture",
            "target_ref": "art-1",
            "reversal_params": {"restore": true},
            "blast_radius": "single-fixture",
            "reversibility": "reversible",
            "idempotency_key": "http-op-1",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let oid = prop["id"].as_str().unwrap();
    let (st, _) = signed_http(
        &client,
        &env,
        &env.rev_key,
        Method::POST,
        &format!("/v1/boundaries/{}/responses/{oid}/approve", env.bnd),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, applied) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/responses/{oid}/apply", env.bnd),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(applied["state"], "applied");
    assert_eq!(applied["verified"], false);
    let (st, ver) = signed_http(
        &client,
        &env,
        &env.rev_key,
        Method::POST,
        &format!("/v1/boundaries/{}/responses/{oid}/verify", env.bnd),
        Some(json!({"outcome": "confirmed", "detail": "probe ok"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver["state"], "verified");

    // Cloud posture rejects write op, accepts read-only op.
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/cloud/posture", env.bnd),
        Some(json!({
            "engagement_id": env.eng.as_str(),
            "provider": "aws-fixture",
            "operation_name": "delete_vpc",
            "snapshot": {},
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, cp) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/cloud/posture", env.bnd),
        Some(json!({
            "engagement_id": env.eng.as_str(),
            "provider": "aws-fixture",
            "operation_name": "read_storage_encryption",
            "snapshot": {"coverage": "complete", "resources": [{"id": "bkt-1", "encrypted": true}]},
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cp}");
    assert_eq!(cp["coverage_status"], "complete");

    // Legal hold blocks erasure; release permits projection-only erasure; 7y expiry works.
    let (st, hold) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/governance/holds", env.bnd),
        Some(
            json!({"subject_kind": "engagement", "subject_id": env.eng.as_str(), "reason": "hold"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let hid = hold["id"].as_str().unwrap();
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/governance/erasure", env.bnd),
        Some(json!({"subject_kind": "engagement", "subject_id": env.eng.as_str()})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/governance/holds/{hid}/release", env.bnd),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, erased) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/governance/erasure", env.bnd),
        Some(json!({"subject_kind": "engagement", "subject_id": env.eng.as_str()})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{erased}");
    assert_eq!(erased["state"], "completed");

    // Advance clock > 7 years and expire evidence chain with configured tombstone signer.
    let old_cutoff = http_clock().to_string();
    HTTP_CLOCK_MICROS.store(
        http_clock().unix_micros() + (SEVEN_YEARS_SECONDS + 100) * 1_000_000,
        Ordering::SeqCst,
    );
    let (st, exp) = signed_http(
        &client,
        &env,
        &env.admin_key,
        Method::POST,
        &format!("/v1/boundaries/{}/governance/chain-expiry", env.bnd),
        Some(json!({
            "chain_kind": "evidence",
            "engagement_id": env.eng.as_str(),
            "cutoff_at": old_cutoff,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exp}");
    let tbs = env.store.chain_tombstones(&env.bnd).await.unwrap();
    let cps = env.store.expiry_checkpoints(&env.bnd).await.unwrap();
    let mut trusted = std::collections::BTreeSet::new();
    trusted.insert(to_hex(&env.tombstone_signer.public_key()));
    assert!(kp4::verify_tombstone_and_checkpoint(
        &tbs[0], &cps[0], &trusted
    ));
    let _ = env.admin_id;
}
