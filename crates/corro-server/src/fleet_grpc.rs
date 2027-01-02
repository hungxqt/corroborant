//! Mutual TLS gRPC fleet service (`corro.fleet.v1.FleetService`, `P4.1`, `C17`, `INV-75..77`).
//!
//! Uses `tonic` (`tls-ring`), `tonic-prost`, and `prost::Message` without requiring `protoc`.
//! Reuses `crate::listen::bind` so `xtask lint-sources` stays strictly unchanged.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::http::{Request as HttpRequest, Response as HttpResponse};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::p4::{self as kernel_p4, EnrollAgentInput, TelemetryEnvelope};
use corro_model::{
    AgentId, AgentStatus, AuditOutcome, BoundaryId, Digest32, PrincipalId, RolloutState,
    UtcTimestamp, is_version_below_floor, is_version_downgrade, redact_text, sha256,
};
use corro_store::{Store, UnitOfWork, Write};
use tonic::body::Body;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tonic_prost::ProstCodec;

/// Fully qualified gRPC service name.
pub const SERVICE_NAME: &str = "corro.fleet.v1.FleetService";
/// Enroll RPC path.
pub const PATH_ENROLL: &str = "/corro.fleet.v1.FleetService/Enroll";
/// Heartbeat RPC path.
pub const PATH_HEARTBEAT: &str = "/corro.fleet.v1.FleetService/Heartbeat";
/// SubmitTelemetry RPC path.
pub const PATH_SUBMIT_TELEMETRY: &str = "/corro.fleet.v1.FleetService/SubmitTelemetry";
/// FetchUpdateOffer RPC path.
pub const PATH_FETCH_UPDATE_OFFER: &str = "/corro.fleet.v1.FleetService/FetchUpdateOffer";

/// Wire message: EnrollRequest.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EnrollRequest {
    /// Raw one-time token secret.
    #[prost(string, tag = "1")]
    pub token: String,
    /// Agent SemVer version.
    #[prost(string, tag = "2")]
    pub version: String,
    /// Client certificate serial hex.
    #[prost(string, tag = "3")]
    pub cert_serial: String,
    /// Ed25519 telemetry-signing public key hex.
    #[prost(string, tag = "4")]
    pub public_key_hex: String,
}

/// Wire message: EnrollResponse.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EnrollResponse {
    /// Agent identifier (`agt-…`).
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Agent rollout group.
    #[prost(string, tag = "2")]
    pub agent_group: String,
    /// Status.
    #[prost(string, tag = "3")]
    pub status: String,
}

/// Wire message: HeartbeatRequest.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HeartbeatRequest {
    /// Agent identifier.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Current version.
    #[prost(string, tag = "2")]
    pub version: String,
    /// Health beacon.
    #[prost(bool, tag = "3")]
    pub healthy: bool,
    /// Optional unhealthy reason.
    #[prost(string, tag = "4")]
    pub health_reason: String,
}

/// Wire message: HeartbeatResponse.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HeartbeatResponse {
    /// Accepted flag.
    #[prost(bool, tag = "1")]
    pub accepted: bool,
    /// Current status.
    #[prost(string, tag = "2")]
    pub status: String,
    /// Active rollout state.
    #[prost(string, tag = "3")]
    pub rollout_state: String,
}

/// Wire message: TelemetryRequest.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct TelemetryRequest {
    /// Agent identifier.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Strictly increasing per-agent sequence.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    /// Canonical JSON payload.
    #[prost(string, tag = "3")]
    pub payload_jcs: String,
    /// Ed25519 signature hex.
    #[prost(string, tag = "4")]
    pub signature_hex: String,
    /// Occurrence timestamp (RFC 3339 canonical UTC).
    #[prost(string, tag = "5")]
    pub occurred_at: String,
}

/// Wire message: TelemetryResponse.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct TelemetryResponse {
    /// Stored telemetry identifier (`tel-…`).
    #[prost(string, tag = "1")]
    pub telemetry_id: String,
}

/// Wire message: UpdateOfferRequest.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdateOfferRequest {
    /// Agent identifier.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Agent current SemVer version.
    #[prost(string, tag = "2")]
    pub current_version: String,
}

/// Wire message: UpdateOfferResponse.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdateOfferResponse {
    /// Available flag.
    #[prost(bool, tag = "1")]
    pub available: bool,
    /// Target version.
    #[prost(string, tag = "2")]
    pub version: String,
    /// Key ID.
    #[prost(string, tag = "3")]
    pub key_id: String,
    /// Previous key ID during rotation.
    #[prost(string, tag = "4")]
    pub previous_key_id: String,
    /// Artifact SHA-256.
    #[prost(string, tag = "5")]
    pub artifact_sha256: String,
    /// Signer public key hex.
    #[prost(string, tag = "6")]
    pub signer_pubkey_hex: String,
    /// Signature hex.
    #[prost(string, tag = "7")]
    pub signature_hex: String,
}

/// Shared state for the fleet gRPC mTLS service.
#[derive(Clone)]
pub struct FleetGrpcState<S> {
    /// Storage backend.
    pub store: S,
    /// Tenant boundary served by this fleet listener.
    pub boundary: BoundaryId,
    /// Audit principal recorded for machine fleet ingestion.
    pub service_actor: PrincipalId,
    /// Wall clock (injectable in tests).
    pub clock: fn() -> UtcTimestamp,
}

/// Tonic gRPC service implementing `corro.fleet.v1.FleetService`.
#[derive(Clone)]
pub struct FleetGrpcService<S> {
    state: Arc<FleetGrpcState<S>>,
}

impl<S: Store + Clone + Send + Sync + 'static> FleetGrpcService<S> {
    /// Constructs a new service wrapper.
    pub fn new(state: FleetGrpcState<S>) -> Self {
        Self {
            state: Arc::new(state),
        }
    }
}

impl<S> NamedService for FleetGrpcService<S> {
    const NAME: &'static str = SERVICE_NAME;
}

fn peer_cert_fingerprint<T>(req: &Request<T>) -> Result<Digest32, Status> {
    let info = req
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()
        .ok_or_else(|| Status::unauthenticated("mTLS client certificate required"))?;
    let certs = info
        .peer_certs()
        .ok_or_else(|| Status::unauthenticated("missing client TLS certificate"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| Status::unauthenticated("empty client TLS certificate chain"))?;
    Ok(sha256(leaf.as_ref()))
}

struct HandlerSvc<S, F>(Arc<FleetGrpcState<S>>, F);

impl<S: Store + Clone + Send + Sync + 'static> UnaryService<EnrollRequest> for HandlerSvc<S, fn()> {
    type Response = EnrollResponse;
    type Future = Pin<Box<dyn Future<Output = Result<Response<EnrollResponse>, Status>> + Send>>;

    fn call(&mut self, req: Request<EnrollRequest>) -> Self::Future {
        let state = Arc::clone(&self.0);
        Box::pin(async move {
            let cert_fp = peer_cert_fingerprint(&req)?;
            let body = req.into_inner();
            let now = (state.clock)();
            let plans = state
                .store
                .rollout_plans(&state.boundary)
                .await
                .map_err(|_| Status::internal("failed loading rollout plans"))?;
            let floor = plans.last().map(|p| p.version_floor.as_str());
            let agent = kernel_p4::enroll_agent(
                &state.store,
                &state.boundary,
                &state.service_actor,
                EnrollAgentInput {
                    raw_token: &body.token,
                    version: &body.version,
                    version_floor: floor,
                    cert_serial: &body.cert_serial,
                    cert_fingerprint: cert_fp,
                    public_key_hex: &body.public_key_hex,
                },
                now,
            )
            .await
            .map_err(|e| Status::permission_denied(redact_text(&e.to_string())))?;
            Ok(Response::new(EnrollResponse {
                agent_id: agent.id.as_str().to_owned(),
                agent_group: agent.agent_group,
                status: agent.status.as_str().to_owned(),
            }))
        })
    }
}

struct HeartbeatSvc<S>(Arc<FleetGrpcState<S>>);

impl<S: Store + Clone + Send + Sync + 'static> UnaryService<HeartbeatRequest> for HeartbeatSvc<S> {
    type Response = HeartbeatResponse;
    type Future = Pin<Box<dyn Future<Output = Result<Response<HeartbeatResponse>, Status>> + Send>>;

    fn call(&mut self, req: Request<HeartbeatRequest>) -> Self::Future {
        let state = Arc::clone(&self.0);
        Box::pin(async move {
            let cert_fp = peer_cert_fingerprint(&req)?;
            let body = req.into_inner();
            let now = (state.clock)();
            let agent_id = AgentId::parse(&body.agent_id)
                .map_err(|_| Status::invalid_argument("malformed agent_id"))?;
            let Some(mut agent) = state
                .store
                .agent(&state.boundary, &agent_id)
                .await
                .map_err(|_| Status::internal("failed loading agent"))?
            else {
                return Err(Status::unauthenticated("unknown agent"));
            };
            if agent.cert_fingerprint != cert_fp {
                return Err(Status::unauthenticated("peer cert fingerprint mismatch"));
            }
            let revocations = state
                .store
                .agent_revocations(&state.boundary)
                .await
                .map_err(|_| Status::internal("failed loading revocations"))?;
            if agent.status == AgentStatus::Revoked
                || revocations.iter().any(|r| r.cert_fingerprint == cert_fp)
            {
                return Err(Status::permission_denied("agent certificate revoked"));
            }
            if is_version_below_floor(&body.version, "0.0.0").is_none() {
                return Err(Status::invalid_argument("invalid agent SemVer version"));
            }
            let plans = state
                .store
                .rollout_plans(&state.boundary)
                .await
                .map_err(|e| Status::internal(redact_text(&e.to_string())))?;
            let mut rollout_state = String::new();
            if let Some(plan) = plans.last() {
                rollout_state = plan.state.as_str().to_owned();
                if matches!(
                    is_version_below_floor(&body.version, &plan.version_floor),
                    Some(true)
                ) {
                    agent.status = AgentStatus::Stale;
                }
            }
            agent.version = body.version;
            agent.healthy = body.healthy;
            agent.health_reason = if body.health_reason.is_empty() {
                None
            } else {
                Some(redact_text(&body.health_reason))
            };
            agent.last_heartbeat_at = now;
            let audit = AuditBuilder::new(
                &state.service_actor,
                "fleet.agent.heartbeat",
                agent.id.as_str(),
                AuditOutcome::Recorded,
                now,
            )
            .build();
            state
                .store
                .commit(
                    &state.boundary,
                    UnitOfWork::new().with(Write::UpsertAgent(agent.clone())),
                    audit,
                )
                .await
                .map_err(|_| Status::internal("failed persisting heartbeat"))?;

            if let Some(plan) = plans.last() {
                let updated = kernel_p4::evaluate_rollout_health(
                    &state.store,
                    &state.boundary,
                    &state.service_actor,
                    &plan.id,
                    now,
                )
                .await
                .map_err(|_| Status::internal("failed evaluating rollout health"))?;
                rollout_state = updated.state.as_str().to_owned();
            }
            Ok(Response::new(HeartbeatResponse {
                accepted: agent.status == AgentStatus::Active,
                status: agent.status.as_str().to_owned(),
                rollout_state,
            }))
        })
    }
}

struct TelemetrySvc<S>(Arc<FleetGrpcState<S>>);

impl<S: Store + Clone + Send + Sync + 'static> UnaryService<TelemetryRequest> for TelemetrySvc<S> {
    type Response = TelemetryResponse;
    type Future = Pin<Box<dyn Future<Output = Result<Response<TelemetryResponse>, Status>> + Send>>;

    fn call(&mut self, req: Request<TelemetryRequest>) -> Self::Future {
        let state = Arc::clone(&self.0);
        Box::pin(async move {
            let cert_fp = peer_cert_fingerprint(&req)?;
            let body = req.into_inner();
            let now = (state.clock)();
            let agent_id = AgentId::parse(&body.agent_id)
                .map_err(|_| Status::invalid_argument("malformed agent_id"))?;
            let occurred_at = UtcTimestamp::parse_canonical(&body.occurred_at)
                .map_err(|_| Status::invalid_argument("invalid occurred_at timestamp"))?;
            let rec = kernel_p4::verify_and_record_telemetry(
                &state.store,
                &state.boundary,
                &state.service_actor,
                TelemetryEnvelope {
                    agent_id: &agent_id,
                    peer_cert_fp: &cert_fp,
                    seq: body.seq,
                    payload_jcs: &body.payload_jcs,
                    signature_hex: &body.signature_hex,
                    occurred_at,
                },
                now,
            )
            .await
            .map_err(|e| Status::permission_denied(redact_text(&e.to_string())))?;
            Ok(Response::new(TelemetryResponse {
                telemetry_id: rec.id.as_str().to_owned(),
            }))
        })
    }
}

struct OfferSvc<S>(Arc<FleetGrpcState<S>>);

impl<S: Store + Clone + Send + Sync + 'static> UnaryService<UpdateOfferRequest> for OfferSvc<S> {
    type Response = UpdateOfferResponse;
    type Future =
        Pin<Box<dyn Future<Output = Result<Response<UpdateOfferResponse>, Status>> + Send>>;

    fn call(&mut self, req: Request<UpdateOfferRequest>) -> Self::Future {
        let state = Arc::clone(&self.0);
        Box::pin(async move {
            let cert_fp = peer_cert_fingerprint(&req)?;
            let body = req.into_inner();
            let agent_id = AgentId::parse(&body.agent_id)
                .map_err(|_| Status::invalid_argument("malformed agent_id"))?;
            let Some(agent) = state
                .store
                .agent(&state.boundary, &agent_id)
                .await
                .map_err(|_| Status::internal("failed loading agent"))?
            else {
                return Err(Status::unauthenticated("unknown agent"));
            };
            let revocations = state
                .store
                .agent_revocations(&state.boundary)
                .await
                .map_err(|e| Status::internal(redact_text(&e.to_string())))?;
            if agent.cert_fingerprint != cert_fp
                || agent.status != AgentStatus::Active
                || revocations
                    .iter()
                    .any(|r| r.cert_fingerprint == cert_fp || r.cert_serial == agent.cert_serial)
            {
                return Err(Status::permission_denied("agent unauthorized or revoked"));
            }
            let none = Response::new(UpdateOfferResponse::default());
            let plans = state
                .store
                .rollout_plans(&state.boundary)
                .await
                .map_err(|e| Status::internal(redact_text(&e.to_string())))?;
            let Some(plan) = plans.last() else {
                return Ok(none);
            };
            // Halted/Paused rollouts never offer updates; Canary offers strictly to canary groups (INV-77).
            if matches!(plan.state, RolloutState::Halted | RolloutState::Paused) {
                return Ok(none);
            }
            if plan.state == RolloutState::Canary {
                let groups: Vec<String> =
                    serde_json::from_str(&plan.canary_groups_jcs).unwrap_or_default();
                if !groups.contains(&agent.agent_group) {
                    return Ok(none);
                }
            }
            if body.current_version == plan.target_version
                || matches!(
                    is_version_downgrade(&body.current_version, &plan.target_version),
                    Some(true) | None
                )
            {
                return Ok(none);
            }
            let manifests = state
                .store
                .update_manifests(&state.boundary)
                .await
                .map_err(|e| Status::internal(redact_text(&e.to_string())))?;
            let Some(mf) = manifests
                .into_iter()
                .find(|m| m.version == plan.target_version)
            else {
                return Ok(none);
            };
            let audit = AuditBuilder::new(
                &state.service_actor,
                "fleet.update.offer",
                agent.id.as_str(),
                AuditOutcome::Allowed,
                (state.clock)(),
            )
            .detail("version", mf.version.as_str())
            .detail("key_id", mf.key_id.as_str())
            .build();
            state
                .store
                .append_audit(&state.boundary, audit)
                .await
                .map_err(|_| Status::internal("failed appending update offer audit"))?;
            Ok(Response::new(UpdateOfferResponse {
                available: true,
                version: mf.version,
                key_id: mf.key_id,
                previous_key_id: mf.previous_key_id.unwrap_or_default(),
                artifact_sha256: mf.artifact_sha256.to_string(),
                signer_pubkey_hex: mf.signer_pubkey_hex,
                signature_hex: mf.signature_hex,
            }))
        })
    }
}

impl<S: Store + Clone + Send + Sync + 'static> tower::Service<HttpRequest<Body>>
    for FleetGrpcService<S>
{
    type Response = HttpResponse<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse<Body>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<Body>) -> Self::Future {
        let state = Arc::clone(&self.state);
        match req.uri().path() {
            PATH_ENROLL => Box::pin(async move {
                let mut grpc = Grpc::new(ProstCodec::<EnrollResponse, EnrollRequest>::default());
                Ok(grpc.unary(HandlerSvc(state, (|| {}) as fn()), req).await)
            }),
            PATH_HEARTBEAT => Box::pin(async move {
                let mut grpc =
                    Grpc::new(ProstCodec::<HeartbeatResponse, HeartbeatRequest>::default());
                Ok(grpc.unary(HeartbeatSvc(state), req).await)
            }),
            PATH_SUBMIT_TELEMETRY => Box::pin(async move {
                let mut grpc =
                    Grpc::new(ProstCodec::<TelemetryResponse, TelemetryRequest>::default());
                Ok(grpc.unary(TelemetrySvc(state), req).await)
            }),
            PATH_FETCH_UPDATE_OFFER => Box::pin(async move {
                let mut grpc =
                    Grpc::new(ProstCodec::<UpdateOfferResponse, UpdateOfferRequest>::default());
                Ok(grpc.unary(OfferSvc(state), req).await)
            }),
            _ => {
                Box::pin(async move { Ok(Status::unimplemented("unknown fleet RPC").into_http()) })
            }
        }
    }
}

/// Mutual TLS configuration for the fleet gRPC listener.
#[derive(Debug, Clone)]
pub struct FleetTlsConfig {
    /// Server certificate PEM bytes.
    pub server_cert_pem: Vec<u8>,
    /// Server private key PEM bytes.
    pub server_key_pem: Vec<u8>,
    /// Client CA root PEM bytes (mandatory mutual TLS).
    pub client_ca_pem: Vec<u8>,
}

/// Serves `corro.fleet.v1.FleetService` over strict mTLS using `crate::listen::bind`.
pub async fn serve_mtls<S, F>(
    bind_addr: &str,
    tls: &FleetTlsConfig,
    state: FleetGrpcState<S>,
    shutdown: F,
) -> Result<(), String>
where
    S: Store + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let listener = crate::listen::bind(bind_addr)
        .await
        .map_err(|e| format!("cannot bind fleet gRPC listener: {e}"))?;
    serve_mtls_listener(listener, tls, state, shutdown).await
}

/// Serves `corro.fleet.v1.FleetService` over strict mTLS on an already-bound listener
/// (supports ephemeral `127.0.0.1:0` test listeners).
pub async fn serve_mtls_listener<S, F>(
    listener: crate::listen::BoundListener,
    tls: &FleetTlsConfig,
    state: FleetGrpcState<S>,
    shutdown: F,
) -> Result<(), String>
where
    S: Store + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    crate::auth::ensure_rustls_provider();
    let incoming = crate::listen::into_incoming(listener);
    let server_tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            &tls.server_cert_pem,
            &tls.server_key_pem,
        ))
        .client_ca_root(Certificate::from_pem(&tls.client_ca_pem))
        .client_auth_optional(false);
    Server::builder()
        .timeout(std::time::Duration::from_secs(30))
        .tls_config(server_tls)
        .map_err(|e| format!("invalid fleet TLS config: {e}"))?
        .add_service(FleetGrpcService::new(state))
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
        .map_err(|e| format!("fleet gRPC server error: {e}"))
}
