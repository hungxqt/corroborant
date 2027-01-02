//! Phase P4 HTTP/JSON API routes (`P4.1`–`P4.5`): fleet management, runtime
//! detections & incidents, governed defensive responses, read-only cloud posture,
//! legal holds, data export, projection-only erasure, and 7-year chain expiry.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use corro_kernel::authz::Operation;
use corro_kernel::p4::{
    self as kp4, IngestDetectionInput, ProposeResponseInput, ResponseVerificationOutcome,
};
use corro_model::{
    AgentId, ChainKind, DEFAULT_CORRELATION_STORM_LIMIT, IncidentId, IncidentState,
    ResponseActionKind, ResponseBlastRadius, ResponseOpId, ResponseReversibility, RolloutPlanId,
    SignalSeverity, UpdateManifestId, UtcTimestamp, sha256,
};
use corro_store::{Store, UnitOfWork, UpdateManifestRecord, WorkQueue, Write};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::routes::{
    AppState, AuthzRequest, parse_boundary, parse_engagement, parse_json, require_authz,
};

pub(crate) fn merge_p4_routes<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    router: Router<AppState<S>>,
) -> Router<AppState<S>> {
    router
        .route("/v1/boundaries/{bnd}/fleet/agents", get(list_agents::<S>))
        .route(
            "/v1/boundaries/{bnd}/fleet/enroll-tokens",
            post(issue_enroll_token::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/fleet/revocations",
            post(revoke_agent::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/fleet/rollouts",
            get(list_rollouts::<S>).post(create_rollout::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/fleet/rollouts/{id}/promote",
            post(promote_rollout_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/fleet/update-manifests",
            post(register_update_manifest::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/detections",
            get(list_detections::<S>).post(ingest_detection_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/incidents",
            get(list_incidents::<S>).post(correlate_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/incidents/{id}/events",
            get(list_incident_events::<S>).post(transition_incident_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/responses",
            get(list_responses::<S>).post(propose_response_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/responses/{id}/approve",
            post(approve_response_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/responses/{id}/apply",
            post(apply_response_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/responses/{id}/verify",
            post(verify_response_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/responses/{id}/rollback",
            post(rollback_response_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/responses/halt",
            post(halt_response_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/cloud/posture",
            get(list_cloud_snapshots::<S>).post(evaluate_cloud_posture_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/holds",
            get(list_holds::<S>).post(place_hold_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/holds/{id}/release",
            post(release_hold_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/exports",
            post(export_subject_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/erasure",
            post(erasure_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/chain-expiry",
            post(chain_expiry_route::<S>),
        )
}

async fn list_agents<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .agents(&boundary)
        .await?
        .into_iter()
        .map(|a| {
            json!({
                "id": a.id,
                "agent_group": a.agent_group,
                "version": a.version,
                "status": a.status.as_str(),
                "healthy": a.healthy,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct IssueTokenReq {
    agent_group: String,
    #[serde(default = "default_ttl")]
    ttl_seconds: i64,
}
const fn default_ttl() -> i64 {
    600
}

async fn issue_enroll_token<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: IssueTokenReq = parse_json(&body)?;
    let (rec, secret) =
        kp4::issue_enrollment_token(&state.store, &authz, &req.agent_group, req.ttl_seconds, now)
            .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "agent_group": rec.agent_group,
            "expires_at": rec.expires_at.to_string(),
            "one_time_token": secret,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct RevokeAgentReq {
    agent_id: String,
    reason: String,
}

async fn revoke_agent<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: RevokeAgentReq = parse_json(&body)?;
    let aid = AgentId::parse(&req.agent_id)
        .map_err(|_| ApiError::bad_request("invalid-agent-id", &req.agent_id))?;
    let rev = kp4::revoke_agent_certificate(&state.store, &authz, &aid, &req.reason, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": rev.id, "agent_id": rev.agent_id })),
    ))
}

async fn list_rollouts<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .rollout_plans(&boundary)
        .await?
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "target_version": p.target_version,
                "version_floor": p.version_floor,
                "state": p.state.as_str(),
                "halt_reason": p.halt_reason,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CreateRolloutReq {
    current_version: String,
    target_version: String,
    version_floor: String,
    canary_groups: Vec<String>,
}

async fn create_rollout<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CreateRolloutReq = parse_json(&body)?;
    let plan = kp4::create_rollout_plan(
        &state.store,
        &authz,
        &req.current_version,
        &req.target_version,
        &req.version_floor,
        &req.canary_groups,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": plan.id, "state": plan.state.as_str() })),
    ))
}

async fn promote_rollout_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let plan_id =
        RolloutPlanId::parse(&id).map_err(|_| ApiError::bad_request("invalid-rollout-id", &id))?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let plan = kp4::promote_rollout(&state.store, &authz, &plan_id, now).await?;
    Ok(Json(json!({ "id": plan.id, "state": plan.state.as_str() })))
}

#[derive(Debug, Deserialize)]
struct RegisterManifestReq {
    version: String,
    key_id: String,
    previous_key_id: Option<String>,
    artifact_sha256: String,
    signer_pubkey_hex: String,
    signature_hex: String,
}

async fn register_update_manifest<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: RegisterManifestReq = parse_json(&body)?;
    let artifact_sha256 = corro_model::Digest32::parse(&req.artifact_sha256)
        .map_err(|e| ApiError::bad_request("invalid-digest", e.to_string()))?;
    let id = UpdateManifestId::derive(&json!({
        "boundary": boundary,
        "version": req.version,
    }))
    .map_err(|e| ApiError::bad_request("invalid-manifest-id", e.to_string()))?;
    let rec = UpdateManifestRecord {
        id: id.clone(),
        version: req.version,
        key_id: req.key_id,
        previous_key_id: req.previous_key_id,
        artifact_sha256,
        payload_jcs: "{}".to_owned(),
        signature_hex: req.signature_hex,
        signer_pubkey_hex: req.signer_pubkey_hex,
        created_at: now,
    };
    // P5-F01: verify against server-configured trust root and latest stored version floor (fail closed if empty).
    let Some(trusted_hex) = state.trusted_update_keys.get(&rec.key_id) else {
        return Err(ApiError::forbidden(
            "untrusted-update-signer",
            "no server-configured trusted update key for key_id",
        ));
    };
    if trusted_hex != &rec.signer_pubkey_hex {
        return Err(ApiError::forbidden(
            "update-signer-key-mismatch",
            "manifest signer key does not match server trust root",
        ));
    }
    let existing_manifests = state.store.update_manifests(&boundary).await?;
    let current_floor = existing_manifests
        .iter()
        .map(|m| m.version.as_str())
        // `is_version_downgrade(b, a)` returns `Some(a < b)`.
        .max_by(|a, b| match corro_model::is_version_downgrade(b, a) {
            Some(true) => std::cmp::Ordering::Less,
            Some(false) if a != b => std::cmp::Ordering::Greater,
            _ => a.cmp(b),
        })
        .unwrap_or("0.0.0");
    kp4::verify_update_manifest(current_floor, &state.trusted_update_keys, &rec)?;
    let audit = corro_kernel::audit::AuditBuilder::new(
        authz.principal(),
        "fleet.manifest.register",
        id.as_str(),
        corro_model::AuditOutcome::Allowed,
        now,
    )
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutUpdateManifest(rec)),
            audit,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Debug, Deserialize)]
struct EngagementQuery {
    engagement_id: String,
}

async fn list_detections<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    axum::extract::Query(q): axum::extract::Query<EngagementQuery>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let eng = parse_engagement(&q.engagement_id)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .detections(&boundary, &eng)
        .await?
        .into_iter()
        .map(|d| {
            json!({
                "id": d.id,
                "source_event_id": d.source_event_id,
                "event_kind": d.event_kind,
                "severity": d.severity.as_str(),
                "evidence_seq": d.evidence_seq,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct IngestDetectionReq {
    engagement_id: String,
    agent_id: Option<String>,
    source_event_id: String,
    event_kind: String,
    severity: String,
    payload: Value,
    occurred_at: String,
}

async fn ingest_detection_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::EngagementCreate,
            enforce_aup: true,
        },
    )
    .await?;
    let req: IngestDetectionReq = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let agent_id = req
        .agent_id
        .as_deref()
        .map(AgentId::parse)
        .transpose()
        .map_err(|_| ApiError::bad_request("invalid-agent-id", "malformed agent_id"))?;
    let sev = SignalSeverity::parse(&req.severity)
        .ok_or_else(|| ApiError::bad_request("invalid-severity", &req.severity))?;
    let occ = UtcTimestamp::parse_canonical(&req.occurred_at)
        .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?;
    let det = kp4::ingest_detection(
        &state.store,
        &boundary,
        authz.principal(),
        IngestDetectionInput {
            engagement_id: &eng,
            agent_id: agent_id.as_ref(),
            source_event_id: &req.source_event_id,
            event_kind: &req.event_kind,
            severity: sev,
            payload: req.payload,
            occurred_at: occ,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": det.id, "evidence_seq": det.evidence_seq })),
    ))
}

async fn list_incidents<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    axum::extract::Query(q): axum::extract::Query<EngagementQuery>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let eng = parse_engagement(&q.engagement_id)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .incidents(&boundary, &eng)
        .await?
        .into_iter()
        .map(|i| {
            json!({
                "id": i.id,
                "correlation_key": i.correlation_key,
                "state": i.state.as_str(),
                "disposition": i.disposition,
                "risk": i.risk.as_str(),
                "detection_count": i.detection_count,
                "reopen_count": i.reopen_count,
            })
        })
        .collect();
    let dlq = state.store.correlation_dlq(&boundary, &eng).await?;
    Ok(Json(json!({ "items": items, "dlq_count": dlq.len() })))
}

#[derive(Debug, Deserialize)]
struct CorrelateReq {
    engagement_id: String,
    #[serde(default = "default_storm")]
    storm_limit: usize,
}
const fn default_storm() -> usize {
    DEFAULT_CORRELATION_STORM_LIMIT
}

async fn correlate_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::EngagementCreate,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CorrelateReq = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let summary = kp4::correlate_detections(
        &state.store,
        &boundary,
        &eng,
        authz.principal(),
        req.storm_limit,
        now,
    )
    .await?;
    Ok(Json(json!({
        "processed": summary.processed,
        "dead_lettered": summary.dead_lettered,
        "deferred_storm": summary.deferred_storm,
    })))
}

async fn list_incident_events<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let iid =
        IncidentId::parse(&id).map_err(|_| ApiError::bad_request("invalid-incident-id", &id))?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .incident_events(&boundary, &iid)
        .await?
        .into_iter()
        .map(|e| {
            json!({
                "seq": e.seq,
                "event_kind": e.event_kind,
                "from_state": e.from_state.map(|s| s.as_str()),
                "to_state": e.to_state.as_str(),
                "occurred_at": e.occurred_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct TransitionIncidentReq {
    engagement_id: String,
    state: String,
    disposition: Option<String>,
    #[serde(default)]
    note: String,
    occurred_at: Option<String>,
}

async fn transition_incident_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let iid =
        IncidentId::parse(&id).map_err(|_| ApiError::bad_request("invalid-incident-id", &id))?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::FindingsTriage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: TransitionIncidentReq = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let next = IncidentState::parse(&req.state)
        .ok_or_else(|| ApiError::bad_request("invalid-incident-state", &req.state))?;
    let occ = match req.occurred_at.as_deref() {
        Some(s) => UtcTimestamp::parse_canonical(s)
            .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?,
        None => now,
    };
    let inc = kp4::transition_incident(
        &state.store,
        &authz,
        kp4::IncidentTransition {
            engagement_id: &eng,
            incident_id: &iid,
            next_state: next,
            disposition: req.disposition.as_deref(),
            note: &req.note,
        },
        occ,
    )
    .await?;
    Ok(Json(json!({ "id": inc.id, "state": inc.state.as_str() })))
}

async fn list_responses<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .response_operations(&boundary)
        .await?
        .into_iter()
        .map(|o| {
            json!({
                "id": o.id,
                "action_kind": o.action_kind.as_str(),
                "reversal_kind": o.reversal_kind.as_str(),
                "state": o.state.as_str(),
                "verified_at": o.verified_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct ProposeResponseReq {
    engagement_id: String,
    incident_id: Option<String>,
    action_kind: String,
    target_ref: String,
    reversal_params: Value,
    blast_radius: String,
    reversibility: String,
    idempotency_key: String,
}

async fn propose_response_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::EngagementCreate,
            enforce_aup: true,
        },
    )
    .await?;
    let req: ProposeResponseReq = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let inc = req
        .incident_id
        .as_deref()
        .map(IncidentId::parse)
        .transpose()
        .map_err(|_| ApiError::bad_request("invalid-incident-id", "malformed incident_id"))?;
    let action_kind = ResponseActionKind::parse(&req.action_kind)
        .ok_or_else(|| ApiError::bad_request("invalid-action-kind", &req.action_kind))?;
    let blast_radius = ResponseBlastRadius::parse(&req.blast_radius)
        .ok_or_else(|| ApiError::bad_request("invalid-blast-radius", &req.blast_radius))?;
    let reversibility = ResponseReversibility::parse(&req.reversibility)
        .ok_or_else(|| ApiError::bad_request("invalid-reversibility", &req.reversibility))?;
    let op = kp4::propose_response(
        &state.store,
        &authz,
        ProposeResponseInput {
            engagement_id: &eng,
            incident_id: inc.as_ref(),
            action_kind,
            target_ref: &req.target_ref,
            reversal_params: req.reversal_params,
            blast_radius,
            reversibility,
            idempotency_key: &req.idempotency_key,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": op.id, "state": op.state.as_str() })),
    ))
}

async fn approve_response_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let oid =
        ResponseOpId::parse(&id).map_err(|_| ApiError::bad_request("invalid-response-id", &id))?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::FindingsConfirm,
            enforce_aup: true,
        },
    )
    .await?;
    let op = kp4::approve_response(&state.store, &authz, &oid, now).await?;
    Ok(Json(
        json!({ "id": op.id, "state": op.state.as_str(), "halt_epoch": op.halt_epoch_at_approve }),
    ))
}

async fn apply_response_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let oid =
        ResponseOpId::parse(&id).map_err(|_| ApiError::bad_request("invalid-response-id", &id))?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let op = kp4::apply_response_fixture(&state.store, &authz, &oid, now).await?;
    Ok(Json(
        json!({ "id": op.id, "state": op.state.as_str(), "verified": false }),
    ))
}

#[derive(Debug, Deserialize)]
struct VerifyResponseReq {
    outcome: String,
    #[serde(default)]
    auto_rollback: bool,
    detail: String,
}

async fn verify_response_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let oid =
        ResponseOpId::parse(&id).map_err(|_| ApiError::bad_request("invalid-response-id", &id))?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::FindingsConfirm,
            enforce_aup: true,
        },
    )
    .await?;
    let req: VerifyResponseReq = parse_json(&body)?;
    let outcome = match req.outcome.as_str() {
        "confirmed" => ResponseVerificationOutcome::Confirmed,
        "ambiguous" => ResponseVerificationOutcome::Ambiguous {
            auto_rollback: req.auto_rollback,
        },
        "failed" => ResponseVerificationOutcome::Failed,
        other => return Err(ApiError::bad_request("invalid-outcome", other)),
    };
    let op =
        kp4::verify_response_outcome(&state.store, &authz, &oid, outcome, &req.detail, now).await?;
    Ok(Json(json!({ "id": op.id, "state": op.state.as_str() })))
}

#[derive(Debug, Deserialize)]
struct ReasonBody {
    reason: String,
}

async fn rollback_response_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let oid =
        ResponseOpId::parse(&id).map_err(|_| ApiError::bad_request("invalid-response-id", &id))?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: ReasonBody = parse_json(&body)?;
    let op = kp4::rollback_response(&state.store, &authz, &oid, &req.reason, now).await?;
    Ok(Json(json!({ "id": op.id, "state": op.state.as_str() })))
}

#[derive(Debug, Deserialize)]
struct HaltFenceReq {
    halted: bool,
    reason: String,
}

async fn halt_response_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: HaltFenceReq = parse_json(&body)?;
    let rec = kp4::advance_response_halt_fence(&state.store, &authz, req.halted, &req.reason, now)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": rec.id, "epoch": rec.epoch, "halted": rec.halted })),
    ))
}

async fn list_cloud_snapshots<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .cloud_snapshots(&boundary)
        .await?
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id,
                "provider": s.provider,
                "operation_name": s.operation_name,
                "coverage_status": s.coverage_status.as_str(),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CloudPostureReq {
    engagement_id: String,
    provider: String,
    operation_name: String,
    snapshot: Value,
    captured_at: Option<String>,
}

async fn evaluate_cloud_posture_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::EngagementCreate,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CloudPostureReq = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let cap = match req.captured_at.as_deref() {
        Some(s) => UtcTimestamp::parse_canonical(s)
            .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?,
        None => now,
    };
    let (snap, results) = kp4::evaluate_cloud_posture_snapshot(
        &state.store,
        &authz,
        kp4::CloudPostureInput {
            engagement_id: &eng,
            provider: &req.provider,
            operation_name: &req.operation_name,
            snapshot: &req.snapshot,
            captured_at: cap,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "snapshot_id": snap.id,
            "coverage_status": snap.coverage_status.as_str(),
            "results": results.into_iter().map(|r| json!({
                "rule_id": r.rule_id,
                "resource_ref": r.resource_ref,
                "status": r.status.as_str(),
                "severity": r.severity.as_str(),
            })).collect::<Vec<_>>(),
        })),
    ))
}

async fn list_holds<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EngagementRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .legal_holds(&boundary)
        .await?
        .into_iter()
        .map(|h| {
            json!({
                "id": h.id,
                "subject_kind": h.subject_kind,
                "subject_id": h.subject_id,
                "released_at": h.released_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct PlaceHoldReq {
    subject_kind: String,
    subject_id: String,
    reason: String,
}

async fn place_hold_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: PlaceHoldReq = parse_json(&body)?;
    let hold = kp4::place_legal_hold(
        &state.store,
        &authz,
        &req.subject_kind,
        &req.subject_id,
        &req.reason,
        now,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": hold.id }))))
}

async fn release_hold_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let hold = kp4::release_legal_hold(&state.store, &authz, &id, now).await?;
    Ok(Json(
        json!({ "id": hold.id, "released_at": hold.released_at.map(|t| t.to_string()) }),
    ))
}

#[derive(Debug, Deserialize)]
struct SubjectReq {
    subject_kind: String,
    subject_id: String,
}

async fn export_subject_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::ReportRender,
            enforce_aup: true,
        },
    )
    .await?;
    let req: SubjectReq = parse_json(&body)?;
    let (job, data) = kp4::export_subject_data(
        &state.store,
        &authz,
        &req.subject_kind,
        &req.subject_id,
        now,
    )
    .await?;
    let parsed_data: serde_json::Value =
        serde_json::from_str(&data).unwrap_or_else(|_| json!(data));
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": job.id,
            "export_sha256": job.export_sha256.to_string(),
            "row_count": job.row_count,
            "data_sha256_check": sha256(data.as_bytes()).to_string(),
            "data": parsed_data,
        })),
    ))
}

async fn erasure_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: SubjectReq = parse_json(&body)?;
    let rec = kp4::execute_projection_erasure(
        &state.store,
        &authz,
        &req.subject_kind,
        &req.subject_id,
        kp4::active_hold_matches,
        now,
    )
    .await?;
    Ok(Json(json!({
        "id": rec.id,
        "state": rec.state.as_str(),
        "attempts": rec.attempts,
    })))
}

#[derive(Debug, Deserialize)]
struct ChainExpiryReq {
    chain_kind: String,
    engagement_id: Option<String>,
    cutoff_at: String,
}

async fn chain_expiry_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: ChainExpiryReq = parse_json(&body)?;
    let kind = ChainKind::parse(&req.chain_kind)
        .ok_or_else(|| ApiError::bad_request("invalid-chain-kind", &req.chain_kind))?;
    let eng = req
        .engagement_id
        .as_deref()
        .map(parse_engagement)
        .transpose()?;
    let cutoff = UtcTimestamp::parse_canonical(&req.cutoff_at)
        .map_err(|e| ApiError::bad_request("invalid-cutoff", e.to_string()))?;
    let Some(signer) = state.tombstone_signer.as_deref() else {
        return Err(ApiError::unavailable(
            "chain-expiry signer key is not configured",
        ));
    };
    let (tb, cp) = kp4::expire_chain_after_seven_years(
        &state.store,
        &authz,
        signer,
        kind,
        eng.as_ref(),
        cutoff,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "tombstone_id": tb.id,
            "checkpoint_id": cp.id,
            "expired_through_seq": tb.expired_through_seq,
        })),
    ))
}
