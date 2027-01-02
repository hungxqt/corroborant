//! Phase P3 defensive governance workflow & offline synthetic simulation routes
//! (`P3.1`–`P3.3`, `INV-65..73`, `INV-83`, `R-7`, `R-18`).
//!
//! Strictly defensive: zero offensive execution paths. Every simulation response
//! carries `"simulated": true` and `"banner": "SIMULATED"`.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use corro_kernel::authz::Operation;
use corro_kernel::governance::{
    self as kg, ClearanceInput, GovernanceMode, PolicyEntryInput, ProposalInput,
};
use corro_model::{
    AuditOutcome, ClearanceLevel, DisruptionLevel, GovPolicyId, GovProposalId, GovernanceRiskClass,
    HaltEventId, LegalSignoffId, LegalTemplateId, SimulationEventId, SimulationRunId, UtcTimestamp,
    sha256, to_canonical_value_bytes,
};
use corro_pipeline::simulation::{SyntheticEvent, run_simulation};
use corro_store::{
    SimulationEventRecord, SimulationRunRecord, Store, UnitOfWork, WorkQueue, Write,
};
use serde::Deserialize;
use serde_json::json;

use crate::error::ApiError;
use crate::routes::{
    AppState, AuthzRequest, parse_boundary, parse_engagement, parse_json, require_authz,
};

pub(crate) fn merge_p3_routes<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    router: Router<AppState<S>>,
) -> Router<AppState<S>> {
    router
        .route(
            "/v1/boundaries/{bnd}/governance/policies",
            get(list_policies::<S>).post(register_policy::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/legal-templates",
            get(list_templates::<S>).post(register_template::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/legal-signoffs",
            post(create_legal_signoff::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/clearances",
            get(list_clearances::<S>).post(grant_clearance_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/proposals",
            get(list_proposals::<S>).post(submit_proposal_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/proposals/{id}/approve",
            post(approve_proposal_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/proposals/{id}/evaluate",
            post(evaluate_proposal_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/halt",
            post(halt_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/governance/resume",
            post(resume_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/simulations/run",
            post(run_simulation_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/simulations/{id}",
            get(get_simulation_route::<S>),
        )
}

async fn list_policies<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (_authz, _now) = require_authz(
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
        .gov_policy_entries(&boundary)
        .await?
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "code": p.code,
                "risk_class": p.risk_class.as_str(),
                "prohibited": p.prohibited,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct RegisterPolicyRequest {
    code: String,
    description: String,
    read_only: bool,
    disruption_level: String,
    reversible: bool,
    #[serde(default)]
    prohibited: bool,
}

async fn register_policy<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: RegisterPolicyRequest = parse_json(&body)?;
    let disruption = DisruptionLevel::parse(&req.disruption_level)
        .ok_or_else(|| ApiError::bad_request("invalid-disruption-level", &req.disruption_level))?;
    let entry = kg::register_policy_entry(
        &state.store,
        &authz,
        PolicyEntryInput {
            code: &req.code,
            description: &req.description,
            read_only: req.read_only,
            disruption,
            reversible: req.reversible,
            prohibited: req.prohibited,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": entry.id,
            "code": entry.code,
            "risk_class": entry.risk_class.as_str(),
        })),
    ))
}

async fn list_templates<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (_authz, _now) = require_authz(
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
        .legal_templates(&boundary)
        .await?
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "version": t.version,
                "counsel_reviewed": t.counsel_reviewed,
                "revoked_at": t.revoked_at.map(|x| x.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct RegisterTemplateRequest {
    version: String,
    content: String,
    #[serde(default)]
    counsel_reviewed: bool,
    counsel_ref: Option<String>,
}

async fn register_template<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: RegisterTemplateRequest = parse_json(&body)?;
    let rec = kg::register_legal_template(
        &state.store,
        &authz,
        &req.version,
        &req.content,
        req.counsel_reviewed,
        req.counsel_ref.as_deref(),
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": rec.id, "counsel_reviewed": rec.counsel_reviewed })),
    ))
}

#[derive(Debug, Deserialize)]
struct LegalSignoffRequest {
    template_id: String,
    engagement_id: String,
    expires_at: String,
}

async fn create_legal_signoff<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: LegalSignoffRequest = parse_json(&body)?;
    let tpl = LegalTemplateId::parse(&req.template_id)
        .map_err(|_| ApiError::bad_request("invalid-template-id", &req.template_id))?;
    let eng = parse_engagement(&req.engagement_id)?;
    let exp = UtcTimestamp::parse_canonical(&req.expires_at)
        .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?;
    let rec = kg::record_legal_signoff(&state.store, &authz, &tpl, &eng, exp, now).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": rec.id }))))
}

async fn list_clearances<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (_authz, _now) = require_authz(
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
        .clearances(&boundary)
        .await?
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "engagement_id": c.engagement_id,
                "level": c.level.as_str(),
                "risk_cap": c.risk_cap.as_str(),
                "expires_at": c.expires_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct GrantClearanceRequest {
    engagement_id: String,
    level: String,
    risk_cap: String,
    legal_signoff_id: Option<String>,
    expires_at: String,
}

async fn grant_clearance_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: GrantClearanceRequest = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let level = ClearanceLevel::parse(&req.level)
        .ok_or_else(|| ApiError::bad_request("invalid-clearance-level", &req.level))?;
    let risk_cap = GovernanceRiskClass::parse(&req.risk_cap)
        .ok_or_else(|| ApiError::bad_request("invalid-risk-cap", &req.risk_cap))?;
    let signoff = req
        .legal_signoff_id
        .as_deref()
        .map(LegalSignoffId::parse)
        .transpose()
        .map_err(|_| ApiError::bad_request("invalid-signoff-id", "malformed legal_signoff_id"))?;
    let exp = UtcTimestamp::parse_canonical(&req.expires_at)
        .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?;
    let rec = kg::grant_clearance(
        &state.store,
        &authz,
        ClearanceInput {
            engagement_id: &eng,
            level,
            risk_cap,
            legal_signoff_id: signoff.as_ref(),
            expires_at: exp,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": rec.id, "level": rec.level.as_str() })),
    ))
}

async fn list_proposals<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (_authz, _now) = require_authz(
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
        .gov_proposals(&boundary)
        .await?
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "status": p.status.as_str(),
                "risk_class": p.risk_class.as_str(),
                "refusal_code": p.refusal_code,
                "is_simulated": p.is_simulated,
                "banner": "SIMULATED",
            })
        })
        .collect();
    Ok(Json(
        json!({ "simulated": true, "banner": "SIMULATED", "items": items }),
    ))
}

#[derive(Debug, Deserialize)]
struct SubmitProposalRequest {
    engagement_id: String,
    policy_entry_id: String,
    target_ref: String,
    clearance_level: String,
    window_start: String,
    window_end: String,
    roe_complete: bool,
}

async fn submit_proposal_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: SubmitProposalRequest = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let pol = GovPolicyId::parse(&req.policy_entry_id)
        .map_err(|_| ApiError::bad_request("invalid-policy-id", &req.policy_entry_id))?;
    let level = ClearanceLevel::parse(&req.clearance_level)
        .ok_or_else(|| ApiError::bad_request("invalid-clearance-level", &req.clearance_level))?;
    let ws = UtcTimestamp::parse_canonical(&req.window_start)
        .map_err(|e| ApiError::bad_request("invalid-window-start", e.to_string()))?;
    let we = UtcTimestamp::parse_canonical(&req.window_end)
        .map_err(|e| ApiError::bad_request("invalid-window-end", e.to_string()))?;
    let prop = kg::submit_proposal(
        &state.store,
        &authz,
        ProposalInput {
            engagement_id: &eng,
            policy_entry_id: &pol,
            target_ref: &req.target_ref,
            clearance_level: level,
            window_start: ws,
            window_end: we,
            roe_complete: req.roe_complete,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": prop.id,
            "status": prop.status.as_str(),
            "risk_class": prop.risk_class.as_str(),
            "simulated": true,
            "banner": "SIMULATED",
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct ApproveProposalRequest {
    expires_at: String,
}

async fn approve_proposal_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let prop_id =
        GovProposalId::parse(&id).map_err(|_| ApiError::bad_request("invalid-proposal-id", &id))?;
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
    let req: ApproveProposalRequest = parse_json(&body)?;
    let exp = UtcTimestamp::parse_canonical(&req.expires_at)
        .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?;
    let appr = kg::approve_proposal(&state.store, &authz, &prop_id, exp, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": appr.id, "simulated": true, "banner": "SIMULATED" })),
    ))
}

async fn evaluate_proposal_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let prop_id =
        GovProposalId::parse(&id).map_err(|_| ApiError::bad_request("invalid-proposal-id", &id))?;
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
    let evaluated = kg::evaluate_proposal(
        &state.store,
        &authz,
        &prop_id,
        GovernanceMode::TeamServer,
        now,
    )
    .await?;
    Ok(Json(json!({
        "id": evaluated.id,
        "status": evaluated.status.as_str(),
        "refusal_code": evaluated.refusal_code,
        "approval_evidence_seq": evaluated.approval_evidence_seq,
        "simulated": true,
        "banner": "SIMULATED",
    })))
}

#[derive(Debug, Deserialize)]
struct ReasonRequest {
    reason: String,
    halt_event_id: Option<String>,
}

async fn halt_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: ReasonRequest = parse_json(&body)?;
    let h = kg::trigger_halt(&state.store, &authz, &req.reason, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": h.id, "epoch": h.epoch, "halted": true })),
    ))
}

async fn resume_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: ReasonRequest = parse_json(&body)?;
    let raw_halt = req
        .halt_event_id
        .ok_or_else(|| ApiError::bad_request("missing-halt-event-id", "halt_event_id required"))?;
    let hid = HaltEventId::parse(&raw_halt)
        .map_err(|_| ApiError::bad_request("invalid-halt-event-id", &raw_halt))?;
    let r = kg::authorize_resume(&state.store, &authz, &hid, &req.reason, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": r.id, "resume_epoch": r.resume_epoch, "halted": false })),
    ))
}

#[derive(Debug, Deserialize)]
struct RunSimulationRequest {
    engagement_id: String,
    seed: i64,
    events: Vec<SyntheticEvent>,
}

async fn run_simulation_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: RunSimulationRequest = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement_id)?;
    let report = run_simulation(req.seed, &req.events, None)
        .map_err(|e| ApiError::bad_request("simulation-failed", e.to_string()))?;
    let run_id = kg::derive_simulation_run_id(&boundary, &eng, req.seed, now)?;
    let summary_jcs = String::from_utf8(
        to_canonical_value_bytes(&json!({
            "is_simulated": true,
            "banner": "SIMULATED",
            "seed": report.seed,
            "halted": report.halted,
            "replays_rejected": report.replays_rejected,
            "late_events": report.late_events,
            "summary_sha256": report.summary_sha256,
        }))
        .map_err(|e| ApiError::bad_request("canonicalize-failed", e.to_string()))?,
    )
    .map_err(|_| ApiError::bad_request("utf8-error", "non-utf8 summary"))?;
    let capture = serde_json::to_string(&report.outcomes).unwrap_or_else(|_| "[]".to_owned());
    let mut uow = UnitOfWork::new().with(Write::PutSimulationRun(SimulationRunRecord {
        id: run_id.clone(),
        engagement_id: eng,
        seed: req.seed,
        is_simulated: true,
        event_count: u64::try_from(report.outcomes.len()).unwrap_or(u64::MAX),
        halted: report.halted,
        completed_at: Some(now),
        capture_sha256: Some(sha256(capture.as_bytes())),
        capture_content: Some(capture),
        capture_purged_at: None,
        summary_jcs,
        created_at: now,
    }));
    for out in &report.outcomes {
        let ev_id = SimulationEventId::derive(&json!({
            "run": run_id.as_str(),
            "seq": out.seq,
        }))
        .map_err(|_| ApiError::bad_request("invalid-sim-event-id", "cannot derive id"))?;
        let payload_jcs = String::from_utf8(
            to_canonical_value_bytes(&json!({
                "is_simulated": true,
                "event_id": out.event_id,
                "outcome": out.outcome,
            }))
            .map_err(|e| ApiError::bad_request("canonicalize-failed", e.to_string()))?,
        )
        .map_err(|_| ApiError::bad_request("utf8-error", "non-utf8 payload"))?;
        uow.push(Write::PutSimulationEvent(SimulationEventRecord {
            id: ev_id,
            simulation_run_id: run_id.clone(),
            seq: out.seq,
            event_kind: out.kind.clone(),
            outcome: out.outcome.clone(),
            refusal_code: out.refusal_code.clone(),
            is_simulated: true,
            payload_jcs,
            occurred_at: out.occurred_at,
        }));
    }
    let audit = corro_model::AuditDraft::new(
        authz.principal().clone(),
        "simulation.run",
        run_id.as_str(),
        AuditOutcome::Recorded,
        now,
    );
    state.store.commit(&boundary, uow, audit).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": run_id,
            "simulated": true,
            "banner": "SIMULATED",
            "report": report,
        })),
    ))
}

async fn get_simulation_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let run_id = SimulationRunId::parse(&id)
        .map_err(|_| ApiError::bad_request("invalid-simulation-run-id", &id))?;
    let (_authz, _now) = require_authz(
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
    let run = state
        .store
        .simulation_runs(&boundary)
        .await?
        .into_iter()
        .find(|r| r.id == run_id)
        .ok_or_else(|| ApiError::not_found("simulation-not-found", &id))?;
    let events = state.store.simulation_events(&boundary, &run_id).await?;
    Ok(Json(json!({
        "id": run.id,
        "simulated": true,
        "banner": "SIMULATED",
        "event_count": run.event_count,
        "halted": run.halted,
        "capture_purged_at": run.capture_purged_at.map(|x| x.to_string()),
        "capture_sha256": run.capture_sha256.map(|d| d.to_string()),
        "events": events.into_iter().map(|e| json!({
            "seq": e.seq,
            "event_kind": e.event_kind,
            "outcome": e.outcome,
            "refusal_code": e.refusal_code,
            "is_simulated": e.is_simulated,
        })).collect::<Vec<_>>(),
    })))
}
