//! Versioned `/v1/*` HTTP/JSON API routes for `corro-server` (P1.3 & P1.4).
//!
//! Every tenant route authenticates via `auth::authenticate_request`, checks
//! AUP acceptance (except `/aup/accept`), authorizes via the single Cedar
//! `Authorizer` (`INV-89`), and uses the single governance kernel and store.
//! Scan creation is enqueue-only (`C2`); no analyzer engine is linked (`R-14`).

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use corro_export::report::{
    RenderReportInput, ReportDocFormat, ReportExhibitRow, ReportFindingRow, render_report,
};
use corro_kernel::audit::{self, AuditBuilder};
use corro_kernel::aup;
use corro_kernel::authz::{Authorizer, Operation, ResourceRef};
use corro_kernel::claim as kernel_claim;
use corro_kernel::evidence::{self, VerifyOptions};
use corro_kernel::finding::{self, ConfirmationGate};
use corro_kernel::project as kernel_project;
use corro_kernel::reachability as kernel_reachability;
use corro_kernel::report as kernel_report;
use corro_kernel::sla as kernel_sla;
use corro_kernel::sync as kernel_sync;
use corro_model::{
    AuditOutcome, BoundaryId, ClaimId, ClaimPayload, ConfidenceBars, Digest32, EngagementId,
    FindingId, GitSourceBinding, JobId, OidcLinkId, PrincipalId, ProjectId, ProjectSnapshotId,
    ReachabilityVerdictStatus, RemediationStatus, RetestOutcome, SlaTier, SuppressionId,
    TriageStatus, UndecidedReason, UtcTimestamp, sha256,
};
use corro_store::{
    BoundaryMembershipRecord, CredentialKind, CredentialRecord, JobKind, JobSpec, MembershipStatus,
    OidcLinkRecord, PrincipalKind, PrincipalRecord, Role, RoleBinding, Store, SyncEventRecord,
    UnitOfWork, WorkQueue, Write,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::{OidcVerifier, RequestAuthContext, authenticate_request};
use crate::error::ApiError;

/// Shared server state, generic over `Store + WorkQueue` so tests run the exact
/// same router against SQLite and real PostgreSQL.
#[derive(Clone)]
pub struct AppState<S> {
    /// Storage backend (`PostgresStore` in production).
    pub store: S,
    /// Shared single Cedar authorizer.
    pub authorizer: Authorizer,
    /// Optional OIDC JWT verifier.
    pub oidc: Option<OidcVerifier>,
    /// Validated basis-point confidence threshold bars (`P1.7`, `INV-44`).
    pub confidence: ConfidenceBars,
    /// Allows loopback `http://127.0.0.1` / `localhost` sinks strictly in isolated tests (`INV-88`).
    pub allow_loopback_http: bool,
    /// Optional configured Ed25519 signer for 7-year whole-chain expiry tombstones (`INV-104`).
    pub tombstone_signer: Option<std::sync::Arc<corro_kernel::identity::OperatorKey>>,
    /// Server-configured trusted Ed25519 update-signing keys (`key_id -> 64-hex pubkey`, `P5-F01`).
    pub trusted_update_keys: BTreeMap<String, String>,
    /// Server-configured trusted Ed25519 advisory retraction keys (`source_id -> raw pubkey`, `P5-F02`).
    pub trusted_advisory_keys: BTreeMap<String, [u8; 32]>,
    /// Clock returning current UTC time (injectable in tests).
    pub clock: fn() -> UtcTimestamp,
}

impl<S: Store + WorkQueue + Clone + Send + Sync + 'static> AppState<S> {
    /// Builds a state with the built-in Cedar policy and wall clock.
    pub fn new(store: S, oidc: Option<OidcVerifier>) -> Result<Self, ApiError> {
        let authorizer = Authorizer::built_in()
            .map_err(|e| ApiError::unavailable(format!("cannot load authz policy: {e}")))?;
        Ok(Self {
            store,
            authorizer,
            oidc,
            confidence: ConfidenceBars::default(),
            allow_loopback_http: false,
            tombstone_signer: None,
            trusted_update_keys: BTreeMap::new(),
            trusted_advisory_keys: BTreeMap::new(),
            clock: now_utc,
        })
    }
}

fn now_utc() -> UtcTimestamp {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    UtcTimestamp::from_unix_micros(micros).unwrap_or(UtcTimestamp::EPOCH)
}

/// Builds the complete `/healthz`, `/readyz`, and `/v1/*` API router.
pub fn api_router<S: Store + WorkQueue + Clone + Send + Sync + 'static>() -> Router<AppState<S>> {
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz::<S>))
        .route("/v1/boundaries/{bnd}/aup/accept", post(aup_accept::<S>))
        .route("/v1/boundaries/{bnd}/summary", get(boundary_summary::<S>))
        .route(
            "/v1/boundaries/{bnd}/engagements",
            get(list_engagements::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/engagements/{eng}",
            get(get_engagement::<S>),
        )
        .route("/v1/boundaries/{bnd}/findings", get(list_findings::<S>))
        .route("/v1/boundaries/{bnd}/findings/{fnd}", get(get_finding::<S>))
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/triage",
            post(triage_finding::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/remediate",
            post(remediate_finding::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/comment",
            post(comment_finding::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/assign",
            post(assign_finding::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/retest",
            post(retest_finding::<S>),
        )
        .route("/v1/boundaries/{bnd}/review-queue", get(review_queue::<S>))
        .route(
            "/v1/boundaries/{bnd}/evidence/{eng}/status",
            get(evidence_status::<S>),
        )
        .route("/v1/boundaries/{bnd}/audit/status", get(audit_status::<S>))
        .route(
            "/v1/boundaries/{bnd}/credentials",
            get(list_credentials::<S>).post(enrol_credential::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/credentials/rotate",
            post(rotate_credential::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/credentials/{fp}",
            delete(revoke_credential::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/oidc-links",
            get(list_oidc_links::<S>).post(create_oidc_link::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/oidc-links/{id}",
            delete(revoke_oidc_link::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/memberships",
            get(list_memberships::<S>).post(upsert_membership::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/memberships/{prn}",
            delete(remove_membership::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/jobs/scan",
            post(enqueue_scan_job::<S>),
        )
        .route("/v1/boundaries/{bnd}/sync/status", get(sync_status::<S>))
        .route("/v1/boundaries/{bnd}/sync/initial", post(sync_initial::<S>))
        .route(
            "/v1/boundaries/{bnd}/sync/events",
            post(sync_events_push::<S>),
        )
        // P1.5 Projects, snapshots, measures, restricted source guard, suppressions
        .route(
            "/v1/boundaries/{bnd}/projects",
            get(list_projects::<S>).post(create_project::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/projects/{prj}/snapshots",
            get(list_project_snapshots::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/projects/{prj}/measures",
            get(list_project_measures::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/projects/{prj}/source-snippet",
            get(source_snippet_guard::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/suppressions",
            get(list_suppressions::<S>).post(create_suppression::<S>),
        )
        // P1.6 Reachability verdicts
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/reachability",
            get(get_reachability::<S>).post(post_reachability::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/reachability/withdraw",
            post(withdraw_reachability::<S>),
        )
        // P1.7 Bounded AI claims
        .route(
            "/v1/boundaries/{bnd}/claims",
            get(list_claims::<S>).post(propose_claim::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/claims/{clm}/verify",
            post(verify_claim::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/claims/{clm}/confirm",
            post(confirm_claim::<S>),
        )
        // P1.8 SLA & deterministic reports
        .route("/v1/boundaries/{bnd}/sla", get(list_sla::<S>))
        .route(
            "/v1/boundaries/{bnd}/sla/{fnd}/accept-risk",
            post(accept_risk::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/sla/reconcile",
            post(reconcile_sla::<S>),
        )
        .route("/v1/boundaries/{bnd}/reports", get(list_reports::<S>))
        .route(
            "/v1/boundaries/{bnd}/reports/render",
            post(render_report_route::<S>),
        );
    let r = crate::p2_routes::merge_p2_routes(router);
    let r = crate::p3_routes::merge_p3_routes(r);
    crate::p4_routes::merge_p4_routes(r)
}

pub(crate) fn parse_boundary(raw: &str) -> Result<BoundaryId, ApiError> {
    BoundaryId::parse(raw).map_err(|_| ApiError::bad_request("invalid-boundary-id", raw))
}

pub(crate) fn parse_engagement(raw: &str) -> Result<EngagementId, ApiError> {
    EngagementId::parse(raw).map_err(|_| ApiError::bad_request("invalid-engagement-id", raw))
}

pub(crate) fn parse_finding(raw: &str) -> Result<FindingId, ApiError> {
    FindingId::parse(raw).map_err(|_| ApiError::bad_request("invalid-finding-id", raw))
}

pub(crate) fn parse_principal(raw: &str) -> Result<PrincipalId, ApiError> {
    PrincipalId::parse(raw).map_err(|_| ApiError::bad_request("invalid-principal-id", raw))
}

fn parse_oidc_link(raw: &str) -> Result<OidcLinkId, ApiError> {
    OidcLinkId::parse(raw).map_err(|_| ApiError::bad_request("invalid-oidc-link-id", raw))
}

fn path_and_query(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned())
}

pub(crate) struct AuthzRequest<'a> {
    pub(crate) boundary: &'a BoundaryId,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) method: &'a Method,
    pub(crate) uri: &'a Uri,
    pub(crate) body: &'a [u8],
    pub(crate) op: Operation,
    pub(crate) enforce_aup: bool,
}

pub(crate) async fn require_authz_for<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    state: &AppState<S>,
    boundary: &BoundaryId,
    who: &corro_kernel::authn::Authenticated,
    op: Operation,
    enforce_aup: bool,
    now: UtcTimestamp,
) -> Result<corro_kernel::authz::Authorized, ApiError> {
    let resource = ResourceRef {
        boundary: boundary.clone(),
    };
    let authz = state
        .authorizer
        .decide_operation_audited(&state.store, who, op, &resource, now)
        .await
        .map_err(ApiError::from)?;
    if enforce_aup {
        let current_aup = aup::current();
        let accepted = state
            .store
            .aup_acceptances(boundary, who.principal_id())
            .await
            .map_err(ApiError::from)?
            .into_iter()
            .any(|a| a.aup_version == current_aup.version && a.aup_sha256 == current_aup.sha256);
        if !accepted {
            return Err(ApiError::forbidden(
                "acceptable-use-not-accepted",
                "principal must accept the current acceptable-use policy before calling this endpoint",
            ));
        }
    }
    Ok(authz)
}

pub(crate) async fn require_authz<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    state: &AppState<S>,
    req: AuthzRequest<'_>,
) -> Result<(corro_kernel::authz::Authorized, UtcTimestamp), ApiError> {
    let AuthzRequest {
        boundary,
        headers,
        method,
        uri,
        body,
        op,
        enforce_aup,
    } = req;
    let now = (state.clock)();
    let pq = path_and_query(uri);
    let who = authenticate_request(
        &state.store,
        &RequestAuthContext {
            boundary,
            headers,
            method: method.as_str(),
            path_and_query: &pq,
            body,
            oidc: state.oidc.as_ref(),
            now,
        },
    )
    .await?;
    let authz = require_authz_for(state, boundary, &who, op, enforce_aup, now).await?;
    Ok((authz, now))
}

pub(crate) fn parse_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes)
        .map_err(|e| ApiError::bad_request("invalid-json", format!("invalid JSON body: {e}")))
}

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

async fn readyz<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
) -> Result<impl IntoResponse, ApiError> {
    let probe = BoundaryId::parse("bnd-00000000000000000000000000000000")
        .map_err(|e| ApiError::unavailable(e.to_string()))?;
    let _ = state.store.get_boundary(&probe).await?;
    Ok(Json(json!({ "status": "ready" })))
}

#[derive(Debug, Deserialize)]
struct AupAcceptRequest {
    version: String,
}

async fn aup_accept<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::AupAccept,
            enforce_aup: false,
        },
    )
    .await?;
    let req: AupAcceptRequest = parse_json(&body)?;
    let acceptance = aup::record_acceptance(&state.store, &authz, &req.version, now).await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "principal": acceptance.principal,
            "aup_version": acceptance.aup_version,
            "aup_sha256": acceptance.aup_sha256.to_string(),
            "accepted_at": acceptance.accepted_at.to_string(),
        })),
    ))
}

async fn boundary_summary<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let engagements = state.store.list_engagements(&boundary).await?;
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_remediation: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_findings = 0_usize;
    let mut review_queue_count = 0_usize;
    for eng in &engagements {
        for f in state.store.findings(&boundary, &eng.id).await? {
            total_findings += 1;
            *by_status.entry(f.status.clone()).or_insert(0) += 1;
            *by_remediation
                .entry(f.remediation_status.as_str().to_owned())
                .or_insert(0) += 1;
            if matches!(f.status.as_str(), "new" | "triaging" | "reopened") {
                review_queue_count += 1;
            }
        }
    }
    let sync_head = state.store.sync_head(&boundary).await?;
    let holds = state.store.legal_holds(&boundary).await?;
    let active_holds = holds.iter().filter(|h| h.released_at.is_none()).count();
    Ok(Json(json!({
        "boundary": boundary,
        "engagements": engagements.len(),
        "total_findings": total_findings,
        "review_queue": review_queue_count,
        "findings_by_status": by_status,
        "findings_by_remediation": by_remediation,
        "active_legal_holds": active_holds,
        "sync_head": sync_head.map(|h| json!({"seq": h.seq, "hash": h.link_hash.to_string()})),
    })))
}

fn serialize_engagement(e: &corro_store::EngagementRecord) -> serde_json::Value {
    json!({
        "id": e.id,
        "slug": e.slug,
        "status": e.status.as_str(),
        "version": e.version,
        "policy_sha256": e.policy_sha256.to_string(),
        "created_at": e.created_at.to_string(),
        "archived_at": e.archived_at.map(|t| t.to_string()),
    })
}

async fn list_engagements<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
        .list_engagements(&boundary)
        .await?
        .iter()
        .map(serialize_engagement)
        .collect();
    Ok(Json(json!({ "items": items })))
}

async fn get_engagement<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, eng)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let engagement_id = parse_engagement(&eng)?;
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
    let record = state
        .store
        .get_engagement(&boundary, &engagement_id)
        .await?
        .ok_or_else(|| ApiError::not_found("engagement-not-found", "engagement not found"))?;
    let runs: Vec<_> = state
        .store
        .scan_runs(&boundary, &engagement_id)
        .await?
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "ordinal": r.ordinal,
                "target": r.target,
                "status": r.status.as_str(),
                "admitted_at": r.admitted_at.to_string(),
                "finished_at": r.finished_at.map(|t| t.to_string()),
                "coverage_status": r.coverage_status.map(|c| c.as_str()),
            })
        })
        .collect();
    let mut out = serialize_engagement(&record);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("scan_runs".to_owned(), json!(runs));
    }
    Ok(Json(out))
}

fn serialize_finding(f: &corro_store::FindingRecord, bars: ConfidenceBars) -> serde_json::Value {
    json!({
        "id": f.id,
        "engagement": f.engagement,
        "dedup_key": corro_model::redact_text(&f.dedup_key),
        "kind": f.kind,
        "class": f.class.as_str(),
        "status": f.status,
        "remediation_status": f.remediation_status.as_str(),
        "reopen_count": f.reopen_count,
        "assignee": f.assignee,
        "proposed_by": f.proposed_by,
        "proposed_by_machine": f.proposed_by_machine,
        "confirmed_by": f.confirmed_by,
        "confirmed_confidence_bps": f.confirmed_confidence_bps,
        "priority_score": f.priority_score,
        "publishable": ConfirmationGate::is_publishable_with_bars(f, bars),
        "first_seen_run": f.first_seen_run,
        "last_seen_run": f.last_seen_run,
        "version": f.version,
        "updated_at": f.updated_at.map(|t| t.to_string()),
    })
}

#[derive(Debug, Deserialize)]
struct FindingsQuery {
    engagement: Option<String>,
    status: Option<String>,
    remediation_status: Option<String>,
    assignee: Option<String>,
    sort: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

async fn list_findings<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    Query(q): Query<FindingsQuery>,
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
            op: Operation::FindingsRead,
            enforce_aup: true,
        },
    )
    .await?;
    let mut rows = Vec::new();
    if let Some(eng) = &q.engagement {
        let eng_id = parse_engagement(eng)?;
        rows.extend(state.store.findings(&boundary, &eng_id).await?);
    } else {
        for eng in state.store.list_engagements(&boundary).await? {
            rows.extend(state.store.findings(&boundary, &eng.id).await?);
        }
    }
    if let Some(st) = &q.status {
        rows.retain(|f| &f.status == st);
    }
    if let Some(rem) = &q.remediation_status {
        rows.retain(|f| f.remediation_status.as_str() == rem);
    }
    if let Some(assignee) = &q.assignee {
        rows.retain(|f| f.assignee.as_ref().map(PrincipalId::as_str) == Some(assignee.as_str()));
    }
    let sort_mode = q.sort.as_deref().unwrap_or("id");
    match sort_mode {
        "priority" => {
            rows.sort_by(|a, b| {
                b.priority_score
                    .cmp(&a.priority_score)
                    .then(a.id.cmp(&b.id))
            });
        }
        "status" => {
            rows.sort_by(|a, b| a.status.cmp(&b.status).then(a.id.cmp(&b.id)));
        }
        _ => {
            rows.sort_by(|a, b| a.id.cmp(&b.id));
        }
    }
    if let Some(cursor) = &q.cursor {
        match sort_mode {
            "priority" => {
                if let Some(rest) = cursor.strip_prefix("p:")
                    && let Some((prio_s, cur_id)) = rest.split_once(':')
                    && let Ok(cur_prio) = prio_s.parse::<u8>()
                {
                    rows.retain(|f| {
                        f.priority_score < cur_prio
                            || (f.priority_score == cur_prio && f.id.as_str() > cur_id)
                    });
                } else {
                    rows.retain(|f| f.id.as_str() > cursor.as_str());
                }
            }
            "status" => {
                if let Some(rest) = cursor.strip_prefix("s:")
                    && let Some((cur_st, cur_id)) = rest.split_once(':')
                {
                    rows.retain(|f| (f.status.as_str(), f.id.as_str()) > (cur_st, cur_id));
                } else {
                    rows.retain(|f| f.id.as_str() > cursor.as_str());
                }
            }
            _ => {
                rows.retain(|f| f.id.as_str() > cursor.as_str());
            }
        }
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    let next_cursor = if has_more {
        rows.last().map(|f| match sort_mode {
            "priority" => format!("p:{}:{}", f.priority_score, f.id.as_str()),
            "status" => format!("s:{}:{}", f.status, f.id.as_str()),
            _ => f.id.as_str().to_owned(),
        })
    } else {
        None
    };
    let items: Vec<_> = rows
        .iter()
        .map(|f| serialize_finding(f, state.confidence))
        .collect();
    Ok(Json(json!({
        "items": items,
        "next_cursor": next_cursor,
    })))
}

async fn get_finding<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (_authz, _now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::FindingsRead,
            enforce_aup: true,
        },
    )
    .await?;
    let finding = state
        .store
        .finding(&boundary, &finding_id)
        .await?
        .ok_or_else(|| ApiError::not_found("finding-not-found", "finding not found"))?;
    let history: Vec<_> = state
        .store
        .finding_history(&boundary, &finding_id)
        .await?
        .into_iter()
        .map(|h| {
            json!({
                "seq": h.seq,
                "version": h.version,
                "actor": h.actor,
                "event_kind": h.event_kind,
                "from_status": h.from_status,
                "to_status": h.to_status,
                "detail_jcs": h.detail_jcs,
                "at": h.at.to_string(),
            })
        })
        .collect();
    let comments: Vec<_> = state
        .store
        .finding_comments(&boundary, &finding_id)
        .await?
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "author": c.author,
                "body": c.body,
                "created_at": c.created_at.to_string(),
            })
        })
        .collect();
    let retests: Vec<_> = state
        .store
        .finding_retests(&boundary, &finding_id)
        .await?
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "actor": r.actor,
                "outcome": r.outcome.as_str(),
                "confidence_bps": r.confidence_bps,
                "evidence_seq": r.evidence_seq,
                "note": r.note,
                "recorded_at": r.recorded_at.to_string(),
            })
        })
        .collect();
    let assignments: Vec<_> = state
        .store
        .finding_assignments(&boundary, &finding_id)
        .await?
        .into_iter()
        .map(|a| {
            json!({
                "seq": a.seq,
                "assignee": a.assignee,
                "assigned_by": a.assigned_by,
                "assigned_at": a.assigned_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({
        "finding": serialize_finding(&finding, state.confidence),
        "history": history,
        "comments": comments,
        "retests": retests,
        "assignments": assignments,
    })))
}

#[derive(Debug, Deserialize)]
struct TriageRequest {
    expected_version: u64,
    status: String,
    confidence_bps: Option<u16>,
    note: Option<String>,
}

async fn triage_finding<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    // P5-F23: authenticate BEFORE parsing the request body so unauthenticated callers get 401.
    let now = (state.clock)();
    let pq = path_and_query(&uri);
    let who = authenticate_request(
        &state.store,
        &RequestAuthContext {
            boundary: &boundary,
            headers: &headers,
            method: method.as_str(),
            path_and_query: &pq,
            body: &body,
            oidc: state.oidc.as_ref(),
            now,
        },
    )
    .await?;
    let req: TriageRequest = parse_json(&body)?;
    let next_status = TriageStatus::parse(&req.status)
        .ok_or_else(|| ApiError::bad_request("invalid-triage-status", &req.status))?;
    let op = if next_status == TriageStatus::Confirmed {
        Operation::FindingsConfirm
    } else {
        Operation::FindingsTriage
    };
    let authz = require_authz_for(&state, &boundary, &who, op, true, now).await?;
    let updated = finding::transition_triage_with_bars(
        &state.store,
        &authz,
        &finding_id,
        req.expected_version,
        next_status,
        req.confidence_bps,
        state.confidence,
        req.note.as_deref(),
        now,
    )
    .await?;
    Ok(Json(serialize_finding(&updated, state.confidence)))
}

#[derive(Debug, Deserialize)]
struct RemediateRequest {
    expected_version: u64,
    remediation_status: String,
    note: Option<String>,
}

async fn remediate_finding<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::FindingsRemediate,
            enforce_aup: true,
        },
    )
    .await?;
    let req: RemediateRequest = parse_json(&body)?;
    let next = RemediationStatus::parse(&req.remediation_status).ok_or_else(|| {
        ApiError::bad_request("invalid-remediation-status", &req.remediation_status)
    })?;
    let updated = finding::set_remediation(
        &state.store,
        &authz,
        &finding_id,
        req.expected_version,
        next,
        req.note.as_deref(),
        now,
    )
    .await?;
    Ok(Json(serialize_finding(&updated, state.confidence)))
}

#[derive(Debug, Deserialize)]
struct CommentRequest {
    body: String,
}

async fn comment_finding<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::FindingsComment,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CommentRequest = parse_json(&body)?;
    let record = finding::add_comment(&state.store, &authz, &finding_id, &req.body, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": record.id,
            "finding": record.finding,
            "author": record.author,
            "body": record.body,
            "created_at": record.created_at.to_string(),
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct AssignRequest {
    expected_version: u64,
    assignee: Option<String>,
}

async fn assign_finding<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::FindingsAssign,
            enforce_aup: true,
        },
    )
    .await?;
    let req: AssignRequest = parse_json(&body)?;
    let assignee = req.assignee.as_deref().map(parse_principal).transpose()?;
    let updated = finding::assign(
        &state.store,
        &authz,
        &finding_id,
        req.expected_version,
        assignee,
        now,
    )
    .await?;
    Ok(Json(serialize_finding(&updated, state.confidence)))
}

#[derive(Debug, Deserialize)]
struct RetestRequest {
    expected_version: u64,
    outcome: String,
    confidence_bps: Option<u16>,
    evidence_seq: Option<u64>,
    note: Option<String>,
}

async fn retest_finding<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    // Authenticate once BEFORE parsing the body so unauthenticated callers get 401.
    let now = (state.clock)();
    let pq = path_and_query(&uri);
    let who = authenticate_request(
        &state.store,
        &RequestAuthContext {
            boundary: &boundary,
            headers: &headers,
            method: method.as_str(),
            path_and_query: &pq,
            body: &body,
            oidc: state.oidc.as_ref(),
            now,
        },
    )
    .await?;
    let req: RetestRequest = parse_json(&body)?;
    let outcome = RetestOutcome::parse(&req.outcome)
        .ok_or_else(|| ApiError::bad_request("invalid-retest-outcome", &req.outcome))?;
    // INV-40 / R-4: Reproduced confirmation flows through FindingsConfirm.
    let op = if outcome == RetestOutcome::Reproduced {
        Operation::FindingsConfirm
    } else {
        Operation::FindingsRetest
    };
    let authz = require_authz_for(&state, &boundary, &who, op, true, now).await?;
    let (retest, updated) = finding::record_retest(
        &state.store,
        &authz,
        &finding_id,
        req.expected_version,
        outcome,
        req.confidence_bps,
        req.evidence_seq,
        req.note.as_deref(),
        now,
    )
    .await?;
    Ok(Json(json!({
        "retest_id": retest.id,
        "finding": serialize_finding(&updated, state.confidence),
    })))
}

async fn review_queue<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::FindingsRead,
            enforce_aup: true,
        },
    )
    .await?;
    let mut items = Vec::new();
    for eng in state.store.list_engagements(&boundary).await? {
        for f in state.store.findings(&boundary, &eng.id).await? {
            if matches!(f.status.as_str(), "new" | "triaging" | "reopened") {
                items.push(serialize_finding(&f, state.confidence));
            }
        }
    }
    Ok(Json(json!({ "items": items })))
}

async fn evidence_status<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, eng)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let engagement_id = parse_engagement(&eng)?;
    let (_authz, _now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::EvidenceVerify,
            enforce_aup: true,
        },
    )
    .await?;
    let check = evidence::verify(
        &state.store,
        &boundary,
        &engagement_id,
        &VerifyOptions::default(),
    )
    .await
    .map_err(|e| ApiError::conflict("evidence-verify-error", e.to_string()))?;
    Ok(Json(json!({
        "engagement": engagement_id,
        "intact": check.intact(),
        "checked": check.checked,
        "purged": check.purged,
        "head": check.head.map(|h| json!({"seq": h.seq, "link_hash": h.link_hash.to_string()})),
        "broken": check.broken.map(|(seq, kind)| json!({"seq": seq, "kind": kind.as_str()})),
    })))
}

async fn audit_status<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::AuditVerify,
            enforce_aup: true,
        },
    )
    .await?;
    let check = audit::verify_chain(&state.store, &boundary, None).await?;
    Ok(Json(json!({
        "boundary": boundary,
        "intact": check.intact(),
        "checked": check.checked,
        "head": check.head.map(|h| json!({"seq": h.seq, "link_hash": h.link_hash.to_string()})),
        "broken": check.broken.map(|(seq, kind)| json!({"seq": seq, "kind": kind.as_str()})),
    })))
}

async fn list_credentials<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::CredentialsManage,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .credentials(&boundary)
        .await?
        .into_iter()
        .map(|c| {
            json!({
                "key_sha256": c.key_sha256.to_string(),
                "principal": c.principal,
                "kind": c.kind.as_str(),
                "created_at": c.created_at.to_string(),
                "revoked_at": c.revoked_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct EnrolCredentialRequest {
    principal: String,
    public_key_b64: String,
}

async fn enrol_credential<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: EnrolCredentialRequest = parse_json(&body)?;
    let principal = parse_principal(&req.principal)?;
    let pk: [u8; 32] = B64_STD
        .decode(&req.public_key_b64)
        .map_err(|_| ApiError::bad_request("invalid-public-key", "invalid base64"))?
        .try_into()
        .map_err(|_| ApiError::bad_request("invalid-public-key", "must be 32 bytes"))?;
    let key_sha256 = sha256(&pk);
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::CredentialsManage.name(),
        &key_sha256.to_string(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "enrol")
    .detail("principal", principal.as_str())
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutCredential(CredentialRecord {
                key_sha256,
                principal: principal.clone(),
                kind: CredentialKind::LocalKey,
                created_at: now,
                revoked_at: None,
            })),
            audit,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "key_sha256": key_sha256.to_string(),
            "principal": principal,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct RotateCredentialRequest {
    old_key_sha256: String,
    new_public_key_b64: String,
}

async fn rotate_credential<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: RotateCredentialRequest = parse_json(&body)?;
    let old_fp = Digest32::parse(&req.old_key_sha256)
        .map_err(|_| ApiError::bad_request("invalid-fingerprint", &req.old_key_sha256))?;
    let old = state
        .store
        .credential(&boundary, &old_fp)
        .await?
        .ok_or_else(|| ApiError::not_found("credential-not-found", "old credential not found"))?;
    if old.revoked_at.is_some() {
        return Err(ApiError::conflict(
            "credential-revoked",
            "cannot rotate a revoked credential",
        ));
    }
    let new_pk: [u8; 32] = B64_STD
        .decode(&req.new_public_key_b64)
        .map_err(|_| ApiError::bad_request("invalid-public-key", "invalid base64"))?
        .try_into()
        .map_err(|_| ApiError::bad_request("invalid-public-key", "must be 32 bytes"))?;
    let new_fp = sha256(&new_pk);
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::CredentialsManage.name(),
        &new_fp.to_string(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "rotate")
    .detail("old_key_sha256", old_fp.to_string())
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new()
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: new_fp,
                    principal: old.principal.clone(),
                    kind: old.kind,
                    created_at: now,
                    revoked_at: None,
                }))
                .with(Write::RevokeCredential {
                    key_sha256: old_fp,
                    at: now,
                }),
            audit,
        )
        .await?;
    Ok(Json(json!({
        "revoked": old_fp.to_string(),
        "enrolled": new_fp.to_string(),
        "principal": old.principal,
    })))
}

async fn revoke_credential<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fp)): Path<(String, String)>,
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
    let digest =
        Digest32::parse(&fp).map_err(|_| ApiError::bad_request("invalid-fingerprint", &fp))?;
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::CredentialsManage.name(),
        &digest.to_string(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "revoke")
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::RevokeCredential {
                key_sha256: digest,
                at: now,
            }),
            audit,
        )
        .await?;
    Ok(Json(json!({ "revoked": digest.to_string() })))
}

async fn list_oidc_links<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::OidcManage,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .oidc_links(&boundary)
        .await?
        .into_iter()
        .map(|l| {
            json!({
                "id": l.id,
                "issuer": l.issuer,
                "subject": l.subject,
                "principal": l.principal,
                "linked_by": l.linked_by,
                "created_at": l.created_at.to_string(),
                "revoked_at": l.revoked_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CreateOidcLinkRequest {
    issuer: String,
    subject: String,
    principal: String,
}

async fn create_oidc_link<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::OidcManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CreateOidcLinkRequest = parse_json(&body)?;
    if req.issuer.trim().is_empty() || req.subject.trim().is_empty() {
        return Err(ApiError::bad_request(
            "invalid-oidc-link",
            "issuer and subject must be non-empty",
        ));
    }
    let principal = parse_principal(&req.principal)?;
    let id = OidcLinkId::derive(&json!({
        "boundary": boundary,
        "issuer": req.issuer,
        "subject": req.subject,
    }))
    .map_err(|e| ApiError::bad_request("invalid-oidc-link", e.to_string()))?;
    let record = OidcLinkRecord {
        id: id.clone(),
        issuer: req.issuer,
        subject: req.subject,
        principal,
        linked_by: authz.principal().clone(),
        created_at: now,
        revoked_at: None,
    };
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::OidcManage.name(),
        id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "link")
    .detail("issuer", record.issuer.as_str())
    .detail("principal", record.principal.as_str())
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutOidcLink(record.clone())),
            audit,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": record.id,
            "issuer": record.issuer,
            "subject": record.subject,
            "principal": record.principal,
        })),
    ))
}

async fn revoke_oidc_link<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let link_id = parse_oidc_link(&id)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::OidcManage,
            enforce_aup: true,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::OidcManage.name(),
        link_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "revoke")
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::RevokeOidcLink {
                id: link_id.clone(),
                at: now,
            }),
            audit,
        )
        .await?;
    Ok(Json(json!({ "revoked": link_id })))
}

async fn list_memberships<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::MembershipManage,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .memberships(&boundary)
        .await?
        .into_iter()
        .map(|m| {
            json!({
                "principal": m.principal,
                "status": m.status.as_str(),
                "added_by": m.added_by,
                "created_at": m.created_at.to_string(),
                "removed_at": m.removed_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct UpsertMembershipRequest {
    principal: String,
    display_name: Option<String>,
    role: String,
}

async fn upsert_membership<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::MembershipManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: UpsertMembershipRequest = parse_json(&body)?;
    let principal = parse_principal(&req.principal)?;
    let role =
        Role::parse(&req.role).ok_or_else(|| ApiError::bad_request("invalid-role", &req.role))?;
    let mut uow = UnitOfWork::new();
    let exists = state
        .store
        .principals(&boundary)
        .await?
        .iter()
        .any(|p| p.id == principal);
    if !exists {
        uow.push(Write::PutPrincipal(PrincipalRecord {
            id: principal.clone(),
            kind: PrincipalKind::Human,
            display_name: req
                .display_name
                .unwrap_or_else(|| principal.as_str().to_owned()),
            created_at: now,
        }));
    }
    uow.push(Write::PutRoleBinding(RoleBinding {
        principal: principal.clone(),
        role,
    }));
    uow.push(Write::PutMembership(BoundaryMembershipRecord {
        principal: principal.clone(),
        status: MembershipStatus::Active,
        added_by: authz.principal().clone(),
        created_at: now,
        removed_at: None,
    }));
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::MembershipManage.name(),
        principal.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "add")
    .detail("role", role.as_str())
    .build();
    state.store.commit(&boundary, uow, audit).await?;
    Ok(Json(json!({
        "principal": principal,
        "role": role.as_str(),
        "status": "active",
    })))
}

async fn remove_membership<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, prn)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let principal = parse_principal(&prn)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::MembershipManage,
            enforce_aup: true,
        },
    )
    .await?;
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::MembershipManage.name(),
        principal.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("action", "remove")
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::PutMembership(BoundaryMembershipRecord {
                principal: principal.clone(),
                status: MembershipStatus::Removed,
                added_by: authz.principal().clone(),
                created_at: now,
                removed_at: Some(now),
            })),
            audit,
        )
        .await?;
    Ok(Json(json!({ "principal": principal, "status": "removed" })))
}

#[derive(Debug, Deserialize)]
struct EnqueueScanJobRequest {
    engagement: String,
    target: String,
    idempotency_key: String,
}

/// Enqueue-only scan endpoint (`C2`): never executes analyzers on the request handler.
async fn enqueue_scan_job<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::JobEnqueue,
            enforce_aup: true,
        },
    )
    .await?;
    let req: EnqueueScanJobRequest = parse_json(&body)?;
    let engagement = parse_engagement(&req.engagement)?;
    if state
        .store
        .get_engagement(&boundary, &engagement)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found(
            "engagement-not-found",
            "engagement not found in boundary",
        ));
    }
    let key_val = json!({ "key": req.idempotency_key });
    let idempotency_key = String::from_utf8(
        corro_model::to_canonical_value_bytes(&key_val)
            .map_err(|e| ApiError::bad_request("invalid-key", e.to_string()))?,
    )
    .map_err(|e| ApiError::bad_request("invalid-key", e.to_string()))?;
    let payload_jcs = String::from_utf8(
        corro_model::to_canonical_value_bytes(&json!({
            "engagement": engagement,
            "target": req.target,
        }))
        .map_err(|e| ApiError::bad_request("invalid-payload", e.to_string()))?,
    )
    .map_err(|e| ApiError::bad_request("invalid-payload", e.to_string()))?;
    let job_id = JobId::derive(&json!({
        "boundary": boundary,
        "kind": JobKind::Scan.as_str(),
        "idempotency_key": key_val,
    }))
    .map_err(|e| ApiError::bad_request("invalid-job-id", e.to_string()))?;
    let audit = AuditBuilder::new(
        authz.principal(),
        Operation::JobEnqueue.name(),
        job_id.as_str(),
        AuditOutcome::Allowed,
        now,
    )
    .detail("engagement", engagement.as_str())
    .detail("kind", JobKind::Scan.as_str())
    .build();
    state
        .store
        .commit(
            &boundary,
            UnitOfWork::new().with(Write::EnqueueJob(JobSpec {
                id: job_id.clone(),
                kind: JobKind::Scan,
                idempotency_key,
                payload_jcs,
                not_before: now,
            })),
            audit,
        )
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "job_id": job_id,
            "kind": JobKind::Scan.as_str(),
            "state": "queued",
        })),
    ))
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncEventWire {
    seq: u64,
    event_id: String,
    prev_hash: String,
    event_hash: String,
    schema_version: u32,
    kind: String,
    payload_jcs: String,
    signer_fp: String,
    signature_b64: String,
    created_at: String,
    #[serde(default)]
    tsa_token_b64: Option<String>,
}

impl SyncEventWire {
    fn into_record(self) -> Result<SyncEventRecord, ApiError> {
        Ok(SyncEventRecord {
            seq: self.seq,
            event_id: corro_model::SyncEventId::parse(&self.event_id)
                .map_err(|e| ApiError::bad_request("invalid-sync-event", e.to_string()))?,
            prev_hash: Digest32::parse(&self.prev_hash)
                .map_err(|e| ApiError::bad_request("invalid-sync-event", e.to_string()))?,
            event_hash: Digest32::parse(&self.event_hash)
                .map_err(|e| ApiError::bad_request("invalid-sync-event", e.to_string()))?,
            schema_version: self.schema_version,
            kind: self.kind,
            payload_jcs: self.payload_jcs,
            signer_fp: self.signer_fp,
            signature: B64_STD
                .decode(&self.signature_b64)
                .map_err(|_| ApiError::bad_request("invalid-sync-event", "bad signature base64"))?,
            created_at: UtcTimestamp::parse_canonical(&self.created_at)
                .map_err(|e| ApiError::bad_request("invalid-sync-event", e.to_string()))?,
            tsa_token_der: self
                .tsa_token_b64
                .map(|b| {
                    B64_STD.decode(b).map_err(|_| {
                        ApiError::bad_request("invalid-sync-event", "bad TSA token base64")
                    })
                })
                .transpose()?,
        })
    }
}

#[derive(Debug, Deserialize)]
struct SyncPushRequest {
    peer_id: String,
    signer_public_key_b64: String,
    events: Vec<SyncEventWire>,
}

fn map_sync_error(err: kernel_sync::SyncError) -> ApiError {
    match err {
        kernel_sync::SyncError::BoundaryNotEmpty { .. } => {
            ApiError::conflict("boundary-not-empty", err.to_string())
        }
        kernel_sync::SyncError::InvalidSignature(_) => {
            ApiError::unauthorized("invalid-sync-signature", err.to_string())
        }
        kernel_sync::SyncError::ChainOrder(_) | kernel_sync::SyncError::Integrity(_) => {
            ApiError::conflict("sync-chain-error", err.to_string())
        }
        kernel_sync::SyncError::WrongOperation { .. } => {
            ApiError::forbidden("wrong-operation", err.to_string())
        }
        kernel_sync::SyncError::InvalidEvent(_) => {
            ApiError::bad_request("invalid-sync-event", err.to_string())
        }
        kernel_sync::SyncError::Store(s) => ApiError::from(s),
    }
}

async fn sync_status<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::SyncRead,
            enforce_aup: true,
        },
    )
    .await?;
    let head = state.store.sync_head(&boundary).await?;
    Ok(Json(json!({
        "boundary": boundary,
        "head": head.map(|h| json!({"seq": h.seq, "event_hash": h.link_hash.to_string()})),
    })))
}

async fn sync_initial<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::SyncPush,
            enforce_aup: true,
        },
    )
    .await?;
    let req: SyncPushRequest = parse_json(&body)?;
    let pk: [u8; 32] = B64_STD
        .decode(&req.signer_public_key_b64)
        .map_err(|_| ApiError::bad_request("invalid-public-key", "invalid base64"))?
        .try_into()
        .map_err(|_| ApiError::bad_request("invalid-public-key", "must be 32 bytes"))?;
    let events: Vec<SyncEventRecord> = req
        .events
        .into_iter()
        .map(SyncEventWire::into_record)
        .collect::<Result<_, _>>()?;
    // Verify signer belongs to an active credential in this boundary.
    let fp = sha256(&pk);
    let active = state
        .store
        .credential(&boundary, &fp)
        .await?
        .is_some_and(|c| c.revoked_at.is_none());
    if !active {
        return Err(ApiError::unauthorized(
            "untrusted-sync-signer",
            "sync signer public key is not an active credential in this boundary",
        ));
    }
    let result =
        kernel_sync::apply_initial_migration(&state.store, &authz, &req.peer_id, &events, &pk, now)
            .await
            .map_err(map_sync_error)?;
    Ok(Json(result))
}

async fn sync_events_push<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::SyncPush,
            enforce_aup: true,
        },
    )
    .await?;
    let req: SyncPushRequest = parse_json(&body)?;
    let pk: [u8; 32] = B64_STD
        .decode(&req.signer_public_key_b64)
        .map_err(|_| ApiError::bad_request("invalid-public-key", "invalid base64"))?
        .try_into()
        .map_err(|_| ApiError::bad_request("invalid-public-key", "must be 32 bytes"))?;
    let events: Vec<SyncEventRecord> = req
        .events
        .into_iter()
        .map(SyncEventWire::into_record)
        .collect::<Result<_, _>>()?;
    let fp = sha256(&pk);
    let active = state
        .store
        .credential(&boundary, &fp)
        .await?
        .is_some_and(|c| c.revoked_at.is_none());
    if !active {
        return Err(ApiError::unauthorized(
            "untrusted-sync-signer",
            "sync signer public key is not an active credential in this boundary",
        ));
    }
    let result =
        kernel_sync::apply_incremental_batch(&state.store, &authz, &req.peer_id, &events, &pk, now)
            .await
            .map_err(map_sync_error)?;
    Ok(Json(result))
}

fn parse_project(raw: &str) -> Result<ProjectId, ApiError> {
    ProjectId::parse(raw).map_err(|_| ApiError::bad_request("invalid-project-id", raw))
}

fn parse_snapshot(raw: &str) -> Result<ProjectSnapshotId, ApiError> {
    ProjectSnapshotId::parse(raw).map_err(|_| ApiError::bad_request("invalid-snapshot-id", raw))
}

fn parse_claim(raw: &str) -> Result<ClaimId, ApiError> {
    ClaimId::parse(raw).map_err(|_| ApiError::bad_request("invalid-claim-id", raw))
}

async fn list_projects<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::ProjectRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .projects(&boundary)
        .await?
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "slug": p.slug,
                "display_name": p.display_name,
                "repo_url": p.repo_url,
                "default_branch": p.default_branch,
                "created_at": p.created_at.to_string(),
                "archived_at": p.archived_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CreateProjectRequest {
    slug: String,
    display_name: String,
    repo_url: Option<String>,
    default_branch: Option<String>,
}

async fn create_project<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::ProjectCreate,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CreateProjectRequest = parse_json(&body)?;
    let git = match req.repo_url {
        Some(url) => Some(
            GitSourceBinding::new(&url, req.default_branch.as_deref().unwrap_or("main"))
                .map_err(kernel_project::ProjectServiceError::Model)?,
        ),
        None => None,
    };
    let record = kernel_project::create_project(
        &state.store,
        &authz,
        &req.slug,
        &req.display_name,
        git.as_ref(),
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": record.id,
            "slug": record.slug,
            "display_name": record.display_name,
            "repo_url": record.repo_url,
            "default_branch": record.default_branch,
            "created_at": record.created_at.to_string(),
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct SnapshotQuery {
    branch: Option<String>,
}

async fn list_project_snapshots<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, prj)): Path<(String, String)>,
    Query(q): Query<SnapshotQuery>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let project_id = parse_project(&prj)?;
    let (_authz, _now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::ProjectRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .project_snapshots(&boundary, &project_id, q.branch.as_deref())
        .await?
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id,
                "project": s.project,
                "branch": s.branch,
                "commit_sha": s.commit_sha,
                "kind": s.kind,
                "rating": s.rating.as_str(),
                "sbom_quality_score": s.sbom_quality_score,
                "coverage_status": s.coverage_status.as_str(),
                "summary_jcs": s.summary_jcs,
                "created_at": s.created_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct MeasuresQuery {
    snapshot: Option<String>,
}

async fn list_project_measures<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, prj)): Path<(String, String)>,
    Query(q): Query<MeasuresQuery>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let project_id = parse_project(&prj)?;
    let (_authz, _now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::ProjectRead,
            enforce_aup: true,
        },
    )
    .await?;
    let snap_id = match q.snapshot {
        Some(raw) => parse_snapshot(&raw)?,
        None => {
            let snaps = state
                .store
                .project_snapshots(&boundary, &project_id, None)
                .await?;
            let Some(last) = snaps.last() else {
                return Ok(Json(json!({ "snapshot": null, "items": [] })));
            };
            last.id.clone()
        }
    };
    let items: Vec<_> = state
        .store
        .quality_measures(&boundary, &snap_id)
        .await?
        .into_iter()
        .map(|m| {
            json!({
                "snapshot": m.snapshot,
                "metric_key": m.metric_key,
                "metric_value": m.metric_value,
                "rating": m.rating,
            })
        })
        .collect();
    Ok(Json(json!({ "snapshot": snap_id, "items": items })))
}

#[derive(Debug, Deserialize)]
struct SnippetQuery {
    path: String,
}

/// Guarded source-snippet endpoint (`INV-36`): unconditionally returns 403 for
/// restricted files (`.env*`, `*.pem`, `*.key`, `id_rsa`, etc.) and never serves
/// raw restricted source material over the API.
async fn source_snippet_guard<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, prj)): Path<(String, String)>,
    Query(q): Query<SnippetQuery>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let project_id = parse_project(&prj)?;
    let (_authz, _now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::ProjectRead,
            enforce_aup: true,
        },
    )
    .await?;
    kernel_project::guard_source_path(&q.path)
        .map_err(kernel_project::ProjectServiceError::Model)?;
    if state.store.project(&boundary, &project_id).await?.is_none() {
        return Err(ApiError::not_found(
            "project-not-found",
            "project not found",
        ));
    }
    Err::<axum::response::Response, ApiError>(ApiError::not_found(
        "source-snippet-unavailable",
        "server does not store raw source code content; inspect redacted fingerprints instead",
    ))
}

async fn list_suppressions<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let (_authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::ProjectRead,
            enforce_aup: true,
        },
    )
    .await?;
    let items: Vec<_> = state
        .store
        .active_suppressions(&boundary, now)
        .await?
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id,
                "finding": s.finding,
                "reason": s.reason,
                "created_by": s.created_by,
                "created_at": s.created_at.to_string(),
                "expires_at": s.expires_at.map(|t| t.to_string()),
                "revoked_at": s.revoked_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CreateSuppressionRequest {
    finding: String,
    reason: String,
    expires_at: Option<String>,
}

async fn create_suppression<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::SuppressionManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: CreateSuppressionRequest = parse_json(&body)?;
    let finding = parse_finding(&req.finding)?;
    let expires_at = req
        .expires_at
        .as_deref()
        .map(|s| {
            UtcTimestamp::parse_canonical(s)
                .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))
        })
        .transpose()?;
    let record = kernel_project::create_suppression(
        &state.store,
        &authz,
        &finding,
        &req.reason,
        expires_at,
        now,
    )
    .await?;
    let _ = SuppressionId::parse(record.id.as_str());
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": record.id,
            "finding": record.finding,
            "reason": record.reason,
            "mode": "keep-and-flag",
            "expires_at": record.expires_at.map(|t| t.to_string()),
        })),
    ))
}

async fn get_reachability<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (_authz, _now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &[],
            op: Operation::FindingsRead,
            enforce_aup: true,
        },
    )
    .await?;
    let verdicts: Vec<_> = state
        .store
        .reachability_verdicts(&boundary, &finding_id)
        .await?
        .into_iter()
        .map(|v| {
            json!({
                "id": v.id,
                "finding": v.finding,
                "purl": v.purl,
                "status": v.status.as_str(),
                "undecided_reason": v.undecided_reason.map(|r| r.as_str()),
                "evidence_sha256": v.evidence_sha256.map(|d| d.to_string()),
                "cache_key_sha256": v.cache_key_sha256.to_string(),
                "supersedes_id": v.supersedes_id,
                "withdrawn_reason": v.withdrawn_reason,
                "recorded_by": v.recorded_by,
                "recorded_at": v.recorded_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({ "finding": finding_id, "verdicts": verdicts })))
}

#[derive(Debug, Deserialize)]
struct PostReachabilityRequest {
    purl: String,
    status: String,
    undecided_reason: Option<String>,
    evidence_sha256: Option<String>,
    cache_key_sha256: String,
    detail_jcs: Option<String>,
    engine_version: Option<String>,
    coverage_complete: bool,
}

async fn post_reachability<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::ReachabilityRecord,
            enforce_aup: true,
        },
    )
    .await?;
    let req: PostReachabilityRequest = parse_json(&body)?;
    let status = ReachabilityVerdictStatus::parse(&req.status)
        .ok_or_else(|| ApiError::bad_request("invalid-verdict-status", &req.status))?;
    let undecided_reason = req
        .undecided_reason
        .as_deref()
        .map(|s| {
            UndecidedReason::parse(s)
                .ok_or_else(|| ApiError::bad_request("invalid-undecided-reason", s))
        })
        .transpose()?;
    let evidence_sha256 = req
        .evidence_sha256
        .as_deref()
        .map(|s| Digest32::parse(s).map_err(|_| ApiError::bad_request("invalid-digest", s)))
        .transpose()?;
    let cache_key_sha256 = Digest32::parse(&req.cache_key_sha256)
        .map_err(|_| ApiError::bad_request("invalid-cache-key", &req.cache_key_sha256))?;
    let verdict = kernel_reachability::record_verdict(
        &state.store,
        &authz,
        kernel_reachability::VerdictInput {
            finding: finding_id,
            purl: req.purl,
            status,
            undecided_reason,
            evidence_sha256,
            cache_key_sha256,
            detail_jcs: req.detail_jcs.unwrap_or_else(|| "{}".to_owned()),
            engine_version: req
                .engine_version
                .unwrap_or_else(|| "corro-reachability/0.1.0".to_owned()),
            coverage_complete: req.coverage_complete,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": verdict.id,
            "status": verdict.status.as_str(),
            "supersedes_id": verdict.supersedes_id,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct WithdrawReachabilityRequest {
    reason: String,
}

async fn withdraw_reachability<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::ReachabilityWithdraw,
            enforce_aup: true,
        },
    )
    .await?;
    let req: WithdrawReachabilityRequest = parse_json(&body)?;
    let verdict =
        kernel_reachability::withdraw_verdict(&state.store, &authz, &finding_id, &req.reason, now)
            .await?;
    Ok(Json(json!({
        "id": verdict.id,
        "status": verdict.status.as_str(),
        "supersedes_id": verdict.supersedes_id,
    })))
}

#[derive(Debug, Deserialize)]
struct ClaimsQuery {
    engagement: Option<String>,
}

async fn list_claims<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    Query(q): Query<ClaimsQuery>,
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
            op: Operation::FindingsRead,
            enforce_aup: true,
        },
    )
    .await?;
    let mut claims = Vec::new();
    if let Some(eng) = q.engagement {
        let eng_id = parse_engagement(&eng)?;
        claims.extend(state.store.claims(&boundary, &eng_id).await?);
    } else {
        for eng in state.store.list_engagements(&boundary).await? {
            claims.extend(state.store.claims(&boundary, &eng.id).await?);
        }
    }
    let mut items = Vec::with_capacity(claims.len());
    for c in claims {
        let verdicts: Vec<_> = state
            .store
            .claim_verdicts(&boundary, &c.id)
            .await?
            .into_iter()
            .map(|v| {
                json!({
                    "seq": v.seq,
                    "verifier": v.verifier,
                    "decision": v.decision.as_str(),
                    "confidence_bps": v.confidence_bps,
                    "applied_threshold_bps": v.applied_threshold_bps,
                    "rationale": v.rationale,
                    "decided_at": v.decided_at.to_string(),
                })
            })
            .collect();
        items.push(json!({
            "id": c.id,
            "engagement": c.engagement,
            "kind": c.kind,
            "claim_class": c.claim_class.as_str(),
            "payload_jcs": c.payload_jcs,
            "proposer": c.proposer,
            "proposer_is_machine": c.proposer_is_machine,
            "status": c.status.as_str(),
            "created_at": c.created_at.to_string(),
            "verdicts": verdicts,
        }));
    }
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct ProposeClaimRequest {
    engagement: String,
    payload: ClaimPayload,
    #[serde(default)]
    proposer_is_machine: bool,
}

async fn propose_claim<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::ClaimPropose,
            enforce_aup: true,
        },
    )
    .await?;
    let req: ProposeClaimRequest = parse_json(&body)?;
    let eng_id = parse_engagement(&req.engagement)?;
    let record = kernel_claim::propose_claim(
        &state.store,
        &authz,
        &eng_id,
        req.payload,
        req.proposer_is_machine,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": record.id,
            "kind": record.kind,
            "claim_class": record.claim_class.as_str(),
            "status": record.status.as_str(),
            "proposer_is_machine": record.proposer_is_machine,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct VerifyClaimRequest {
    confidence_bps: u16,
    rationale: String,
}

async fn verify_claim<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, clm)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let claim_id = parse_claim(&clm)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::ClaimVerify,
            enforce_aup: true,
        },
    )
    .await?;
    let req: VerifyClaimRequest = parse_json(&body)?;
    let verdict = kernel_claim::verify_claim(
        &state.store,
        &authz,
        &claim_id,
        req.confidence_bps,
        state.confidence,
        &req.rationale,
        now,
    )
    .await?;
    Ok(Json(json!({
        "claim": verdict.claim,
        "decision": verdict.decision.as_str(),
        "confidence_bps": verdict.confidence_bps,
        "applied_threshold_bps": verdict.applied_threshold_bps,
    })))
}

#[derive(Debug, Deserialize)]
struct ConfirmClaimRequest {
    rationale: String,
}

async fn confirm_claim<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, clm)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let claim_id = parse_claim(&clm)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::ClaimConfirm,
            enforce_aup: true,
        },
    )
    .await?;
    let req: ConfirmClaimRequest = parse_json(&body)?;
    let verdict =
        kernel_claim::confirm_claim(&state.store, &authz, &claim_id, &req.rationale, now).await?;
    Ok(Json(json!({
        "claim": verdict.claim,
        "decision": verdict.decision.as_str(),
        "applied_threshold_bps": verdict.applied_threshold_bps,
    })))
}

async fn list_sla<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::SlaRead,
            enforce_aup: true,
        },
    )
    .await?;
    let states: Vec<_> = state
        .store
        .sla_states(&boundary)
        .await?
        .into_iter()
        .map(|s| {
            json!({
                "finding": s.finding,
                "score": s.score,
                "tier": s.tier.as_str(),
                "anchor_detected_at": s.anchor_detected_at.to_string(),
                "deadline_at": s.deadline_at.to_string(),
                "overridden_by": s.overridden_by,
                "override_reason": s.override_reason,
                "updated_at": s.updated_at.to_string(),
            })
        })
        .collect();
    let acceptances: Vec<_> = state
        .store
        .risk_acceptances(&boundary, None)
        .await?
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "finding": r.finding,
                "owner": r.owner,
                "reason": r.reason,
                "compensating_control": r.compensating_control,
                "accepted_at": r.accepted_at.to_string(),
                "expires_at": r.expires_at.to_string(),
                "expired_at": r.expired_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(
        json!({ "items": states, "risk_acceptances": acceptances }),
    ))
}

#[derive(Debug, Deserialize)]
struct AcceptRiskRequest {
    reason: String,
    compensating_control: String,
    expires_at: String,
    #[serde(default)]
    escalate_tier: Option<String>,
}

async fn accept_risk<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding_id = parse_finding(&fnd)?;
    let (authz, now) = require_authz(
        &state,
        AuthzRequest {
            boundary: &boundary,
            headers: &headers,
            method: &method,
            uri: &uri,
            body: &body,
            op: Operation::SlaManage,
            enforce_aup: true,
        },
    )
    .await?;
    let req: AcceptRiskRequest = parse_json(&body)?;
    if let Some(tier_str) = req.escalate_tier {
        let tier = SlaTier::parse(&tier_str)
            .ok_or_else(|| ApiError::bad_request("invalid-sla-tier", &tier_str))?;
        let _ = kernel_sla::escalate_sla(&state.store, &authz, &finding_id, tier, &req.reason, now)
            .await?;
    }
    let expires_at = UtcTimestamp::parse_canonical(&req.expires_at)
        .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?;
    let ra = kernel_sla::accept_risk(
        &state.store,
        &authz,
        &finding_id,
        &req.reason,
        &req.compensating_control,
        expires_at,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": ra.id,
            "finding": ra.finding,
            "owner": ra.owner,
            "expires_at": ra.expires_at.to_string(),
        })),
    ))
}

async fn reconcile_sla<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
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
            op: Operation::SlaManage,
            enforce_aup: true,
        },
    )
    .await?;
    let reopened =
        kernel_sla::reconcile_expired_risk_acceptances(&state.store, &authz, now).await?;
    Ok(Json(json!({ "reopened": reopened })))
}

#[derive(Debug, Deserialize)]
struct ReportsQuery {
    engagement: Option<String>,
}

async fn list_reports<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path(bnd): Path<String>,
    Query(q): Query<ReportsQuery>,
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
            op: Operation::ReportRead,
            enforce_aup: true,
        },
    )
    .await?;
    let eng_id = q.engagement.as_deref().map(parse_engagement).transpose()?;
    let items: Vec<_> = state
        .store
        .rendered_reports(&boundary, eng_id.as_ref())
        .await?
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "engagement": r.engagement,
                "format": r.format,
                "locale": r.locale,
                "tz_offset": r.tz_offset,
                "content_sha256": r.content_sha256.to_string(),
                "finding_count": r.finding_count,
                "exhibit_count": r.exhibit_count,
                "rendered_by": r.rendered_by,
                "rendered_at": r.rendered_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct RenderReportRequest {
    engagement: String,
    #[serde(default = "default_report_fmt")]
    format: String,
    #[serde(default = "default_locale")]
    locale: String,
    #[serde(default = "default_tz")]
    tz_offset: String,
    generated_at: Option<String>,
}

fn default_report_fmt() -> String {
    "json".to_owned()
}
fn default_locale() -> String {
    "en-US".to_owned()
}
fn default_tz() -> String {
    "+00:00".to_owned()
}

async fn render_report_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: RenderReportRequest = parse_json(&body)?;
    let eng_id = parse_engagement(&req.engagement)?;
    let doc_fmt = ReportDocFormat::parse(&req.format)
        .ok_or_else(|| ApiError::bad_request("invalid-report-format", &req.format))?;
    let generated_at = match req.generated_at.as_deref() {
        Some(ts) => UtcTimestamp::parse_canonical(ts)
            .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?,
        None => now,
    };
    let data = kernel_report::collect_verified_report_data(&state.store, &authz, &eng_id).await?;
    let finding_rows: Vec<ReportFindingRow> = data
        .findings
        .iter()
        .map(|f| ReportFindingRow {
            id: f.id.as_str().to_owned(),
            dedup_key: f.dedup_key.clone(),
            kind: f.kind.clone(),
            status: f.status.clone(),
            priority_score: f.priority_score,
            confirmed_by: f
                .confirmed_by
                .as_ref()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default(),
        })
        .collect();
    let exhibit_rows: Vec<ReportExhibitRow> = data
        .exhibits
        .iter()
        .map(|e| ReportExhibitRow {
            seq: e.seq,
            content_sha256: e.content_sha256.to_string(),
            content_type: e.content_type.clone(),
            producer: e.producer.clone(),
        })
        .collect();
    let input = RenderReportInput {
        engagement_id: eng_id.as_str().to_owned(),
        locale: req.locale.clone(),
        tz_offset: req.tz_offset.clone(),
        generated_at,
        coverage_status: data.coverage_status,
        findings: finding_rows,
        exhibits: exhibit_rows,
    };
    let bytes = render_report(doc_fmt, &input)
        .map_err(|e| ApiError::bad_request("report-render-failed", e.to_string()))?;
    let record = kernel_report::record_rendered_report(
        &state.store,
        &authz,
        &eng_id,
        doc_fmt.as_str(),
        &req.locale,
        &req.tz_offset,
        &bytes,
        u64::try_from(data.findings.len()).unwrap_or(u64::MAX),
        u64::try_from(data.exhibits.len()).unwrap_or(u64::MAX),
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "report": {
                "id": record.id,
                "format": record.format,
                "locale": record.locale,
                "tz_offset": record.tz_offset,
                "content_sha256": record.content_sha256.to_string(),
                "finding_count": record.finding_count,
                "exhibit_count": record.exhibit_count,
            },
            "content": String::from_utf8_lossy(&bytes).into_owned(),
        })),
    ))
}
