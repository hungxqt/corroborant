//! Phase P2 HTTP/JSON API routes (`P2.1`–`P2.4`).
//!
//! All routes authenticate via `require_authz`, enforce AUP + Cedar policy,
//! and scope every store query strictly to `{bnd}`.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use corro_kernel::authz::Operation;
use corro_kernel::p2::{self as kernel_p2, SignedRetractionInput};
use corro_model::{
    AdvisoryHitStatus, CampaignId, PrincipalId, PublishDestinationId, RemoteWriteId,
    RemoteWriteState, ScanRunId, UtcTimestamp,
};
use corro_store::{Store, WorkQueue};
use serde::Deserialize;
use serde_json::json;

use crate::error::ApiError;
use crate::routes::{
    AppState, AuthzRequest, parse_boundary, parse_engagement, parse_finding, parse_json,
    parse_principal, require_authz,
};

pub(crate) fn merge_p2_routes<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    router: Router<AppState<S>>,
) -> Router<AppState<S>> {
    router
        .route(
            "/v1/boundaries/{bnd}/advisory-hits",
            get(list_advisory_hits::<S>).post(record_advisory_hit_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/advisory/schedules",
            get(list_schedules::<S>).post(upsert_schedule_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/advisory/retractions",
            post(retract_advisory_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/campaigns",
            get(list_campaigns::<S>).post(create_campaign_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/campaigns/{id}/retest",
            post(attach_retest_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/campaigns/{id}/snapshots",
            post(create_snapshot_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/campaigns/{id}/delta",
            get(list_deltas_route::<S>).post(compute_delta_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/campaigns/{id}/signoff",
            post(signoff_campaign_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/findings/{fnd}/comment-mentions",
            post(comment_with_mentions_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/notifications",
            get(list_notifications::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/notification-rules",
            post(set_notification_rule_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/publish-destinations",
            get(list_destinations::<S>).post(create_destination_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/remote-writes",
            get(list_remote_writes::<S>).post(queue_remote_write_route::<S>),
        )
        .route(
            "/v1/boundaries/{bnd}/remote-writes/{id}/reconcile",
            post(reconcile_remote_write_route::<S>),
        )
}

fn parse_campaign(raw: &str) -> Result<CampaignId, ApiError> {
    CampaignId::parse(raw).map_err(|_| ApiError::bad_request("invalid-campaign-id", raw))
}

fn parse_destination(raw: &str) -> Result<PublishDestinationId, ApiError> {
    PublishDestinationId::parse(raw)
        .map_err(|_| ApiError::bad_request("invalid-destination-id", raw))
}

fn parse_remote_write(raw: &str) -> Result<RemoteWriteId, ApiError> {
    RemoteWriteId::parse(raw).map_err(|_| ApiError::bad_request("invalid-remote-write-id", raw))
}

async fn list_advisory_hits<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
        .advisory_hits(&boundary)
        .await?
        .into_iter()
        .map(|h| {
            json!({
                "id": h.id,
                "advisory_id": h.advisory_id,
                "purl": h.purl,
                "asset_ref": h.asset_ref,
                "status": h.status.as_str(),
                "first_seen_at": h.first_seen_at.to_string(),
                "last_seen_at": h.last_seen_at.to_string(),
                "retracted_at": h.retracted_at.map(|t| t.to_string()),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct RecordHitRequest {
    advisory_id: String,
    purl: String,
    asset_ref: String,
    status: String,
}

async fn record_advisory_hit_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::VulnImport,
            enforce_aup: true,
        },
    )
    .await?;
    let req: RecordHitRequest = parse_json(&body)?;
    let status = AdvisoryHitStatus::parse(&req.status)
        .ok_or_else(|| ApiError::bad_request("invalid-hit-status", &req.status))?;
    let hit = kernel_p2::record_advisory_hit(
        &state.store,
        &authz,
        &req.advisory_id,
        &req.purl,
        &req.asset_ref,
        status,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": hit.id,
            "advisory_id": hit.advisory_id,
            "status": hit.status.as_str(),
        })),
    ))
}

async fn list_schedules<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
        .sync_schedules(&boundary)
        .await?
        .into_iter()
        .map(|s| {
            json!({
                "source_id": s.source_id,
                "interval_seconds": s.interval_seconds,
                "next_run_at": s.next_run_at.to_string(),
                "last_run_at": s.last_run_at.map(|t| t.to_string()),
                "enabled": s.enabled,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct UpsertScheduleRequest {
    source_id: String,
    interval_seconds: i64,
    next_run_at: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

async fn upsert_schedule_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::VulnImport,
            enforce_aup: true,
        },
    )
    .await?;
    let req: UpsertScheduleRequest = parse_json(&body)?;
    let next_run = match req.next_run_at.as_deref() {
        Some(ts) => UtcTimestamp::parse_canonical(ts)
            .map_err(|e| ApiError::bad_request("invalid-timestamp", e.to_string()))?,
        None => now
            .checked_add_seconds(req.interval_seconds.max(60))
            .unwrap_or(now),
    };
    let rec = kernel_p2::upsert_sync_schedule(
        &state.store,
        &authz,
        &req.source_id,
        req.interval_seconds,
        next_run,
        req.enabled,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "source_id": rec.source_id,
            "interval_seconds": rec.interval_seconds,
            "next_run_at": rec.next_run_at.to_string(),
            "enabled": rec.enabled,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct RetractAdvisoryRequest {
    expected_source: String,
    source_id: String,
    advisory_id: String,
    revision: String,
    reason: String,
    signature_b64: String,
}

async fn retract_advisory_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::VulnImport,
            enforce_aup: true,
        },
    )
    .await?;
    let req: RetractAdvisoryRequest = parse_json(&body)?;
    // P5-F02: never trust caller-supplied public keys — look up the server trust root.
    let Some(pk) = state.trusted_advisory_keys.get(&req.source_id).copied() else {
        return Err(ApiError::forbidden(
            "untrusted-advisory-source",
            "no server-configured trusted advisory key for source",
        ));
    };
    let sig = B64_STD
        .decode(req.signature_b64.trim())
        .map_err(|_| ApiError::bad_request("invalid-signature", "invalid base64"))?;
    let (rec, updated_hits) = kernel_p2::apply_signed_retraction(
        &state.store,
        &authz,
        SignedRetractionInput {
            expected_source: &req.expected_source,
            source_id: &req.source_id,
            advisory_id: &req.advisory_id,
            revision: &req.revision,
            reason: &req.reason,
            public_key: &pk,
            signature: &sig,
        },
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "advisory_id": rec.advisory_id,
            "retracted_hits": updated_hits,
        })),
    ))
}

async fn list_campaigns<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
        .campaigns(&boundary)
        .await?
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "slug": c.slug,
                "status": c.status.as_str(),
                "created_at": c.created_at.to_string(),
                "updated_at": c.updated_at.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CreateCampaignRequest {
    slug: String,
    baseline_engagement: String,
}

async fn create_campaign_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: CreateCampaignRequest = parse_json(&body)?;
    let eng = parse_engagement(&req.baseline_engagement)?;
    let c = kernel_p2::create_campaign(&state.store, &authz, &req.slug, &eng, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": c.id,
            "slug": c.slug,
            "status": c.status.as_str(),
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct AttachRetestRequest {
    engagement: String,
}

async fn attach_retest_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let campaign = parse_campaign(&id)?;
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
    let req: AttachRetestRequest = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement)?;
    let link =
        kernel_p2::attach_retest_engagement(&state.store, &authz, &campaign, &eng, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "campaign": link.campaign,
            "engagement": link.engagement,
            "role": link.role,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct CreateSnapshotRequest {
    engagement: String,
    scan_run: String,
    scanners: Vec<String>,
}

async fn create_snapshot_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let campaign = parse_campaign(&id)?;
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
    let req: CreateSnapshotRequest = parse_json(&body)?;
    let eng = parse_engagement(&req.engagement)?;
    let run = ScanRunId::parse(&req.scan_run)
        .map_err(|_| ApiError::bad_request("invalid-scan-run-id", &req.scan_run))?;
    let snap = kernel_p2::seal_campaign_snapshot(
        &state.store,
        &authz,
        &campaign,
        &eng,
        &run,
        &req.scanners,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": snap.id,
            "campaign": snap.campaign,
            "coverage_status": snap.coverage_status.as_str(),
            "content_sha256": snap.content_sha256.to_string(),
        })),
    ))
}

async fn list_deltas_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let campaign = parse_campaign(&id)?;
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
        .campaign_deltas(&boundary, &campaign)
        .await?
        .into_iter()
        .map(|d| {
            json!({
                "id": d.id,
                "from_snapshot": d.from_snapshot,
                "to_snapshot": d.to_snapshot,
                "fixed_count": d.fixed_count,
                "remaining_count": d.remaining_count,
                "new_count": d.new_count,
                "inconclusive_count": d.inconclusive_count,
                "delta_jcs": d.delta_jcs,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct ComputeDeltaRequest {
    from_snapshot: String,
    to_snapshot: String,
}

async fn compute_delta_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let campaign = parse_campaign(&id)?;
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
    let req: ComputeDeltaRequest = parse_json(&body)?;
    let snaps = state.store.campaign_snapshots(&boundary, &campaign).await?;
    let from = snaps
        .iter()
        .find(|s| s.id.as_str() == req.from_snapshot)
        .ok_or_else(|| ApiError::not_found("snapshot-not-found", &req.from_snapshot))?;
    let to = snaps
        .iter()
        .find(|s| s.id.as_str() == req.to_snapshot)
        .ok_or_else(|| ApiError::not_found("snapshot-not-found", &req.to_snapshot))?;
    let delta =
        kernel_p2::compute_and_store_delta(&state.store, &authz, &campaign, from, to, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": delta.id,
            "fixed_count": delta.fixed_count,
            "remaining_count": delta.remaining_count,
            "new_count": delta.new_count,
            "inconclusive_count": delta.inconclusive_count,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct SignoffRequest {
    snapshot: String,
    override_reason: Option<String>,
}

async fn signoff_campaign_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let campaign = parse_campaign(&id)?;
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
    let req: SignoffRequest = parse_json(&body)?;
    let snaps = state.store.campaign_snapshots(&boundary, &campaign).await?;
    let snap = snaps
        .iter()
        .find(|s| s.id.as_str() == req.snapshot)
        .ok_or_else(|| ApiError::not_found("snapshot-not-found", &req.snapshot))?;
    let so = kernel_p2::signoff_campaign(
        &state.store,
        &authz,
        &campaign,
        snap,
        req.override_reason.as_deref(),
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": so.id,
            "status": so.status.as_str(),
            "supersedes_id": so.supersedes_id,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct CommentMentionsRequest {
    body: String,
    #[serde(default)]
    mentions: Vec<String>,
}

async fn comment_with_mentions_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, fnd)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let finding = parse_finding(&fnd)?;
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
    let req: CommentMentionsRequest = parse_json(&body)?;
    let mentions: Vec<PrincipalId> = req
        .mentions
        .iter()
        .map(|s| parse_principal(s))
        .collect::<Result<_, _>>()?;
    let (comment, out_mentions) = kernel_p2::add_comment_with_mentions(
        &state.store,
        &authz,
        &finding,
        &req.body,
        &mentions,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "comment_id": comment.id,
            "mention_count": out_mentions.len(),
        })),
    ))
}

async fn list_notifications<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let events: Vec<_> = state
        .store
        .outbox_events(&boundary)
        .await?
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "idempotency_key": e.idempotency_key,
                "event_kind": e.event_kind,
                "mandatory_alert": e.mandatory_alert,
                "state": e.state.as_str(),
                "attempts": e.attempts,
            })
        })
        .collect();
    let rules: Vec<_> = state
        .store
        .notification_rules(&boundary)
        .await?
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "event_kind": r.event_kind,
                "channel_url": r.channel_url,
                "enabled": r.enabled,
            })
        })
        .collect();
    Ok(Json(json!({ "events": events, "rules": rules })))
}

#[derive(Debug, Deserialize)]
struct NotificationRuleRequest {
    event_kind: String,
    channel_url: String,
    enabled: bool,
}

async fn set_notification_rule_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: NotificationRuleRequest = parse_json(&body)?;
    let rec = kernel_p2::set_notification_rule(
        &state.store,
        &authz,
        &req.event_kind,
        &req.channel_url,
        req.enabled,
        state.allow_loopback_http,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "event_kind": rec.event_kind,
            "enabled": rec.enabled,
        })),
    ))
}

async fn list_destinations<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
        .publish_destinations(&boundary)
        .await?
        .into_iter()
        .map(|d| {
            json!({
                "id": d.id,
                "name": d.name,
                "kind": d.kind,
                "endpoint_url": d.endpoint_url,
                "enabled": d.enabled,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct CreateDestinationRequest {
    name: String,
    kind: String,
    endpoint_url: String,
}

async fn create_destination_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
    let req: CreateDestinationRequest = parse_json(&body)?;
    let d = kernel_p2::register_publish_destination(
        &state.store,
        &authz,
        &req.name,
        &req.kind,
        &req.endpoint_url,
        state.allow_loopback_http,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": d.id,
            "name": d.name,
            "endpoint_url": d.endpoint_url,
        })),
    ))
}

async fn list_remote_writes<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
        .remote_writes(&boundary)
        .await?
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "destination": w.destination,
                "idempotency_key": w.idempotency_key,
                "state": w.state.as_str(),
                "remote_ref": w.remote_ref,
                "attempts": w.attempts,
                "last_error": w.last_error,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
struct QueueRemoteWriteRequest {
    destination: String,
    idempotency_key: String,
    payload: serde_json::Value,
}

async fn queue_remote_write_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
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
            op: Operation::FindingsConfirm,
            enforce_aup: true,
        },
    )
    .await?;
    let req: QueueRemoteWriteRequest = parse_json(&body)?;
    let dst = parse_destination(&req.destination)?;
    let w = kernel_p2::queue_remote_write(
        &state.store,
        &authz,
        &dst,
        &req.idempotency_key,
        &req.payload,
        now,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": w.id,
            "state": w.state.as_str(),
            "idempotency_key": w.idempotency_key,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct ReconcileRemoteWriteRequest {
    state: String,
    remote_ref: Option<String>,
    error: Option<String>,
}

async fn reconcile_remote_write_route<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    State(state): State<AppState<S>>,
    Path((bnd, id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let boundary = parse_boundary(&bnd)?;
    let rw_id = parse_remote_write(&id)?;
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
    let req: ReconcileRemoteWriteRequest = parse_json(&body)?;
    let next = RemoteWriteState::parse(&req.state)
        .ok_or_else(|| ApiError::bad_request("invalid-remote-write-state", &req.state))?;
    let updated = kernel_p2::transition_remote_write(
        &state.store,
        &authz,
        &rw_id,
        next,
        req.remote_ref.as_deref(),
        req.error.as_deref(),
        now,
    )
    .await?;
    Ok(Json(json!({
        "id": updated.id,
        "state": updated.state.as_str(),
        "remote_ref": updated.remote_ref,
        "attempts": updated.attempts,
    })))
}
