//! Optional self-hosted Corroborant team server library (`corro-server`, P1.3).
//!
//! Shares the exact same governance kernel, authorization policy, and `Store`
//! contract as the local CLI (`INV-93`).

pub mod auth;
pub mod dispatch;
pub mod error;
pub mod fleet_grpc;
pub mod listen;
pub mod middleware;
pub(crate) mod p2_routes;
pub(crate) mod p3_routes;
pub(crate) mod p4_routes;
pub mod routes;

use std::path::Path;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware as axum_mw;
use corro_store::{Store, WorkQueue};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::timeout::TimeoutLayer;

pub use routes::AppState;

/// Server router options.
#[derive(Debug, Clone)]
pub struct RouterOptions {
    /// Maximum request body bytes (`DefaultBodyLimit`).
    pub max_body_bytes: usize,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Optional absolute path to built read-only Web UI assets (`web/dist`).
    pub web_dist_dir: Option<std::path::PathBuf>,
    /// Optional exact CORS `Origin` allowlist for browser consoles (e.g. `http://127.0.0.1:4173`).
    pub cors_origin: Option<String>,
}

impl Default for RouterOptions {
    fn default() -> Self {
        Self {
            max_body_bytes: 16 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            web_dist_dir: None,
            cors_origin: None,
        }
    }
}

/// Builds the full `axum::Router` with canonical-path guard, body limit,
/// timeout, optional exact-origin CORS, and baseline security headers.
pub fn build_router<S: Store + WorkQueue + Clone + Send + Sync + 'static>(
    state: AppState<S>,
    opts: &RouterOptions,
) -> Router {
    let mut router = routes::api_router::<S>();
    if let Some(dir) = &opts.web_dist_dir
        && dir.is_dir()
    {
        router = mount_static_ui(router, dir);
    }
    let allowed_origin = opts.cors_origin.clone();
    router
        .layer(DefaultBodyLimit::max(opts.max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            opts.request_timeout,
        ))
        .layer(axum_mw::from_fn(middleware::canonical_path_guard))
        .layer(axum_mw::from_fn(move |req, next| {
            let origin_cfg = allowed_origin.clone();
            cors_layer(req, next, origin_cfg)
        }))
        .layer(axum_mw::from_fn(middleware::security_headers))
        .with_state(state)
}

async fn cors_layer(
    req: axum::extract::Request,
    next: axum_mw::Next,
    allowed: Option<String>,
) -> axum::response::Response {
    use axum::http::header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
        ORIGIN, VARY,
    };
    use axum::http::{HeaderValue, Method, StatusCode};
    use axum::response::IntoResponse;

    let Some(allow) = allowed else {
        return next.run(req).await;
    };
    let matches = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == allow);
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let h = resp.headers_mut();
        h.insert(VARY, HeaderValue::from_static("Origin"));
        if matches && let Ok(v) = HeaderValue::from_str(&allow) {
            h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, v);
            h.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
            );
            h.insert(
                ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(
                    "authorization, content-type, x-corro-key-pub, x-corro-timestamp, x-corro-signature, x-request-id",
                ),
            );
        }
        return resp;
    }
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(VARY, HeaderValue::from_static("Origin"));
    if matches && let Ok(v) = HeaderValue::from_str(&allow) {
        resp.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    resp
}

fn mount_static_ui<S: Clone + Send + Sync + 'static>(router: Router<S>, dir: &Path) -> Router<S> {
    let index = dir.join("index.html");
    let serve = ServeDir::new(dir).not_found_service(ServeFile::new(index));
    router.fallback_service(serve)
}
