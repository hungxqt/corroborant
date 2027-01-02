//! HTTP middleware: canonical path rejection before authn, security headers, request IDs.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::Request;
use axum::http::header::{CACHE_CONTROL, HeaderName, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::error::ApiError;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);
static X_FRAME_OPTIONS: HeaderName = HeaderName::from_static("x-frame-options");
static REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
static PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");
static CONTENT_SECURITY_POLICY: HeaderName = HeaderName::from_static("content-security-policy");
static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Rejects non-canonical request paths before authentication or routing (P1.3).
/// Refuses traversal segments (`.`, `..`), duplicate slashes (`//`), backslashes,
/// encoded separators/dots (`%2f`, `%5c`, `%2e`, `%00`), and non-root trailing slashes.
pub async fn canonical_path_guard(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if let Some(reason) = non_canonical_reason(path) {
        return ApiError::new(StatusCode::BAD_REQUEST, "non-canonical-path", reason)
            .into_response();
    }
    next.run(req).await
}

/// Checks whether a raw URI path violates canonical path rules.
pub fn non_canonical_reason(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') {
        return Some("path must start with '/'");
    }
    if path.contains('\\') {
        return Some("path must not contain backslashes");
    }
    if path.contains("//") {
        return Some("path must not contain duplicate slashes");
    }
    if path.len() > 1 && path.ends_with('/') {
        return Some("non-root path must not end with a trailing slash");
    }
    let lower = path.to_ascii_lowercase();
    for forbidden in ["%2f", "%5c", "%2e", "%00"] {
        if lower.contains(forbidden) {
            return Some("path must not contain percent-encoded separators, dots or NUL");
        }
    }
    for segment in path.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Some("path must not contain dot segments");
        }
    }
    None
}

/// Adds baseline security headers (`nosniff`, `CSP`, `X-Frame-Options`, `Referrer-Policy`,
/// `Permissions-Policy`, `no-store` for `/v1/*`) and propagates/mints `x-request-id` (`P5-F28`).
pub async fn security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/v1/");
    let req_id = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            let seq = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            format!("req-{seq:016x}")
        });
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS.clone(), HeaderValue::from_static("DENY"));
    headers.insert(
        REFERRER_POLICY.clone(),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        PERMISSIONS_POLICY.clone(),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        CONTENT_SECURITY_POLICY.clone(),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'",
        ),
    );
    if is_api {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if let Ok(val) = HeaderValue::from_str(&req_id) {
        headers.insert(X_REQUEST_ID.clone(), val);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::non_canonical_reason;

    #[test]
    fn rejects_traversal_double_slashes_encoded_separators_and_trailing_slashes() {
        assert!(non_canonical_reason("/healthz").is_none());
        assert!(non_canonical_reason("/").is_none());
        assert!(non_canonical_reason("/v1/boundaries/bnd-1/findings").is_none());
        assert!(non_canonical_reason("/v1/boundaries/../x").is_some());
        assert!(non_canonical_reason("/v1//boundaries").is_some());
        assert!(non_canonical_reason("/v1/boundaries/").is_some());
        assert!(non_canonical_reason("/v1/boundaries%2fx").is_some());
        assert!(non_canonical_reason("/v1/boundaries%2Fx").is_some());
        assert!(non_canonical_reason("/v1/%2e%2e/x").is_some());
        assert!(non_canonical_reason("/v1/a\\b").is_some());
        assert!(non_canonical_reason("/v1/a%00b").is_some());
        assert!(non_canonical_reason("/v1/./findings").is_some());
    }
}
