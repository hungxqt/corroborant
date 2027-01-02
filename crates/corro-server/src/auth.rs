//! Server request authentication: Ed25519 signed HTTP headers and OIDC JWTs (INV-89, INV-90).
//!
//! OIDC tokens are strictly mapped to an admin-linked `(boundary_id, issuer, subject)`
//! row in `oidc_link`. Any `roles`, `groups`, `scope`, or `admin` claims inside the JWT
//! are completely ignored — authorization comes solely from the store.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use corro_kernel::authn::{Authenticated, authenticate_oidc, authenticate_signed_request};
use corro_kernel::identity::OperatorKey;
use corro_model::{BoundaryId, UtcTimestamp, sha256};
use corro_store::Store;
use ed25519_dalek::{Signature, VerifyingKey};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::ApiError;

/// Installs `ring` as the process default `rustls` crypto provider (ADR 0006).
pub fn ensure_rustls_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Header carrying the base64-encoded 32-byte Ed25519 public key.
pub const HDR_KEY_PUB: &str = "x-corro-key-pub";
/// Header carrying the RFC 3339 UTC timestamp signed into the request.
pub const HDR_TIMESTAMP: &str = "x-corro-timestamp";
/// Header carrying the base64-encoded 64-byte Ed25519 signature.
pub const HDR_SIGNATURE: &str = "x-corro-signature";
/// Maximum allowed clock skew for signed HTTP headers and JWTs (seconds).
pub const MAX_AUTH_SKEW_SECONDS: i64 = 300;

/// Builds the canonical signing string for an HTTP request.
pub fn canonical_http_message(
    method: &str,
    path_and_query: &str,
    timestamp_raw: &str,
    body: &[u8],
) -> String {
    let body_hash = sha256(body);
    format!("CORRO-HTTP-V1\n{method}\n{path_and_query}\n{timestamp_raw}\n{body_hash}")
}

/// Signs an HTTP request for use by clients (`corro push`, tests).
pub fn sign_http_request(
    key: &OperatorKey,
    method: &str,
    path_and_query: &str,
    timestamp: UtcTimestamp,
    body: &[u8],
) -> [(String, String); 3] {
    let ts = timestamp.to_string();
    let msg = canonical_http_message(method, path_and_query, &ts, body);
    let pub_b64 = B64_STD.encode(key.public_key());
    let sig_b64 = B64_STD.encode(key.sign_raw(msg.as_bytes()));
    [
        (HDR_KEY_PUB.to_owned(), pub_b64),
        (HDR_TIMESTAMP.to_owned(), ts),
        (HDR_SIGNATURE.to_owned(), sig_b64),
    ]
}

/// JWKS document subset supporting `OKP`/`Ed25519` (`EdDSA`) and `RSA` (`RS256`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwksDoc {
    /// Published JSON Web Keys.
    pub keys: Vec<JwkKey>,
}

/// Minimal JWK fields required to verify `EdDSA` or `RS256` signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkKey {
    /// Key type (`OKP` or `RSA`).
    pub kty: String,
    /// Optional key ID.
    #[serde(default)]
    pub kid: Option<String>,
    /// Curve name for `OKP` keys (`Ed25519`).
    #[serde(default)]
    pub crv: Option<String>,
    /// Base64url-encoded public key bytes for `OKP`/`Ed25519`.
    #[serde(default)]
    pub x: Option<String>,
    /// Base64url-encoded RSA modulus `n`.
    #[serde(default)]
    pub n: Option<String>,
    /// Base64url-encoded RSA exponent `e`.
    #[serde(default)]
    pub e: Option<String>,
}

/// TTL for cached remote JWKS documents (`P5-F23`).
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// OIDC verification configuration.
#[derive(Debug, Clone)]
pub struct OidcVerifier {
    source: JwksSource,
    expected_audience: Option<String>,
    allowed_issuers: Vec<String>,
    cache: Arc<RwLock<Option<(JwksDoc, Instant)>>>,
}

#[derive(Debug, Clone)]
enum JwksSource {
    Static(JwksDoc),
    Url(String),
}

fn validate_jwks_url(raw: &str) -> Result<(), ApiError> {
    let parsed =
        reqwest::Url::parse(raw).map_err(|_| ApiError::unavailable("invalid JWKS endpoint URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::unavailable("JWKS URL must not embed credentials"));
    }
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback) {
        return Ok(());
    }
    Err(ApiError::unavailable(
        "JWKS URL must use https:// (or exact loopback http://)",
    ))
}

/// Maximum remote JWKS document response size (256 KiB).
const MAX_JWKS_BYTES: usize = 256 * 1024;

impl OidcVerifier {
    /// Static in-memory JWKS verifier (offline / tests).
    pub fn from_static(
        jwks: JwksDoc,
        allowed_issuers: Vec<String>,
        expected_audience: Option<String>,
    ) -> Self {
        Self {
            source: JwksSource::Static(jwks),
            expected_audience,
            allowed_issuers,
            cache: Arc::new(RwLock::new(None)),
        }
    }

    /// HTTPS (or exact loopback HTTP) JWKS URL verifier with 5-minute TTL and zero redirects (`P5-F23`).
    pub fn from_url(
        url: String,
        allowed_issuers: Vec<String>,
        expected_audience: Option<String>,
    ) -> Self {
        Self {
            source: JwksSource::Url(url),
            expected_audience,
            allowed_issuers,
            cache: Arc::new(RwLock::new(None)),
        }
    }

    async fn load_jwks(&self) -> Result<JwksDoc, ApiError> {
        match &self.source {
            JwksSource::Static(doc) => Ok(doc.clone()),
            JwksSource::Url(url) => {
                validate_jwks_url(url)?;
                if let Some((cached, fetched_at)) = self.cache.read().await.clone()
                    && fetched_at.elapsed() < JWKS_CACHE_TTL
                {
                    return Ok(cached);
                }
                ensure_rustls_provider();
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(5))
                    .build()
                    .map_err(|_| ApiError::unavailable("cannot initialize JWKS HTTP client"))?;
                let mut resp = client
                    .get(url)
                    .send()
                    .await
                    .map_err(|_| ApiError::unavailable("cannot reach JWKS endpoint"))?
                    .error_for_status()
                    .map_err(|_| ApiError::unavailable("JWKS endpoint returned error"))?;
                if let Some(len) = resp.content_length()
                    && len > MAX_JWKS_BYTES as u64
                {
                    return Err(ApiError::unavailable("JWKS response exceeds size limit"));
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|_| ApiError::unavailable("failed reading JWKS response"))?
                {
                    if bytes.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
                        return Err(ApiError::unavailable("JWKS response exceeds size limit"));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                let doc: JwksDoc = serde_json::from_slice(&bytes)
                    .map_err(|_| ApiError::unavailable("invalid JWKS JSON document"))?;
                *self.cache.write().await = Some((doc.clone(), Instant::now()));
                Ok(doc)
            }
        }
    }

    /// Verifies an OIDC JWT and returns `(issuer, subject)`. Ignores role/group/admin claims.
    pub async fn verify_jwt(
        &self,
        token: &str,
        now: UtcTimestamp,
    ) -> Result<(String, String), ApiError> {
        let mut parts = token.split('.');
        let (Some(hdr_b64), Some(claims_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ApiError::unauthorized("invalid-jwt", "malformed JWT"));
        };
        let hdr_bytes = B64_URL
            .decode(hdr_b64)
            .map_err(|_| ApiError::unauthorized("invalid-jwt", "invalid JWT header encoding"))?;
        let claims_bytes = B64_URL
            .decode(claims_b64)
            .map_err(|_| ApiError::unauthorized("invalid-jwt", "invalid JWT claims encoding"))?;
        let sig_bytes = B64_URL
            .decode(sig_b64)
            .map_err(|_| ApiError::unauthorized("invalid-jwt", "invalid JWT signature encoding"))?;

        let header: JwtHeader = serde_json::from_slice(&hdr_bytes)
            .map_err(|_| ApiError::unauthorized("invalid-jwt", "invalid JWT header JSON"))?;
        if header.alg != "EdDSA" && header.alg != "RS256" {
            return Err(ApiError::unauthorized(
                "unsupported-jwt-alg",
                "only EdDSA and RS256 JWT algorithms are accepted",
            ));
        }

        let jwks = self.load_jwks().await?;
        let signing_input = format!("{hdr_b64}.{claims_b64}");
        verify_with_jwks(&header, &jwks, signing_input.as_bytes(), &sig_bytes)?;

        let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
            .map_err(|_| ApiError::unauthorized("invalid-jwt", "invalid JWT claims JSON"))?;
        if claims.iss.trim().is_empty() || claims.sub.trim().is_empty() {
            return Err(ApiError::unauthorized(
                "invalid-jwt",
                "JWT must contain non-empty iss and sub",
            ));
        }
        if self.allowed_issuers.is_empty() || !self.allowed_issuers.iter().any(|i| i == &claims.iss)
        {
            return Err(ApiError::unauthorized(
                "untrusted-issuer",
                "JWT issuer is not allowed",
            ));
        }
        if let Some(expected_aud) = &self.expected_audience {
            let matches = match &claims.aud {
                Some(JwtAudience::One(s)) => s == expected_aud,
                Some(JwtAudience::Many(list)) => list.iter().any(|s| s == expected_aud),
                None => false,
            };
            if !matches {
                return Err(ApiError::unauthorized(
                    "invalid-audience",
                    "JWT audience does not match server",
                ));
            }
        }
        let now_sec = now.unix_micros() / 1_000_000;
        let Some(exp) = claims.exp else {
            return Err(ApiError::unauthorized("invalid-jwt", "JWT missing exp"));
        };
        if now_sec > exp.saturating_add(MAX_AUTH_SKEW_SECONDS) {
            return Err(ApiError::unauthorized("jwt-expired", "JWT has expired"));
        }
        if let Some(nbf) = claims.nbf
            && now_sec.saturating_add(MAX_AUTH_SKEW_SECONDS) < nbf
        {
            return Err(ApiError::unauthorized(
                "jwt-not-yet-valid",
                "JWT is not yet valid",
            ));
        }
        Ok((claims.iss, claims.sub))
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JwtAudience {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    aud: Option<JwtAudience>,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    // Deliberately ignores `roles`, `groups`, `scope`, `admin` claims (INV-90).
}

fn verify_with_jwks(
    header: &JwtHeader,
    jwks: &JwksDoc,
    signing_input: &[u8],
    sig: &[u8],
) -> Result<(), ApiError> {
    let candidates: Vec<&JwkKey> = jwks
        .keys
        .iter()
        .filter(|k| match (&header.kid, &k.kid) {
            (Some(want), Some(have)) => want == have,
            (Some(_), None) => false,
            (None, _) => true,
        })
        .collect();
    for key in candidates {
        match header.alg.as_str() {
            "EdDSA" if key.kty == "OKP" && key.crv.as_deref() == Some("Ed25519") => {
                let Some(x) = &key.x else { continue };
                let Ok(raw) = B64_URL.decode(x) else { continue };
                let Ok(pk): Result<[u8; 32], _> = raw.try_into() else {
                    continue;
                };
                let Ok(sig_arr): Result<[u8; 64], _> = sig.try_into() else {
                    continue;
                };
                let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
                    continue;
                };
                if vk
                    .verify_strict(signing_input, &Signature::from_bytes(&sig_arr))
                    .is_ok()
                {
                    return Ok(());
                }
            }
            "RS256" if key.kty == "RSA" => {
                let (Some(n_b64), Some(e_b64)) = (&key.n, &key.e) else {
                    continue;
                };
                let (Ok(n), Ok(e)) = (B64_URL.decode(n_b64), B64_URL.decode(e_b64)) else {
                    continue;
                };
                let der = encode_rsa_pkcs1_public_key_der(&n, &e);
                let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der);
                if verifier.verify(signing_input, sig).is_ok() {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
    Err(ApiError::unauthorized(
        "invalid-jwt-signature",
        "JWT signature did not verify against any matching JWK",
    ))
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut buf = [0_u8; 8];
        let mut n = len;
        let mut i = 8;
        while n > 0 {
            i -= 1;
            buf[i] = (n & 0xff) as u8;
            n >>= 8;
        }
        let slice = &buf[i..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    let stripped = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0x00],
    };
    let mut val = Vec::with_capacity(stripped.len() + 1);
    if stripped[0] & 0x80 != 0 {
        val.push(0x00);
    }
    val.extend_from_slice(stripped);
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(0x02);
    der_len(val.len(), &mut out);
    out.extend_from_slice(&val);
    out
}

fn encode_rsa_pkcs1_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut inner = der_int(n);
    inner.extend_from_slice(&der_int(e));
    let mut out = Vec::with_capacity(inner.len() + 5);
    out.push(0x30);
    der_len(inner.len(), &mut out);
    out.extend_from_slice(&inner);
    out
}

/// Incoming HTTP request authentication context.
#[derive(Debug, Clone, Copy)]
pub struct RequestAuthContext<'a> {
    /// Target boundary.
    pub boundary: &'a BoundaryId,
    /// HTTP headers.
    pub headers: &'a HeaderMap,
    /// HTTP method string.
    pub method: &'a str,
    /// Raw path and query string.
    pub path_and_query: &'a str,
    /// Request body bytes.
    pub body: &'a [u8],
    /// Optional OIDC JWT verifier.
    pub oidc: Option<&'a OidcVerifier>,
    /// Evaluation timestamp.
    pub now: UtcTimestamp,
}

/// Authenticates an incoming HTTP request targeting `boundary` using either
/// Ed25519 signed headers or an OIDC Bearer JWT mapped via `oidc_link`.
pub async fn authenticate_request<S: Store>(
    store: &S,
    ctx: &RequestAuthContext<'_>,
) -> Result<Authenticated, ApiError> {
    let boundary = ctx.boundary;
    let headers = ctx.headers;
    let method = ctx.method;
    let path_and_query = ctx.path_and_query;
    let body = ctx.body;
    let oidc = ctx.oidc;
    let now = ctx.now;
    if let Some(auth_hdr) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(token) = auth_hdr.strip_prefix("Bearer ")
    {
        let Some(verifier) = oidc else {
            return Err(ApiError::unauthorized(
                "oidc-disabled",
                "OIDC authentication is not configured",
            ));
        };
        let (iss, sub) = verifier.verify_jwt(token.trim(), now).await?;
        return authenticate_oidc(store, boundary, &iss, &sub, now)
            .await
            .map_err(ApiError::from);
    }
    let header_str = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("unauthenticated", "missing auth headers"))
    };
    let pub_b64 = header_str(HDR_KEY_PUB)?;
    let ts_raw = header_str(HDR_TIMESTAMP)?;
    let sig_b64 = header_str(HDR_SIGNATURE)?;

    let ts = UtcTimestamp::parse_lenient(ts_raw)
        .map_err(|_| ApiError::unauthorized("unauthenticated", "invalid X-Corro-Timestamp"))?;
    let diff = (now.unix_micros() - ts.unix_micros()).abs() / 1_000_000;
    if diff > MAX_AUTH_SKEW_SECONDS {
        return Err(ApiError::unauthorized(
            "timestamp-expired",
            "request timestamp is outside allowed skew window",
        ));
    }
    let pub_bytes: [u8; 32] = B64_STD
        .decode(pub_b64)
        .map_err(|_| ApiError::unauthorized("unauthenticated", "invalid public key encoding"))?
        .try_into()
        .map_err(|_| ApiError::unauthorized("unauthenticated", "public key must be 32 bytes"))?;
    let sig_bytes: [u8; 64] = B64_STD
        .decode(sig_b64)
        .map_err(|_| ApiError::unauthorized("unauthenticated", "invalid signature encoding"))?
        .try_into()
        .map_err(|_| ApiError::unauthorized("unauthenticated", "signature must be 64 bytes"))?;

    let msg = canonical_http_message(method, path_and_query, ts_raw, body);
    authenticate_signed_request(store, boundary, &pub_bytes, msg.as_bytes(), &sig_bytes, now)
        .await
        .map_err(ApiError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_pkcs1_der_encoder_handles_leading_high_bit() {
        let mut modulus = vec![0x80];
        modulus.resize(256, 0x01);
        let exponent = vec![0x01, 0x00, 0x01]; // 65537
        let der = encode_rsa_pkcs1_public_key_der(&modulus, &exponent);
        assert_eq!(der[0], 0x30); // SEQUENCE
        // 4-byte outer SEQUENCE header (0x30 0x82 0x01 0x0a) + 4-byte inner INTEGER header
        // (0x02 0x82 0x01 0x01); leading 0x00 keeps the 256-byte modulus positive.
        assert_eq!(der[4], 0x02);
        assert_eq!(der[8], 0x00);
        assert_eq!(der[9], 0x80);
    }

    #[test]
    fn oidc_verifier_rejects_alg_none() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let hdr = B64_URL.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let claims = B64_URL.encode(br#"{"iss":"https://idp.example","sub":"u","exp":9999999999}"#);
        let token = format!("{hdr}.{claims}.");
        let verifier = OidcVerifier::from_static(JwksDoc::default(), vec![], None);
        let err = rt.block_on(verifier.verify_jwt(&token, UtcTimestamp::EPOCH));
        assert!(err.is_err());
    }
}
