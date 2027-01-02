//! Structured, secret-redacted `corro.error/v1` HTTP error responses.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use corro_kernel::KernelError;
use corro_kernel::claim::ClaimError;
use corro_kernel::finding::FindingError;
use corro_kernel::governance::GovernanceError;
use corro_kernel::p2::P2Error;
use corro_kernel::p4::P4Error;
use corro_kernel::project::ProjectServiceError;
use corro_kernel::reachability::ReachabilityError;
use corro_kernel::refusal::Refusal;
use corro_kernel::report::ReportServiceError;
use corro_kernel::sla::SlaError;
use corro_model::redact_text;
use corro_store::StoreError;
use serde::Serialize;

/// Schema identifier of server error responses.
pub const ERROR_SCHEMA: &str = "corro.error/v1";

/// Structured error body returned on all non-2xx JSON responses.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody {
    /// Fixed schema version (`corro.error/v1`).
    pub schema: &'static str,
    /// Stable machine-readable error code.
    pub code: &'static str,
    /// Redacted human-readable description.
    pub message: String,
}

/// HTTP API error.
#[derive(Debug, Clone)]
pub struct ApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Stable error code.
    pub code: &'static str,
    /// Human-readable message (always redacted before serialization).
    pub message: String,
}

impl ApiError {
    /// Builds an API error with redacted message text.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: redact_text(&message.into()),
        }
    }

    /// 400 Bad Request.
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    /// 401 Unauthorized.
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, message)
    }

    /// 403 Forbidden.
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    /// 404 Not Found.
    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    /// 409 Conflict.
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    /// 408 Request Timeout.
    pub fn request_timeout(message: impl Into<String>) -> Self {
        Self::new(StatusCode::REQUEST_TIMEOUT, "request-timeout", message)
    }

    /// 413 Payload Too Large.
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload-too-large", message)
    }

    /// 503 Service Unavailable.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            schema: ERROR_SCHEMA,
            code: self.code,
            message: redact_text(&self.message),
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        let code = refusal.code();
        let status = match code {
            "unauthenticated" => StatusCode::UNAUTHORIZED,
            _ => StatusCode::FORBIDDEN,
        };
        Self::new(status, code, refusal.to_string())
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Conflict { .. } | StoreError::IdempotencyConflict { .. } => {
                Self::conflict("conflict", "optimistic concurrency or idempotency conflict")
            }
            StoreError::Fenced => Self::conflict("fenced", "stale fencing token rejected"),
            StoreError::NotFound(_) => Self::not_found("not-found", "requested record not found"),
            StoreError::Rejected(_) => {
                Self::bad_request("rejected", "write rejected by store policy")
            }
            StoreError::Integrity(_) => {
                Self::conflict("integrity-violation", "integrity constraint violated")
            }
            StoreError::Unavailable(_) => Self::unavailable("storage backend unavailable"),
            StoreError::AlreadySealed(_) => {
                Self::conflict("already-sealed", "evidence link already sealed")
            }
        }
    }
}

impl From<KernelError> for ApiError {
    fn from(err: KernelError) -> Self {
        match err {
            KernelError::Refused(refusal) => Self::from(refusal),
            KernelError::Store(store) => Self::from(store),
            KernelError::Id(_) | KernelError::Identity(_) | KernelError::Policy(_) => {
                Self::bad_request("invalid-request", err.to_string())
            }
            other => Self::new(StatusCode::CONFLICT, "kernel-error", other.to_string()),
        }
    }
}

impl From<FindingError> for ApiError {
    fn from(err: FindingError) -> Self {
        match err {
            FindingError::NotFound(_) => Self::not_found("finding-not-found", err.to_string()),
            FindingError::UnknownPrincipal(_) => {
                Self::bad_request("unknown-principal", err.to_string())
            }
            FindingError::InvalidTransition { .. } => {
                Self::conflict("invalid-transition", err.to_string())
            }
            FindingError::ConfirmationRefused(_) => {
                Self::forbidden("confirmation-refused", err.to_string())
            }
            FindingError::WrongOperation { .. } => {
                Self::forbidden("wrong-operation", err.to_string())
            }
            FindingError::InvalidInput(_) | FindingError::Encoding(_) => {
                Self::bad_request("invalid-input", err.to_string())
            }
            FindingError::Store(store) => Self::from(store),
        }
    }
}

impl From<ProjectServiceError> for ApiError {
    fn from(err: ProjectServiceError) -> Self {
        match err {
            ProjectServiceError::WrongOperation { .. } => {
                Self::forbidden("wrong-operation", err.to_string())
            }
            ProjectServiceError::Model(corro_model::ProjectError::RestrictedSource(_)) => {
                Self::forbidden("restricted-source-path", err.to_string())
            }
            ProjectServiceError::Model(_) | ProjectServiceError::InvalidInput(_) => {
                Self::bad_request("invalid-project-input", err.to_string())
            }
            ProjectServiceError::NotFound(_) => Self::not_found("not-found", err.to_string()),
            ProjectServiceError::Store(store) => Self::from(store),
        }
    }
}

impl From<ReachabilityError> for ApiError {
    fn from(err: ReachabilityError) -> Self {
        match err {
            ReachabilityError::WrongOperation { .. } => {
                Self::forbidden("wrong-operation", err.to_string())
            }
            ReachabilityError::NotFound(_) => Self::not_found("not-found", err.to_string()),
            ReachabilityError::Invariant(_) => {
                Self::bad_request("reachability-invariant", err.to_string())
            }
            ReachabilityError::Store(store) => Self::from(store),
        }
    }
}

impl From<ClaimError> for ApiError {
    fn from(err: ClaimError) -> Self {
        match err {
            ClaimError::WrongOperation { .. } => {
                Self::forbidden("wrong-operation", err.to_string())
            }
            ClaimError::Refused(_) => Self::forbidden("claim-governance-refused", err.to_string()),
            ClaimError::RestrictedSource(_) => {
                Self::forbidden("restricted-source-path", err.to_string())
            }
            ClaimError::NotFound(_) => Self::not_found("not-found", err.to_string()),
            ClaimError::InvalidPayload(_) => {
                Self::bad_request("invalid-claim-payload", err.to_string())
            }
            ClaimError::Store(store) => Self::from(store),
        }
    }
}

impl From<SlaError> for ApiError {
    fn from(err: SlaError) -> Self {
        match err {
            SlaError::WrongOperation { .. } => Self::forbidden("wrong-operation", err.to_string()),
            SlaError::Refused(_) => Self::forbidden("sla-governance-refused", err.to_string()),
            SlaError::NotFound(_) => Self::not_found("not-found", err.to_string()),
            SlaError::Store(store) => Self::from(store),
        }
    }
}

impl From<ReportServiceError> for ApiError {
    fn from(err: ReportServiceError) -> Self {
        match err {
            ReportServiceError::WrongOperation { .. } => {
                Self::forbidden("wrong-operation", err.to_string())
            }
            ReportServiceError::CustodyNotIntact(_) => {
                Self::conflict("custody-not-intact", err.to_string())
            }
            ReportServiceError::NotFound(_) => Self::not_found("not-found", err.to_string()),
            ReportServiceError::Verify(_) => {
                Self::conflict("evidence-verify-error", err.to_string())
            }
            ReportServiceError::Store(store) => Self::from(store),
        }
    }
}

impl From<P2Error> for ApiError {
    fn from(err: P2Error) -> Self {
        match err {
            P2Error::WrongOperation { .. } => Self::forbidden("wrong-operation", err.to_string()),
            P2Error::NotFound(_) => Self::not_found("not-found", err.to_string()),
            P2Error::Refused(code) => Self::conflict(code, err.to_string()),
            P2Error::Store(store) => Self::from(store),
        }
    }
}

impl From<GovernanceError> for ApiError {
    fn from(err: GovernanceError) -> Self {
        match err {
            GovernanceError::WrongOperation { .. } => {
                Self::forbidden("wrong-operation", err.to_string())
            }
            GovernanceError::NotFound(_) => Self::not_found("not-found", err.to_string()),
            GovernanceError::Refused(code) => Self::conflict(code, err.to_string()),
            GovernanceError::Store(store) => Self::from(store),
        }
    }
}

impl From<P4Error> for ApiError {
    fn from(err: P4Error) -> Self {
        match err {
            P4Error::WrongOperation { .. } => Self::forbidden("wrong-operation", err.to_string()),
            P4Error::NotFound(_) => Self::not_found("not-found", err.to_string()),
            P4Error::Refused(code) => Self::conflict(code, err.to_string()),
            P4Error::InvalidInput(_) => Self::bad_request("invalid-input", err.to_string()),
            P4Error::Store(store) => Self::from(store),
        }
    }
}
