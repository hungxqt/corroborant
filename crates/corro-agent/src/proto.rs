//! Protobuf wire messages and RPC paths for `corro.fleet.v1.FleetService`.
//! Hand-derived via `prost::Message` so no external `protoc` binary is required.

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

/// One-time enrollment request carrying the hashed token secret over mTLS.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EnrollRequest {
    /// Raw one-time enrollment token (hashed server-side, never logged).
    #[prost(string, tag = "1")]
    pub token: String,
    /// Agent SemVer version.
    #[prost(string, tag = "2")]
    pub version: String,
    /// Client certificate serial hex.
    #[prost(string, tag = "3")]
    pub cert_serial: String,
    /// Hex-encoded 32-byte Ed25519 telemetry-signing public key.
    #[prost(string, tag = "4")]
    pub public_key_hex: String,
}

/// Enrollment response.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EnrollResponse {
    /// Assigned agent identifier (`agt-…`).
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Assigned rollout group.
    #[prost(string, tag = "2")]
    pub agent_group: String,
    /// Enrollment status (`active`).
    #[prost(string, tag = "3")]
    pub status: String,
}

/// Periodic agent heartbeat with health beacon.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HeartbeatRequest {
    /// Enrolled agent identifier.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Current running SemVer version.
    #[prost(string, tag = "2")]
    pub version: String,
    /// `true` when agent self-checks pass.
    #[prost(bool, tag = "3")]
    pub healthy: bool,
    /// Optional unhealthy diagnostic reason.
    #[prost(string, tag = "4")]
    pub health_reason: String,
}

/// Heartbeat response.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HeartbeatResponse {
    /// Accepted flag.
    #[prost(bool, tag = "1")]
    pub accepted: bool,
    /// Current status (`active`, `revoked`, `stale`).
    #[prost(string, tag = "2")]
    pub status: String,
    /// Active rollout state if any.
    #[prost(string, tag = "3")]
    pub rollout_state: String,
}

/// Signed canonical telemetry envelope (`INV-76`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct TelemetryRequest {
    /// Enrolled agent identifier.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Strictly monotonic per-agent sequence number.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    /// Canonical JCS payload string.
    #[prost(string, tag = "3")]
    pub payload_jcs: String,
    /// Ed25519 signature hex over framed `corro.agent.telemetry.v1` digest.
    #[prost(string, tag = "4")]
    pub signature_hex: String,
    /// Canonical RFC 3339 occurrence timestamp.
    #[prost(string, tag = "5")]
    pub occurred_at: String,
}

/// Telemetry acknowledgement.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct TelemetryResponse {
    /// Stored telemetry record identifier (`tel-…`).
    #[prost(string, tag = "1")]
    pub telemetry_id: String,
}

/// Request checking whether a verified canary/promoted update is available.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdateOfferRequest {
    /// Enrolled agent identifier.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Agent current SemVer version.
    #[prost(string, tag = "2")]
    pub current_version: String,
}

/// Signed update offer response (`INV-77`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdateOfferResponse {
    /// Whether an eligible update offer exists for this agent's group.
    #[prost(bool, tag = "1")]
    pub available: bool,
    /// Target SemVer version when `available == true`.
    #[prost(string, tag = "2")]
    pub version: String,
    /// Signer key identifier.
    #[prost(string, tag = "3")]
    pub key_id: String,
    /// Optional previous key identifier during rotation.
    #[prost(string, tag = "4")]
    pub previous_key_id: String,
    /// Artifact SHA-256 (`sha256:…`).
    #[prost(string, tag = "5")]
    pub artifact_sha256: String,
    /// Signer Ed25519 public key hex.
    #[prost(string, tag = "6")]
    pub signer_pubkey_hex: String,
    /// Signature hex over framed `corro.agent.update.v1` digest.
    #[prost(string, tag = "7")]
    pub signature_hex: String,
}
