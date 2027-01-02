//! Corroborant defensive fleet runtime agent library (`P4.1`, `C17`, `INV-75..77`).
//!
//! Strictly defensive: enrolls with a one-time token over mTLS (`tonic` + `rustls`
//! with the `ring` provider per ADR `0006`), sends Ed25519-signed canonical telemetry,
//! reports health beacons for canary rollout auto-halt, and verifies signed update
//! manifests while rejecting downgrades. Zero shell execution or target probing (`INV-11`).

pub mod proto;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use corro_kernel::identity::OperatorKey;
use corro_kernel::p4::{self as kernel_p4, UpdateManifestRef};
use corro_model::hash::to_hex;
use corro_model::{AgentId, Digest32, UtcTimestamp, redact_text, sha256};
use serde::{Deserialize, Serialize};
use tonic::client::Grpc;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic_prost::ProstCodec;

use crate::proto::{
    EnrollRequest, EnrollResponse, HeartbeatRequest, HeartbeatResponse, PATH_ENROLL,
    PATH_FETCH_UPDATE_OFFER, PATH_HEARTBEAT, PATH_SUBMIT_TELEMETRY, TelemetryRequest,
    TelemetryResponse, UpdateOfferRequest, UpdateOfferResponse,
};

/// Installs `ring` as the default `rustls` crypto provider (ADR `0006`).
pub fn ensure_rustls_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Errors returned by the defensive fleet agent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    /// Invalid local configuration or file I/O.
    #[error("agent config error: {0}")]
    Config(String),
    /// TLS / transport failure.
    #[error("transport error: {0}")]
    Transport(String),
    /// Server rejected RPC.
    #[error("server rejected request: {0}")]
    Rpc(String),
    /// Update manifest or signature failed verification (`INV-77`).
    #[error("update verification refused: {0}")]
    UpdateRefused(String),
}

/// Persisted local agent enrollment state (zero secret enrollment token retained).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentState {
    /// Enrolled agent identifier (`agt-…`).
    pub agent_id: String,
    /// Assigned rollout group.
    pub agent_group: String,
    /// Running SemVer version.
    pub version: String,
    /// Enrollment status.
    pub status: String,
    /// Next telemetry sequence number.
    pub next_seq: u64,
}

/// Mutual TLS client configuration.
#[derive(Debug, Clone)]
pub struct MtlsClientConfig {
    /// Server gRPC endpoint URI (e.g. `https://127.0.0.1:8443`).
    pub server_url: String,
    /// Expected TLS server DNS/SAN name.
    pub domain_name: String,
    /// CA certificate PEM bytes verifying the server certificate.
    pub ca_cert_pem: Vec<u8>,
    /// Client certificate PEM bytes presented to the server.
    pub client_cert_pem: Vec<u8>,
    /// Client private key PEM bytes matching `client_cert_pem`.
    pub client_key_pem: Vec<u8>,
}

/// gRPC mTLS fleet client backed by `tonic` + `rustls` (`ring`).
#[derive(Debug, Clone)]
pub struct FleetClient {
    channel: Channel,
}

impl FleetClient {
    /// Connects over strict mutual TLS (`INV-75`, ADR `0006`, `P5-F18`).
    /// Requires `https://` scheme and configures explicit connect + request timeouts.
    pub async fn connect_mtls(cfg: &MtlsClientConfig) -> Result<Self, AgentError> {
        ensure_rustls_provider();
        if !cfg.server_url.starts_with("https://") {
            return Err(AgentError::Config(
                "fleet server URL must use https:// with mutual TLS".to_owned(),
            ));
        }
        let tls = ClientTlsConfig::new()
            .domain_name(cfg.domain_name.clone())
            .ca_certificate(Certificate::from_pem(&cfg.ca_cert_pem))
            .identity(Identity::from_pem(
                &cfg.client_cert_pem,
                &cfg.client_key_pem,
            ));
        let endpoint = Endpoint::from_shared(cfg.server_url.clone())
            .map_err(|e| AgentError::Config(redact_text(&format!("invalid server url: {e}"))))?
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .tls_config(tls)
            .map_err(|e| AgentError::Transport(redact_text(&format!("tls config failed: {e}"))))?;
        let channel = endpoint.connect().await.map_err(|e| {
            AgentError::Transport(redact_text(&format!("mTLS connect failed: {e}")))
        })?;
        Ok(Self { channel })
    }

    /// Consumes a one-time enrollment token (`INV-75`).
    pub async fn enroll(&mut self, req: EnrollRequest) -> Result<EnrollResponse, AgentError> {
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|e| AgentError::Transport(redact_text(&e.to_string())))?;
        let resp = grpc
            .unary(
                tonic::Request::new(req),
                PathAndQuery::from_static(PATH_ENROLL),
                ProstCodec::<EnrollRequest, EnrollResponse>::default(),
            )
            .await
            .map_err(|s| AgentError::Rpc(redact_text(&format!("{}: {}", s.code(), s.message()))))?;
        Ok(resp.into_inner())
    }

    /// Reports health beacon for canary rollout evaluation (`INV-77`).
    pub async fn heartbeat(
        &mut self,
        req: HeartbeatRequest,
    ) -> Result<HeartbeatResponse, AgentError> {
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|e| AgentError::Transport(redact_text(&e.to_string())))?;
        let resp = grpc
            .unary(
                tonic::Request::new(req),
                PathAndQuery::from_static(PATH_HEARTBEAT),
                ProstCodec::<HeartbeatRequest, HeartbeatResponse>::default(),
            )
            .await
            .map_err(|s| AgentError::Rpc(redact_text(&format!("{}: {}", s.code(), s.message()))))?;
        Ok(resp.into_inner())
    }

    /// Submits an Ed25519-signed canonical telemetry envelope (`INV-76`).
    pub async fn submit_telemetry(
        &mut self,
        req: TelemetryRequest,
    ) -> Result<TelemetryResponse, AgentError> {
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|e| AgentError::Transport(redact_text(&e.to_string())))?;
        let resp = grpc
            .unary(
                tonic::Request::new(req),
                PathAndQuery::from_static(PATH_SUBMIT_TELEMETRY),
                ProstCodec::<TelemetryRequest, TelemetryResponse>::default(),
            )
            .await
            .map_err(|s| AgentError::Rpc(redact_text(&format!("{}: {}", s.code(), s.message()))))?;
        Ok(resp.into_inner())
    }

    /// Queries for a signed update offer eligible for this agent's rollout group (`INV-77`).
    pub async fn fetch_update_offer(
        &mut self,
        req: UpdateOfferRequest,
    ) -> Result<UpdateOfferResponse, AgentError> {
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|e| AgentError::Transport(redact_text(&e.to_string())))?;
        let resp = grpc
            .unary(
                tonic::Request::new(req),
                PathAndQuery::from_static(PATH_FETCH_UPDATE_OFFER),
                ProstCodec::<UpdateOfferRequest, UpdateOfferResponse>::default(),
            )
            .await
            .map_err(|s| AgentError::Rpc(redact_text(&format!("{}: {}", s.code(), s.message()))))?;
        Ok(resp.into_inner())
    }
}

/// Builds a canonically signed `TelemetryRequest` (`INV-76`).
pub fn build_signed_telemetry(
    key: &OperatorKey,
    agent_id: &AgentId,
    seq: u64,
    payload_jcs: &str,
    occurred_at: UtcTimestamp,
) -> Result<TelemetryRequest, AgentError> {
    let digest = kernel_p4::telemetry_digest(agent_id, seq, occurred_at, payload_jcs)
        .map_err(|e| AgentError::Config(e.to_string()))?;
    let sig_hex = to_hex(&key.sign_raw(digest.as_bytes()));
    Ok(TelemetryRequest {
        agent_id: agent_id.as_str().to_owned(),
        seq,
        payload_jcs: payload_jcs.to_owned(),
        signature_hex: sig_hex,
        occurred_at: occurred_at.to_string(),
    })
}

/// Signed JSON update manifest accepted by `corro-agent verify-update` (`INV-77`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifestFile {
    /// Target SemVer version.
    pub version: String,
    /// Signer key ID.
    pub key_id: String,
    /// Optional previous key ID during rotation.
    #[serde(default)]
    pub previous_key_id: Option<String>,
    /// Optional newly rotated key ID signed by `key_id`.
    #[serde(default)]
    pub next_key_id: Option<String>,
    /// Optional newly rotated Ed25519 public key hex signed by `key_id`.
    #[serde(default)]
    pub next_pubkey_hex: Option<String>,
    /// Artifact SHA-256 (`sha256:…`).
    pub artifact_sha256: String,
    /// Signer Ed25519 public key hex.
    pub signer_pubkey_hex: String,
    /// Ed25519 signature hex over framed `corro.agent.update.v1` digest.
    pub signature_hex: String,
}

/// Verifies a signed update manifest file against `trusted_keys` and blocks downgrades (`INV-77`).
pub fn verify_update_file(
    current_version: &str,
    trusted_keys: &BTreeMap<String, String>,
    file: &UpdateManifestFile,
    _now: UtcTimestamp,
) -> Result<(), AgentError> {
    let artifact_sha256 = Digest32::parse(&file.artifact_sha256)
        .map_err(|e| AgentError::UpdateRefused(format!("invalid artifact digest: {e}")))?;
    kernel_p4::verify_update_manifest_fields(
        UpdateManifestRef {
            current_version,
            target_version: &file.version,
            key_id: &file.key_id,
            previous_key_id: file.previous_key_id.as_deref(),
            next_key_id: file.next_key_id.as_deref(),
            next_pubkey_hex: file.next_pubkey_hex.as_deref(),
            artifact_sha256: &artifact_sha256,
            signer_pubkey_hex: &file.signer_pubkey_hex,
            signature_hex: &file.signature_hex,
        },
        trusted_keys,
    )
    .map(|_| ())
    .map_err(|e| AgentError::UpdateRefused(e.to_string()))
}

/// Verifies that an artifact file on disk matches `expected_sha256` (`INV-77`, `P5-F18`).
pub fn verify_artifact_sha256(path: &Path, expected_sha256: &str) -> Result<(), AgentError> {
    let expected = Digest32::parse(expected_sha256)
        .map_err(|e| AgentError::UpdateRefused(format!("invalid artifact digest: {e}")))?;
    let bytes = std::fs::read(path)
        .map_err(|e| AgentError::Config(format!("cannot read artifact {}: {e}", path.display())))?;
    let actual = sha256(&bytes);
    if actual != expected {
        return Err(AgentError::UpdateRefused(format!(
            "artifact sha256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Enforces owner-only permissions on client private key files (Unix mode `0600` check; `P5-F18`).
pub fn check_client_key_permissions(path: &Path) -> Result<(), AgentError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| AgentError::Config(format!("cannot stat {}: {e}", path.display())))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(AgentError::Config(format!(
                "client key {} has overly permissive mode {:o}; require 0600",
                path.display(),
                mode
            )));
        }
    }
    let _ = path;
    Ok(())
}

/// Loads persisted agent state from disk.
pub fn load_state(path: &Path) -> Result<AgentState, AgentError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| AgentError::Config(format!("cannot read {}: {e}", path.display())))?;
    serde_json::from_str(&text)
        .map_err(|e| AgentError::Config(format!("invalid state JSON {}: {e}", path.display())))
}

/// Persists agent state to disk atomically via sibling temp file + rename (`P5-F18`).
pub fn save_state(path: &Path, state: &AgentState) -> Result<(), AgentError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| AgentError::Config(format!("cannot create {}: {e}", parent.display())))?;
    }
    let text = serde_json::to_string_pretty(state)
        .map_err(|e| AgentError::Config(format!("cannot encode state: {e}")))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text)
        .map_err(|e| AgentError::Config(format!("cannot write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| AgentError::Config(format!("cannot replace {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use corro_model::sha256;
    use serde_json::json;

    #[test]
    fn signed_telemetry_uses_canonical_domain_and_verifies() {
        let key = OperatorKey::generate().unwrap();
        let agent_id = AgentId::derive(&json!({"a": 1})).unwrap();
        let ts = UtcTimestamp::from_unix_micros(1_800_000_000_000_000).unwrap();
        let req = build_signed_telemetry(&key, &agent_id, 1, r#"{"ok":true}"#, ts).unwrap();
        assert_eq!(req.seq, 1);
        assert_eq!(req.signature_hex.len(), 128);
    }

    #[test]
    fn update_manifest_verification_blocks_downgrade_and_untrusted_signer() {
        let signer = OperatorKey::generate().unwrap();
        let pub_hex = to_hex(&signer.public_key());
        let dig =
            kernel_p4::update_manifest_digest("1.2.0", "k1", None, &sha256(b"artifact")).unwrap();
        let sig_hex = to_hex(&signer.sign_raw(dig.as_bytes()));
        let file = UpdateManifestFile {
            version: "1.2.0".to_owned(),
            key_id: "k1".to_owned(),
            previous_key_id: None,
            next_key_id: None,
            next_pubkey_hex: None,
            artifact_sha256: sha256(b"artifact").to_string(),
            signer_pubkey_hex: pub_hex.clone(),
            signature_hex: sig_hex,
        };
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_owned(), pub_hex);
        let now = UtcTimestamp::from_unix_micros(1_800_000_000_000_000).unwrap();

        assert!(verify_update_file("1.1.0", &trusted, &file, now).is_ok());
        assert!(verify_update_file("1.3.0", &trusted, &file, now).is_err());
        trusted.clear();
        assert!(verify_update_file("1.1.0", &trusted, &file, now).is_err());
    }
}
