//! `corro-agent`: defensive Corroborant fleet runtime agent (`P4.1`, `C17`).
//!
//! Subcommands:
//! - `enroll`        — consume a one-time enrollment token over strict mTLS
//! - `run`           — send one heartbeat + signed telemetry beacon (or loop in daemon deployments)
//! - `status`        — print persisted enrollment state
//! - `verify-update` — verify a signed update manifest and reject downgrades (`INV-77`)

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use corro_agent::proto::{EnrollRequest, HeartbeatRequest, UpdateOfferRequest};
use corro_agent::{
    AgentError, AgentState, FleetClient, MtlsClientConfig, UpdateManifestFile,
    build_signed_telemetry, check_client_key_permissions, ensure_rustls_provider, load_state,
    save_state, verify_artifact_sha256, verify_update_file,
};
use corro_kernel::identity::OperatorKey;
use corro_model::hash::to_hex;
use corro_model::{AgentId, UtcTimestamp, redact_text};

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "corro-agent",
    version,
    about = "Defensive Corroborant fleet runtime agent"
)]
struct Cli {
    /// Path to persisted agent state JSON.
    #[arg(long, default_value = "agent-state.json")]
    state: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Enroll using a one-time enrollment token over strict mTLS.
    Enroll {
        /// Server gRPC endpoint URL (e.g. `https://127.0.0.1:8443`).
        #[arg(long)]
        server: String,
        /// Expected TLS server domain/SAN name.
        #[arg(long)]
        domain: String,
        /// CA certificate PEM file path.
        #[arg(long)]
        ca_cert: PathBuf,
        /// Client certificate PEM file path.
        #[arg(long)]
        client_cert: PathBuf,
        /// Client private key PEM file path.
        #[arg(long)]
        client_key: PathBuf,
        /// Agent Ed25519 signing key file path (created if missing with owner-only ACL/mode).
        #[arg(long)]
        signing_key: PathBuf,
        /// Environment variable holding the one-time enrollment token (out-of-band, never argv).
        #[arg(long, default_value = "CORRO_ENROLL_TOKEN")]
        token_env: String,
        /// Client certificate serial hex.
        #[arg(long)]
        cert_serial: String,
        /// Agent version string (defaults to binary version).
        #[arg(long, default_value = AGENT_VERSION)]
        agent_version: String,
    },
    /// Send a health heartbeat, one signed telemetry envelope, and check update offers.
    Run {
        /// Server gRPC endpoint URL.
        #[arg(long)]
        server: String,
        /// Expected TLS server domain/SAN name.
        #[arg(long)]
        domain: String,
        /// CA certificate PEM file path.
        #[arg(long)]
        ca_cert: PathBuf,
        /// Client certificate PEM file path.
        #[arg(long)]
        client_cert: PathBuf,
        /// Client private key PEM file path.
        #[arg(long)]
        client_key: PathBuf,
        /// Agent Ed25519 signing key file path.
        #[arg(long)]
        signing_key: PathBuf,
        /// Report unhealthy status (used to validate canary auto-halt).
        #[arg(long)]
        unhealthy: bool,
        /// Optional reason when reporting unhealthy.
        #[arg(long, default_value = "")]
        health_reason: String,
        /// Optional trusted update keys JSON to verify any offered update manifest (`INV-77`).
        #[arg(long)]
        trusted_keys: Option<PathBuf>,
        /// Run continuously with a bounded sleep between beacons.
        #[arg(long)]
        daemon: bool,
        /// Seconds between daemon beacons (minimum 5).
        #[arg(long, default_value_t = 60)]
        interval_secs: u64,
    },
    /// Print persisted agent enrollment state.
    Status,
    /// Verify a signed update manifest JSON against trusted Ed25519 keys and reject downgrades.
    VerifyUpdate {
        /// Path to signed update manifest JSON.
        #[arg(long)]
        manifest: PathBuf,
        /// Path to trusted keys JSON object (`{"key_id": "<64-hex-pubkey>"}`).
        #[arg(long)]
        trusted_keys: PathBuf,
        /// Optional artifact binary path whose SHA-256 must match the signed manifest.
        #[arg(long)]
        artifact: Option<PathBuf>,
        /// Current installed agent SemVer version.
        #[arg(long, default_value = AGENT_VERSION)]
        current_version: String,
    },
}

fn now_utc() -> UtcTimestamp {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    UtcTimestamp::from_unix_micros(micros).unwrap_or(UtcTimestamp::EPOCH)
}

fn read_mtls(
    server: String,
    domain: String,
    ca_cert: &PathBuf,
    client_cert: &PathBuf,
    client_key: &PathBuf,
) -> Result<MtlsClientConfig, String> {
    check_client_key_permissions(client_key).map_err(|e| e.to_string())?;
    let ca_cert_pem =
        fs::read(ca_cert).map_err(|e| format!("cannot read ca cert {}: {e}", ca_cert.display()))?;
    let client_cert_pem = fs::read(client_cert)
        .map_err(|e| format!("cannot read client cert {}: {e}", client_cert.display()))?;
    let client_key_pem = fs::read(client_key)
        .map_err(|e| format!("cannot read client key {}: {e}", client_key.display()))?;
    Ok(MtlsClientConfig {
        server_url: server,
        domain_name: domain,
        ca_cert_pem,
        client_cert_pem,
        client_key_pem,
    })
}

fn agent_exit(err: &AgentError) -> ExitCode {
    eprintln!("error: {}", redact_text(&err.to_string()));
    match err {
        AgentError::Config(_) => ExitCode::from(2),
        AgentError::Transport(_) => ExitCode::from(1),
        AgentError::Rpc(_) | AgentError::UpdateRefused(_) => ExitCode::from(5),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    ensure_rustls_provider();
    let cli = Cli::parse();
    match cli.command {
        Command::Status => match load_state(&cli.state) {
            Ok(state) => {
                println!(
                    "agent_id={} group={} version={} status={} next_seq={}",
                    state.agent_id, state.agent_group, state.version, state.status, state.next_seq
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {}", redact_text(&err.to_string()));
                ExitCode::from(2)
            }
        },
        Command::VerifyUpdate {
            manifest,
            trusted_keys,
            artifact,
            current_version,
        } => {
            let Ok(m_text) = fs::read_to_string(&manifest) else {
                eprintln!("error: cannot read manifest {}", manifest.display());
                return ExitCode::from(2);
            };
            let Ok(m_file): Result<UpdateManifestFile, _> = serde_json::from_str(&m_text) else {
                eprintln!("error: invalid update manifest JSON");
                return ExitCode::from(2);
            };
            let Ok(tk_text) = fs::read_to_string(&trusted_keys) else {
                eprintln!("error: cannot read trusted keys {}", trusted_keys.display());
                return ExitCode::from(2);
            };
            let Ok(keys): Result<BTreeMap<String, String>, _> = serde_json::from_str(&tk_text)
            else {
                eprintln!("error: invalid trusted keys JSON");
                return ExitCode::from(2);
            };
            if let Err(err) = verify_update_file(&current_version, &keys, &m_file, now_utc()) {
                return agent_exit(&err);
            }
            if let Some(artifact_path) = artifact
                && let Err(err) = verify_artifact_sha256(&artifact_path, &m_file.artifact_sha256)
            {
                return agent_exit(&err);
            }
            println!(
                "verified update manifest version={} key_id={}",
                m_file.version, m_file.key_id
            );
            ExitCode::SUCCESS
        }
        Command::Enroll {
            server,
            domain,
            ca_cert,
            client_cert,
            client_key,
            signing_key,
            token_env,
            cert_serial,
            agent_version,
        } => {
            let Ok(raw_token) = std::env::var(&token_env) else {
                eprintln!("error: environment variable {token_env} is not set");
                return ExitCode::from(2);
            };
            if raw_token.trim().is_empty() {
                eprintln!("error: enrollment token in {token_env} is empty");
                return ExitCode::from(2);
            }
            let key = if signing_key.exists() {
                match OperatorKey::load(&signing_key) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("error: {}", redact_text(&e.to_string()));
                        return ExitCode::from(5);
                    }
                }
            } else {
                let k = match OperatorKey::generate() {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("error: {}", redact_text(&e.to_string()));
                        return ExitCode::from(1);
                    }
                };
                if let Err(e) = k.save(&signing_key) {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    return ExitCode::from(1);
                }
                k
            };
            let mtls = match read_mtls(server, domain, &ca_cert, &client_cert, &client_key) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            let mut client = match FleetClient::connect_mtls(&mtls).await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    return ExitCode::from(1);
                }
            };
            let resp = match client
                .enroll(EnrollRequest {
                    token: raw_token,
                    version: agent_version.clone(),
                    cert_serial,
                    public_key_hex: to_hex(&key.public_key()),
                })
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    return ExitCode::from(5);
                }
            };
            let state = AgentState {
                agent_id: resp.agent_id.clone(),
                agent_group: resp.agent_group.clone(),
                version: agent_version,
                status: resp.status,
                next_seq: 1,
            };
            if let Err(e) = save_state(&cli.state, &state) {
                eprintln!("error: {}", redact_text(&e.to_string()));
                return ExitCode::from(1);
            }
            println!(
                "enrolled agent_id={} group={}",
                state.agent_id, state.agent_group
            );
            ExitCode::SUCCESS
        }
        Command::Run {
            server,
            domain,
            ca_cert,
            client_cert,
            client_key,
            signing_key,
            unhealthy,
            health_reason,
            trusted_keys,
            daemon,
            interval_secs,
        } => {
            let mut state = match load_state(&cli.state) {
                Ok(s) => s,
                Err(e) => {
                    return agent_exit(&e);
                }
            };
            let Ok(agent_id) = AgentId::parse(&state.agent_id) else {
                eprintln!("error: malformed agent_id in state file");
                return ExitCode::from(2);
            };
            let key = match OperatorKey::load(&signing_key) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    return ExitCode::from(5);
                }
            };
            let trusted_map: Option<BTreeMap<String, String>> = match &trusted_keys {
                None => None,
                Some(path) => {
                    let Ok(text) = fs::read_to_string(path) else {
                        eprintln!("error: cannot read trusted keys {}", path.display());
                        return ExitCode::from(2);
                    };
                    let Ok(map) = serde_json::from_str(&text) else {
                        eprintln!("error: invalid trusted keys JSON");
                        return ExitCode::from(2);
                    };
                    Some(map)
                }
            };
            let mtls = match read_mtls(server, domain, &ca_cert, &client_cert, &client_key) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e));
                    return ExitCode::from(2);
                }
            };
            let mut client = match FleetClient::connect_mtls(&mtls).await {
                Ok(c) => c,
                Err(e) => return agent_exit(&e),
            };
            let sleep_dur = std::time::Duration::from_secs(interval_secs.max(5));
            loop {
                let hb = match client
                    .heartbeat(HeartbeatRequest {
                        agent_id: state.agent_id.clone(),
                        version: state.version.clone(),
                        healthy: !unhealthy,
                        health_reason: health_reason.clone(),
                    })
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return agent_exit(&e),
                };
                let payload_jcs = if unhealthy {
                    r#"{"status":"unhealthy"}"#
                } else {
                    r#"{"status":"healthy"}"#
                };
                let tel_req = match build_signed_telemetry(
                    &key,
                    &agent_id,
                    state.next_seq,
                    payload_jcs,
                    now_utc(),
                ) {
                    Ok(r) => r,
                    Err(e) => return agent_exit(&e),
                };
                let tel_resp = match client.submit_telemetry(tel_req).await {
                    Ok(r) => r,
                    Err(e) => return agent_exit(&e),
                };
                // P5-F18: persist incremented `next_seq` atomically RIGHT AFTER telemetry succeeds
                // so a subsequent offer RPC failure never bricks future beacons with replay errors.
                state.next_seq = state.next_seq.saturating_add(1);
                state.status = hb.status;
                if let Err(e) = save_state(&cli.state, &state) {
                    return agent_exit(&e);
                }
                let offer = match client
                    .fetch_update_offer(UpdateOfferRequest {
                        agent_id: state.agent_id.clone(),
                        current_version: state.version.clone(),
                    })
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return agent_exit(&e),
                };
                if offer.available
                    && let Some(keys) = &trusted_map
                {
                    let offered = UpdateManifestFile {
                        version: offer.version.clone(),
                        key_id: offer.key_id.clone(),
                        previous_key_id: (!offer.previous_key_id.is_empty())
                            .then(|| offer.previous_key_id.clone()),
                        next_key_id: None,
                        next_pubkey_hex: None,
                        artifact_sha256: offer.artifact_sha256.clone(),
                        signer_pubkey_hex: offer.signer_pubkey_hex.clone(),
                        signature_hex: offer.signature_hex.clone(),
                    };
                    if let Err(e) = verify_update_file(&state.version, keys, &offered, now_utc()) {
                        return agent_exit(&e);
                    }
                }
                println!(
                    "telemetry={} rollout={} update_available={}",
                    tel_resp.telemetry_id, hb.rollout_state, offer.available
                );
                if !daemon {
                    return ExitCode::SUCCESS;
                }
                tokio::select! {
                    () = tokio::time::sleep(sleep_dur) => {}
                    _ = tokio::signal::ctrl_c() => return ExitCode::SUCCESS,
                }
            }
        }
    }
}
