//! `corro-server`: optional self-hosted Corroborant team server (P1.3–P4.1).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use corro_config::Config;
use corro_kernel::identity::OperatorKey;
use corro_model::hash::from_hex_32;
use corro_model::{BoundaryId, PrincipalId, UtcTimestamp};
use corro_server::auth::OidcVerifier;
use corro_server::fleet_grpc::{FleetGrpcState, FleetTlsConfig};
use corro_server::{AppState, RouterOptions, build_router, fleet_grpc, listen};
use corro_store_postgres::{PostgresSettings, PostgresStore};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "corro-server", version, about = "Corroborant team server")]
struct Cli {
    /// Path to `corro.toml`.
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run forward-only PostgreSQL migrations as the schema-owning migrator role.
    Migrate {
        /// PostgreSQL URL for `corro_migrator` (or set `CORRO_MIGRATOR_DATABASE_URL`).
        #[arg(long)]
        migrator_url: Option<String>,
        /// Non-privileged application role name receiving DML grants.
        #[arg(long, default_value = "corro_app")]
        app_role: String,
    },
    /// Serve the `/v1/*` team API (and optional mTLS gRPC fleet listener) with graceful shutdown.
    Serve(Box<ServeArgs>),
}

#[derive(Debug, Default, Args)]
struct ServeArgs {
    /// Override listen address (`host:port`).
    #[arg(long)]
    bind: Option<String>,
    /// Override PostgreSQL application-role URL (or set `CORRO_DATABASE_URL`).
    #[arg(long)]
    database_url: Option<String>,
    /// Optional OIDC JWKS URL (`CORRO_OIDC_JWKS_URL`).
    #[arg(long)]
    oidc_jwks_url: Option<String>,
    /// Allowed OIDC issuer URL (repeatable; or `CORRO_OIDC_ISSUER`).
    #[arg(long)]
    oidc_issuer: Vec<String>,
    /// Optional expected OIDC audience (`CORRO_OIDC_AUDIENCE`).
    #[arg(long)]
    oidc_audience: Option<String>,
    /// Optional Ed25519 key file for 7-year whole-chain expiry tombstones (`CORRO_TOMBSTONE_KEY_FILE`).
    #[arg(long)]
    tombstone_key: Option<PathBuf>,
    /// Optional trusted update signer keys JSON file (`{"key_id":"<64-hex>"}`).
    #[arg(long)]
    trusted_update_keys: Option<PathBuf>,
    /// Optional trusted advisory retraction keys JSON file (`{"source_id":"<64-hex>"}`).
    #[arg(long)]
    trusted_advisory_keys: Option<PathBuf>,
    /// Optional exact CORS origin allowed for the Web UI (`CORRO_CORS_ORIGIN`).
    #[arg(long)]
    cors_origin: Option<String>,
    /// Optional mTLS gRPC fleet listen address (`host:port`).
    #[arg(long)]
    fleet_bind: Option<String>,
    /// Fleet gRPC server TLS certificate PEM path.
    #[arg(long)]
    fleet_server_cert: Option<PathBuf>,
    /// Fleet gRPC server TLS private key PEM path.
    #[arg(long)]
    fleet_server_key: Option<PathBuf>,
    /// Fleet gRPC client CA root PEM path.
    #[arg(long)]
    fleet_client_ca: Option<PathBuf>,
    /// Boundary ID served by the fleet gRPC listener.
    #[arg(long)]
    fleet_boundary: Option<String>,
    /// Service principal ID attributed to fleet gRPC writes.
    #[arg(long)]
    fleet_actor: Option<String>,
}

fn now_utc() -> UtcTimestamp {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    UtcTimestamp::from_unix_micros(micros).unwrap_or(UtcTimestamp::EPOCH)
}

fn load_hex_key_map(path: &PathBuf, label: &str) -> Result<BTreeMap<String, String>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read {label} {}: {e}", path.display()))?;
    let map: BTreeMap<String, String> =
        serde_json::from_str(&text).map_err(|e| format!("invalid {label} JSON: {e}"))?;
    for (k, v) in &map {
        if from_hex_32(v).is_none() {
            return Err(format!("{label} entry {k:?} is not a 64-hex Ed25519 key"));
        }
    }
    Ok(map)
}

fn load_advisory_key_map(path: &PathBuf) -> Result<BTreeMap<String, [u8; 32]>, String> {
    let raw = load_hex_key_map(path, "trusted advisory keys")?;
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let Some(bytes) = from_hex_32(&v) else {
            return Err(format!("trusted advisory key {k:?} is invalid"));
        };
        out.insert(k, bytes);
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> ExitCode {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    corro_server::auth::ensure_rustls_provider();
    let cli = Cli::parse();
    let config = match &cli.config {
        Some(path) => match Config::load(path) {
            Ok(cfg) => cfg,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
        None => {
            if let Some(default_path) = corro_config::paths::current().map(|d| d.config_file)
                && default_path.exists()
            {
                match Config::load(&default_path) {
                    Ok(cfg) => cfg,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                Config::default()
            }
        }
    };

    match cli
        .command
        .unwrap_or_else(|| Command::Serve(Box::default()))
    {
        Command::Migrate {
            migrator_url,
            app_role,
        } => {
            let Some(url) = migrator_url
                .or_else(|| std::env::var("CORRO_MIGRATOR_DATABASE_URL").ok())
                .filter(|s| !s.trim().is_empty())
            else {
                eprintln!("error: set --migrator-url or CORRO_MIGRATOR_DATABASE_URL");
                return ExitCode::from(2);
            };
            if let Err(err) = PostgresStore::migrate(&url, &app_role, now_utc()).await {
                eprintln!("error: {err}");
                return ExitCode::from(1);
            }
            println!("migrations applied and DML granted to {app_role}");
            ExitCode::SUCCESS
        }
        Command::Serve(args) => {
            let ServeArgs {
                bind,
                database_url,
                oidc_jwks_url,
                mut oidc_issuer,
                oidc_audience,
                tombstone_key,
                trusted_update_keys,
                trusted_advisory_keys,
                cors_origin,
                fleet_bind,
                fleet_server_cert,
                fleet_server_key,
                fleet_client_ca,
                fleet_boundary,
                fleet_actor,
            } = *args;
            let bind_addr = bind.unwrap_or_else(|| config.server.bind.clone());
            let Some(db_url) = database_url
                .or_else(|| std::env::var("CORRO_DATABASE_URL").ok())
                .or_else(|| config.server.database_url.clone())
                .filter(|s| !s.trim().is_empty())
            else {
                eprintln!("error: set --database-url, CORRO_DATABASE_URL, or server.database_url");
                return ExitCode::from(2);
            };

            // Wire optional OIDC verifier (P5-F08).
            let jwks_url = oidc_jwks_url
                .or_else(|| std::env::var("CORRO_OIDC_JWKS_URL").ok())
                .filter(|s| !s.trim().is_empty());
            if oidc_issuer.is_empty()
                && let Ok(iss) = std::env::var("CORRO_OIDC_ISSUER")
                && !iss.trim().is_empty()
            {
                oidc_issuer.push(iss);
            }
            let audience = oidc_audience
                .or_else(|| std::env::var("CORRO_OIDC_AUDIENCE").ok())
                .filter(|s| !s.trim().is_empty());
            let oidc = match jwks_url {
                Some(url) => {
                    if oidc_issuer.is_empty() {
                        eprintln!(
                            "error: OIDC requires at least one --oidc-issuer or CORRO_OIDC_ISSUER"
                        );
                        return ExitCode::from(2);
                    }
                    Some(OidcVerifier::from_url(url, oidc_issuer, audience))
                }
                None => None,
            };

            // Load optional trust roots and tombstone signer (fail closed if invalid).
            let tombstone_signer = match tombstone_key.or_else(|| {
                std::env::var("CORRO_TOMBSTONE_KEY_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            }) {
                Some(path) => match OperatorKey::load(&path) {
                    Ok(k) => Some(Arc::new(k)),
                    Err(e) => {
                        eprintln!("error: cannot load tombstone key: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };
            let update_keys = match trusted_update_keys.or_else(|| {
                std::env::var("CORRO_TRUSTED_UPDATE_KEYS")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            }) {
                Some(path) => match load_hex_key_map(&path, "trusted update keys") {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => BTreeMap::new(),
            };
            let advisory_keys = match trusted_advisory_keys.or_else(|| {
                std::env::var("CORRO_TRUSTED_ADVISORY_KEYS")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            }) {
                Some(path) => match load_advisory_key_map(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => BTreeMap::new(),
            };

            let store = match PostgresStore::connect(&db_url, &PostgresSettings::default()).await {
                Ok(store) => store,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(1);
                }
            };
            let mut state = match AppState::new(store.clone(), oidc) {
                Ok(state) => state,
                Err(err) => {
                    eprintln!("error: {}", err.message);
                    store.close().await;
                    return ExitCode::from(1);
                }
            };
            state.confidence = config.confidence;
            state.tombstone_signer = tombstone_signer;
            state.trusted_update_keys = update_keys;
            state.trusted_advisory_keys = advisory_keys;

            let fleet_task = if let Some(f_bind) = fleet_bind {
                let (Some(cert_p), Some(key_p), Some(ca_p), Some(bnd_s), Some(act_s)) = (
                    fleet_server_cert,
                    fleet_server_key,
                    fleet_client_ca,
                    fleet_boundary,
                    fleet_actor,
                ) else {
                    eprintln!(
                        "error: --fleet-bind requires --fleet-server-cert, --fleet-server-key, \
                         --fleet-client-ca, --fleet-boundary, and --fleet-actor"
                    );
                    store.close().await;
                    return ExitCode::from(2);
                };
                let (Ok(server_cert_pem), Ok(server_key_pem), Ok(client_ca_pem)) =
                    (fs::read(&cert_p), fs::read(&key_p), fs::read(&ca_p))
                else {
                    eprintln!("error: cannot read fleet TLS PEM files");
                    store.close().await;
                    return ExitCode::from(2);
                };
                let (Ok(boundary), Ok(service_actor)) =
                    (BoundaryId::parse(&bnd_s), PrincipalId::parse(&act_s))
                else {
                    eprintln!("error: invalid --fleet-boundary or --fleet-actor");
                    store.close().await;
                    return ExitCode::from(2);
                };
                let f_state = FleetGrpcState {
                    store: store.clone(),
                    boundary,
                    service_actor,
                    clock: now_utc,
                };
                let f_tls = FleetTlsConfig {
                    server_cert_pem,
                    server_key_pem,
                    client_ca_pem,
                };
                tracing::info!(addr = %f_bind, "corro-server fleet mTLS gRPC listening");
                Some(tokio::spawn(async move {
                    if let Err(e) =
                        fleet_grpc::serve_mtls(&f_bind, &f_tls, f_state, shutdown_signal()).await
                    {
                        tracing::error!(error = %e, "fleet gRPC listener failed");
                    }
                }))
            } else {
                None
            };

            let cors_origin = cors_origin
                .or_else(|| std::env::var("CORRO_CORS_ORIGIN").ok())
                .filter(|s| !s.trim().is_empty());
            let opts = RouterOptions {
                max_body_bytes: usize::try_from(config.server.max_body_bytes).unwrap_or(usize::MAX),
                web_dist_dir: config.server.web_dist_dir.clone(),
                cors_origin,
                ..RouterOptions::default()
            };
            let app = build_router(state, &opts);
            let listener = match listen::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("error: cannot bind {bind_addr}: {err}");
                    store.close().await;
                    return ExitCode::from(1);
                }
            };
            tracing::info!(addr = %bind_addr, "corro-server listening");
            let serve_res = axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_signal())
                .await;
            if let Some(handle) = fleet_task {
                let _ = handle.await;
            }
            store.close().await;
            match serve_res {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: server failed: {err}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
