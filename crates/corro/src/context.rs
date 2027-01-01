//! Shared runtime context for CLI handlers: config, data directory, SQLite
//! store, local identity, current engagement, custody verification and output.

use std::fs;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};

use corro_config::{Config, Profile, ReportFormat as ConfigReportFormat, paths};
use corro_kernel::evidence::{self, Anchor, EvidenceCheck, VerifyOptions};
use corro_kernel::identity::OperatorKey;
use corro_kernel::{Authenticated, Authorizer, KernelError, authn};
use corro_model::{
    BoundaryId, Clock, EngagementId, PrincipalId, ScanRunId, Severity, SystemClock, UtcTimestamp,
    sha256,
};
use corro_pipeline::{RunReport, latest_completed_run};
use corro_store::Store;
use corro_store_sqlite::{ExitClass, OpenError, SqliteStore};

use crate::cli::{Cli, ReportFormat, Threshold};
use crate::exit::Exit;

/// Relative path of the SQLite database inside the data directory.
pub const STORE_FILE: &str = "corro.db";
/// Relative path of the keys directory inside the data directory.
pub const KEYS_DIR: &str = "keys";
/// Bootstrap deployment-operator key file name.
pub const INSTALL_KEY_FILE: &str = "install.key";
/// Human operator key file name.
pub const OPERATOR_KEY_FILE: &str = "operator.key";
/// File storing the current engagement identifier.
pub const CURRENT_ENGAGEMENT_FILE: &str = "current_engagement";
/// Scratch directory used by `vuln sync` for OSV archive downloads.
pub const TMP_DIR: &str = "tmp";

/// Current wall-clock UTC time.
pub fn now_utc() -> Result<UtcTimestamp, Exit> {
    SystemClock.now().map_err(|error| {
        eprintln!("error: system clock unavailable: {error}");
        Exit::Runtime
    })
}

/// Loads `corro.toml` from `--config`, the platform default path if present, or defaults.
pub fn load_config(cli: &Cli) -> Result<Config, Exit> {
    match &cli.config {
        Some(path) => Config::load(path).map_err(|error| {
            eprintln!("error: {error}");
            Exit::Usage
        }),
        None => {
            if let Some(dirs) = paths::current()
                && dirs.config_file.exists()
            {
                Config::load(&dirs.config_file).map_err(|error| {
                    eprintln!("error: {error}");
                    Exit::Usage
                })
            } else {
                Ok(Config::default())
            }
        }
    }
}

/// Resolves the active profile from `--profile` (or built-in `default`).
pub fn resolve_profile(config: &Config, cli: &Cli) -> Result<Profile, Exit> {
    config.profile(cli.profile.as_deref()).map_err(|error| {
        eprintln!("error: {error}");
        Exit::Usage
    })
}

/// Resolves the data directory from config, optional override, or platform default.
pub fn resolve_data_dir(config: &Config, override_dir: Option<&Path>) -> Result<PathBuf, Exit> {
    if let Some(dir) = override_dir {
        return Ok(dir.to_path_buf());
    }
    if let Some(dir) = &config.data_dir {
        return Ok(dir.clone());
    }
    paths::current().map(|dirs| dirs.data_dir).ok_or_else(|| {
        eprintln!("error: cannot determine the data directory; set data_dir in corro.toml");
        Exit::Usage
    })
}

/// Maps a `corro-store-sqlite` open failure to its stable CLI exit code.
pub const fn exit_for_open_error(error: &OpenError) -> Exit {
    match error.exit_class() {
        ExitClass::Usage => Exit::Usage,
        ExitClass::Runtime => Exit::Runtime,
    }
}

/// Opens the SQLite store (creating it only when `allow_create` is true).
pub async fn open_store(
    data_dir: &Path,
    allow_create: bool,
    now: UtcTimestamp,
) -> Result<SqliteStore, Exit> {
    let db_path = data_dir.join(STORE_FILE);
    if !allow_create && !db_path.exists() {
        eprintln!(
            "error: store not found at {}; run `corro init` first",
            db_path.display()
        );
        return Err(Exit::Runtime);
    }
    if allow_create && let Err(error) = fs::create_dir_all(data_dir) {
        eprintln!("error: cannot create {}: {error}", data_dir.display());
        return Err(Exit::Runtime);
    }
    SqliteStore::open(&db_path, now).await.map_err(|error| {
        eprintln!("error: {error}");
        exit_for_open_error(&error)
    })
}

/// Loaded operator identity and authorizer for the local boundary.
pub struct Identity {
    /// Local boundary.
    pub boundary: BoundaryId,
    /// Authenticated principal loaded from the store by the kernel.
    pub authenticated: Authenticated,
    /// Operator signing key.
    pub operator_key: OperatorKey,
    /// Built-in Cedar authorizer.
    pub authorizer: Authorizer,
}

impl Identity {
    /// Acting principal id.
    pub fn actor(&self) -> &PrincipalId {
        self.authenticated.principal_id()
    }
}

/// Loads the operator key, locates the local boundary and authenticates via the kernel.
pub async fn load_identity(
    store: &SqliteStore,
    data_dir: &Path,
    now: UtcTimestamp,
) -> Result<Identity, Exit> {
    let key_path = data_dir.join(KEYS_DIR).join(OPERATOR_KEY_FILE);
    let operator_key = OperatorKey::load(&key_path).map_err(|error| {
        eprintln!("error: {error}");
        Exit::Runtime
    })?;
    let boundaries = store.list_boundaries().await.map_err(|error| {
        eprintln!("error: {error}");
        Exit::Runtime
    })?;
    let boundary = boundaries.first().map(|b| b.id.clone()).ok_or_else(|| {
        eprintln!("error: no boundary found in the store; run `corro init` first");
        Exit::Runtime
    })?;
    let authenticated = authn::authenticate(store, &boundary, &operator_key, now)
        .await
        .map_err(|error| match error {
            KernelError::Refused(refusal) => {
                eprintln!("refused: {}", refusal.code());
                Exit::Refused
            }
            other => {
                eprintln!("error: {other}");
                Exit::Runtime
            }
        })?;
    let authorizer = Authorizer::built_in().map_err(|error| {
        eprintln!("error: {error}");
        Exit::Runtime
    })?;
    Ok(Identity {
        boundary,
        authenticated,
        operator_key,
        authorizer,
    })
}

/// Validates configured retention durations against class floors and any valid
/// signed retention policy stored in `boundary` (M8.1).
pub async fn check_retention(
    config: &Config,
    store: &SqliteStore,
    boundary: &BoundaryId,
    now: UtcTimestamp,
) -> Result<corro_config::Retention, Exit> {
    corro_config::approve_retention(&config.retention, store, boundary, now)
        .await
        .map_err(|error| {
            eprintln!("error: {error}");
            Exit::Usage
        })
}

/// Validates retention when no store boundary exists yet (no shortening may pass).
pub fn check_retention_floors_only(config: &Config) -> Result<corro_config::Retention, Exit> {
    config.retention.approve(|_| false).map_err(|error| {
        eprintln!("error: {error}");
        Exit::Usage
    })
}

/// Reads the current engagement identifier from the data directory.
pub fn read_current_engagement(data_dir: &Path) -> Result<EngagementId, Exit> {
    let path = data_dir.join(CURRENT_ENGAGEMENT_FILE);
    let text = fs::read_to_string(&path).map_err(|_| {
        eprintln!(
            "error: no current engagement set; run `corro engagement new --local-quickstart` or `corro engagement use <ID>`"
        );
        Exit::Usage
    })?;
    EngagementId::parse(text.trim()).map_err(|error| {
        eprintln!("error: invalid current engagement id: {error}");
        Exit::Usage
    })
}

/// Records the current engagement identifier in the data directory.
pub fn write_current_engagement(data_dir: &Path, id: &EngagementId) -> Result<(), Exit> {
    let path = data_dir.join(CURRENT_ENGAGEMENT_FILE);
    fs::write(&path, format!("{id}\n")).map_err(|error| {
        eprintln!("error: cannot write {}: {error}", path.display());
        Exit::Runtime
    })
}

/// Resolves an explicit engagement id or falls back to the current engagement.
pub fn resolve_engagement(data_dir: &Path, explicit: Option<&str>) -> Result<EngagementId, Exit> {
    match explicit {
        Some(text) => EngagementId::parse(text).map_err(|error| {
            eprintln!("error: invalid engagement id {text:?}: {error}");
            Exit::Usage
        }),
        None => read_current_engagement(data_dir),
    }
}

/// Resolves an explicit scan run id or the latest completed run of the current engagement.
pub async fn resolve_run(
    store: &SqliteStore,
    boundary: &BoundaryId,
    data_dir: &Path,
    explicit_run: Option<&str>,
) -> Result<ScanRunId, Exit> {
    if let Some(text) = explicit_run {
        return ScanRunId::parse(text).map_err(|error| {
            eprintln!("error: invalid scan run id {text:?}: {error}");
            Exit::Usage
        });
    }
    let engagement = read_current_engagement(data_dir)?;
    let latest = latest_completed_run(store, boundary, &engagement)
        .await
        .map_err(|error| {
            eprintln!("error: {error}");
            Exit::Runtime
        })?;
    latest.map(|run| run.id).ok_or_else(|| {
        eprintln!("error: no completed scan run found for engagement {engagement}");
        Exit::Runtime
    })
}

/// Prints a critical custody warning on stderr (never suppressed by `--quiet`).
pub fn critical_evidence_warning(engagement: &EngagementId, seq: u64, kind: &str) {
    eprintln!(
        "CRITICAL: evidence chain for {engagement} is NOT intact at seq {seq} ({kind}); refusing to continue (INV-47)"
    );
}

/// Verifies an engagement's evidence chain. If broken, records
/// `evidence.tamper_detected` (best-effort), prints the un-suppressible
/// critical warning to stderr and returns exit code 6.
pub async fn verify_evidence_or_exit6(
    store: &SqliteStore,
    identity: &Identity,
    engagement: &EngagementId,
    options: &VerifyOptions,
    now: UtcTimestamp,
) -> Result<EvidenceCheck, Exit> {
    let check = evidence::verify(store, &identity.boundary, engagement, options)
        .await
        .map_err(|error| {
            eprintln!("error: {error}");
            Exit::Runtime
        })?;
    if let Some((seq, kind)) = check.broken {
        // INV-47: best-effort tamper audit; critical warning is never suppressed by --quiet.
        let _best_effort = evidence::record_tamper(
            store,
            &identity.boundary,
            identity.actor(),
            engagement,
            &check,
            now,
        )
        .await;
        critical_evidence_warning(engagement, seq, kind.as_str());
        return Err(Exit::CustodyNotIntact);
    }
    Ok(check)
}

/// Loads and verifies the signature and signer trust of an exported evidence anchor file.
pub async fn load_anchor(
    store: &SqliteStore,
    boundary: &BoundaryId,
    path: &Path,
) -> Result<Anchor, Exit> {
    let bytes = fs::read(path).map_err(|error| {
        eprintln!("error: cannot read anchor {}: {error}", path.display());
        Exit::Usage
    })?;
    let anchor: Anchor = corro_model::from_slice_strict(&bytes).map_err(|error| {
        eprintln!("error: invalid anchor file {}: {error}", path.display());
        Exit::Usage
    })?;
    if !anchor.signature_valid() {
        eprintln!("CRITICAL: anchor signature is invalid ({})", path.display());
        return Err(Exit::CustodyNotIntact);
    }
    let Some(hex) = anchor.signer.strip_prefix("ed25519:") else {
        eprintln!("CRITICAL: anchor signer is malformed ({})", path.display());
        return Err(Exit::CustodyNotIntact);
    };
    let Some(public_key) = corro_model::hash::from_hex_32(hex) else {
        eprintln!(
            "CRITICAL: anchor signer key is malformed ({})",
            path.display()
        );
        return Err(Exit::CustodyNotIntact);
    };
    let trusted = store
        .credential(boundary, &sha256(&public_key))
        .await
        .map_err(|error| {
            eprintln!("error: {error}");
            Exit::Runtime
        })?
        .is_some_and(|credential| credential.revoked_at.is_none());
    if !trusted {
        eprintln!(
            "CRITICAL: anchor signer is not an enrolled, unrevoked credential of this boundary"
        );
        return Err(Exit::CustodyNotIntact);
    }
    Ok(anchor)
}

/// Prints a warning on stderr for every missing ranking catalogue (decision 0002 §6),
/// in every output format and even under `--quiet`.
pub fn warn_missing_catalogues(report: &RunReport) {
    for reason in &report.findings.policy.ordering_reasons {
        eprintln!(
            "warning: ordering_coverage is partial ({reason}); items use treated-as defaults (see rank_explanation)"
        );
    }
}

/// Maps a CLI threshold flag to a severity band.
pub const fn threshold_to_severity(threshold: Threshold) -> Severity {
    match threshold {
        Threshold::Critical => Severity::Critical,
        Threshold::High => Severity::High,
        Threshold::Medium => Severity::Medium,
        Threshold::Low => Severity::Low,
    }
}

/// Converts a config report format to the CLI enum.
pub const fn config_format_to_cli(format: ConfigReportFormat) -> ReportFormat {
    match format {
        ConfigReportFormat::Table => ReportFormat::Table,
        ConfigReportFormat::Json => ReportFormat::Json,
        ConfigReportFormat::Sarif => ReportFormat::Sarif,
    }
}

/// Chooses the effective report format: CLI flag, then profile, then TTY-based default.
pub fn resolve_report_format(
    cli_format: Option<ReportFormat>,
    profile_format: Option<ConfigReportFormat>,
    writing_to_file: bool,
) -> ReportFormat {
    if let Some(format) = cli_format {
        return format;
    }
    if let Some(format) = profile_format {
        return config_format_to_cli(format);
    }
    if !writing_to_file && std::io::stdout().is_terminal() {
        ReportFormat::Table
    } else {
        ReportFormat::Json
    }
}

/// Writes machine- or human-readable output to `--out` or stdout.
pub fn write_output(out: Option<&Path>, bytes: &[u8]) -> Result<(), Exit> {
    match out {
        Some(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(error) = fs::create_dir_all(parent)
            {
                eprintln!("error: cannot create {}: {error}", parent.display());
                return Err(Exit::Runtime);
            }
            fs::write(path, bytes).map_err(|error| {
                eprintln!("error: cannot write {}: {error}", path.display());
                Exit::Runtime
            })
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(bytes)
                .and_then(|()| stdout.flush())
                .map_err(|error| {
                    eprintln!("error: cannot write stdout: {error}");
                    Exit::Runtime
                })
        }
    }
}

/// Builds a multi-threaded Tokio runtime for async commands (`vuln import`, `vuln sync`, `scan`, etc.).
pub fn build_runtime() -> Result<tokio::runtime::Runtime, Exit> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .map_err(|error| {
            eprintln!("error: cannot start async runtime: {error}");
            Exit::Runtime
        })
}

/// Formats a refusal error to stderr and returns exit code 5.
pub fn refused(error: impl std::fmt::Display) -> Exit {
    eprintln!("refused: {error}");
    Exit::Refused
}

/// Formats a kernel error to stderr and maps refusals to exit 5, others to exit 1.
pub fn kernel_error(error: KernelError) -> Exit {
    match error {
        KernelError::Refused(refusal) => refused(refusal.code()),
        KernelError::AupVersion { .. } | KernelError::Policy(_) => {
            eprintln!("error: {error}");
            Exit::Usage
        }
        other => {
            eprintln!("error: {other}");
            Exit::Runtime
        }
    }
}
