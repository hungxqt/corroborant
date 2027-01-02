//! Typed, validated deployment configuration (`corro.toml`) with named profiles (R-12).
//!
//! The file is small and closed: every table refuses unknown keys, and the
//! whole surface is listed in `corro.reference.toml`, whose key count the
//! architecture lint keeps within the budget in `arch/layering.toml`. Every
//! error here is fatal at start-up (`corro` exit code 2).

pub mod paths;
pub mod profile;
pub mod purge;
pub mod retention;
pub mod retention_policy;
pub mod sandbox;
pub mod sources;

mod raw;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use corro_kernel::window::{SkewError, SkewTolerance};
use corro_model::{CanonDuration, ConfidenceBars, RetentionClass, Severity};

pub use profile::{BuiltinProfile, Profile, ReportFormat};
pub use purge::{
    ContentPurger, KernelContentPurger, LegalHoldChecker, PurgeError, PurgeReport,
    StoreLegalHoldChecker, purge_job_id, run_retention, run_retention_purge,
};
pub use retention::{Retention, RetentionSettings, Shortening};
pub use retention_policy::{
    LOAD_POLICY_ACTION, POLICY_SCHEMA, PolicyLoadError, RetentionRule, SignedRetentionPolicy,
    VerifiedRetentionPolicy, approve_retention, load_retention_policy,
};
pub use sandbox::SandboxSettings;
pub use sources::AdvisorySources;

use raw::RawConfig;

/// Configuration errors; each one is fatal (exit code 2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The configuration file does not exist.
    #[error("configuration file {0} does not exist")]
    NotFound(String),
    /// The configuration file could not be read.
    #[error("cannot read {path}: {message}")]
    Read {
        /// The file.
        path: String,
        /// The I/O error.
        message: String,
    },
    /// The file is not valid TOML, has an unknown key or a value of the wrong type.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// `gate.skew_seconds` is out of range.
    #[error("gate.skew_seconds: {0}")]
    Skew(#[from] SkewError),
    /// A sandbox limit is above its ceiling.
    #[error("sandbox.{key} = {value} is above the ceiling of {ceiling}")]
    AboveCeiling {
        /// The key.
        key: &'static str,
        /// The configured value.
        value: u64,
        /// The ceiling.
        ceiling: u64,
    },
    /// An advisory source URL is not an HTTPS URL (redacted; never leaks credentials).
    #[error("{key}: {value:?} is not an HTTPS URL")]
    NotHttps {
        /// The key.
        key: &'static str,
        /// The redacted configured value.
        value: String,
    },
    /// An advisory source URL contains userinfo credentials (redacted).
    #[error("{key}: {value:?} must not contain credentials")]
    UrlHasCredentials {
        /// The key.
        key: &'static str,
        /// The redacted configured value.
        value: String,
    },
    /// A configured path is empty or relative.
    #[error("{key}: {reason}")]
    InvalidPath {
        /// The key.
        key: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// An ecosystem name in `advisory.osv.ecosystems` is not a P0 ecosystem.
    #[error(
        "advisory.osv.ecosystems: unknown ecosystem {0:?} (expected cargo, npm, golang or pypi)"
    )]
    UnknownEcosystem(String),
    /// A retention duration is below its floor and no signed retention policy allows it.
    #[error(
        "retention.{key}: {configured} is shorter than the {class} floor of {floor}, and no \
         signed retention policy allows it"
    )]
    RetentionBelowFloor {
        /// The `[retention]` key.
        key: &'static str,
        /// The class.
        class: RetentionClass,
        /// The configured duration.
        configured: CanonDuration,
        /// The floor.
        floor: CanonDuration,
    },
    /// A profile name is not lowercase kebab-case of at most 64 characters.
    #[error("profile name {0:?} must match [a-z0-9][a-z0-9-]* and be at most 64 characters")]
    InvalidProfileName(String),
    /// A file profile reuses the name of a built-in profile.
    #[error("profile {0:?} is built in and cannot be redefined")]
    BuiltinProfileRedefined(String),
    /// `fail_at` is `none`, which is not a gate threshold.
    #[error("profiles.{0}.fail_at must be critical, high, medium or low")]
    InvalidFailAt(String),
    /// The requested profile does not exist.
    #[error("unknown profile {0:?}")]
    UnknownProfile(String),
    /// A `[server]` setting is invalid.
    #[error("server.{key}: {reason}")]
    InvalidServer {
        /// Key under `[server]`.
        key: &'static str,
        /// Safe, secret-free reason.
        reason: &'static str,
    },
    /// A `[confidence]` threshold is outside the raise-only basis-point bounds (`INV-44`).
    #[error("confidence: {0}")]
    InvalidConfidence(&'static str),
}

/// Optional self-hosted team server settings (`[server]`, P1.3).
#[derive(Clone, PartialEq, Eq)]
pub struct ServerSettings {
    /// Listen address (`host:port`).
    pub bind: String,
    /// Optional PostgreSQL connection URL (prefer `CORRO_DATABASE_URL` env var).
    pub database_url: Option<String>,
    /// Maximum HTTP request body size in bytes (1 KiB..=64 MiB).
    pub max_body_bytes: u64,
    /// Optional RFC 3161 TSA endpoint URL.
    pub tsa_url: Option<String>,
    /// Optional absolute path to built read-only Web UI assets (`web/dist`).
    pub web_dist_dir: Option<PathBuf>,
}

impl std::fmt::Debug for ServerSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSettings")
            .field("bind", &self.bind)
            .field(
                "database_url",
                &self.database_url.as_deref().map(corro_model::redact_url),
            )
            .field("max_body_bytes", &self.max_body_bytes)
            .field(
                "tsa_url",
                &self.tsa_url.as_deref().map(corro_model::redact_url),
            )
            .field("web_dist_dir", &self.web_dist_dir)
            .finish()
    }
}

impl ServerSettings {
    /// Default bind address (loopback only).
    pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
    /// Default request body size cap (16 MiB).
    pub const DEFAULT_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
    /// Minimum configurable request body size (1 KiB).
    pub const MIN_MAX_BODY_BYTES: u64 = 1024;
    /// Maximum configurable request body size (64 MiB).
    pub const MAX_MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            bind: Self::DEFAULT_BIND.to_owned(),
            database_url: None,
            max_body_bytes: Self::DEFAULT_MAX_BODY_BYTES,
            tsa_url: None,
            web_dist_dir: None,
        }
    }
}

/// Gate settings shared by every execution path (one window rule, INV-6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GateSettings {
    /// Clock-skew tolerance.
    pub skew: SkewTolerance,
}

impl GateSettings {
    /// Validates raw settings.
    pub fn from_raw(skew_seconds: u32) -> Result<Self, ConfigError> {
        Ok(Self {
            skew: SkewTolerance::new(skew_seconds)?,
        })
    }
}

/// Plugin locations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginSettings {
    /// Directory of plugin bundles; `None` uses the directory shipped with the binary.
    pub dir: Option<PathBuf>,
    /// A trusted-key list (`corro.trusted-keys/v1`) to use instead of the one built in.
    pub trusted_keys: Option<PathBuf>,
}

/// The validated configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Data directory; `None` uses the platform default ([`paths::current`]).
    pub data_dir: Option<PathBuf>,
    /// Gate settings.
    pub gate: GateSettings,
    /// Sandbox limits.
    pub sandbox: SandboxSettings,
    /// Plugin locations.
    pub plugins: PluginSettings,
    /// Advisory sources for `vuln sync`.
    pub advisory: AdvisorySources,
    /// Retention as configured; shortenings still need approval.
    pub retention: RetentionSettings,
    /// Fixed-point basis-point confidence threshold bars (`P1.7`, `INV-44`).
    pub confidence: ConfidenceBars,
    /// Optional team server settings (`corro-server`, P1.3).
    pub server: ServerSettings,
    profiles: BTreeMap<String, Profile>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data_dir: None,
            gate: GateSettings::default(),
            sandbox: SandboxSettings::DEFAULT,
            plugins: PluginSettings::default(),
            advisory: AdvisorySources::default(),
            retention: RetentionSettings::default(),
            confidence: ConfidenceBars::default(),
            server: ServerSettings::default(),
            profiles: BTreeMap::new(),
        }
    }
}

fn validate_path(key: &'static str, path: Option<PathBuf>) -> Result<Option<PathBuf>, ConfigError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let text = path.to_string_lossy();
    if text.trim().is_empty() {
        return Err(ConfigError::InvalidPath {
            key,
            reason: "path must not be empty",
        });
    }
    if !path.is_absolute() {
        return Err(ConfigError::InvalidPath {
            key,
            reason: "path must be absolute",
        });
    }
    Ok(Some(path))
}

impl Config {
    /// Parses and validates the text of a `corro.toml` file.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            toml::from_str(text).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        Self::from_raw(raw)
    }

    /// Reads, parses and validates a configuration file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ConfigError::NotFound(path.display().to_string())
            } else {
                ConfigError::Read {
                    path: path.display().to_string(),
                    message: error.to_string(),
                }
            }
        })?;
        Self::parse(&text)
    }

    fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let gate = GateSettings::from_raw(
            raw.gate
                .as_ref()
                .and_then(|gate| gate.skew_seconds)
                .unwrap_or(0),
        )?;
        let sandbox = SandboxSettings::from_raw(raw.sandbox.as_ref())?;
        let advisory = AdvisorySources::from_raw(raw.advisory.as_ref())?;
        let plugins = raw.plugins.unwrap_or_default();
        let retention = raw.retention.unwrap_or_default();
        let conf_raw = raw.confidence.unwrap_or_default();
        let confidence = ConfidenceBars::validate(
            conf_raw
                .standard_bps
                .unwrap_or(corro_model::claim::DEFAULT_STANDARD_BPS),
            conf_raw
                .proof_bps
                .unwrap_or(corro_model::claim::DEFAULT_PROOF_BPS),
            conf_raw
                .deterministic_bps
                .unwrap_or(corro_model::claim::DETERMINISTIC_PROOF_BPS),
        )
        .map_err(ConfigError::InvalidConfidence)?;
        let configured: BTreeMap<RetentionClass, CanonDuration> = [
            (RetentionClass::RawOutput, retention.raw_output),
            (RetentionClass::FindingHistory, retention.finding_history),
            (RetentionClass::Custody, retention.custody),
            (RetentionClass::OperationalLog, retention.operational_log),
        ]
        .into_iter()
        .filter_map(|(class, duration)| duration.map(|duration| (class, duration)))
        .collect();
        let extra_retention: BTreeMap<&'static str, CanonDuration> = [
            ("tool_log", retention.tool_log),
            ("raw_output_server", retention.raw_output_server),
            ("tool_log_server", retention.tool_log_server),
        ]
        .into_iter()
        .filter_map(|(key, duration)| duration.map(|duration| (key, duration)))
        .collect();
        let base = BuiltinProfile::Default.settings();
        let mut profiles = BTreeMap::new();
        for (name, profile) in raw.profiles.unwrap_or_default() {
            if !profile::is_valid_profile_name(&name) {
                return Err(ConfigError::InvalidProfileName(name));
            }
            if BuiltinProfile::from_name(&name).is_some() {
                return Err(ConfigError::BuiltinProfileRedefined(name));
            }
            let fail_at = profile.fail_at.unwrap_or(base.fail_at);
            if fail_at == Severity::None {
                return Err(ConfigError::InvalidFailAt(name));
            }
            let settings = Profile {
                fail_at,
                strict_coverage: profile.strict_coverage.unwrap_or(base.strict_coverage),
                format: profile.format.or(base.format),
            };
            profiles.insert(name, settings);
        }
        let server_raw = raw.server.unwrap_or_default();
        let bind = server_raw
            .bind
            .unwrap_or_else(|| ServerSettings::DEFAULT_BIND.to_owned());
        validate_bind_addr(&bind)?;
        let max_body_bytes = server_raw
            .max_body_bytes
            .unwrap_or(ServerSettings::DEFAULT_MAX_BODY_BYTES);
        if !(ServerSettings::MIN_MAX_BODY_BYTES..=ServerSettings::MAX_MAX_BODY_BYTES)
            .contains(&max_body_bytes)
        {
            return Err(ConfigError::InvalidServer {
                key: "max_body_bytes",
                reason: "must be between 1024 and 67108864",
            });
        }
        if let Some(tsa) = &server_raw.tsa_url {
            validate_tsa_url(tsa)?;
        }
        if let Some(db) = &server_raw.database_url {
            validate_database_url(db)?;
        }
        let server = ServerSettings {
            bind,
            database_url: server_raw.database_url,
            max_body_bytes,
            tsa_url: server_raw.tsa_url,
            web_dist_dir: validate_path("server.web_dist_dir", server_raw.web_dist_dir)?,
        };
        Ok(Self {
            data_dir: validate_path("data_dir", raw.data_dir)?,
            gate,
            sandbox,
            plugins: PluginSettings {
                dir: validate_path("plugins.dir", plugins.dir)?,
                trusted_keys: validate_path("plugins.trusted_keys", plugins.trusted_keys)?,
            },
            advisory,
            retention: RetentionSettings::from_raw_with_extra(configured, extra_retention),
            confidence,
            server,
            profiles,
        })
    }

    /// The settings of profile `name`, or of the built-in `default` profile when `None`.
    pub fn profile(&self, name: Option<&str>) -> Result<Profile, ConfigError> {
        let Some(name) = name else {
            return Ok(BuiltinProfile::Default.settings());
        };
        if let Some(builtin) = BuiltinProfile::from_name(name) {
            return Ok(builtin.settings());
        }
        self.profiles
            .get(name)
            .copied()
            .ok_or_else(|| ConfigError::UnknownProfile(name.to_owned()))
    }

    /// Names of the profiles defined in the file, sorted.
    pub fn file_profiles(&self) -> impl Iterator<Item = &str> {
        self.profiles.keys().map(String::as_str)
    }
}

fn validate_bind_addr(bind: &str) -> Result<(), ConfigError> {
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidServer {
            key: "bind",
            reason: "must not be empty",
        });
    }
    if trimmed.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(());
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(char::is_whitespace)
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    {
        return Ok(());
    }
    Err(ConfigError::InvalidServer {
        key: "bind",
        reason: "must be a valid host:port address",
    })
}

fn validate_tsa_url(raw: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(raw).map_err(|_| ConfigError::InvalidServer {
        key: "tsa_url",
        reason: "must be a valid URL",
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidServer {
            key: "tsa_url",
            reason: "must not embed credentials",
        });
    }
    let Some(host) = parsed.host_str() else {
        return Err(ConfigError::InvalidServer {
            key: "tsa_url",
            reason: "must include a host",
        });
    };
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback) {
        return Ok(());
    }
    Err(ConfigError::InvalidServer {
        key: "tsa_url",
        reason: "must use https:// (or exact loopback http://127.0.0.1/localhost/[::1])",
    })
}

fn validate_database_url(raw: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(raw).map_err(|_| ConfigError::InvalidServer {
        key: "database_url",
        reason: "must be a valid PostgreSQL URL",
    })?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql") || parsed.host_str().is_none() {
        return Err(ConfigError::InvalidServer {
            key: "database_url",
            reason: "must use postgres:// or postgresql:// with a host",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
