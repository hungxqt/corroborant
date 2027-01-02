//! The `corro.toml` file as written: every key optional, unknown keys refused.
//!
//! Every table is `deny_unknown_fields`, so a misspelt or unsupported key is a
//! parse error (exit code 2), never silently ignored (R-12).

use std::collections::BTreeMap;
use std::path::PathBuf;

use corro_model::{CanonDuration, Severity};
use serde::{Deserialize, Serialize};

use crate::profile::ReportFormat;

/// The whole file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfig {
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) gate: Option<RawGate>,
    pub(crate) sandbox: Option<RawSandbox>,
    pub(crate) plugins: Option<RawPlugins>,
    pub(crate) advisory: Option<RawAdvisory>,
    pub(crate) retention: Option<RawRetention>,
    pub(crate) confidence: Option<RawConfidence>,
    pub(crate) server: Option<RawServer>,
    pub(crate) profiles: Option<BTreeMap<String, RawProfile>>,
}

/// `[gate]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawGate {
    pub(crate) skew_seconds: Option<u32>,
}

/// `[sandbox]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSandbox {
    pub(crate) fuel: Option<u64>,
    pub(crate) memory_bytes: Option<u64>,
    pub(crate) wall_clock_ms: Option<u64>,
    pub(crate) output_bytes: Option<u64>,
}

/// `[plugins]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawPlugins {
    pub(crate) dir: Option<PathBuf>,
    pub(crate) trusted_keys: Option<PathBuf>,
}

/// `[advisory]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAdvisory {
    pub(crate) osv: Option<RawOsv>,
    pub(crate) kev: Option<RawSource>,
    pub(crate) epss: Option<RawSource>,
}

/// `[advisory.osv]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawOsv {
    pub(crate) url: Option<String>,
    pub(crate) ecosystems: Option<Vec<String>>,
}

/// `[advisory.kev]` and `[advisory.epss]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSource {
    pub(crate) url: Option<String>,
}

/// `[retention]`: ISO 8601 durations (days, hours, minutes, seconds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRetention {
    pub(crate) raw_output: Option<CanonDuration>,
    pub(crate) tool_log: Option<CanonDuration>,
    pub(crate) raw_output_server: Option<CanonDuration>,
    pub(crate) tool_log_server: Option<CanonDuration>,
    pub(crate) finding_history: Option<CanonDuration>,
    pub(crate) custody: Option<CanonDuration>,
    pub(crate) operational_log: Option<CanonDuration>,
}

/// `[confidence]`: fixed-point basis-point thresholds (`P1.7`, `INV-44`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfidence {
    pub(crate) standard_bps: Option<u16>,
    pub(crate) proof_bps: Option<u16>,
    pub(crate) deterministic_bps: Option<u16>,
}

/// `[server]`: optional self-hosted team server settings (`corro-server`, P1.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawServer {
    pub(crate) bind: Option<String>,
    pub(crate) database_url: Option<String>,
    pub(crate) max_body_bytes: Option<u64>,
    pub(crate) tsa_url: Option<String>,
    pub(crate) web_dist_dir: Option<PathBuf>,
}

/// `[profiles.<name>]`: only these three keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawProfile {
    pub(crate) fail_at: Option<Severity>,
    pub(crate) strict_coverage: Option<bool>,
    pub(crate) format: Option<ReportFormat>,
}
