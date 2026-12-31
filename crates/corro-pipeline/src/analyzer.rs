//! The analysis port (§2.7 step 3).
//!
//! An [`Analyzer`] receives the [`Permit`] the gate issued for the run, by
//! value, so one permit is one analysis. Its output is data only; storing and
//! sealing are the pipeline's job. The binary implements this port with the
//! sandboxed plugin host; tests use a fake.

use corro_kernel::scope::Target;
use corro_kernel::{Permit, ScaAnalyze};
use corro_model::Digest32;
pub use corro_plugin_sdk::{AnalyzeOutput, InputFile};

/// Resource limits of an analyzer run, as recorded in the producer manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Fuel units.
    pub fuel: u64,
    /// Linear-memory ceiling in bytes.
    pub memory_bytes: u64,
    /// Wall-clock deadline in milliseconds.
    pub wall_clock_ms: u64,
    /// Largest analyzer output in bytes.
    pub output_bytes: u64,
}

/// What produced a run's analysis (the producer manifest, INV-59 P0 part).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducerInfo {
    /// Producer name.
    pub name: String,
    /// Producer version.
    pub version: String,
    /// Analyzer contract, for example `corroborant:sca@0.1.0`.
    pub contract: String,
    /// SHA-256 of the analyzer component, when it is one.
    pub component_sha256: Option<Digest32>,
    /// Limits the analyzer runs under.
    pub limits: SandboxLimits,
}

/// The result of one analyzer run, carrying the canonical raw output to seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisOutput {
    /// Parsed inventory and gaps. When `limit` is set, this carries only `resource-limit` gaps.
    pub output: AnalyzeOutput,
    /// Name of the limit that stopped the run (`fuel`, `deadline`, `memory`, `output`).
    /// When set, coverage is always `partial` with `resource-limit` gaps (INV-94).
    pub limit: Option<String>,
    /// Fuel consumed by the run.
    pub fuel_consumed: u64,
    /// Canonical `corro.sca-output/v1` JSON bytes, sealed as `raw-output`.
    pub raw: Vec<u8>,
}

/// How an analysis failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnalyzerError {
    /// A resource limit was reached; the run is incomplete with gap `resource-limit`
    /// and is never reported as clean (INV-94).
    #[error("the analyzer reached its {limit} limit")]
    ResourceLimit {
        /// The limit, for example `fuel` or `wall-clock`.
        limit: String,
    },
    /// The analyzer could not run or failed; the scan fails.
    #[error("the analyzer failed: {0}")]
    Failed(String),
}

/// The analysis port. Implementations may block the calling thread; the
/// pipeline always invokes [`Analyzer::analyze`] via `tokio::task::spawn_blocking`.
pub trait Analyzer: Send + Sync + 'static {
    /// The producer recorded for runs of this analyzer.
    fn producer(&self) -> ProducerInfo;

    /// Analyses `files` (relative `/`-separated paths and their content) acquired
    /// from `target`, admitted by `permit`.
    fn analyze(
        &self,
        permit: Permit<ScaAnalyze>,
        target: Target,
        files: Vec<InputFile>,
    ) -> Result<AnalysisOutput, AnalyzerError>;
}
