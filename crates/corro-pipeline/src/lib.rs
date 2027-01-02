//! The single scan execution path (R-14).
//!
//! [`job::submit`] writes a `scan` job whose idempotency key is
//! `{engagement, ordinal}`; [`job::LocalScheduler::run_until_idle`] claims it
//! and runs the stages of [`Stage::ORDER`] (plan §2.7). There is no other way
//! to run a scan: the command line only submits jobs and runs the scheduler.
//!
//! The analysis stage goes through the [`analyzer::Analyzer`] port, which takes
//! the gate's [`corro_kernel::Permit`] by value. The pipeline never depends on
//! an analyzer engine; the binary wires the sandboxed plugin host behind the port.

pub mod acquire;
pub mod analyzer;
pub mod coverage;
pub mod documents;
pub mod inventory_ext;
pub mod job;
pub mod provenance;
pub mod reachability;
pub mod report;
mod run;
pub mod simulation;

pub use analyzer::{AnalysisOutput, Analyzer, AnalyzerError, ProducerInfo, SandboxLimits};
pub use job::{
    JobReport, LocalScheduler, Operator, PipelineError, PipelineSettings, ScanOutcome, ScanRequest,
    ScanResult, SchedulerError, next_ordinal, submit,
};
pub use report::{ReportError, RunReport, latest_completed_run, load_report};

/// Pipeline stages, in execution order (§2.7 of the P0 plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// Authorisation, acceptable use and the execution gate.
    Admit,
    /// Sandboxed, size-bounded acquisition of the target.
    Acquire,
    /// Manifest and lockfile detection.
    Detect,
    /// Analyzer run inside the plugin host.
    Analyze,
    /// SBOM generation.
    Sbom,
    /// Advisory matching.
    Match,
    /// Risk ordering.
    Prioritise,
    /// Finding derivation.
    Derive,
    /// Evidence sealing and provenance.
    Seal,
}

impl Stage {
    /// Every stage in execution order.
    pub const ORDER: [Self; 9] = [
        Self::Admit,
        Self::Acquire,
        Self::Detect,
        Self::Analyze,
        Self::Sbom,
        Self::Match,
        Self::Prioritise,
        Self::Derive,
        Self::Seal,
    ];

    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Acquire => "acquire",
            Self::Detect => "detect",
            Self::Analyze => "analyze",
            Self::Sbom => "sbom",
            Self::Match => "match",
            Self::Prioritise => "prioritise",
            Self::Derive => "derive",
            Self::Seal => "seal",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_order_is_execution_order() {
        let mut sorted = Stage::ORDER;
        sorted.sort();
        assert_eq!(sorted, Stage::ORDER);
        assert_eq!(Stage::ORDER.first(), Some(&Stage::Admit));
    }
}
