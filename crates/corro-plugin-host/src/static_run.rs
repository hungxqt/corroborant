//! Runs a verified static/secret/IaC analyzer component (`P1.5`, `INV-30..INV-32`, `R-14`).

use std::collections::BTreeSet;

use corro_kernel::{Permit, StaticAnalyze};
use corro_model::canon;
use corro_plugin_sdk::{
    InputFile, StaticCategory, StaticCoverageGap, StaticFinding, StaticGapReason, StaticOutput,
    StaticSeverity,
};
use serde_json::{Value, json};

use crate::bindings::static_bindings::StaticAnalyzer as WitStaticAnalyzer;
use crate::bindings::static_bindings::StaticAnalyzerPre;
use crate::bindings::static_bindings::corroborant::static_analysis::types as wit;
use crate::registry::VerifiedPlugin;
use crate::run::{AcquiredInput, RunError};
use crate::sandbox::{HostState, LimitKind, Run, Sandbox, Stopped};

/// Schema of [`StaticRunOutput::raw`].
pub const STATIC_RAW_OUTPUT_SCHEMA: &str = "corro.static-output/v1";

/// Output of a sandboxed static-analysis run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticRunOutput {
    /// Deterministic findings, gaps, and scanned count.
    pub output: StaticOutput,
    /// Resource limit that stopped the run, if any (incomplete, never clean).
    pub limit: Option<LimitKind>,
    /// Fuel consumed by the run.
    pub fuel_consumed: u64,
    /// Canonical JSON bytes (`corro.static-output/v1`).
    pub raw: Vec<u8>,
}

/// Verified static analyzer compiled against `corroborant:static-analysis@0.1.0`.
pub struct StaticAnalyzer {
    sandbox: Sandbox,
    pre: StaticAnalyzerPre<HostState>,
    name: String,
    version: String,
}

impl Sandbox {
    /// Compiles a verified plugin bundle implementing `static-analyzer`.
    pub fn load_static(&self, plugin: &VerifiedPlugin) -> Result<StaticAnalyzer, RunError> {
        let mismatch = |error: wasmtime::Error| RunError::ContractMismatch(format!("{error:#}"));
        let component = self.compile(&plugin.component).map_err(mismatch)?;
        let pre = self
            .linker()
            .instantiate_pre(&component)
            .map_err(mismatch)?;
        let pre = StaticAnalyzerPre::new(pre).map_err(mismatch)?;
        Ok(StaticAnalyzer {
            sandbox: self.clone(),
            pre,
            name: plugin.name.clone(),
            version: plugin.version.clone(),
        })
    }
}

impl StaticAnalyzer {
    /// Plugin name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Plugin version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Runs the static analyzer over `input`, consuming `permit`.
    pub fn run_static(
        &self,
        permit: Permit<StaticAnalyze>,
        input: AcquiredInput,
    ) -> Result<StaticRunOutput, RunError> {
        if &input.target != permit.target() {
            return Err(RunError::TargetMismatch);
        }
        drop(permit);
        self.analyze_files(input.files)
    }

    pub(crate) fn analyze_files(&self, files: Vec<InputFile>) -> Result<StaticRunOutput, RunError> {
        let paths: BTreeSet<String> = files.iter().map(|f| f.path.clone()).collect();
        let wit_files: Vec<wit::InputFile> = files
            .into_iter()
            .map(|f| wit::InputFile {
                path: f.path,
                bytes: f.bytes,
            })
            .collect();
        let limits = self.sandbox.limits();
        let Run {
            outcome,
            fuel_consumed,
        } = self.sandbox.run(|store| {
            let inst: WitStaticAnalyzer = self.pre.instantiate(&mut *store)?;
            inst.call_analyze(&mut *store, &wit_files)
        });
        match outcome {
            Ok(Ok(out)) => {
                let output = from_wit(out);
                let raw = encode_raw(&output)?;
                if raw.len() as u64 > limits.output_bytes {
                    return stopped(&paths, LimitKind::Output, fuel_consumed);
                }
                Ok(StaticRunOutput {
                    output,
                    limit: None,
                    fuel_consumed,
                    raw,
                })
            }
            Ok(Err(msg)) => Err(RunError::Failed(msg)),
            Err(Stopped::Limit(limit)) => stopped(&paths, limit, fuel_consumed),
            Err(Stopped::Trapped(detail)) => Err(RunError::Trapped(detail)),
            Err(Stopped::Unavailable(detail)) => Err(RunError::SandboxUnavailable(detail)),
        }
    }
}

fn stopped(
    paths: &BTreeSet<String>,
    limit: LimitKind,
    fuel_consumed: u64,
) -> Result<StaticRunOutput, RunError> {
    let detail = format!("static analyzer stopped at {} limit", limit.code());
    let mut gaps: Vec<StaticCoverageGap> = paths
        .iter()
        .map(|p| StaticCoverageGap {
            path: p.clone(),
            reason: StaticGapReason::ResourceLimit,
            detail: detail.clone(),
        })
        .collect();
    if gaps.is_empty() {
        gaps.push(StaticCoverageGap {
            path: ".".to_owned(),
            reason: StaticGapReason::ResourceLimit,
            detail,
        });
    }
    let output = StaticOutput {
        findings: Vec::new(),
        gaps,
        files_scanned: 0,
    };
    let raw = encode_raw(&output)?;
    Ok(StaticRunOutput {
        output,
        limit: Some(limit),
        fuel_consumed,
        raw,
    })
}

fn encode_raw(output: &StaticOutput) -> Result<Vec<u8>, RunError> {
    let findings: Vec<Value> = output
        .findings
        .iter()
        .map(|f| {
            json!({
                "category": f.category.code(),
                "fingerprint_sha256": f.fingerprint_sha256,
                "line": f.line,
                "message": f.message,
                "path": f.path,
                "redacted_preview": f.redacted_preview,
                "rule_id": f.rule_id,
                "severity": f.severity.code(),
            })
        })
        .collect();
    let gaps: Vec<Value> = output
        .gaps
        .iter()
        .map(|g| json!({ "detail": g.detail, "path": g.path, "reason": g.reason.code() }))
        .collect();
    let doc = json!({
        "files_scanned": output.files_scanned,
        "findings": findings,
        "gaps": gaps,
        "schema": STATIC_RAW_OUTPUT_SCHEMA,
    });
    canon::to_canonical_value_bytes(&doc).map_err(|e| RunError::InvalidOutput(e.to_string()))
}

fn from_wit(out: wit::StaticOutput) -> StaticOutput {
    StaticOutput {
        findings: out
            .findings
            .into_iter()
            .map(|f| StaticFinding {
                category: match f.category {
                    wit::Category::Sast => StaticCategory::Sast,
                    wit::Category::Secret => StaticCategory::Secret,
                    wit::Category::Iac => StaticCategory::Iac,
                },
                rule_id: f.rule_id,
                severity: match f.severity {
                    wit::Severity::Critical => StaticSeverity::Critical,
                    wit::Severity::High => StaticSeverity::High,
                    wit::Severity::Medium => StaticSeverity::Medium,
                    wit::Severity::Low => StaticSeverity::Low,
                },
                path: f.path,
                line: f.line,
                message: f.message,
                fingerprint_sha256: f.fingerprint_sha256,
                redacted_preview: f.redacted_preview,
            })
            .collect(),
        gaps: out
            .gaps
            .into_iter()
            .map(|g| StaticCoverageGap {
                path: g.path,
                reason: match g.reason {
                    wit::GapReason::BinaryFile => StaticGapReason::BinaryFile,
                    wit::GapReason::ResourceLimit => StaticGapReason::ResourceLimit,
                    wit::GapReason::UnsupportedExtension => StaticGapReason::UnsupportedExtension,
                    wit::GapReason::InvalidUtf8 => StaticGapReason::InvalidUtf8,
                },
                detail: g.detail,
            })
            .collect(),
        files_scanned: out.files_scanned,
    }
}
