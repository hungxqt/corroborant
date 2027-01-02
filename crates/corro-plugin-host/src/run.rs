//! Runs a verified SCA analyzer over acquired files (plan §2.6, `run_sca`).
//!
//! The analyzer's output is data only; storing and sealing it is the pipeline's work. A run
//! that a resource limit stops is incomplete, never clean (INV-94): its output holds no
//! component and one `resource-limit` gap per input file.

use std::collections::BTreeSet;

use corro_kernel::scope::Target;
use corro_kernel::{Permit, ScaAnalyze};
use corro_model::canon;
use corro_plugin_sdk::{
    AnalyzeOutput, Checksum, Component, CoverageGap, Ecosystem, Edge, GapReason, HashAlgorithm,
    InputFile, Origin,
};
use serde_json::{Value, json};
use wasmtime::component::Linker;

use crate::bindings::corroborant::sca::types as wit;
use crate::bindings::{ScaAnalyzer, ScaAnalyzerPre};
use crate::registry::{VerifiedPlugin, sca_contract};
use crate::sandbox::{HostState, LimitKind, Run, Sandbox, Stopped};

/// Schema of [`ScaOutput::raw`].
pub const RAW_OUTPUT_SCHEMA: &str = "corro.sca-output/v1";

/// Longest analyzer or trap message kept in a [`RunError`].
const MAX_MESSAGE_BYTES: usize = 1024;

/// The files acquired from an admitted target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquiredInput {
    /// The target the files were read from; it must be the permit's target.
    pub target: Target,
    /// The files handed to the analyzer, with paths relative to the target.
    pub files: Vec<InputFile>,
}

/// What an analyzer run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaOutput {
    /// The inventory. When `limit` is set it holds only the `resource-limit` gaps.
    pub output: AnalyzeOutput,
    /// The limit that stopped the run; the result is then incomplete (INV-94).
    pub limit: Option<LimitKind>,
    /// Fuel the run consumed.
    pub fuel_consumed: u64,
    /// Canonical JSON of `output` (`corro.sca-output/v1`), sealed by the pipeline as the
    /// `raw-output` evidence. The same input always gives the same bytes.
    pub raw: Vec<u8>,
}

impl ScaOutput {
    /// True when no limit stopped the run.
    pub fn completed(&self) -> bool {
        self.limit.is_none()
    }
}

/// Why a run failed. A failed run has no output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// The input was not acquired from the target the permit admits.
    #[error("the input was not acquired from the admitted target")]
    TargetMismatch,
    /// The sandbox could not be set up for the run.
    #[error("the sandbox is unavailable: {0}")]
    SandboxUnavailable(String),
    /// The component does not implement the contract.
    #[error("the plugin does not implement {contract}: {0}", contract = sca_contract())]
    ContractMismatch(String),
    /// The analyzer trapped.
    #[error("the analyzer trapped: {0}")]
    Trapped(String),
    /// The analyzer returned an error, for example after a WASI call it could not complete.
    #[error("the analyzer failed: {0}")]
    Failed(String),
    /// The analyzer's output breaks the contract.
    #[error("the analyzer output is invalid: {0}")]
    InvalidOutput(String),
}

impl RunError {
    /// Stable code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TargetMismatch => "target-mismatch",
            Self::SandboxUnavailable(_) => "sandbox-unavailable",
            Self::ContractMismatch(_) => "plugin-contract-mismatch",
            Self::Trapped(_) => "analyzer-trapped",
            Self::Failed(_) => "analyzer-failed",
            Self::InvalidOutput(_) => "analyzer-output-invalid",
        }
    }
}

/// Adds the contracts' type-only imports to the linker.
pub(crate) fn add_contract_to_linker(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
    linker.instance(&format!(
        "corroborant:sca/types@{}",
        corro_plugin_sdk::SCA_CONTRACT_VERSION
    ))?;
    linker.instance(&format!(
        "corroborant:static-analysis/types@{}",
        corro_plugin_sdk::STATIC_CONTRACT_VERSION
    ))?;
    Ok(())
}

/// A verified analyzer component, compiled and checked against the contract.
pub struct Analyzer {
    sandbox: Sandbox,
    pre: ScaAnalyzerPre<HostState>,
    name: String,
    version: String,
}

impl std::fmt::Debug for Analyzer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Analyzer")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("sandbox", &self.sandbox)
            .finish_non_exhaustive()
    }
}

impl Sandbox {
    /// Compiles a verified plugin and checks it against the `sca-analyzer` world.
    pub fn load(&self, plugin: &VerifiedPlugin) -> Result<Analyzer, RunError> {
        let component = self
            .compile(&plugin.component)
            .map_err(|error| RunError::ContractMismatch(message(&error)))?;
        self.analyzer(component, &plugin.name, &plugin.version)
    }

    pub(crate) fn analyzer(
        &self,
        component: wasmtime::component::Component,
        name: &str,
        version: &str,
    ) -> Result<Analyzer, RunError> {
        let mismatch = |error: wasmtime::Error| RunError::ContractMismatch(message(&error));
        let pre = self
            .linker()
            .instantiate_pre(&component)
            .map_err(mismatch)?;
        let pre = ScaAnalyzerPre::new(pre).map_err(mismatch)?;
        Ok(Analyzer {
            sandbox: self.clone(),
            pre,
            name: name.to_owned(),
            version: version.to_owned(),
        })
    }
}

impl Analyzer {
    /// The plugin name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The plugin version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Runs the analyzer over `input`, admitted by `permit`. The permit is consumed, so one
    /// admission authorises one run.
    ///
    /// The call blocks the current thread until the analyzer returns or a limit stops it; call
    /// it from a blocking context (for example `tokio::task::spawn_blocking`), never on an
    /// async executor thread.
    pub fn run_sca(
        &self,
        permit: Permit<ScaAnalyze>,
        input: AcquiredInput,
    ) -> Result<ScaOutput, RunError> {
        if &input.target != permit.target() {
            return Err(RunError::TargetMismatch);
        }
        drop(permit);
        self.analyze(input.files)
    }

    /// Runs the analyzer over `files`; the caller has already been admitted.
    pub(crate) fn analyze(&self, files: Vec<InputFile>) -> Result<ScaOutput, RunError> {
        let paths: BTreeSet<String> = files.iter().map(|file| file.path.clone()).collect();
        let files: Vec<wit::InputFile> = files
            .into_iter()
            .map(|file| wit::InputFile {
                path: file.path,
                bytes: file.bytes,
            })
            .collect();
        let limits = self.sandbox.limits();
        let Run {
            outcome,
            fuel_consumed,
        } = self.sandbox.run(|store| {
            let analyzer: ScaAnalyzer = self.pre.instantiate(&mut *store)?;
            analyzer.call_analyze(&mut *store, &files)
        });
        match outcome {
            Ok(Ok(output)) => {
                let output = from_wit(output);
                validate(&output)?;
                let raw = raw_output(&output)?;
                if raw.len() as u64 > limits.output_bytes {
                    return stopped(&paths, LimitKind::Output, fuel_consumed);
                }
                Ok(ScaOutput {
                    output,
                    limit: None,
                    fuel_consumed,
                    raw,
                })
            }
            Ok(Err(failure)) => Err(RunError::Failed(truncate(failure))),
            Err(Stopped::Limit(limit)) => stopped(&paths, limit, fuel_consumed),
            Err(Stopped::Trapped(detail)) => Err(RunError::Trapped(truncate(detail))),
            Err(Stopped::Unavailable(detail)) => Err(RunError::SandboxUnavailable(detail)),
        }
    }
}

/// The incomplete result of a run that `limit` stopped: one gap per input file.
fn stopped(
    paths: &BTreeSet<String>,
    limit: LimitKind,
    fuel_consumed: u64,
) -> Result<ScaOutput, RunError> {
    let detail = format!("the analyzer stopped at the sandbox {} limit", limit.code());
    let mut gaps: Vec<CoverageGap> = paths
        .iter()
        .map(|path| CoverageGap {
            path: path.clone(),
            reason: GapReason::ResourceLimit,
            detail: detail.clone(),
        })
        .collect();
    if gaps.is_empty() {
        gaps.push(CoverageGap {
            path: ".".to_owned(),
            reason: GapReason::ResourceLimit,
            detail,
        });
    }
    let output = AnalyzeOutput {
        components: Vec::new(),
        edges: Vec::new(),
        gaps,
    };
    let raw = raw_output(&output)?;
    Ok(ScaOutput {
        output,
        limit: Some(limit),
        fuel_consumed,
        raw,
    })
}

/// Every edge names two components of the output.
fn validate(output: &AnalyzeOutput) -> Result<(), RunError> {
    let count = output.components.len();
    let outside = |index: u32| usize::try_from(index).map_or(true, |index| index >= count);
    match output
        .edges
        .iter()
        .find(|edge| outside(edge.parent) || outside(edge.child))
    {
        Some(edge) => Err(RunError::InvalidOutput(format!(
            "edge {} -> {} names a component outside the {count} reported",
            edge.parent, edge.child
        ))),
        None => Ok(()),
    }
}

/// The canonical JSON of an output, `corro.sca-output/v1`.
fn raw_output(output: &AnalyzeOutput) -> Result<Vec<u8>, RunError> {
    let components: Vec<Value> = output
        .components
        .iter()
        .map(|component| {
            let checksums: Vec<Value> = component
                .checksums
                .iter()
                .map(|checksum| {
                    json!({ "algorithm": checksum.algorithm.code(), "value": checksum.value })
                })
                .collect();
            json!({
                "checksum_withheld": component.checksum_withheld,
                "checksums": checksums,
                "ecosystem": component.ecosystem.code(),
                "locations": component.locations,
                "lockfiles": component.lockfiles,
                "name": component.name,
                "origin": component.origin.code(),
                "version": component.version,
            })
        })
        .collect();
    let edges: Vec<Value> = output
        .edges
        .iter()
        .map(|edge| json!({ "child": edge.child, "parent": edge.parent }))
        .collect();
    let gaps: Vec<Value> = output
        .gaps
        .iter()
        .map(|gap| json!({ "detail": gap.detail, "path": gap.path, "reason": gap.reason.code() }))
        .collect();
    let document = json!({
        "components": components,
        "edges": edges,
        "gaps": gaps,
        "schema": RAW_OUTPUT_SCHEMA,
    });
    canon::to_canonical_value_bytes(&document)
        .map_err(|error| RunError::InvalidOutput(error.to_string()))
}

fn message(error: &wasmtime::Error) -> String {
    truncate(format!("{error:#}"))
}

/// Keeps at most [`MAX_MESSAGE_BYTES`] of a message, on a character boundary.
fn truncate(mut text: String) -> String {
    if text.len() > MAX_MESSAGE_BYTES {
        let mut end = MAX_MESSAGE_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

fn from_wit(output: wit::AnalyzeOutput) -> AnalyzeOutput {
    AnalyzeOutput {
        components: output.components.into_iter().map(component).collect(),
        edges: output
            .edges
            .into_iter()
            .map(|edge| Edge {
                parent: edge.parent,
                child: edge.child,
            })
            .collect(),
        gaps: output
            .gaps
            .into_iter()
            .map(|gap| CoverageGap {
                path: gap.path,
                reason: gap_reason(gap.reason),
                detail: gap.detail,
            })
            .collect(),
    }
}

fn component(component: wit::Component) -> Component {
    Component {
        ecosystem: match component.ecosystem {
            wit::Ecosystem::Cargo => Ecosystem::Cargo,
            wit::Ecosystem::Npm => Ecosystem::Npm,
            wit::Ecosystem::Go => Ecosystem::Go,
            wit::Ecosystem::Pypi => Ecosystem::PyPi,
        },
        name: component.name,
        version: component.version,
        origin: match component.origin {
            wit::Origin::Registry => Origin::Registry,
            wit::Origin::Git => Origin::Git,
            wit::Origin::Path => Origin::Path,
            wit::Origin::Url => Origin::Url,
        },
        locations: component.locations,
        checksums: component
            .checksums
            .into_iter()
            .map(|checksum| Checksum {
                algorithm: match checksum.algorithm {
                    wit::HashAlgorithm::Md5 => HashAlgorithm::Md5,
                    wit::HashAlgorithm::Sha1 => HashAlgorithm::Sha1,
                    wit::HashAlgorithm::Sha256 => HashAlgorithm::Sha256,
                    wit::HashAlgorithm::Sha384 => HashAlgorithm::Sha384,
                    wit::HashAlgorithm::Sha512 => HashAlgorithm::Sha512,
                    wit::HashAlgorithm::GoH1 => HashAlgorithm::GoH1,
                },
                value: checksum.value,
            })
            .collect(),
        checksum_withheld: component.checksum_withheld,
        lockfiles: component.lockfiles,
    }
}

fn gap_reason(reason: wit::GapReason) -> GapReason {
    match reason {
        wit::GapReason::ParseError => GapReason::ParseError,
        wit::GapReason::UnsupportedFormat => GapReason::UnsupportedFormat,
        wit::GapReason::MissingLockfile => GapReason::MissingLockfile,
        wit::GapReason::UnpinnedVersion => GapReason::UnpinnedVersion,
        wit::GapReason::ResourceLimit => GapReason::ResourceLimit,
    }
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;
