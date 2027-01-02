//! Wires `corro-plugin-host` behind the `corro-pipeline::Analyzer` port.
//!
//! `corro` is the only crate that connects the concrete Wasmtime plugin host
//! to the engine-agnostic pipeline (R-14).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use corro_config::Config;
use corro_kernel::scope::Target;
use corro_kernel::{Permit, Refusal, RefusalReason, SandboxProbe, ScaAnalyze};
use corro_pipeline::analyzer::InputFile;
use corro_pipeline::{AnalysisOutput, Analyzer, AnalyzerError, ProducerInfo, SandboxLimits};
use corro_plugin_host::registry::{PluginRegistry, RegistryError};
use corro_plugin_host::trust::TrustedKeys;
use corro_plugin_host::{
    AcquiredInput, Analyzer as HostWasmAnalyzer, ResourceLimits, RunError, Sandbox,
    WasmSandboxProbe,
};

/// Default plugin bundle name.
pub const DEFAULT_SCA_PLUGIN: &str = "corro-engine-sca";

/// Maps configured `[sandbox]` settings one-to-one to plugin-host limits.
pub const fn resource_limits(config: &Config) -> ResourceLimits {
    let s = config.sandbox;
    ResourceLimits {
        fuel: s.fuel,
        memory_bytes: s.memory_bytes,
        wall_clock_ms: s.wall_clock_ms,
        output_bytes: s.output_bytes,
    }
}

/// Adapter exposing a sandboxed [`corro_plugin_host::Analyzer`] as a
/// [`corro_pipeline::Analyzer`].
pub struct HostAnalyzer {
    inner: HostWasmAnalyzer,
    producer: ProducerInfo,
}

impl Analyzer for HostAnalyzer {
    fn producer(&self) -> ProducerInfo {
        self.producer.clone()
    }

    fn analyze(
        &self,
        permit: Permit<ScaAnalyze>,
        target: Target,
        files: Vec<InputFile>,
    ) -> Result<AnalysisOutput, AnalyzerError> {
        let output = self
            .inner
            .run_sca(permit, AcquiredInput { target, files })
            .map_err(|error| AnalyzerError::Failed(error.to_string()))?;
        Ok(AnalysisOutput {
            output: output.output,
            limit: output.limit.map(|kind| kind.code().to_owned()),
            fuel_consumed: output.fuel_consumed,
            raw: output.raw,
        })
    }
}

fn default_plugins_dir(data_dir: &Path) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent
            .parent()
            .map(|p| p.join("lib").join("corroborant").join("plugins"));
        if let Some(dir) = sibling
            && dir.is_dir()
        {
            return Some(dir);
        }
    }
    let local = data_dir.join("plugins");
    local.is_dir().then_some(local)
}

fn default_trusted_keys_path(data_dir: &Path) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for candidate in [
            exe_dir.join("trusted-keys.json"),
            exe_dir.join("..").join("trusted-keys.json"),
        ] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let local = data_dir.join("trusted-keys.json");
    local.is_file().then_some(local)
}

/// Verified analyzer and its matching sandbox probe.
pub type LoadedPlugin = (Arc<HostAnalyzer>, Arc<dyn SandboxProbe + Send + Sync>);

/// Loads the trusted-key chain, verifies plugin bundles, compiles the SCA
/// analyzer inside a Wasmtime [`Sandbox`], and returns it paired with its
/// [`WasmSandboxProbe`].
///
/// Zero sandbox limits are refused immediately with `resource-limits-unavailable`
/// (INV-13). Missing or invalid trusted keys or bundles fail closed with
/// `plugin-signature-invalid` or `plugin-contract-mismatch`.
pub fn load_analyzer_and_probe(
    config: &Config,
    data_dir: &Path,
) -> Result<LoadedPlugin, (Refusal, String)> {
    let limits = resource_limits(config);
    if limits.any_zero() {
        return Err((
            Refusal::new(RefusalReason::ResourceLimitsUnavailable),
            "sandbox limits must be non-zero (INV-13)".to_owned(),
        ));
    }
    let trusted_path = config
        .plugins
        .trusted_keys
        .clone()
        .or_else(|| default_trusted_keys_path(data_dir))
        .ok_or_else(|| {
            (
                Refusal::new(RefusalReason::PluginSignatureInvalid),
                "plugins.trusted_keys is not configured".to_owned(),
            )
        })?;
    let trusted_bytes = fs::read(&trusted_path).map_err(|error| {
        (
            Refusal::new(RefusalReason::PluginSignatureInvalid),
            format!("cannot read {}: {error}", trusted_path.display()),
        )
    })?;
    let trusted = TrustedKeys::from_chain(&trusted_bytes, None).map_err(|error| {
        (
            Refusal::new(RefusalReason::PluginSignatureInvalid),
            error.to_string(),
        )
    })?;
    let plugins_dir = config
        .plugins
        .dir
        .clone()
        .or_else(|| default_plugins_dir(data_dir))
        .ok_or_else(|| {
            (
                Refusal::new(RefusalReason::SandboxUnavailable),
                "no plugin directory configured or found".to_owned(),
            )
        })?;
    let registry = PluginRegistry::load(&plugins_dir, &trusted).map_err(|error| {
        let reason = match error {
            RegistryError::SignatureInvalid { .. } => RefusalReason::PluginSignatureInvalid,
            RegistryError::ContractMismatch { .. } => RefusalReason::PluginContractMismatch,
            _ => RefusalReason::PluginSignatureInvalid,
        };
        (Refusal::new(reason), error.to_string())
    })?;
    let verified = registry
        .get(DEFAULT_SCA_PLUGIN)
        .or_else(|| registry.plugins().next())
        .ok_or_else(|| {
            (
                Refusal::new(RefusalReason::PluginContractMismatch),
                format!("no verified SCA plugin found in {}", plugins_dir.display()),
            )
        })?;
    let sandbox =
        Sandbox::new(limits).map_err(|reason| (Refusal::new(reason), reason.code().to_owned()))?;
    let inner = sandbox.load(verified).map_err(|error| {
        let reason = match error {
            RunError::ContractMismatch(_) => RefusalReason::PluginContractMismatch,
            _ => RefusalReason::SandboxUnavailable,
        };
        (Refusal::new(reason), error.to_string())
    })?;
    let producer = ProducerInfo {
        name: verified.name.clone(),
        version: verified.version.clone(),
        contract: verified.contract.clone(),
        component_sha256: Some(verified.component_sha256),
        limits: SandboxLimits {
            fuel: limits.fuel,
            memory_bytes: limits.memory_bytes,
            wall_clock_ms: limits.wall_clock_ms,
            output_bytes: limits.output_bytes,
        },
    };
    let probe = WasmSandboxProbe::new(limits);
    Ok((Arc::new(HostAnalyzer { inner, producer }), Arc::new(probe)))
}
