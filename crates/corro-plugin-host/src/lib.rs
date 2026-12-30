//! Plugin host: loads signed analyzer components and runs them in the
//! WebAssembly sandbox. M5 adds Wasmtime; the scaffold holds the limits and
//! the probe contract the gate depends on (INV-12, INV-13).
//!
//! [`registry`] verifies signed plugin bundles against the keys in [`trust`].

pub mod registry;
pub mod trust;

use corro_kernel::gate::SandboxProbe;
use corro_kernel::refusal::RefusalReason;

/// Resource limits applied to every analyzer run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Wasmtime fuel units.
    pub fuel: u64,
    /// Linear-memory ceiling in bytes.
    pub memory_bytes: u64,
    /// Wall-clock deadline in milliseconds (epoch interruption).
    pub wall_clock_ms: u64,
    /// Largest analyzer output in bytes; beyond it the result is incomplete.
    pub output_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            fuel: 100_000_000_000,
            memory_bytes: 1 << 30,
            wall_clock_ms: 300_000,
            output_bytes: 64 << 20,
        }
    }
}

/// Probe for the WebAssembly sandbox; M5 also builds the engine and a probe component.
#[derive(Debug, Clone, Copy)]
pub struct WasmSandboxProbe {
    limits: ResourceLimits,
}

impl WasmSandboxProbe {
    /// A probe for the given limits.
    pub const fn new(limits: ResourceLimits) -> Self {
        Self { limits }
    }
}

impl SandboxProbe for WasmSandboxProbe {
    fn probe(&self) -> Result<(), RefusalReason> {
        let limits = self.limits;
        let any_zero = limits.fuel == 0
            || limits.memory_bytes == 0
            || limits.wall_clock_ms == 0
            || limits.output_bytes == 0;
        if any_zero {
            // A zero limit cannot be enforced as a bound; refuse instead (INV-13).
            return Err(RefusalReason::ResourceLimitsUnavailable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_enforceable() {
        assert_eq!(
            WasmSandboxProbe::new(ResourceLimits::default()).probe(),
            Ok(())
        );
    }

    #[test]
    fn a_zero_limit_refuses() {
        let limits = ResourceLimits {
            fuel: 0,
            ..ResourceLimits::default()
        };
        assert_eq!(
            WasmSandboxProbe::new(limits).probe(),
            Err(RefusalReason::ResourceLimitsUnavailable)
        );
    }
}
