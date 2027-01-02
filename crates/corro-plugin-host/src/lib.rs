//! Plugin host: loads signed analyzer components and runs them in the
//! WebAssembly sandbox (INV-12, INV-13).
//!
//! [`registry`] verifies signed plugin bundles against the keys in [`trust`]. A [`Sandbox`]
//! compiles a verified bundle into an [`Analyzer`], whose [`Analyzer::run_sca`] takes the
//! gate's [`corro_kernel::Permit`] by value and runs the component under fuel, deadline, memory
//! and output limits with an empty, deterministic WASI context. [`WasmSandboxProbe`] is the
//! probe the execution gate consults before it admits a run.

mod bindings;
pub mod registry;
mod run;
mod sandbox;
mod static_run;
pub mod trust;
mod wasi;

pub use run::{AcquiredInput, Analyzer, RAW_OUTPUT_SCHEMA, RunError, ScaOutput};
pub use sandbox::{LimitKind, Sandbox, WasmSandboxProbe};
pub use static_run::{STATIC_RAW_OUTPUT_SCHEMA, StaticAnalyzer, StaticRunOutput};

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

impl ResourceLimits {
    /// True when a limit is zero; a zero limit cannot be enforced as a bound (INV-13).
    pub const fn any_zero(&self) -> bool {
        self.fuel == 0
            || self.memory_bytes == 0
            || self.wall_clock_ms == 0
            || self.output_bytes == 0
    }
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
