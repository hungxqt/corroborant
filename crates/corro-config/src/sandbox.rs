//! Analyzer sandbox limits (`[sandbox]`).
//!
//! Each limit may be raised or lowered up to its ceiling. Zero is passed on
//! unchanged: the sandbox probe refuses it at the gate with
//! `resource-limits-unavailable` (INV-13), so it is never an unbounded run.

use crate::ConfigError;
use crate::raw::RawSandbox;

/// Limits applied to every analyzer run (the plugin host's `ResourceLimits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxSettings {
    /// Wasmtime fuel units.
    pub fuel: u64,
    /// Linear-memory ceiling in bytes.
    pub memory_bytes: u64,
    /// Wall-clock deadline in milliseconds.
    pub wall_clock_ms: u64,
    /// Largest analyzer output in bytes.
    pub output_bytes: u64,
}

impl SandboxSettings {
    /// The defaults.
    pub const DEFAULT: Self = Self {
        fuel: 100_000_000_000,
        memory_bytes: 1 << 30,
        wall_clock_ms: 300_000,
        output_bytes: 64 << 20,
    };

    /// The highest value each limit may take: 10× the default fuel, the 4 GiB a 32-bit
    /// WebAssembly memory can address, one hour, and 256 MiB of output.
    pub const CEILING: Self = Self {
        fuel: 1_000_000_000_000,
        memory_bytes: 4 << 30,
        wall_clock_ms: 3_600_000,
        output_bytes: 256 << 20,
    };

    pub(crate) fn from_raw(raw: Option<&RawSandbox>) -> Result<Self, ConfigError> {
        let raw = raw.cloned().unwrap_or_default();
        let pick = |key: &'static str, value: Option<u64>, default: u64, ceiling: u64| {
            let value = value.unwrap_or(default);
            if value > ceiling {
                Err(ConfigError::AboveCeiling {
                    key,
                    value,
                    ceiling,
                })
            } else {
                Ok(value)
            }
        };
        let (default, ceiling) = (Self::DEFAULT, Self::CEILING);
        Ok(Self {
            fuel: pick("fuel", raw.fuel, default.fuel, ceiling.fuel)?,
            memory_bytes: pick(
                "memory_bytes",
                raw.memory_bytes,
                default.memory_bytes,
                ceiling.memory_bytes,
            )?,
            wall_clock_ms: pick(
                "wall_clock_ms",
                raw.wall_clock_ms,
                default.wall_clock_ms,
                ceiling.wall_clock_ms,
            )?,
            output_bytes: pick(
                "output_bytes",
                raw.output_bytes,
                default.output_bytes,
                ceiling.output_bytes,
            )?,
        })
    }
}

impl Default for SandboxSettings {
    fn default() -> Self {
        Self::DEFAULT
    }
}
