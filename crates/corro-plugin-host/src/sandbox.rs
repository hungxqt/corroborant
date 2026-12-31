//! The WebAssembly sandbox: the Wasmtime engine configuration, the limits of one run and the
//! probe the execution gate consults (INV-12, INV-13).
//!
//! Every run gets a fresh store with:
//!
//! - fuel: [`ResourceLimits::fuel`] units; running out traps;
//! - a deadline: the engine's epoch advances every [`EPOCH_TICK`] while the run lasts, and the
//!   store traps at the first epoch check after [`ResourceLimits::wall_clock_ms`];
//! - memory: linear memories together may not grow beyond [`ResourceLimits::memory_bytes`];
//! - the empty, deterministic WASI context of [`crate::wasi`].
//!
//! Floating point is deterministic: NaNs are canonicalised and relaxed SIMD is disabled.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use corro_kernel::gate::SandboxProbe;
use corro_kernel::refusal::RefusalReason;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, ResourceLimiter, Store, Trap, UpdateDeadline};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::ResourceLimits;
use crate::wasi;

/// How often the epoch advances while a run is in progress.
pub(crate) const EPOCH_TICK: Duration = Duration::from_millis(10);

/// Largest number of table elements one run may hold (one pointer each).
const MAX_TABLE_ELEMENTS: usize = 1 << 20;
/// Largest number of core instances one run may create.
const MAX_INSTANCES: usize = 256;
/// Largest number of tables one run may create.
const MAX_TABLES: usize = 256;
/// Largest number of linear memories one run may create.
const MAX_MEMORIES: usize = 16;

/// The embedded probe component (see `src/probe.wat`).
const PROBE_COMPONENT: &str = include_str!("probe.wat");

/// The limit that stopped a run. The result is then incomplete (INV-94).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LimitKind {
    /// The fuel ran out.
    Fuel,
    /// The wall-clock deadline passed.
    Deadline,
    /// Linear memory or tables would have grown beyond the limit.
    Memory,
    /// The output was larger than the limit.
    Output,
}

impl LimitKind {
    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Fuel => "fuel",
            Self::Deadline => "deadline",
            Self::Memory => "memory",
            Self::Output => "output",
        }
    }
}

/// The engine configuration of every analyzer run and of the probe.
pub(crate) fn engine_config() -> Config {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.cranelift_nan_canonicalization(true);
    config.wasm_relaxed_simd(false);
    config
}

/// Store-wide memory accounting; records which limit refused a growth.
#[derive(Debug)]
pub(crate) struct Limiter {
    memory_limit: usize,
    memory_used: usize,
    table_elements: usize,
    hit: Option<LimitKind>,
}

impl Limiter {
    fn new(memory_bytes: u64) -> Self {
        Self {
            memory_limit: usize::try_from(memory_bytes).unwrap_or(usize::MAX),
            memory_used: 0,
            table_elements: 0,
            hit: None,
        }
    }

    fn refuse(&mut self) -> wasmtime::Error {
        self.hit = Some(LimitKind::Memory);
        wasmtime::Error::msg("the sandbox memory limit is reached")
    }
}

impl ResourceLimiter for Limiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let used = self
            .memory_used
            .saturating_add(desired.saturating_sub(current));
        if used > self.memory_limit {
            return Err(self.refuse());
        }
        self.memory_used = used;
        Ok(true)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let elements = self
            .table_elements
            .saturating_add(desired.saturating_sub(current));
        if elements > MAX_TABLE_ELEMENTS {
            return Err(self.refuse());
        }
        self.table_elements = elements;
        Ok(true)
    }

    fn instances(&self) -> usize {
        MAX_INSTANCES
    }

    fn tables(&self) -> usize {
        MAX_TABLES
    }

    fn memories(&self) -> usize {
        MAX_MEMORIES
    }
}

/// The data of one run's store.
pub(crate) struct HostState {
    wasi: WasiCtx,
    table: ResourceTable,
    limiter: Limiter,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// Why a run did not return a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// A resource limit stopped it.
    Limit(LimitKind),
    /// It trapped, or a host call failed, for another reason.
    Trapped(String),
    /// The sandbox could not be set up for the run.
    Unavailable(String),
}

/// How a run ended, with the fuel it consumed.
#[derive(Debug)]
pub(crate) struct Run<R> {
    pub(crate) outcome: Result<R, Stopped>,
    pub(crate) fuel_consumed: u64,
}

impl<R> Run<R> {
    fn unavailable(detail: String) -> Self {
        Self {
            outcome: Err(Stopped::Unavailable(detail)),
            fuel_consumed: 0,
        }
    }
}

/// A Wasmtime engine and linker set up for analyzer runs.
#[derive(Clone)]
pub struct Sandbox {
    engine: Engine,
    linker: Linker<HostState>,
    limits: ResourceLimits,
}

impl std::fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sandbox")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Sandbox {
    /// A sandbox that applies `limits` to every run. Fails with the refusal the gate would
    /// give: `resource-limits-unavailable` for a zero limit, `sandbox-unavailable` when the
    /// engine cannot be created.
    pub fn new(limits: ResourceLimits) -> Result<Self, RefusalReason> {
        if limits.any_zero() {
            return Err(RefusalReason::ResourceLimitsUnavailable);
        }
        let engine =
            Engine::new(&engine_config()).map_err(|_| RefusalReason::SandboxUnavailable)?;
        let mut linker = Linker::new(&engine);
        wasi::add_to_linker(&mut linker).map_err(|_| RefusalReason::SandboxUnavailable)?;
        crate::run::add_contract_to_linker(&mut linker)
            .map_err(|_| RefusalReason::SandboxUnavailable)?;
        Ok(Self {
            engine,
            linker,
            limits,
        })
    }

    /// The limits applied to every run.
    pub fn limits(&self) -> ResourceLimits {
        self.limits
    }

    #[cfg(test)]
    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }

    pub(crate) fn linker(&self) -> &Linker<HostState> {
        &self.linker
    }

    /// Compiles a component from its binary encoding.
    pub(crate) fn compile(&self, bytes: &[u8]) -> wasmtime::Result<Component> {
        Component::from_binary(&self.engine, bytes)
    }

    /// Runs `call` in a fresh store under this sandbox's limits.
    pub(crate) fn run<R>(
        &self,
        call: impl FnOnce(&mut Store<HostState>) -> wasmtime::Result<R>,
    ) -> Run<R> {
        run_with(&self.engine, self.limits, call)
    }
}

/// Runs `call` in a fresh store of `engine` under `limits`, with an epoch ticker for the
/// deadline. The ticker stops as soon as `call` returns.
pub(crate) fn run_with<R>(
    engine: &Engine,
    limits: ResourceLimits,
    call: impl FnOnce(&mut Store<HostState>) -> wasmtime::Result<R>,
) -> Run<R> {
    let mut store = Store::new(
        engine,
        HostState {
            wasi: wasi::context(),
            table: ResourceTable::new(),
            limiter: Limiter::new(limits.memory_bytes),
        },
    );
    store.limiter(|state| &mut state.limiter);
    if let Err(error) = store.set_fuel(limits.fuel) {
        return Run::unavailable(error.to_string());
    }
    let deadline = Instant::now().checked_add(Duration::from_millis(limits.wall_clock_ms));
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(move |_| {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            Err(Trap::Interrupt.into())
        } else {
            Ok(UpdateDeadline::Continue(1))
        }
    });

    let result = std::thread::scope(|scope| {
        let (stop, stopped) = mpsc::channel::<()>();
        let ticker = engine.clone();
        let spawned = std::thread::Builder::new()
            .name("corro-sandbox-epoch".to_owned())
            .spawn_scoped(scope, move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(EPOCH_TICK) {
                    ticker.increment_epoch();
                }
            });
        // Without the ticker the deadline cannot be enforced, so nothing runs.
        if let Err(error) = spawned {
            return Err(format!("the epoch ticker cannot start: {error}"));
        }
        let result = call(&mut store);
        drop(stop);
        Ok(result)
    });
    let result = match result {
        Ok(result) => result,
        Err(detail) => return Run::unavailable(detail),
    };

    let fuel_consumed = limits
        .fuel
        .saturating_sub(store.get_fuel().unwrap_or_default());
    Run {
        outcome: result.map_err(|error| classify(&error, store.data())),
        fuel_consumed,
    }
}

/// Maps a failed call to the limit that stopped it, if any.
fn classify(error: &wasmtime::Error, state: &HostState) -> Stopped {
    if let Some(limit) = state.limiter.hit {
        return Stopped::Limit(limit);
    }
    match error.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => Stopped::Limit(LimitKind::Fuel),
        Some(Trap::Interrupt) => Stopped::Limit(LimitKind::Deadline),
        _ => Stopped::Trapped(format!("{error:#}")),
    }
}

/// Probe for the WebAssembly sandbox (INV-12, INV-13).
///
/// It refuses with `resource-limits-unavailable` for a zero limit. Otherwise it creates an
/// engine with the analyzer configuration and instantiates the embedded probe component; any
/// failure there is `sandbox-unavailable`. It then shows that each limit stops the probe: a
/// loop runs out of fuel, a loop with unlimited fuel passes a 1 ms deadline, and a growth past
/// a two-page limit is refused. A limit that does not stop it is `resource-limits-unavailable`.
#[derive(Debug, Clone, Copy)]
pub struct WasmSandboxProbe {
    limits: ResourceLimits,
    component: &'static str,
}

impl WasmSandboxProbe {
    /// A probe for the given limits.
    pub const fn new(limits: ResourceLimits) -> Self {
        Self {
            limits,
            component: PROBE_COMPONENT,
        }
    }

    /// A probe that instantiates another probe component (fault injection in tests).
    #[cfg(test)]
    pub(crate) const fn with_component(limits: ResourceLimits, component: &'static str) -> Self {
        Self { limits, component }
    }
}

impl SandboxProbe for WasmSandboxProbe {
    fn probe(&self) -> Result<(), RefusalReason> {
        if self.limits.any_zero() {
            // A zero limit cannot be enforced as a bound; refuse instead (INV-13).
            return Err(RefusalReason::ResourceLimitsUnavailable);
        }
        let unavailable = |_| RefusalReason::SandboxUnavailable;
        let engine = Engine::new(&engine_config()).map_err(unavailable)?;
        let component = Component::new(&engine, self.component).map_err(unavailable)?;
        let linker = Linker::<HostState>::new(&engine);
        let pre = linker.instantiate_pre(&component).map_err(unavailable)?;

        let spin = |limits: ResourceLimits| {
            run_with(&engine, limits, |store| {
                let instance = pre.instantiate(&mut *store)?;
                let spin = instance.get_typed_func::<(), ()>(&mut *store, "spin")?;
                spin.call(&mut *store, ())
            })
            .outcome
            .map(|_| ())
        };
        let checks = [
            (
                spin(ResourceLimits {
                    fuel: 100_000,
                    wall_clock_ms: 60_000,
                    ..PROBE_LIMITS
                }),
                Stopped::Limit(LimitKind::Fuel),
            ),
            (
                spin(ResourceLimits {
                    fuel: u64::MAX,
                    wall_clock_ms: 1,
                    ..PROBE_LIMITS
                }),
                Stopped::Limit(LimitKind::Deadline),
            ),
            (
                run_with(&engine, PROBE_LIMITS, |store| {
                    let instance = pre.instantiate(&mut *store)?;
                    let grow = instance.get_typed_func::<(u32,), (i32,)>(&mut *store, "grow")?;
                    grow.call(&mut *store, (2,))
                })
                .outcome
                .map(|_| ()),
                Stopped::Limit(LimitKind::Memory),
            ),
        ];
        for (outcome, expected) in checks {
            match outcome {
                Err(stopped) if stopped == expected => {}
                Err(Stopped::Trapped(_) | Stopped::Unavailable(_)) => {
                    return Err(RefusalReason::SandboxUnavailable);
                }
                Ok(()) | Err(Stopped::Limit(_)) => {
                    return Err(RefusalReason::ResourceLimitsUnavailable);
                }
            }
        }
        Ok(())
    }
}

/// Limits for the probe's checks: two pages of memory, so one more page is refused.
const PROBE_LIMITS: ResourceLimits = ResourceLimits {
    fuel: 1_000_000,
    memory_bytes: 2 * 65_536,
    wall_clock_ms: 60_000,
    output_bytes: 1,
};

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;
