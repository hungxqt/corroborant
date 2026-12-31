//! The analyzer's WASI 0.2 view: empty and deterministic (INV-12).
//!
//! The context grants nothing: no preopened directory, environment variable, argument or
//! working directory; stdin is closed and stdout and stderr discard what they receive; TCP, UDP
//! and name resolution are disabled and every socket address is denied. Both clocks are frozen
//! at zero and every random source is the same fixed byte cycle, so two runs over the same
//! input see the same environment.
//!
//! `wasi:clocks/monotonic-clock` is replaced by [`FrozenMonotonicClock`]: with a frozen clock
//! every timer is already due. A real timer would let a guest block the host thread inside a
//! WASI call, where the epoch deadline cannot interrupt it.

use std::time::Duration;

use wasmtime::component::{HasData, Linker, Resource, ResourceTable};
use wasmtime_wasi::p2::bindings::clocks::monotonic_clock;
use wasmtime_wasi::p2::{DynPollable, Pollable, subscribe};
use wasmtime_wasi::random::Deterministic;
use wasmtime_wasi::{HostMonotonicClock, HostWallClock, WasiCtx, WasiCtxBuilder, WasiView};

/// Insecure-random seed every analyzer sees.
pub(crate) const INSECURE_SEED: u128 = 0;

/// Largest `get-random-bytes` request; larger requests trap.
const MAX_RANDOM_BYTES: u64 = 1 << 20;

/// The byte cycle behind every random source: 0, 1, …, 255, 0, 1, …
pub(crate) fn random_cycle() -> Vec<u8> {
    (0..=u8::MAX).collect()
}

/// A fresh empty, deterministic context for one run.
pub(crate) fn context() -> WasiCtx {
    let mut builder = WasiCtxBuilder::new();
    builder
        .wall_clock(FrozenWallClock)
        .monotonic_clock(FrozenMonotonicClock)
        .secure_random(Deterministic::new(random_cycle()))
        .insecure_random(Deterministic::new(random_cycle()))
        .insecure_random_seed(INSECURE_SEED)
        .max_random_size(MAX_RANDOM_BYTES)
        .allow_tcp(false)
        .allow_udp(false)
        .allow_ip_name_lookup(false);
    builder.build()
}

/// Adds WASI 0.2 (synchronous) to `linker`, with the frozen monotonic clock.
pub(crate) fn add_to_linker<T: WasiView + 'static>(linker: &mut Linker<T>) -> wasmtime::Result<()> {
    wasmtime_wasi::p2::add_to_linker_sync(linker)?;
    linker.allow_shadowing(true);
    let added = monotonic_clock::add_to_linker::<T, FrozenClock>(linker, |state| {
        FrozenMonotonicClock::view(state.ctx().table)
    });
    linker.allow_shadowing(false);
    added
}

/// A wall clock stopped at the Unix epoch.
struct FrozenWallClock;

impl HostWallClock for FrozenWallClock {
    fn resolution(&self) -> Duration {
        Duration::from_nanos(1)
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

/// A monotonic clock stopped at zero; its timers are due at once.
pub(crate) struct FrozenMonotonicClock;

impl FrozenMonotonicClock {
    fn view(table: &mut ResourceTable) -> FrozenMonotonicView<'_> {
        FrozenMonotonicView { table }
    }
}

impl HostMonotonicClock for FrozenMonotonicClock {
    fn resolution(&self) -> u64 {
        1
    }

    fn now(&self) -> u64 {
        0
    }
}

/// [`HasData`] for the frozen `wasi:clocks/monotonic-clock`.
struct FrozenClock;

impl HasData for FrozenClock {
    type Data<'a> = FrozenMonotonicView<'a>;
}

/// The state the frozen clock needs: the table its pollables live in.
struct FrozenMonotonicView<'a> {
    table: &'a mut ResourceTable,
}

impl monotonic_clock::Host for FrozenMonotonicView<'_> {
    fn now(&mut self) -> wasmtime::Result<monotonic_clock::Instant> {
        Ok(FrozenMonotonicClock.now())
    }

    fn resolution(&mut self) -> wasmtime::Result<monotonic_clock::Duration> {
        Ok(FrozenMonotonicClock.resolution())
    }

    fn subscribe_instant(
        &mut self,
        _when: monotonic_clock::Instant,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        due(self.table)
    }

    fn subscribe_duration(
        &mut self,
        _when: monotonic_clock::Duration,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        due(self.table)
    }
}

/// A timer that is already due.
struct Due;

#[wasmtime_wasi::async_trait]
impl Pollable for Due {
    async fn ready(&mut self) {}
}

fn due(table: &mut ResourceTable) -> wasmtime::Result<Resource<DynPollable>> {
    let timer = table.push(Due)?;
    subscribe(table, timer)
}
