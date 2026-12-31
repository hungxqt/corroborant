//! Tests of the probe, the limits and the WASI context a guest sees.

use std::time::{Duration, Instant};

use corro_kernel::gate::SandboxProbe;
use corro_kernel::refusal::RefusalReason;
use wasmtime::Engine;
use wasmtime::component::{Component, ComponentNamedList, Lift, Linker, Lower};

use super::*;

const ENVIRONMENT: &str = include_str!("../tests/components/environment.wat");

#[test]
fn default_limits_are_enforceable() {
    assert_eq!(
        WasmSandboxProbe::new(ResourceLimits::default()).probe(),
        Ok(())
    );
}

#[test]
fn a_zero_limit_refuses() {
    for limits in [
        ResourceLimits {
            fuel: 0,
            ..ResourceLimits::default()
        },
        ResourceLimits {
            memory_bytes: 0,
            ..ResourceLimits::default()
        },
        ResourceLimits {
            wall_clock_ms: 0,
            ..ResourceLimits::default()
        },
        ResourceLimits {
            output_bytes: 0,
            ..ResourceLimits::default()
        },
    ] {
        assert_eq!(
            WasmSandboxProbe::new(limits).probe(),
            Err(RefusalReason::ResourceLimitsUnavailable)
        );
        assert_eq!(
            Sandbox::new(limits).map(|_| ()),
            Err(RefusalReason::ResourceLimitsUnavailable)
        );
    }
}

#[test]
fn a_probe_component_that_cannot_be_instantiated_is_sandbox_unavailable() {
    for broken in [
        "(component",
        "(component (import \"wasi:cli/run@0.2.0\" (instance)))",
    ] {
        assert_eq!(
            WasmSandboxProbe::with_component(ResourceLimits::default(), broken).probe(),
            Err(RefusalReason::SandboxUnavailable),
            "{broken}"
        );
    }
}

#[test]
fn a_limit_the_probe_cannot_observe_is_resource_limits_unavailable() {
    // `spin` returns at once, so neither fuel nor the deadline can be shown to stop it.
    const RETURNS: &str = r#"(component
      (core module $m
        (memory (export "memory") 1)
        (func (export "spin"))
        (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0))))
      (core instance $i (instantiate $m))
      (func (export "spin") (canon lift (core func $i "spin")))
      (func (export "grow") (param "pages" u32) (result s32) (canon lift (core func $i "grow"))))"#;
    assert_eq!(
        WasmSandboxProbe::with_component(ResourceLimits::default(), RETURNS).probe(),
        Err(RefusalReason::ResourceLimitsUnavailable)
    );
}

#[test]
fn the_deadline_stops_a_loop_and_memory_growth_is_bounded() {
    let engine = Engine::new(&engine_config()).expect("engine");
    let component = Component::new(&engine, PROBE_COMPONENT).expect("probe component");
    let pre = Linker::<HostState>::new(&engine)
        .instantiate_pre(&component)
        .expect("instantiates");
    let grow = |pages: u32| {
        run_with(&engine, PROBE_LIMITS, |store| {
            let instance = pre.instantiate(&mut *store)?;
            let grow = instance.get_typed_func::<(u32,), (i32,)>(&mut *store, "grow")?;
            grow.call(&mut *store, (pages,))
        })
        .outcome
        .map(|(previous,)| previous)
    };
    // One page fits beside the initial page; a second does not.
    assert_eq!(grow(1), Ok(1));
    assert_eq!(grow(2), Err(Stopped::Limit(LimitKind::Memory)));

    let started = Instant::now();
    let run = run_with(
        &engine,
        ResourceLimits {
            fuel: u64::MAX,
            wall_clock_ms: 50,
            ..PROBE_LIMITS
        },
        |store| {
            let instance = pre.instantiate(&mut *store)?;
            let spin = instance.get_typed_func::<(), ()>(&mut *store, "spin")?;
            spin.call(&mut *store, ())
        },
    );
    assert_eq!(run.outcome, Err(Stopped::Limit(LimitKind::Deadline)));
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// Calls one export of the environment component in a fresh sandbox run.
fn environment<P, R>(name: &str, params: P) -> R
where
    P: ComponentNamedList + Lower + Send + Sync,
    R: ComponentNamedList + Lift + Send + Sync,
{
    let sandbox = Sandbox::new(ResourceLimits::default()).expect("sandbox");
    let component = Component::new(sandbox.engine(), ENVIRONMENT).expect("component");
    sandbox
        .run(|store| {
            let instance = sandbox.linker().instantiate(&mut *store, &component)?;
            let export = instance.get_typed_func::<P, R>(&mut *store, name)?;
            export.call(&mut *store, params)
        })
        .outcome
        .expect("the export returns")
}

#[test]
fn both_clocks_are_frozen_and_a_sleep_returns_at_once() {
    assert_eq!(environment::<(), (u64,)>("wall-clock", ()), (0,));
    assert_eq!(environment::<(), (u64,)>("monotonic-clock", ()), (0,));
    let started = Instant::now();
    let one_hour = 3_600_000_000_000u64;
    assert_eq!(environment::<(u64,), (u64,)>("sleep", (one_hour,)), (0,));
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn every_random_source_is_the_same_fixed_cycle() {
    // The cycle 0, 1, 2, … read as one big-endian u64.
    let first_word = 0x0001_0203_0405_0607u64;
    assert_eq!(environment::<(), (u64,)>("random", ()), (first_word,));
    assert_eq!(
        environment::<(), (u64,)>("insecure-random", ()),
        (first_word,)
    );
    assert_eq!(environment::<(), (u64,)>("insecure-seed", ()), (0,));
    // A second run sees the same values again.
    assert_eq!(environment::<(), (u64,)>("random", ()), (first_word,));
}

#[test]
fn the_environment_is_empty() {
    assert_eq!(environment::<(), (u32,)>("environment", ()), (0,));
}
