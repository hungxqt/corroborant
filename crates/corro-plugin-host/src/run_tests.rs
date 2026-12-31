//! Analyzer runs against the hand-written test analyzer (`tests/components/analyzer.wat`):
//! limits give `resource-limit` gaps without panicking, WASI escapes fail the run, and the
//! output is byte-for-byte deterministic.

use wasmtime::component::Component as WasmComponent;

use super::*;
use crate::ResourceLimits;

const ANALYZER: &str = include_str!("../tests/components/analyzer.wat");

fn analyzer(limits: ResourceLimits) -> Analyzer {
    let sandbox = Sandbox::new(limits).expect("sandbox");
    let component = WasmComponent::new(sandbox.engine(), ANALYZER).expect("test analyzer");
    sandbox
        .analyzer(component, "test-analyzer", "0.0.0")
        .expect("implements the contract")
}

fn files(paths: &[&str]) -> Vec<InputFile> {
    paths
        .iter()
        .map(|path| InputFile {
            path: (*path).to_owned(),
            bytes: b"[[package]]\n".to_vec(),
        })
        .collect()
}

fn resource_limit_gaps(paths: &[&str], limit: &str) -> Vec<CoverageGap> {
    paths
        .iter()
        .map(|path| CoverageGap {
            path: (*path).to_owned(),
            reason: GapReason::ResourceLimit,
            detail: format!("the analyzer stopped at the sandbox {limit} limit"),
        })
        .collect()
}

#[test]
fn a_completed_run_returns_the_output_and_its_canonical_bytes() {
    let run = analyzer(ResourceLimits::default())
        .analyze(files(&["Cargo.lock"]))
        .expect("runs");
    assert!(run.completed());
    assert_eq!(run.output, AnalyzeOutput::default());
    assert!(run.fuel_consumed > 0);
    assert_eq!(
        String::from_utf8(run.raw).expect("utf-8"),
        r#"{"components":[],"edges":[],"gaps":[],"schema":"corro.sca-output/v1"}"#
    );
}

#[test]
fn running_out_of_fuel_is_a_resource_limit_gap_for_every_file() {
    let paths = ["spin/Cargo.lock", "spin/go.sum"];
    let limits = ResourceLimits {
        fuel: 1_000_000,
        ..ResourceLimits::default()
    };
    let run = analyzer(limits)
        .analyze(files(&paths))
        .expect("incomplete, not failed");
    assert_eq!(run.limit, Some(LimitKind::Fuel));
    assert!(!run.completed());
    assert!(run.output.components.is_empty());
    assert_eq!(run.output.gaps, resource_limit_gaps(&paths, "fuel"));
    assert_eq!(run.fuel_consumed, limits.fuel);
    assert!(
        String::from_utf8(run.raw)
            .expect("utf-8")
            .contains("resource-limit")
    );
}

#[test]
fn a_passed_deadline_is_a_resource_limit_gap() {
    let limits = ResourceLimits {
        fuel: u64::MAX,
        wall_clock_ms: 100,
        ..ResourceLimits::default()
    };
    let run = analyzer(limits)
        .analyze(files(&["spin.lock"]))
        .expect("incomplete, not failed");
    assert_eq!(run.limit, Some(LimitKind::Deadline));
    assert_eq!(
        run.output.gaps,
        resource_limit_gaps(&["spin.lock"], "deadline")
    );
}

#[test]
fn the_memory_limit_is_a_resource_limit_gap() {
    let limits = ResourceLimits {
        memory_bytes: 8 << 20,
        ..ResourceLimits::default()
    };
    let run = analyzer(limits)
        .analyze(files(&["hog/package-lock.json"]))
        .expect("incomplete, not failed");
    assert_eq!(run.limit, Some(LimitKind::Memory));
    assert_eq!(
        run.output.gaps,
        resource_limit_gaps(&["hog/package-lock.json"], "memory")
    );
}

#[test]
fn an_output_over_the_limit_is_a_resource_limit_gap() {
    let flood = files(&["output/poetry.lock"]);
    let complete = analyzer(ResourceLimits::default())
        .analyze(flood.clone())
        .expect("runs");
    assert!(complete.completed());
    assert_eq!(complete.output.gaps.len(), 1);
    assert_eq!(complete.output.gaps[0].detail.len(), 512 << 10);

    let limits = ResourceLimits {
        output_bytes: complete.raw.len() as u64 - 1,
        ..ResourceLimits::default()
    };
    let run = analyzer(limits)
        .analyze(flood)
        .expect("incomplete, not failed");
    assert_eq!(run.limit, Some(LimitKind::Output));
    assert_eq!(
        run.output.gaps,
        resource_limit_gaps(&["output/poetry.lock"], "output")
    );
}

#[test]
fn a_run_with_no_file_reports_the_gap_on_the_scan_root() {
    let limits = ResourceLimits {
        output_bytes: 1,
        ..ResourceLimits::default()
    };
    let run = analyzer(limits).analyze(Vec::new()).expect("incomplete");
    assert_eq!(run.limit, Some(LimitKind::Output));
    assert_eq!(run.output.gaps, resource_limit_gaps(&["."], "output"));
}

#[test]
fn opening_the_network_fails_with_a_wasi_error_and_the_run_fails() {
    let error = analyzer(ResourceLimits::default())
        .analyze(files(&["network/go.mod"]))
        .expect_err("the run fails");
    // `tcp-error-01`: error code 1 of `wasi:sockets/network`, `access-denied`.
    assert_eq!(error, RunError::Failed("tcp-error-01".to_owned()));
    assert_eq!(error.code(), "analyzer-failed");
}

#[test]
fn opening_a_file_fails_because_no_directory_is_preopened() {
    let error = analyzer(ResourceLimits::default())
        .analyze(files(&["filesystem/requirements.txt"]))
        .expect_err("the run fails");
    assert_eq!(error, RunError::Failed("no-preopened-directory".to_owned()));
}

#[test]
fn the_same_input_gives_byte_identical_output() {
    let input = files(&["entropy/uv.lock", "entropy/pyproject.toml"]);
    let first = analyzer(ResourceLimits::default())
        .analyze(input.clone())
        .expect("runs");
    let second = analyzer(ResourceLimits::default())
        .analyze(input.clone())
        .expect("runs");
    assert_eq!(first, second);
    assert_eq!(first.raw, second.raw);
    // The analyzer mixed both clocks and every random source into 16 letters; with the frozen
    // clocks and the fixed random cycle they are always the same.
    let word = 0x0001_0203_0405_0607u64;
    let mixed = word ^ word.rotate_left(17);
    let letters: String = (0..16)
        .map(|i| char::from(b'a' + ((mixed >> (4 * i)) & 15) as u8))
        .collect();
    assert_eq!(first.output.gaps[0].detail, letters);
    // The same analyzer object is reusable: every run gets a fresh instance.
    let reused = analyzer(ResourceLimits::default());
    assert_eq!(reused.analyze(input.clone()), reused.analyze(input));
}

#[test]
fn a_component_without_the_contract_export_is_a_contract_mismatch() {
    let sandbox = Sandbox::new(ResourceLimits::default()).expect("sandbox");
    let other = WasmComponent::new(sandbox.engine(), include_str!("probe.wat")).expect("probe");
    let error = sandbox
        .analyzer(other, "probe", "0.0.0")
        .expect_err("not an analyzer");
    assert_eq!(error.code(), "plugin-contract-mismatch");

    let not_wasm = VerifiedPlugin {
        name: "broken".to_owned(),
        version: "0.0.0".to_owned(),
        contract: sca_contract(),
        tool_family: "sca".to_owned(),
        component_sha256: corro_model::hash::sha256(b"not wasm"),
        component: b"not wasm".to_vec(),
    };
    assert_eq!(
        sandbox.load(&not_wasm).map(|_| ()).map_err(|e| e.code()),
        Err("plugin-contract-mismatch")
    );
}

#[test]
fn an_edge_to_a_missing_component_is_invalid_output() {
    let output = AnalyzeOutput {
        edges: vec![Edge {
            parent: 0,
            child: 1,
        }],
        ..AnalyzeOutput::default()
    };
    assert!(matches!(validate(&output), Err(RunError::InvalidOutput(_))));
}

#[test]
fn long_messages_are_truncated_on_a_character_boundary() {
    let long = "é".repeat(MAX_MESSAGE_BYTES);
    let kept = truncate(long);
    assert!(kept.len() <= MAX_MESSAGE_BYTES + '…'.len_utf8());
    assert!(kept.ends_with('…'));
}

/// Every file under `dir`, with `/`-separated paths relative to `root`.
fn files_under(root: &std::path::Path, dir: &std::path::Path, files: &mut Vec<InputFile>) {
    for entry in std::fs::read_dir(dir).expect("readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files_under(root, &path, files);
        } else {
            let relative: Vec<String> = path
                .strip_prefix(root)
                .expect("under the root")
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            files.push(InputFile {
                path: relative.join("/"),
                bytes: std::fs::read(&path).expect("readable"),
            });
        }
    }
}

#[test]
#[ignore = "needs `cargo xtask build-plugins --dev-key` first"]
fn the_real_analyzer_gives_byte_identical_output_twice() {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let document = std::fs::read(target.join("dev-keys/trusted-keys.json"))
        .expect("run `cargo xtask build-plugins --dev-key` first");
    let trusted = crate::trust::TrustedKeys::from_chain(&document, None).expect("trusted keys");
    let registry =
        crate::registry::PluginRegistry::load(&target.join("plugins"), &trusted).expect("bundle");
    let plugin = registry
        .get("corro-engine-sca")
        .expect("the analyzer bundle");
    let analyzer = Sandbox::new(ResourceLimits::default())
        .expect("sandbox")
        .load(plugin)
        .expect("implements the contract");

    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../corro-engine-sca/tests/fixtures");
    let mut input = Vec::new();
    files_under(&fixtures, &fixtures, &mut input);
    input.sort_by(|a, b| a.path.cmp(&b.path));
    assert!(!input.is_empty());

    let first = analyzer.analyze(input.clone()).expect("runs");
    let second = analyzer.analyze(input).expect("runs");
    assert!(first.completed());
    assert!(!first.output.components.is_empty());
    assert_eq!(first.raw, second.raw);
    assert_eq!(first.fuel_consumed, second.fuel_consumed);
}
