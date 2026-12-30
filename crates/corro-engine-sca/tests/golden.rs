//! Golden inventories: each directory under `tests/fixtures` is analysed as one scan root and
//! the result is compared with `tests/golden/<case>.json`.
//!
//! Set `CORRO_UPDATE_GOLDEN=1` to rewrite the expected files after an intended change.

// Test helpers outside `#[test]` functions; `clippy.toml` already allows `expect` in tests.
#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use corro_engine_sca::analyze;
use corro_plugin_sdk::{AnalyzeOutput, InputFile};
use serde_json::{Value, json};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every file below `root`, with `/`-separated paths relative to it.
fn input_files(root: &Path) -> Vec<InputFile> {
    fn walk(root: &Path, dir: &Path, files: &mut Vec<InputFile>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("fixture directory is readable")
            .map(|entry| entry.expect("fixture entry is readable").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(root, &path, files);
            } else {
                let relative = path.strip_prefix(root).expect("below the root");
                let parts: Vec<_> = relative
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect();
                files.push(InputFile {
                    path: parts.join("/"),
                    bytes: fs::read(&path).expect("fixture file is readable"),
                });
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files
}

/// JSON rendering with keys inserted in sorted order, so the text is the same whichever map
/// type `serde_json` was built with.
fn render(output: &AnalyzeOutput) -> String {
    let components: Vec<Value> = output
        .components
        .iter()
        .map(|component| {
            json!({
                "checksum_withheld": component.checksum_withheld,
                "checksums": component
                    .checksums
                    .iter()
                    .map(|checksum| format!("{}:{}", checksum.algorithm.code(), checksum.value))
                    .collect::<Vec<_>>(),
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
        .map(|edge| json!([edge.parent, edge.child]))
        .collect();
    let gaps: Vec<Value> = output
        .gaps
        .iter()
        .map(|gap| {
            json!({
                "detail": gap.detail,
                "path": gap.path,
                "reason": gap.reason.code(),
            })
        })
        .collect();
    let document = json!({ "components": components, "edges": edges, "gaps": gaps });
    let mut text = serde_json::to_string_pretty(&document).expect("serialisable");
    text.push('\n');
    text
}

fn check(case: &str) {
    let root = manifest_dir().join("tests/fixtures").join(case);
    let mut files = input_files(&root);
    let rendered = render(&analyze(&files));

    // The result does not depend on the order the host lists files in.
    files.reverse();
    assert_eq!(
        render(&analyze(&files)),
        rendered,
        "order dependence in {case}"
    );

    let golden = manifest_dir()
        .join("tests/golden")
        .join(format!("{case}.json"));
    if std::env::var_os("CORRO_UPDATE_GOLDEN").is_some() {
        fs::create_dir_all(golden.parent().expect("has a parent")).expect("golden dir");
        fs::write(&golden, &rendered).expect("golden file is writable");
        return;
    }
    let expected = fs::read_to_string(&golden).unwrap_or_else(|_| {
        panic!(
            "missing {}; run with CORRO_UPDATE_GOLDEN=1",
            golden.display()
        )
    });
    assert_eq!(rendered, expected, "golden mismatch for {case}");
}

#[test]
fn cargo_workspace_and_legacy_lockfile() {
    check("cargo");
}

#[test]
fn npm_workspace_shrinkwrap_and_aliases() {
    check("npm");
}

#[test]
fn go_modules_with_replacements() {
    check("go");
}

#[test]
fn python_poetry_uv_and_requirements() {
    check("pypi");
}

#[test]
fn manifests_without_lockfiles() {
    check("missing-lockfiles");
}

#[test]
fn disagreeing_checksums_in_every_ecosystem() {
    check("inv17");
}

#[test]
fn malformed_and_unsupported_files() {
    check("malformed");
}

#[test]
fn no_location_or_gap_leaks_a_credential() {
    let secrets = [
        "not-a-real-token",
        "s3cr3t-value",
        "not-a-real-password",
        "ci-bot",
        "deploy",
    ];
    let root = manifest_dir().join("tests/fixtures");
    let mut cases: Vec<_> = fs::read_dir(&root)
        .expect("fixtures")
        .map(|entry| entry.expect("entry").path())
        .collect();
    cases.sort();
    for case in cases {
        let rendered = render(&analyze(&input_files(&case)));
        for secret in secrets {
            assert!(
                !rendered.contains(secret),
                "{secret} leaked from {}",
                case.display()
            );
        }
    }
}
