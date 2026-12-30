use std::path::{Path, PathBuf};

use xtask::layering::{CrateManifest, Violation, Workspace, check, load};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn table(text: &str) -> toml::Table {
    match text.parse() {
        Ok(table) => table,
        Err(error) => panic!("invalid test TOML: {error}"),
    }
}

const POLICY: &str = r#"
[budget]
product_binaries = 4

[crate.corro-model]
licence = "Apache-2.0"
deps = []

[crate.corro-kernel]
licence = "Apache-2.0"
deps = ["corro-model"]
forbid = ["reqwest"]
"#;

fn synthetic(crates: &[(&str, &str)]) -> Workspace {
    Workspace {
        root_manifest: table(
            "[workspace]\nmembers = [\"crates/*\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
        ),
        policy: table(POLICY),
        crates: crates
            .iter()
            .map(|(dir, manifest)| CrateManifest {
                dir: (*dir).to_owned(),
                manifest: table(manifest),
                binaries: 0,
            })
            .collect(),
    }
}

#[test]
fn the_workspace_respects_the_layering_policy() {
    let workspace = load(&workspace_root()).unwrap();
    assert!(
        workspace.crates.len() >= 17,
        "found {} crates",
        workspace.crates.len()
    );
    let violations = check(&workspace);
    let report: Vec<String> = violations.iter().map(ToString::to_string).collect();
    assert!(violations.is_empty(), "{}", report.join("\n"));
}

#[test]
fn an_edge_outside_the_policy_and_the_resulting_cycle_are_reported() {
    let workspace = synthetic(&[
        (
            "crates/corro-model",
            "[package]\nname = \"corro-model\"\nlicense.workspace = true\n[dependencies]\ncorro-kernel = { path = \"../corro-kernel\" }\n",
        ),
        (
            "crates/corro-kernel",
            "[package]\nname = \"corro-kernel\"\nlicense.workspace = true\n[dependencies]\ncorro-model = { path = \"../corro-model\" }\n",
        ),
    ]);
    let violations = check(&workspace);
    assert!(violations.contains(&Violation::ForbiddenEdge {
        from: "corro-model".into(),
        to: "corro-kernel".into(),
        section: "dependencies".into(),
    }));
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, Violation::Cycle { .. }))
    );
}

#[test]
fn forbidden_external_crates_and_wrong_licences_are_reported() {
    let workspace = synthetic(&[(
        "crates/corro-kernel",
        "[package]\nname = \"corro-kernel\"\nlicense = \"MIT\"\n[dependencies]\nreqwest = \"0.13\"\n",
    )]);
    let violations = check(&workspace);
    assert!(violations.contains(&Violation::ForbiddenExternal {
        from: "corro-kernel".into(),
        dependency: "reqwest".into(),
    }));
    assert!(violations.contains(&Violation::WrongLicence {
        name: "corro-kernel".into(),
        expected: "Apache-2.0".into(),
        found: "MIT".into(),
    }));
}

#[test]
fn unlisted_crates_are_reported() {
    let workspace = synthetic(&[(
        "crates/corro-extra",
        "[package]\nname = \"corro-extra\"\nlicense.workspace = true\n",
    )]);
    assert_eq!(
        check(&workspace),
        vec![Violation::UnlistedCrate {
            name: "corro-extra".into()
        }]
    );
}
