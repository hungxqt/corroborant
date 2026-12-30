use std::path::{Path, PathBuf};

use xtask::config_keys::{budget, check};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn the_reference_configuration_is_within_the_key_budget() {
    let root = workspace_root();
    let budget = budget(&root).unwrap();
    assert!(
        budget <= 40,
        "the R-12 budget is at most 40 keys, found {budget}"
    );
    let count = check(&root, budget).unwrap();
    assert!(count > 0);
}

#[test]
fn an_overrun_is_reported() {
    let error = check(&workspace_root(), 1).unwrap_err();
    assert!(error.contains("over the budget of 1"), "{error}");
}
