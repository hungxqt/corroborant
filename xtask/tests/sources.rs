use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn product_sources_have_no_forbidden_calls() {
    let problems = xtask::sources::check(&workspace_root()).unwrap();
    assert!(
        problems.is_empty(),
        "forbidden calls found in product sources:\n{}",
        problems.join("\n")
    );
}
