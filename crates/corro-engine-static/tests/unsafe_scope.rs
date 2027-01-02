//! `unsafe` is allowed in exactly one place: the generated guest glue in `src/component.rs`.

use std::fs;
use std::path::PathBuf;

#[test]
fn only_the_guest_binding_may_allow_unsafe_code() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for entry in fs::read_dir(&src).expect("src is readable") {
        let path = entry.expect("entry").path();
        let text = fs::read_to_string(&path).expect("source is readable");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == "component.rs" {
            continue;
        }
        checked += 1;
        assert!(
            !text.contains("unsafe"),
            "{name} mentions `unsafe`; only src/component.rs may"
        );
    }
    assert!(checked >= 1);
    let lib = fs::read_to_string(src.join("lib.rs")).expect("lib.rs");
    assert!(lib.contains("#[cfg(target_arch = \"wasm32\")]\nmod component;"));
}
