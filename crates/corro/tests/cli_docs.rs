//! Doc-sync test for `docs/reference/cli.md` generated from `clap` (R-12, M9.4).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

#[test]
fn cli_reference_doc_matches_command_tree() {
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md");
    let expected = corro::cli::reference_markdown();
    if std::env::var_os("CORRO_BLESS").is_some() {
        assert!(
            std::env::var_os("CI").is_none(),
            "CORRO_BLESS must never be set in CI"
        );
        fs::write(&doc_path, &expected).unwrap();
    }
    let actual = fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", doc_path.display()));
    assert_eq!(
        actual, expected,
        "docs/reference/cli.md is out of sync with corro::cli::reference_markdown(); regenerate with CORRO_BLESS=1 cargo test -p corro --locked --test cli_docs"
    );
}
