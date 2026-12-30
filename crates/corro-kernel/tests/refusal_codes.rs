//! Doc-sync (M3 3.8): `docs/reference/refusal-codes.md` is generated from the code.
//! Regenerate with `CORRO_BLESS=1 cargo test -p corro-kernel --test refusal_codes`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_kernel::refusal::reference_table;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/reference/refusal-codes.md"
);

#[test]
fn the_reference_table_matches_the_code() {
    let generated = reference_table();
    if std::env::var_os("CORRO_BLESS").is_some() {
        std::fs::write(PATH, &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(PATH).unwrap_or_default();
    assert_eq!(
        committed, generated,
        "docs/reference/refusal-codes.md is out of date; regenerate it with CORRO_BLESS=1"
    );
}
