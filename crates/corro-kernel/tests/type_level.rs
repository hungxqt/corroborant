//! Type-level guarantees (M3 3.3): admission tokens cannot be forged outside
//! the kernel. The `.stderr` files are generated with the pinned toolchain
//! (`TRYBUILD=overwrite cargo test -p corro-kernel --test type_level`).

#[test]
fn tokens_cannot_be_forged() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/forge_permit.rs");
    cases.compile_fail("tests/ui/forge_authorization.rs");
    cases.compile_fail("tests/ui/foreign_action.rs");
    cases.compile_fail("tests/ui/clone_permit.rs");
    cases.compile_fail("tests/ui/admit_needs_store.rs");
}
