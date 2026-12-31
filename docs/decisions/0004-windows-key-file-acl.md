# 0004 — Windows key-file ACLs under `unsafe_code = "forbid"`

Status: accepted as a P0 deviation (2026-12-31). Tracks M3 review finding M5 for
`crates/corro-kernel/src/identity.rs`.

## Context

Plan task 3.5 requires operator key files to be restricted to mode `0600` on
Unix and to a user-only ACL on Windows. The workspace enforces two constraints
that rule out direct implementations:

1. `unsafe_code = "forbid"` prohibits direct Win32 FFI (`GetNamedSecurityInfoW`,
   `SetNamedSecurityInfoW`, and the `windows` crate's `unsafe` bindings).
2. `INV-11` (enforced by `cargo xtask lint-sources`) prohibits spawning child
   processes such as `icacls.exe`.

The Rust standard library exposes no Windows security-descriptor or DACL APIs
(`std::os::windows::fs::MetadataExt` only covers file attributes).

## Decision

1. **Unix:** `OperatorKey::save` creates missing parent directories with mode
   `0700` and creates key files with mode `0600`. `OperatorKey::load` opens the
   file, verifies it is a regular file, and refuses to read secret bytes if any
   group or other permission bit (`0o077`) is set.
2. **Windows (P0 deviation):** P0 does not yet add a third-party Windows ACL
   wrapper crate (`windows-permissions` or `windows-acl`). Both crates are
   pre-1.0 wrappers over Win32 FFI outside the approved P0 dependency list
   (plan §5.2), and Windows DACL changes must be compiled and verified on the
   `windows-2025` runner before shipping. Until such a dependency is approved
   and tested on Windows:
   - `OperatorKey::save` relies on the inherited per-user ACL of the Windows
     profile directory; operators must not point `--data-dir` at a shared
     directory on Windows.
   - `OperatorKey::load` verifies that the path is a regular file and cannot
     inspect the file's DACL.
3. **Follow-up:** Before the 0.1.0 release (M9), evaluate adding a vetted safe
   Windows ACL wrapper crate to set a protected, current-user-only DACL on
   `save` and reject DACLs granting access beyond the owner on `load`, with
   tests executed on the `windows-2025` CI matrix job.
