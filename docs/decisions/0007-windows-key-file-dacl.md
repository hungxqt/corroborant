# 0007 — Windows key-file DACL enforcement via `windows-acl`

Status: accepted (2027-01-02). Supersedes [0004 — Windows key-file ACLs under `unsafe_code = "forbid"`](0004-windows-key-file-acl.md) (left intact per ADR immutability rule).

## Context

ADR 0004 deferred Windows key-file DACL enforcement in P0 because:

1. `unsafe_code = "forbid"` prohibits direct Win32 FFI (`SetNamedSecurityInfoW` / `GetNamedSecurityInfoW`).
2. `INV-11` prohibits spawning external processes such as `icacls.exe`.
3. `std::os::windows::fs::MetadataExt` does not expose DACL inspection or mutation.

Before closing P0 (`P0.5`), we evaluated safe Rust Windows ACL wrappers on crates.io (`windows-acl 0.3.0`, `windows-permissions 0.2.4`, `private-fs 0.2.2`). `windows-acl 0.3.0` (MIT, Trail of Bits, ~1.5M downloads) exposes a completely safe Rust API over `winapi`, sets `PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION` when applying changes (blocking inherited broad ACEs such as `Users` or `Everyone`), and keeps zero `unsafe` code inside our workspace.

## Decision

1. Add `windows-acl = "0.3.0"` solely under `[target.'cfg(windows)'.dependencies]` in `crates/corro-kernel/Cargo.toml`.
2. In `crates/corro-kernel/src/identity.rs`:
   - `OperatorKey::save` creates newly-needed parent directories and restricts their DACL (when created) and creates the empty key file with `create_new(true)`, applies a protected current-user-only DACL (`0x001F_01FF` full control for the current user's SID only), and verifies the DACL **before** writing any secret bytes. If restriction or verification fails, the empty file is removed and `IdentityError::KeyFile` is returned.
   - `OperatorKey::load` verifies the file is a regular file and inspects its DACL **before** reading secret bytes, rejecting any `AccessAllowed*` ACE with a non-zero mask belonging to a SID other than the current user.
3. Unix behavior (directory mode `0700`, file mode `0600`, refuse `0o077`) remains unchanged.

## Verification

- Real Windows unit test `windows_key_file_dacl_is_owner_only_and_permissive_acls_are_refused` in `crates/corro-kernel/src/identity.rs` verifies owner-only DACL on `save`, rejects `Everyone` (`S-1-1-0`) read access on `load`, and accepts the file again once the broad ACE is removed.
- Workspace supply-chain gates (`cargo deny --locked check`, `cargo audit --deny warnings`) and MSRV (`1.98`) checks must pass. If `windows-acl` introduces an unmaintained/advisory/licence failure, this decision will be revisited immediately.
- Note: `crates/corro-kernel/src/identity.rs` requires two-maintainer review per `CONTRIBUTING.md`.
