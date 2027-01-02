# 0009 — Release channel classification and signing policy

Status: accepted (2027-01-02). Refines item 1 of [0002](0002-release-signing-and-missing-catalogues.md) for pre-release channel semantics (`alpha`, `beta`, `rc`, `stable`) and preflight vs cryptographic verification separation.

## Context

Prior to this decision, release tooling classified pre-releases inconsistently:

- `xtask/src/release_check.rs`, `scripts/ci/verify_release_ci.py`, `scripts/ci/publish_release.py`, and `.github/workflows/release.yml` each parsed tags independently.
- `publish_release.py` and `release.yml` used substring checks (`"-" in tag` / `[[ "${TAG}" == *-* ]]`), which misclassify build metadata containing hyphens (for example `v0.1.0+build-1`) as pre-releases and allow `rc` tags to fall back to ephemeral `--dev-key` preview signing.
- `xtask/src/release_check.rs` silently ignored `Cargo.toml` parse errors and checked `manifest.sig` file existence without separating presence checks from cryptographic verification.

## Decision

1. **Canonical SemVer channel contract (`arch/release-channel-vectors.json`)**:
   All release tooling (`xtask`, Python CI scripts, and GitHub Actions workflows) must classify tags using a strict SemVer parser (`semver` crate in Rust, RFC-compliant regex + numeric-identifier rules in Python) with zero substring matching.
   - Valid tags start with `v` followed by `MAJOR.MINOR.PATCH` (no leading zeros).
   - Build metadata (`+...`) does **not** make a tag a pre-release, even when it contains hyphens (`v0.1.0+build-1` is `stable`).
   - Supported channels:
     - `alpha`: `vX.Y.Z-alpha.<N>` (non-negative integer `N`, no leading zero)
     - `beta`: `vX.Y.Z-beta.<N>`
     - `rc`: `vX.Y.Z-rc.<N>`
     - `stable`: `vX.Y.Z` (optional `+build`)
   - Unknown pre-release channels (e.g., `v0.1.0-foo.1`), empty/malformed identifiers, leading zeros (`v01.0.0`, `v0.1.0-alpha.01`), missing `v`, or missing/invalid `Cargo.toml` `workspace.package.version` **fail closed**.
2. **Trust policy per channel**:
   - `alpha`: allows ephemeral preview signing (`--dev-key`) when no production trust root is enrolled; emits an explicit preview notice and must never claim production readiness.
   - `beta`: allows ephemeral preview signing when no production trust root is enrolled; displays preview status and is never automatically RC-eligible.
   - `rc` (Release Candidate): enforces the **same** signing policy as `stable` — requires a valid non-empty production trust root (`release/trusted-keys.json` with `lists.len() > 0`), offline-signed `manifest.sig` for both `corro-engine-sca` and `corro-engine-static`, verified retention policy signature whenever a retention policy is distributed, and **zero** fallback to `--dev-key` or ephemeral preview keys.
   - `stable`: full fail-closed production signing policy with zero fallback.
   - If a `alpha` or `beta` tag is built against a populated `release/trusted-keys.json`, the chain must still verify; invalid populated chains always fail closed.
3. **Explicit separation of verification layers**:
   - `release-check` performs metadata validation, channel policy enforcement, trust-root validation, and signature-file presence checks (plus optional cryptographic verification via `--verify-crypto` / `--plugins-dir` / `--retention-policy` + `--retention-sig`).
   - `trust-verify` performs offline Ed25519 cryptographic verification of the `corro.trusted-keys/v1` rotation chain, both plugin `manifest.json` + `component.wasm` digests + `manifest.sig` envelopes, and optional default retention policy signatures.
   - `verify-package` performs archive integrity, binary architecture header validation, and runtime (or `--static-only` when the host OS cannot execute the target) smoke checks.
   - Release publishing never claims a signature is verified solely from file presence; `trust-verify` must succeed against the exact distributed plugin bundles before packaging/publishing.

## Consequences

- `v0.1.0-rc.1` will fail closed until real hardware-token keys are enrolled in `release/trusted-keys.json` and offline signatures are committed/supplied.
- CI negative tests must use isolated temporary fixtures matching each tag's workspace version rather than relying on version mismatch against the live `Cargo.toml`.
- Shared contract vectors in `arch/release-channel-vectors.json` keep Rust (`xtask`) and Python (`scripts/ci/release_policy.py`) locked to identical classification results.

## Verification

- `cargo test -p xtask --locked release_check` runs every vector in `arch/release-channel-vectors.json` plus isolated fixture tests for all refusal categories (version mismatch, empty/missing/invalid trust root, missing SCA/static signatures, invalid signatures, component digest mismatch, missing/invalid retention signature, dev key in `rc`/`stable`, valid preview, valid production-style fixtures).
- `python -m unittest discover -s scripts/ci -p "test_*.py"` asserts `scripts/ci/release_policy.py` matches `arch/release-channel-vectors.json` identically.
