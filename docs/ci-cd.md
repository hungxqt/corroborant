# CI/CD, Change Detection, Release & Packaging

Corroborant uses dependency-aware path filtering (`corro.ci-plan/v1`), fail-closed required-check
aggregation (`ci-required`), trust-scoped caching, independent parallel reproducibility rebuilds
for Linux musl releases, and out-of-workspace package verification.

All workflows run under least privilege (`permissions: contents: read` by default), pin external
GitHub Actions to verified 40-character commit SHAs, and pass dynamic GitHub event fields strictly
through `env:` variables rather than interpolating them into shell commands.

## Architecture

```mermaid
flowchart TD
    D["detect-changes<br/>(ci-plan.json)"]
    DCO["dco (PR only)"]
    DOC["docs-checks"]
    WF["workflow-lint"]
    FMT["fmt"]
    CHK["checks (xtask)"]
    WEB["web (web/dist)"]
    CLP["clippy (selective)"]
    TST["test (3 OS matrix)"]
    PG["postgres (PG16 RLS)"]
    E2E["browser-e2e (Playwright)"]
    MSRV["msrv (1.98.0)"]
    SC["supply-chain"]
    PLG["plugins-and-dogfood"]
    DRY["release-dry-run"]
    REQ["ci-required<br/>(fail-closed)"]

    D --> DOC & WF & FMT & CHK & WEB & CLP & MSRV & SC & PLG
    D --> TST & PG & E2E & DRY
    WEB -.->|"web-dist artifact"| TST & PG & E2E & DRY
    D & DCO & DOC & WF & FMT & CHK & WEB & CLP & TST & PG & E2E & MSRV & SC & PLG & DRY --> REQ
```

### Workflows

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | `push` (`main`), `pull_request`, `merge_group`, weekly `schedule` (`0 3 * * 1` UTC), `workflow_dispatch` | Change detection, selective or Full CI checks, `ci-required` gate |
| [`.github/workflows/release.yml`](../.github/workflows/release.yml) | tag push `v*` | Exact-SHA Full CI gate, 5-target release build, parallel musl repro check, SBOM, deterministic packaging, 4-OS out-of-workspace smoke test, SLSA v1 provenance, cosign signing, safe draft publish |
| [`.github/workflows/fuzz-nightly.yml`](../.github/workflows/fuzz-nightly.yml) | daily `0 2 * * *` UTC, `workflow_dispatch` | 13 libFuzzer targets × `3600`s each with single-shard cache write and `fuzz-summary` aggregator |
| [`.github/workflows/sync-nightly.yml`](../.github/workflows/sync-nightly.yml) | daily `0 4 * * *` UTC, `workflow_dispatch` | Live advisory URL sync test with bounded 3-attempt transient-network retry |

Shared setup logic lives in [`.github/actions/setup-rust/action.yml`](../.github/actions/setup-rust/action.yml).

## Path → Package → Consumer → Job Mapping

Workspace members and edges (`normal`, `dev`, `build`, `optional`, renamed, and target-specific
`cfg(windows)` / `cfg(target_arch = "wasm32")` dependencies) are discovered dynamically by
[`scripts/ci/detect_changes.py`](../scripts/ci/detect_changes.py) using
`cargo metadata --format-version 1 --locked --no-deps` combined with direct `tomllib` manifest
parsing. Reverse dependencies are expanded transitively via BFS.

Non-Cargo relationships are declared in one schema-checked file:
[`arch/ci-dependencies.toml`](../arch/ci-dependencies.toml) (plan schema:
[`arch/ci-plan.schema.json`](../arch/ci-plan.schema.json)).

| Change Pattern | Direct / Seed Packages | Triggered Jobs & Checks |
| --- | --- | --- |
| `README.md`, `README.vi.md`, `docs/plans/**`, `docs/decisions/**`, `docs/design/**`, `docs/*.md` | none | `dco` (PR only), `docs-checks` (skips Rust/WASM/multi-OS) |
| `docs/reference/exit-codes.md`, `docs/reference/cli.md` | `corro` | `docs-checks`, `clippy`, `test` (3 OS), `msrv`, `plugins-and-dogfood` |
| `docs/reference/refusal-codes.md` | `corro-kernel` → closure | `docs-checks`, `clippy`, `test` (3 OS), `postgres`, `web`, `msrv`, `plugins-and-dogfood` |
| `docs/reports/traceability.md` | none | `docs-checks`, `checks` (`traceability`) |
| `crates/corro-plugin-sdk/wit/**`, `wit-static/**` | `corro-plugin-sdk`, `corro-engine-sca`, `corro-engine-static`, `corro-plugin-host`, `xtask` → closure | `clippy`, `test` (3 OS), `msrv`, `plugins-and-dogfood` |
| `crates/corro-engine-sca/**`, `crates/corro-engine-static/**` | engine + `corro-plugin-host` + `corro` (runtime WASM boundary R-14) | `fmt`, `checks`, `clippy`, `test` (3 OS), `msrv`, `plugins-and-dogfood` |
| `crates/corro-engine-sca/tests/fixtures/**` | `corro-engine-sca`, `corro-plugin-host` | `clippy`, `test` (3 OS), `msrv`, `plugins-and-dogfood` |
| `crates/corro-export/schemas/**`, `tests/golden/**` | `corro-export` → closure | `checks` (`schemas`), `clippy`, `test` (3 OS), `msrv`, `plugins-and-dogfood` |
| `crates/*/migrations/**` | `corro-store-conformance` → `corro-store-sqlite`, `corro-store-postgres`, consumers | `checks` (`migrations-frozen`), `clippy`, `test` (3 OS), `postgres`, `msrv` |
| `web/**` | `corro-server` (because `p1_routes.rs` asserts `web/dist/index.html`) | `web`, `browser-e2e`, `clippy`, `test` (3 OS), `postgres`, `msrv` |
| `scripts/e2e/**`, `web/e2e/**` | `corro-server` | `web`, `browser-e2e`, `postgres`, `workflow-lint` |
| `scripts/bench/**` | none | `workflow-lint` (`node --check`), `browser-e2e` |
| `arch/release-channel-vectors.json`, `scripts/ci/release_policy.py` | `xtask` | `workflow-lint`, `release-dry-run`, `clippy`, `test` (`-p xtask`) |
| `LICENSE`, `LICENSE-MIT`, `NOTICE`, `TRADEMARKS.md`, `release/**` | none | `docs-checks`, `plugins-and-dogfood`, `release-dry-run` |
| `xtask/src/{dist,plugins,package,verify_package,release_check,trust_verify}.rs` | `xtask` | `fmt`, `checks`, `clippy`, `test` (`-p xtask`), `msrv`, `plugins-and-dogfood`, `release-dry-run` |
| `xtask/src/{layering,config_keys,migrations,sources,schemas,traceability,ci_changes,main,lib}.rs` | `xtask` | `fmt`, all 5 `xtask` checks, `clippy`, `test` (`-p xtask`), `msrv` |
| `fuzz/**` | none | `workflow-lint` (fuzz runs on nightly schedule) |
| `.github/workflows/{fuzz-nightly,sync-nightly}.yml`, `scripts/ci/**` (except detector/evaluator) | none | `workflow-lint` |
| `.github/workflows/release.yml`, `scripts/ci/{publish_release,verify_release_ci}.py` | none | `workflow-lint`, `release-dry-run` |
| `crates/<pkg>/Cargo.toml` or `build.rs` (no edge change) | `<pkg>` → closure | `workspace`-scope `clippy`/`test`/`msrv`, `supply-chain`, `checks` (`layering`) |
| `crates/<pkg>/**` (`.rs` or other crate files) | `<pkg>` → closure | `fmt`, `checks` (`lint-sources`), `clippy`, `test` (3 OS), `msrv`, plus semantic jobs (`postgres`, `web`, `plugins-and-dogfood`) |

When the number of impacted product crates reaches `workspace_escalation_count` (`10`) or any crate
manifest/build script changes, Cargo commands automatically widen to `--workspace` to avoid feature
unification blind spots.

### Automatic Full CI Triggers

`detect-changes` fails safe to `mode = "full"` whenever any of the following holds:

- Root config/policy changes: `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`,
  `clippy.toml`, `arch/layering.toml`, `arch/ci-dependencies.toml`, `arch/ci-plan.schema.json`,
  `.cargo/**`, `.github/workflows/ci.yml`, `.github/actions/**`, `scripts/ci/detect_changes.py`,
  `scripts/ci/evaluate_required.py`.
- Any crate manifest dependency edge change detected in git diff.
- Any unknown/unclassified file path or added/removed directory under `crates/`.
- PR merge-commit graph drift (when `refs/pull/N/merge` changes dependency manifests relative to
  PR head).
- Missing/zero SHA, unavailable commit history, missing merge-base, empty diff, or detector error.
- `schedule` (weekly drift check) or `workflow_dispatch` with `force_full_ci=true`.

## Previewing a CI Plan Locally

```sh
# Preview specific paths without compiling the workspace
python3 scripts/ci/detect_changes.py --event pull_request --files-file paths.txt --no-cargo-metadata

# Preview a real commit range
python3 scripts/ci/detect_changes.py --event push --base HEAD~1 --head HEAD

# Replay recent repository history
python3 scripts/ci/replay_history.py --limit 25

# Run CI/CD unit tests and docs/SHA-pin checks
python3 -m unittest discover -s scripts/ci -p "test_*.py" -v
python3 scripts/ci/check_docs.py
```

## Scaling to New Crates (P1–P4+)

1. Adding a normal workspace crate under `crates/<name>/` requires **zero YAML edits**:
   `detect_changes.py` picks up new members automatically from `Cargo.toml` / `cargo metadata` and
   traverses reverse dependencies.
2. Only add an entry to `arch/ci-dependencies.toml` if the crate introduces a **non-Cargo** link
   (such as runtime WASM loading, `include_str!`/`include_bytes!` outside the crate directory,
   external fixtures, SQL migrations outside `crates/*/migrations/**`, or new `xtask` subchecks).
3. Run `python3 -m unittest discover -s scripts/ci -p "test_*.py" -v` and
   `python3 scripts/ci/check_docs.py` after editing `arch/ci-dependencies.toml`.

## Cache Namespaces & Security

| Namespace (`prefix-key`) | Jobs | Cache Scope | Save Policy |
| --- | --- | --- | --- |
| `v1-ci` | `checks`, `clippy`, `test`, `postgres`, `msrv`, `plugins-and-dogfood`, `release-dry-run` | Per OS, toolchain, and `shared-key` | Only `refs/heads/main` writes caches |
| `v1-fuzz` | `fuzz-nightly` | `workspaces: fuzz` | Only shard `canon_decode` writes (eliminates 13-way save contention) |
| `v1-nightly` | `sync-nightly` | `sync-nightly` | Default branch only |
| `v1-release` | `preflight`, `build-plugin`, `build-host`, `package`, `verify-packages` | Separate trust boundary from PR CI | Release tag runs only (`save-if: "false"` on `verify-packages`) |
| `v1-release-deps` | `build-musl-primary`, `build-musl-rebuild` | `cache-targets: "false"` (verified dependency downloads only; zero compiled target sharing) | Primary saves; independent rebuild sets `save-if: "false"` |

Security rules:

- `target/dev-keys` and `target/plugins` are deleted in `if: always()` steps before post-job cache
  save runs.
- PR caches never feed release builds (`v1-ci` vs `v1-release` / `v1-release-deps`).
- Cache hits are never treated as artifact authenticity proof.
- Temporary Actions artifact retention: `1` day (`web-dist`), `3` days (`ci-plan`), `5` days
  (release intermediates), `14` days (fuzz crash artifacts).

## Required Checks & Branch Protection Migration

> Current verified repository status (read-only audit): `main` has **no branch protection** (`HTTP 404`),
> repository rulesets are empty (`[]`), and the `release-signing` environment has
> `protection_rules: []` with `can_admins_bypass: true`. No automated change was made to GitHub
> settings.

Recommended maintainer-only rollout sequence (zero protection gap):

1. Push the workflow changes via a normal PR and verify the first hosted run produces a green
   `ci-required` check on both a docs-only PR and a Rust-code PR (and verify `test` with empty
   `test_os_matrix` skips cleanly without a matrix-expansion error).
2. In **Settings → Branches** (or Rulesets) for `main`, require status check `ci-required` (strict /
   up-to-date branch required) **plus** PR review rules (2 maintainers for `crates/corro-kernel/`).
3. Only after `ci-required` is active and green, remove any legacy per-job required checks if they
   were previously listed. Do **not** require individual selective jobs directly, or docs-only PRs
   will stay `Pending` indefinitely.
4. In **Settings → Environments → `release-signing`**, add required reviewers and limit deployment
   branches/tags to `v*` (optionally disable `can_admins_bypass`).
5. Enroll maintainer hardware-token public keys in `release/trusted-keys.json` and commit offline
   `manifest.sig` files before tagging any stable `vX.Y.Z` release (see
   [`release/README.md`](../release/README.md)).

## Release Pipeline & Packaging

`.github/workflows/release.yml` runs across all 5 targets without path filtering via either:

- **Manual tag push (`v*`)**: validates and builds the pushed tag directly (`cosign` identity ends
  with `@refs/tags/<tag>`).
- **Automatic `workflow_run` on `main`**: after `ci` completes green on `main` (`push` or
  `workflow_dispatch`), `resolve-release` (`scripts/ci/resolve_release.py`) reads
  `workspace.package.version` from `Cargo.toml`. If `v<version>` does not yet exist on the remote
  and exact-SHA Full CI passed, the workflow builds, verifies, attests, signs (`cosign` identity
  ends with `@refs/heads/main`), creates the annotated tag with `GITHUB_TOKEN` (no recursive loop),
  and publishes the GitHub Release (always as a full release via `--prerelease=false`, while
  enforcing ADR 0009 signing policy per SemVer channel). Pushes that do not bump `Cargo.toml` or
  run only selective CI exit cleanly with `should_release=false`.

Targets:

- `x86_64-unknown-linux-musl` (`ubuntu-24.04`, native + independent parallel rebuild)
- `aarch64-unknown-linux-musl` (`ubuntu-24.04-arm`, native + independent parallel rebuild)
- `aarch64-apple-darwin` (`macos-15`, native)
- `x86_64-apple-darwin` (`macos-15`, cross-target — no native Intel macOS runner)
- `x86_64-pc-windows-msvc` (`windows-2025`, native)

Pipeline order:

1. `preflight` verifies SemVer tag, `Cargo.toml` version match, `origin/main` ancestry, completed
   green **Full CI** on the exact tag SHA (`scripts/ci/verify_release_ci.py`), `xtask release-check`,
   all 5 governance checks, `cargo deny`, and `cargo audit`.
2. `build-web`, `build-plugin` (chooses offline vs preview signing **before** compiling),
   `build-musl-primary`, `build-musl-rebuild`, and `build-host` execute in parallel.
3. `verify-repro` compares primary vs independent rebuild binary SHA-256 digests (`diff -u`).
4. `sbom` runs `cargo xtask sbom-bundle` (deterministic workspace CycloneDX 1.7 + SPDX 2.3 covering
   all 3 binaries, both WASM plugins, resolved Rust runtime crates, and `web/` non-dev npm runtime
   deps) alongside `cargo cyclonedx` and `corro sbom export`.
5. `package` builds deterministic archives (`--source-date-epoch`), emits `release-manifest.json`
   (`corro.release-manifest/v1`), and writes `SHA256SUMS` covering archives, standalone SBOMs, and
   `release-manifest.json` (no self-referential cycle).
6. `verify-packages` validates ELF/Mach-O/PE architecture headers, signatures, SBOMs, and `web/index.html`
   across all 5 targets (`--static-only` on `x86_64-apple-darwin` where no Intel macOS runner exists;
   full Unicode + space read-only smoke test on the 4 native runners covering `corro`, `corro-server`,
   and `corro-agent` incl. `verify-update`).
7. `provenance` attests SLSA v1 provenance over archives, standalone SBOMs, `release-manifest.json`,
   and `SHA256SUMS`.
8. `sign-and-publish` (`environment: release-signing`) signs and verifies every payload with
   keyless Sigstore/cosign, then runs `scripts/ci/publish_release.py` (enforces ADR 0009 channel
   policy via `release_policy.py`, verifies remote tag exists and matches SHA, handles GitHub's
   draft-lookup 404 via `GET /releases`, safely reuses verified remote `.sigstore.json` bundles,
   re-verifies every remote asset's size and SHA-256 post-upload before `--draft=false`, and never
   uses `--clobber`).

### Archive Layout

```text
corroborant-<version>-<target>/
  bin/corro (or corro.exe)
  bin/corro-server (or corro-server.exe)
  bin/corro-agent (or corro-agent.exe)
  lib/corroborant/plugins/
    corro-engine-sca/{component.wasm,manifest.json,manifest.sig}
    corro-engine-static/{component.wasm,manifest.json,manifest.sig}
  share/corroborant/web/...
  sbom/...
  trusted-keys.json
  LICENSE
  LICENSE-MIT
  NOTICE
  TRADEMARKS.md
```

### Local Packaging & Release Dry-Run

```sh
cargo xtask build-plugins --dev-key
cargo build --locked -p corro --bin corro
cargo build --locked -p corro-server --bin corro-server
cargo build --locked -p corro-agent --bin corro-agent
cargo xtask sbom-bundle --out <sbom-dir>
cargo xtask package \
  --version <ver> --target <target> --bin-dir target/debug \
  --plugins-dir target/plugins --trusted-keys target/dev-keys/trusted-keys.json \
  --web-dist web/dist --sbom-dir <sbom-dir> --source-date-epoch <epoch> --out <out-dir>
cargo xtask release-manifest --dist-dir <out-dir> --version <ver> --commit <sha>
cargo xtask verify-package --dist-dir <out-dir> --archive corroborant-<ver>-<target>.tar.gz --work-dir "<tmp>/corro verify"
cargo xtask verify-package --dist-dir <out-dir> --archive corroborant-<ver>-<target>.tar.gz --work-dir "<tmp>/corro static" --static-only
python3 scripts/ci/publish_release.py --tag v<ver> --dist-dir <out-dir> --dry-run
```

## Troubleshooting & Recovery

- **Misclassified PR or suspect selective run:** Trigger `workflow_dispatch` on `ci.yml` with
  `force_full_ci=true`, inspect the `ci-plan-<run_id>` artifact and Job Summary, add the missing
  rule to `arch/ci-dependencies.toml`, and add a regression case to `scripts/ci/test_ci_cd.py`.
- **Interrupted draft release:** Re-run `release.yml` for the same tag. `publish_release.py`
  resolves the tag commit SHA, inspects existing draft assets, downloads and SHA-256-verifies any
  already-uploaded file (skipping duplicates), uploads only missing files, and publishes only once
  all files match.
- **Digest conflict on published release:** `publish_release.py` aborts immediately without
  overwriting assets. Never re-tag or overwrite a published release; fix the issue and cut a new
  SemVer patch version.
- **HTTP 401/403/5xx during release publish:** Treated as fatal auth/network errors (never mistaken
  for 404 "release does not exist"). Verify token permissions and retry once transient errors clear.
- **`sync-nightly` failure:** Check the Job Summary classification (`transient-network-error` after
  3 bounded retries vs `test-or-parser-failure`).
