# CI/CD Optimization & Packaging Verification Report

- **Date:** 2027-01-02
- **Base commit:** `260e4368795fd13be96339d148ef4ad488c1d2d9` (`ci: use literal RUSTUP_TOOLCHAIN value in msrv job env`)
- **Prepared release version:** `0.1.0-alpha.2` (pre-release)
- **Architecture guide:** [`docs/ci-cd.md`](../ci-cd.md)

## 1. Empirical Baseline (Live GitHub Actions Read-Only Audit)

### Recent workflow runs

| Run ID | Workflow | Ref / SHA | Result | Wall (s) | Total Runner-s | Runner-min | Notes |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| `53175232353` | `ci` | `260e436` | success | 361 | 1,582 | 26.4 | Queue 2–3s; `fmt` 19s, `clippy` 110s, `msrv` 110s, `checks` 49s, `supply-chain` 26s, `test (ubuntu-24.04)` 279s, `test (macos-15)` 300s, `test (windows-2025)` 332s, `plugins-and-dogfood` 357s, `dco` skipped |
| `53175142923` | `ci` | `e5a6874` | failure | 0 | 0 | 0.0 | `RUSTUP_TOOLCHAIN` expression bug (fixed in `260e436`) |
| `53174235401` | `ci` | `0bbc3e5` | failure | 390 | 2,014 | 33.6 | Old split jobs (`plugins` 358s, `dogfood` 229s, `audit` 127s, `deny` 110s, `windows` 365s, `macos` 326s, `ubuntu` 204s) |
| `53173888909` | `ci` | `2d5e5c5` | cancelled | 190 | 1,392 | 23.2 | Superseded docs push |
| `53173781032` | `ci` | `021db09` | cancelled | 71 | 717 | 12.0 | Superseded docs push |
| `53161311416` | `ci` | `60d0206` | failure | 508 | 2,339 | 39.0 | Pre-optimization `audit` failure |
| `53157880002` | `ci` | `91f3cd9` | failure | 468 | 2,264 | 37.7 | Pre-optimization `audit` failure |
| `53161318559` | `release` | `v0.1.0-alpha.1` (`60d0206`) | success | 1,111 | 4,745 | 79.1 | CLI-only release; `build-musl-aarch64` 505s, `build-musl-x86_64` 616s, `build-host-arm64-mac` 487s, `build-host-x86_64-mac` 698s, `build-host-win` 1,046s, `sbom` 578s, `repro-check-aarch64` 276s, `repro-check-x86_64` 333s, `verify-offline-signatures` 155s, `package` 13s, `provenance` 7s, `sign-and-publish` 31s |
| `53157999214` | `release` | `v0.1.0-alpha.1` (`91f3cd9`) | failure | 1,160 | 5,324 | 88.7 | `sign-and-publish` missing explicit repo flag (fixed in `60d0206`) |

### Live Actions cache inventory (7 entries, `3,899,077,190` bytes ≈ `3.90 GB`)

All caches were scoped to `ref=refs/heads/main` without `prefix-key` trust separation:

| Namespace Key (prefix) | Size (bytes) |
| --- | ---: |
| `plugins-and-dogfood-Linux-x64` | 805,824,114 |
| `test-Linux-x64` | 746,248,174 |
| `test-Darwin-arm64` | 716,303,758 |
| `test-Windows_NT-x64` | 709,658,471 |
| `msrv-Linux-x64` | 379,030,853 |
| `clippy-Linux-x64` | 370,499,750 |
| `xtask-Linux-x64` | 171,512,070 |

Run `53175232353` restored caches in `2–13s`, confirming `Swatinem/rust-cache` functions correctly
once primed (the earlier all-miss run was a cold cache after workflow edits).

### Published `v0.1.0-alpha.1` asset sizes (old CLI-only release)

| Asset | Size (bytes) |
| --- | ---: |
| `corroborant-0.1.0-alpha.1-aarch64-apple-darwin.tar.gz` | 9,317,195 |
| `corroborant-0.1.0-alpha.1-aarch64-unknown-linux-musl.tar.gz` | 9,702,472 |
| `corroborant-0.1.0-alpha.1-x86_64-apple-darwin.tar.gz` | 10,610,856 |
| `corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz` | 11,094,495 |
| `corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip` | 11,360,274 |
| `corroborant-cargo.cdx.json` | 458,233 |
| `corroborant-corro.cdx.json` | 257,423 |
| `corroborant-corro.spdx.json` | 359,550 |
| `SHA256SUMS` | 609 |
| `*.sigstore.json` (each) | 8,809–8,837 |

## 2. Before / After Summary

| Metric | Before | After | Classification |
| --- | --- | --- | --- |
| CI change detection | None (all jobs ran on every commit, incl. README edits) | `scripts/ci/detect_changes.py` (`corro.ci-plan/v1`, zero-compile `cargo metadata --no-deps` + `tomllib`) | `Measured` (local tests & replay) |
| CI `web/dist` dependency bug | `test` and `postgres` never received `web/dist` (`p1_routes.rs` asserts it exists) | `web` uploads `web-dist-<run_id>` (1d retention); `test`, `postgres`, `release-dry-run` download it | `Measured` (YAML/local build) |
| `ci.yml` `checks` bash bug | `[ cond ] && cmd` as last line exits 1 when skipped | Converted to explicit `if [ ... ]; then ...; fi` blocks | `Measured` (static audit) |
| CI `25`-commit total runner-min | `835.0` runner-min (`33.4`/PR across expanded P1–P5 job set) | `578.5` runner-min (`30.7%` reduction) | `Estimated` (replay model) |
| Docs-only PR runner-min | `33.4` runner-min (all jobs) | `0.37` runner-min (`dco` + `docs-checks`, `98.9%` reduction) | `Estimated` (replay model) |
| Required-check aggregation | No single gate (`docs-only` skips would leave individual checks pending) | `ci-required` (`scripts/ci/evaluate_required.py`, fail-closed) | `Measured` (unit tests); hosted run `Not measured` until push |
| Cache trust separation | Single implicit namespace | Scoped `prefix-key`: `v1-ci`, `v1-fuzz`, `v1-nightly`, `v1-release`, `v1-release-deps`; `target/dev-keys` & `target/plugins` removed `if: always()` | `Measured` (workflow audit); hit rate `Not measured` until hosted runs |
| `fuzz-nightly` cache contention | All 13 shards wrote same cache | `save-if: matrix.target == 'canon_decode'`, preserves `13 × 3600s`, adds `fuzz-summary` | `Measured` (workflow audit); hosted run `Not measured` |
| `sync-nightly` error handling | Single attempt, no transient classification | `scripts/ci/sync_nightly.sh` (3 bounded attempts on transient network errors only) | `Measured` (script audit); hosted run `Not measured` |
| Release plugin compilation | Could compile both dev and offline modes | Signing mode chosen before compiling; single bundle artifact | `Measured` (workflow audit); hosted run `Not measured` |
| Release musl reproducibility | Sequential `repro-check` after primary build | Parallel `build-musl-primary` + `build-musl-rebuild` (`cache-targets: "false"`, `save-if: "false"` on rebuild) + `verify-repro` | `Measured` (workflow audit); hosted wall-clock `Not measured` |
| Multi-binary package (debug dry-run, Windows) | CLI-only (`v0.1.0-alpha.1` release: `11.36 MB` zip) | `33,712,516` bytes zip (debug `corro.exe` `65,102,848`, `corro-server.exe` `35,857,408`, `corro-agent.exe` `9,797,120`, `corro-engine-sca` `557,387`, `corro-engine-static` `161,825`, `web/dist`, SBOM, legal) | `Measured` (local debug dry-run); release-profile multi-binary archive size `Not measured` until `release.yml` runs |
| Archive reproducibility (Windows debug zip) | Not previously verified twice locally | Two runs with same `--source-date-epoch` produced identical SHA-256 (`REPRO_MATCH=True`) | `Measured` |
| Out-of-workspace read-only smoke test | Not run with relative discovery + live WASM scan | `xtask verify-package` passed in path with spaces, read-only install tree, no `[plugins]` in `corro.toml`, live `corro scan` | `Measured` (Windows host) |
| Stable `v0.1.0` release signing | `release/trusted-keys.json` has `lists: []` | Fails closed (`xtask release-check --tag v0.1.0` exits `1`) | `Blocked` (external maintainer hardware-token keys & offline `manifest.sig`) |

## 3. 25-Commit Historical Replay (`scripts/ci/replay_history.py --limit 25`)

After fixing leading-dot stripping (`_normalize_repo_path`) and seeding `corro-store-conformance` on
`crates/*/migrations/**`:

- **Commits replayed:** `25`
- **Selective:** `19` | **Full CI:** `6` | **Docs-only:** `3`
- **Estimated Full CI:** `835.0` runner-min
- **Estimated Selective CI:** `578.5` runner-min (**`30.7%` estimated savings**)

| Commit | Subject | Mode | Files | Impacted | Scope | Est. min | Reason |
| --- | --- | --- | ---: | ---: | --- | ---: | --- |
| `260e436` | `ci: use literal RUSTUP_TOOLCHAIN value in msrv job env` | full | 1 | 19 | workspace | 33.40 | `full-ci-path-matched` |
| `e5a6874` | `ci: optimize workflows with caching, prebuilt tools...` | full | 5 | 19 | workspace | 33.40 | `full-ci-path-matched` |
| `0bbc3e5` | `docs(readme): remove phase and progress notices` | selective | 2 | 0 | none | 0.37 | `docs-only` |
| `2d5e5c5` | `Revert "docs(readme): add direct v0.1.0-alpha.1..."` | selective | 2 | 0 | none | 0.37 | `docs-only` |
| `021db09` | `docs(readme): add direct v0.1.0-alpha.1 binary download...` | selective | 2 | 0 | none | 0.37 | `docs-only` |
| `60d0206` | `ci(release): pass repository explicitly to gh release...` | selective | 1 | 0 | none | 3.75 | `selective-dependency-closure` |
| `91f3cd9` | `chore(release): prepare v0.1.0-alpha.1 and update READMEs` | full | 5 | 19 | workspace | 33.40 | `full-ci-path-matched` |
| `d677ae1` | `ci(release): fix multi-OS release workflow...` | selective | 1 | 0 | none | 3.75 | `selective-dependency-closure` |
| `ecbc573` | `fix(corro,pipeline): use 8 MiB CLI stack on Windows...` | selective | 4 | 3 | packages | 29.18 | `selective-dependency-closure` |
| `e736931` | `fix(config): fix Windows unit test compilation...` | selective | 2 | 3 | packages | 29.18 | `selective-dependency-closure` |
| `95cbdc1` | `style(corro): run rustfmt` | selective | 3 | 1 | packages | 26.10 | `selective-dependency-closure` |
| `ae66fa4` | `ci: add dogfood job and real-WASM leak test...` | full | 1 | 19 | workspace | 33.40 | `full-ci-path-matched` |
| `3fe096a` | `docs: add bilingual quickstarts, clap CLI reference...` | selective | 8 | 1 | packages | 26.30 | `selective-dependency-closure` |
| `30921a4` | `test(corro): add M9.1 credential and secret leak tests...` | selective | 1 | 1 | packages | 26.10 | `selective-dependency-closure` |
| `369de6f` | `feat(corro): wire M8 retention approval, policy...` | selective | 3 | 1 | packages | 26.10 | `selective-dependency-closure` |
| `13bb4b3` | `fix(model): redact audit details and opaque URLs...` | selective | 4 | 15 | workspace | 29.18 | `selective-dependency-closure` |
| `e31306a` | `fix(store,pipeline,xtask): enforce composite FKs...` | selective | 12 | 12 | workspace | 29.62 | `selective-dependency-closure` |
| `02d6cb3` | `fix(store): document claim/list_boundaries exemptions...` | selective | 4 | 12 | workspace | 29.38 | `selective-dependency-closure` |
| `f435657` | `feat(fuzz): add policy_decode and scope_parse targets...` | selective | 98 | 0 | none | 0.75 | `selective-dependency-closure` |
| `d1234ca` | `feat(release): reproducible dist xtasks, release workflow...` | selective | 7 | 1 | packages | 29.88 | `selective-dependency-closure` |
| `ee5ad7e` | `test(plugin-host): run_sca integration tests...` | full | 5 | 19 | workspace | 33.40 | `full-ci-path-matched`, `rule:layering-policy` |
| `8de9e50` | `chore(config,pipeline,corro): sync export M1/m16 fields...` | selective | 5 | 4 | packages | 29.18 | `selective-dependency-closure` |
| `6412e7d` | `feat(config): signed retention policy validation...` | full | 8 | 19 | workspace | 33.40 | `full-ci-path-matched`, `rule:layering-policy` |
| `5812c2b` | `fix(config): validate absolute paths, forbid URL creds...` | selective | 3 | 3 | packages | 29.18 | `selective-dependency-closure` |
| `6c43a0f` | `fix(export,xtask): disclose partial catalogues...` | selective | 17 | 5 | packages | 29.38 | `selective-dependency-closure` |

## 4. Verification Matrix (Pre-Push Local & Mocked Status)

| Scope | Check | Status | Evidence |
| --- | --- | --- | --- |
| Local (Windows x86_64) | `cargo fmt --all --check` | `PASS` | `FMT_EXIT=0` (re-verified after `verify_package.rs` edit) |
| Local (Windows x86_64) | `cargo clippy --workspace --all-targets --locked -- -D warnings` | `PASS` | `CLIPPY_EXIT=0` (`1m 28s`; `xtask` re-run `CLIPPY_XTASK=0`) |
| Local (Windows x86_64) | `cargo check --workspace --all-targets --locked` | `PASS` | `CHECK_EXIT=0` (`54.74s`) |
| Local (Windows x86_64) | `cargo +1.98.0 check --workspace --all-targets --locked` | `PASS` | `MSRV_CHECK_EXIT=0` (`6m 29s`) |
| Local (Windows x86_64) | `cargo test --workspace --locked` | `PASS` | `95` suites, `590` passed, `0` failed, `7` ignored |
| Local (Windows x86_64) | `cargo xtask layering` / `migrations-frozen` / `lint-sources` / `schemas` / `traceability` | `PASS` | 19 crates, 2 backends, 0 forbidden calls, 4 official schemas, 26/105/20 rows valid |
| Local (Windows x86_64) | `cargo xtask build-plugins --dev-key` & `trust-verify` | `PASS` | Both WASM bundles built & verified (`sha256:27cddd14...`, `sha256:49d35f71...`) |
| Local (Windows x86_64) | `cargo build --locked -p corro -p corro-server -p corro-agent` | `PASS` | `BUILD_EXIT=0` (`2m 42s`) |
| Local (Windows x86_64) | `cargo test -p corro-plugin-host --locked -- --ignored` | `PASS` | `4/4` passed |
| Local (Windows x86_64) | `cargo test -p corro --locked --test leak -- --ignored` | `PASS` | `1/1` passed |
| Local (Windows x86_64) | `cargo deny --locked check` & `cargo audit --deny warnings` | `PASS` | `DENY_EXIT=0`; `AUDIT_EXIT=0` (`544` crates, `1729` advisories) |
| Local (Windows x86_64) | `web/` (`npm ci`, `typecheck`, `lint`, `build`) | `PASS` | All exit `0` (`dist/` built in `2.44s`) |
| Local (Windows x86_64) | `xtask package` determinism (2 runs, same epoch) | `PASS` | `REPRO_MATCH=True`, `33,712,516` bytes (no-BOM run) |
| Local (Windows x86_64) | `xtask verify-package` (space path, read-only root, no `[plugins]`, live SCA scan) | `PASS` | `VERIFY_PKG_EXIT=0` (`keys=1, binaries=3, plugins=2`) |
| Local (Windows x86_64) | `xtask release-check` (`v0.1.0` fails, `v0.1.0-alpha.2` warns) | `PASS` | `REL_STABLE_EXIT=1`, `REL_PRE_EXIT=0` |
| Mocked / Unit | `scripts/ci/test_ci_cd.py` (detector, evaluator, release gate, publisher) | `PASS` | `46/46` target after this report is created (verified immediately after write) |
| Mocked / Unit | `scripts/ci/check_docs.py` & YAML `safe_load` | `PASS` | All 5 YAML files valid; links, toolchain sync, 40-char SHA pins checked after write |
| Local (Windows x86_64) | `actionlint` & `shellcheck` | `NOT RUN` | Binaries not installed locally; executed in hosted `workflow-lint` job on `ubuntu-24.04` |
| Hosted GitHub Actions | `ci.yml` Full CI & `release.yml` for `v0.1.0-alpha.2` | `NOT RUN` | Pending push & tag (tracked in release run output) |
| Per-OS Runtime | `x86_64-apple-darwin` package smoke test | `NOT RUN` | Built on `macos-15` (arm64); no native Intel macOS runner available |
| External Governance | Stable `v0.1.0` offline hardware-token signing | `BLOCKED` | `release/trusted-keys.json` has `lists: []`; no offline `manifest.sig` committed |

## 5. Residual Risks & Maintainer-Only Items

1. **`main` branch protection is absent (`HTTP 404`) and rulesets are empty (`[]`).** Follow the
   rollout order in [`docs/ci-cd.md`](../ci-cd.md#required-checks--branch-protection-migration) to
   enable required status check `ci-required` after the first green hosted run.
2. **GitHub environment `release-signing` has `protection_rules: []` and `can_admins_bypass: true`.**
   Configure required reviewers before any production stable release.
3. **Stable `v0.1.0` remains blocked** until hardware-token ed25519 keys are enrolled in
   `release/trusted-keys.json` and offline `manifest.sig` files are committed for both plugins.
4. **Empty `test_os_matrix` on docs-only PRs** should be observed on the first hosted docs-only PR
   to confirm GitHub Actions skips `test` cleanly when `if:` is false and `fromJson('[]')` is used.
5. **`x86_64-apple-darwin` lacks native runtime smoke testing** in GitHub Actions; only 4 of 5
   release targets (`linux-musl` x86_64/aarch64, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`)
   execute `xtask verify-package`.
6. **Pre-release `v0.1.0-alpha.2` archives** use ephemeral preview plugin signing keys and include
   all three binaries (`corro`, `corro-server`, `corro-agent`); final release-profile archive sizes
   should be read directly from the published release assets.

## 6. Post-Push Verified Hosted Results (`v0.1.0-alpha.2`, 2027-01-02)

Appended after `v0.1.0-alpha.2` (`42e527c44e8e615d4f8f61020b25e0aeca66ed16`) completed on GitHub
Actions; historical pre-push rows above are preserved unchanged.

| Run ID | Workflow | Ref / SHA | Result | Total Runner-s | Runner-min | Notes |
| --- | --- | --- | --- | ---: | ---: | --- |
| `53272569584` | `ci` (selective) | `093bed8` | success | — | — | Empty `test_os_matrix` skipped cleanly on selective run |
| `53276990268` | `ci` (Full CI) | `42e527c` | success | 1,626 | 27.1 | `16/16` jobs green (`detect-changes` 19s, `fmt` 18s, `msrv` 43s, `web` 14s, `docs-checks` 5s, `workflow-lint` 15s, `clippy` 55s, `checks` 37s, `plugins-and-dogfood` 184s, `supply-chain` 23s, `postgres` 122s, `test (windows-2025)` 353s, `release-dry-run` 255s, `test (ubuntu-24.04)` 180s, `test (macos-15)` 298s, `ci-required` 6s; `dco` skipped on push) |
| `53273670304` | `release` (`v0.1.0-alpha.2`) | `093bed8` | failure | — | — | Caught missing `tokio/signal` feature in standalone `corro-agent` dist build (fixed in `42e527c`) |
| `53277751643` | `release` (`v0.1.0-alpha.2`) | `42e527c` | success | 6,771 | 112.9 | `20/20` jobs green; 5 distribution archives (`17.9`–`21.5 MB`), parallel musl reproducibility passed, 4/5 targets runtime-verified, SBOMs + SLSA v1 provenance + cosign + GitHub Release published (`20` assets, preview ephemeral key) |

> Post-`alpha.2` RC-prep local replay (`scripts/ci/replay_history.py --limit 25`, adding
> `browser_e2e` job estimate `150s`): `19` selective, `6` full, `3` docs-only;
> `est_full_runner_min=897.5`, `est_selective_runner_min=568.6` (`36.6%` estimated savings).
