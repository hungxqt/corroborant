# Post-Alpha.2 Stabilization, Hardening & Release Candidate Readiness Final Report

- **Repository:** `https://github.com/hungxqt/corroborant`
- **Date:** 2027-01-02
- **Baseline commit:** `42e527c44e8e615d4f8f61020b25e0aeca66ed16` (`main`, `v0.1.0-alpha.2`)
- **Working-tree source fingerprint:** `75cb61c4afa55f287cdee6275085e84141cf1cdcfb6564134016fe47d36a9743` (`639` tracked + non-ignored untracked files; excludes `target/`, `web/node_modules/`, `web/dist/`, `__pycache__/`, and the 6 RC report/progress docs)
- **Status taxonomy:** `VERIFIED` | `MEASURED` | `ESTIMATED` | `NOT_RUN` | `BLOCKED` | `EXCLUDED`
- **Companion documents:** [rc-preparation-plan.md](../plans/rc-preparation-plan.md), [rc-progress.md](../plans/rc-progress.md), [rc-findings.md](rc-findings.md), [rc-verification.md](rc-verification.md), [rc-performance.md](rc-performance.md), [rc-readiness.md](rc-readiness.md), [ADR 0009](../decisions/0009-release-channel-and-signing-policy.md).

---

## 1. Executive Summary

All feasible local engineering milestones (`M0`–`M10`) for Post-Alpha.2 stabilization and Release Candidate preparation are complete inside the uncommitted working tree at `HEAD = 42e527c44e8e615d4f8f61020b25e0aeca66ed16`. Zero commits, pushes, merges, tags, releases, or external GitHub mutations were performed.

- **All `13` in-scope code/CI/release/ops findings fixed (`RC-F01`–`RC-F12`, `RC-F15`)**, including: unified strict SemVer release channel policy (`alpha`/`beta`/`rc`/`stable` with fail-closed `rc`/`stable` signing), authentic GitHub REST draft-404 pagination and mandatory post-upload digest verification in `publish_release.py`, Bash 3.2 `set -u` empty-array fix in `release.yml`, standalone per-binary CI builds, hosted PG16 Playwright `browser-e2e` job (verified locally on Chromium, Firefox, and WebKit), 5-target binary header checks + `--static-only` in `verify-package`, complete workspace CycloneDX 1.7 + SPDX 2.3 SBOM (`cargo xtask sbom-bundle`), SQL keyset pagination (`Store::list_findings_page`, conformance case #28, `3.59x`–`4.14x` faster `10k` `p50` latency), and non-superuser `corro_backup` PG16 + Windows DACL-enforced SQLite backup/restore rehearsals.
- **Final local regression sweep green:** `task-4950` (`21/21` Rust gates `exit 0`, `95` suites, `593` passed, `0` failed, `7` ignored with `6/7` verified in `task-4876`), `task-4951` (`50/50` Python CI tests, YAML `5/5`, `node --check`).
- **Release Candidate (`v0.1.0-rc.1`) and Stable (`v0.1.0`) remain honestly `BLOCKED`** by external maintainer prerequisites (`RC-F13`): unenrolled hardware-token trust root (`release/trusted-keys.json` has `lists: []`), absent offline plugin `manifest.sig` files, absent `main` branch protection, unconfigured `release-signing` reviewer protection rules, two-maintainer human review on `crates/corro-kernel/`, and hosted CI execution of the new Post-Alpha.2 diff.
- **Recommended next version right now:** **`v0.1.0-alpha.3`** (after committing/pushing Post-Alpha.2 and verifying green hosted Full CI) while `RC-F13` remains unenrolled; promote to **`v0.1.0-rc.1`** once Table G blockers clear.

## 2. Baseline Commit & Current Source Fingerprint

- Branch: `main` (`origin/main` at `42e527c44e8e615d4f8f61020b25e0aeca66ed16`, released `v0.1.0-alpha.2`).
- Workspace budget: `19` crates, `3/4` binaries (`corro`, `corro-server`, `corro-agent`), `6/12` frozen SQL migrations per backend (`0001`–`0006`, untouched), `30/40` configuration keys.
- Active edits: uncommitted working tree only; zero changes to frozen migrations `0001`–`0006` or historical P5 documents (`docs/reports/p5-*.md`, `docs/plans/p5-*.md`).
- Deterministic SHA-256 source fingerprint: `75cb61c4afa55f287cdee6275085e84141cf1cdcfb6564134016fe47d36a9743` (`639` files).

## 3. Changes Since `v0.1.0-alpha.2`

- **Policy & trust root:** `arch/release-channel-vectors.json` (27 shared vectors), `docs/decisions/0009-release-channel-and-signing-policy.md`, `xtask/Cargo.toml` (`semver` workspace dep; 1-line `Cargo.lock` diff), `xtask/src/release_check.rs`, `xtask/src/main.rs` (`release-classify`, `sbom-bundle`), `scripts/ci/release_policy.py`.
- **Publishing & exact-SHA CI verifier:** `scripts/ci/publish_release.py`, `scripts/ci/verify_release_ci.py`, `scripts/ci/test_ci_cd.py` (`50` tests).
- **CI/CD & Browser E2E:** `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `arch/ci-dependencies.toml`, `arch/ci-plan.schema.json`, `scripts/ci/{detect_changes,evaluate_required,replay_history}.py`, `scripts/e2e/run-pg-stack.mjs`, `web/e2e/console.spec.ts`.
- **Packaging & SBOM:** `xtask/src/sbom.rs`, `xtask/src/lib.rs`, `xtask/src/verify_package.rs`.
- **Store pagination & perf:** `crates/corro-store/src/lib.rs`, `crates/corro-store-sqlite/src/{lib,read}.rs`, `crates/corro-store-postgres/src/{lib,read}.rs`, `crates/corro-store-conformance/src/lib.rs` (case #28), `crates/corro-server/src/routes.rs`, `crates/corro-store-sqlite/tests/perf_bench.rs`, `scripts/bench/k6-local.js`.
- **Claim corpus telemetry:** `crates/corro-kernel/tests/claim_corpus.rs` (`CLAIM_CORPUS_REPORT_JSON`).
- **Docs:** `docs/ci-cd.md`, `docs/decisions/README.md`, `docs/reference/operations.md`, `docs/reports/ci-cd-optimization.md` §6, `docs/reports/traceability.md`, `release/README.md`, plus RC plan/progress/report docs.

## 4. Findings & Root Causes (Table A)

See full details in [rc-findings.md](rc-findings.md).

| ID | Severity | Root Cause | Remediation | Test | Status |
| --- | --- | --- | --- | --- | --- |
| RC-F01 | HIGH | 4 divergent tag parsers; `"-"` substring matched `+build-1` and allowed dev-key for `rc`; silent `Cargo.toml` errors | Shared 27-vector `arch/release-channel-vectors.json`, `semver` in `xtask`, `scripts/ci/release_policy.py`, fail-closed `rc`/`stable` policy | `xtask release_check` (16 fixture tests + 27 vectors), `test_shared_release_channel_vectors_match_python` | `FIXED` |
| RC-F02 | HIGH | `ci.yml` `release-dry-run` checked `v0.1.0` against `0.1.0-alpha.2` (version mismatch masked signing gate) | Replaced with `cargo test -p xtask --locked release_check` using version-matched isolated fixtures | `xtask` unit tests (`35/35`, `task-4950`) | `FIXED` |
| RC-F03 | HIGH | Publisher skipped post-upload digest verification, missed tag-404/429/unexpected assets, lacked draft-404 fallback | Fail-closed tag check, HTTP classing, `.sigstore.json` `cosign` resume, `GET /releases?per_page=100` draft fallback, post-upload size+SHA-256 verify | `PublishReleaseTests` (`task-4951`, `50/50`) | `FIXED` |
| RC-F04 | HIGH | Unified `cargo build -p corro -p corro-server -p corro-agent` masked standalone missing features | Separate `cargo build --locked -p <pkg> --bin <pkg>` in CI | `task-4950` (3/3 debug) & M5 (3/3 release) | `FIXED` |
| RC-F05 | HIGH | `verify_release_ci.py` lacked pagination, `total_count`, `path` check, rerun precedence, and new required jobs | Added `_fetch_paginated`, `total_count` guard, `run["path"]` filter, `(run_attempt, id)` rerun pick, `browser-e2e`/`docs-checks`/`workflow-lint` | `test_verify_full_ci_paginates_filters_path_and_prefers_passing_rerun` (`task-4951`) | `FIXED` |
| RC-F06 | MEDIUM | Local-only Docker E2E runner, unguarded `DROP DATABASE`, 2 findings, 15 checks, no CI job | Added `CORRO_PG_MODE=docker\|direct`, `^corro_e2e` guard, 30 findings, 23 checks, CI `browser-e2e` job | Live PG16 E2E `task-4830`: `chromium=0`, `firefox=0`, `webkit=0` | `FIXED` |
| RC-F07 | HIGH | `verify-package` lacked ELF/Mach-O/PE checks, `--static-only`, and 3-binary Unicode+space smoke tests | Added `check_binary_arch` (5 targets), `--static-only`, smoke tests for `corro`/`corro-server`/`corro-agent`; wired `release.yml` | `task-4864`: full `PASS`, `--static-only` `PASS_STATIC` | `FIXED` |
| RC-F08 | HIGH | `release.yml` SBOM scanned only `crates/corro/Cargo.toml` | Added `cargo xtask sbom-bundle` (workspace + plugins + `web/` non-dev) in `release.yml` & `ci.yml` | `SBOM_CDX_COUNT=489 SBOM_SPDX_PKGS=490 MISSING=[] LEAKED=[]` | `FIXED` |
| RC-F09 | HIGH | `perf_bench.rs` timed in-memory `Vec::iter()` instead of SQLite | Rewrote with direct SQL cold/warm queries + `std::hint::black_box` | Release `perf_bench` (`1.66s`) + 5 `EXPLAIN QUERY PLAN` | `FIXED` |
| RC-F10 | HIGH | `routes.rs::list_findings` looped engagements & sorted in memory | Added `Store::list_findings_page` (SQLite + PG + conformance #28), wired `list_findings` (no migration edits) | PG16 `28/28` (`task-4852`), SQLite `28/28` (`task-4950`), `k6` `3.59x`–`4.14x` `p50` | `FIXED` |
| RC-F11 | MEDIUM | `k6-local.js` mixed health/401/findings in one metric over 23s | Upgraded to tagged endpoints, configurable scenarios, JSON checks, loopback guard, `summaryTrendStats` | `node --check` (`task-4951`), 6 `k6 v2.3.0` runs | `FIXED` |
| RC-F12 | MEDIUM | `operations.md` lacked verified `corro_backup` SQL grants and rehearsal | Rehearsed non-superuser `corro_backup` PG16 + SQLite DACL-enforced restore; updated runbook | `PG_CORRO_BACKUP_REHEARSAL=PASS` (`20,010ms`); SQLite `5`+`14` links ok | `FIXED` |
| RC-F13 | BLOCKED | External trust root, offline signatures, branch protection, `release-signing` reviewers, 2-maintainer kernel review | Documented exact ceremony & checklist; fail closed in `release-check` | `release-check --tag v0.1.0` & `v0.1.0-rc.1` fail closed | `BLOCKED` |
| RC-F14 | MEDIUM | `boundary_summary`/`review_queue` engagement loops; missing `(boundary_id, priority_score DESC, id ASC)` index; `corro-engine-static` not wired into `corro scan` CLI | Deferred to preserve `6/12` frozen migrations & `alpha.2` compatibility | `EXPLAIN ANALYZE` (`9.432ms`); `static_wasm` verified in `task-4876` | `OPEN / DEFERRED` |
| RC-F15 | HIGH | Empty `"${extra[@]}"` under `set -u` crashes macOS Bash 3.2.57 in `release.yml` | Explicit `if/else` in `verify-packages` and `${extra[@]+"${extra[@]}"}` in `build-plugin` | YAML `5/5` (`task-4951`); hosted `macos-15` run `NOT_RUN` | `FIXED` |

## 5. P5 Finding Revalidation (`P5-F01`–`P5-F44`)

All `44` findings in [p5-review-findings.md](p5-review-findings.md) (`10` CRITICAL `P5-F01`–`P5-F10`, `18` HIGH `P5-F11`–`P5-F25`, `P5-F35`–`P5-F36`, plus `16` MEDIUM/LOW including `P5-F44`) were reconciled against `42e527c` and Post-Alpha.2 edits:
- **Zero regressions** found in `P5-F01`–`P5-F08` (kernel/auth/mTLS/RLS/evidence/tombstone/update verification), `P5-F11`–`P5-F25`, or `P5-F27`–`P5-F43`.
- **Re-hardened since `P5`:** `P5-F09` (CI now adds `browser-e2e` and standalone builds), `P5-F10` (release now adds ADR 0009 policy, `sbom-bundle`, `verify-package` 5-target headers + `--static-only`, draft-404 publisher fix, Bash 3.2 fix), `P5-F26` (Playwright expanded from `15` Chrome checks to `23` checks across Chromium/Firefox/WebKit), `P5-F42` (`k6-local.js` strict loopback guard retained + tagged endpoints), `P5-F44` (`operations.md` upgraded from generic `<backup-role>` to rehearsed non-superuser `corro_backup`).
- **`alpha.2` incident regression prevention:**
  - Unix Clippy (`d91757b`): `cargo clippy --workspace --all-targets --locked -- -D warnings` `exit 0`.
  - `actionlint` / ShellCheck (`d91757b`, `88a2924`): run in hosted `workflow-lint` (local Windows `NOT_RUN`); `RC-F15` proactively fixes Bash 3.2 `set -u`.
  - `p4_fleet_mtls` clock isolation (`88a2924`), sorted release assets & digest conflict test (`093bed8`): preserved and verified in `task-4950` / `task-4951`.
  - Standalone `corro-agent` `tokio/signal` feature (`42e527c`): guarded permanently by separate `cargo build --locked -p <pkg> --bin <pkg>` commands in CI (`RC-F04`).

## 6. Security Governance

- Defensive scope strictly preserved; **`C16b`** (active offensive recon, scanning, exploits, payloads, credential theft, evasion) remains **`EXCLUDED`**.
- `INV-71`: Governance gate record/flag validation (`counsel_reviewed = false` refused) verified in `tests/p3.rs`; external real legal counsel review applies only to excluded offensive `C16b`.
- `INV-77a` (canary rollout, downgrade refusal, pause/resume, strict Ed25519 manifest + rotation verification): `VERIFIED` via code/tests; **`INV-77b`** (production hardware-token trust root & offline signatures): **`BLOCKED`**.
- `unsafe_code = "forbid"`, zero `unwrap`/`expect`/`todo`/`unimplemented`/`dbg` in product sources (`cargo xtask lint-sources` `exit 0`), `cargo deny` & `cargo audit` `exit 0`.

## 7. Release Policy Changes

Per [ADR 0009](../decisions/0009-release-channel-and-signing-policy.md), `arch/release-channel-vectors.json` defines `27` canonical SemVer test vectors shared by `xtask/src/release_check.rs` and `scripts/ci/release_policy.py`:
- `alpha` / `beta`: preview signing allowed only when `release/trusted-keys.json` has `lists: []`, with explicit non-production warning.
- `rc` / `stable`: require enrolled non-empty hardware-token trust root, offline `manifest.sig` for both plugins, and retention policy signature if distributed; zero `--dev-key` fallback.
- Build metadata with hyphens (e.g., `v0.1.0+build-1`) classifies strictly as `stable`; unknown channels and malformed/missing `Cargo.toml` versions fail closed.

## 8. Publisher Verification

`scripts/ci/publish_release.py` implements draft-first atomic release publication:
1. Classify tag via `release_policy.py` and verify local inventory SHA-256 + byte sizes.
2. Verify remote tag exists (404 fails closed) and points to `--expected-sha` (lightweight and annotated tags).
3. Look up release via `GET /releases/tags/{tag}`; on HTTP `404` (normal GitHub REST behavior for unpublished drafts), paginate `GET /releases?per_page=100` matching `tag_name` (failing closed on `>1` duplicate match).
4. Reject unexpected remote assets, duplicate names, size mismatches, or digest mismatches; reuse valid remote `.sigstore.json` bundles on resume after verifying via `cosign verify-blob` with expected OIDC identity/issuer (handling Sigstore non-determinism).
5. Upload only missing assets, re-fetch `GET /releases/{release_id}`, verify every remote asset's filename, size, and SHA-256 digest, and only then flip `--draft=false`.
6. Classify HTTP `401`, `403`, `404`, `429`, and `5xx` explicitly.

## 9. CI/CD Correctness (Table C)

| Workflow | Trigger | Jobs Executed | Duration | Cache Results | Verification Status |
| --- | --- | --- | --- | --- | --- |
| `ci.yml` (`53276990268`, historical `42e527c`) | `push` `main` | `16/16` green (`dco` skipped on push) | `1,626s` (`27.1` runner-min) | `Swatinem/rust-cache` restored in `2–13s` (baseline audit) | `VERIFIED` (historical `alpha.2`) |
| `release.yml` (`53277751643`, historical `42e527c`) | `tag` `v0.1.0-alpha.2` | `20/20` green (5 targets, repro, 4/5 verify, SBOM, SLSA, cosign) | `6,771s` (`112.9` runner-min) | Separate `v1-release` / `v1-release-deps` namespaces | `VERIFIED` (historical `alpha.2`) |
| `ci.yml` (Post-Alpha.2 uncommitted) | `PR` / `push` / `dispatch` | Adds `browser-e2e`, standalone builds, `sbom-bundle`, `--static-only`, `release_check` fixture tests | `NOT_RUN` (hosted) | Unchanged trust-separated `prefix-key` namespaces | `NOT_RUN` (local `50/50` Python + `5/5` YAML `VERIFIED`) |
| `release.yml` (Post-Alpha.2 uncommitted) | `tag` `v*` | Adds `release_policy.py`, `--verify-crypto`, `sbom-bundle`, `verify-packages` `5/5` (`x86_64-apple-darwin` `--static-only`), `COSIGN_CERT_*`, Bash 3.2 fix (`RC-F15`) | `NOT_RUN` (hosted) | Unchanged `v1-release` / `v1-release-deps` | `NOT_RUN` (local dry-run/YAML `VERIFIED`) |
| `fuzz-nightly.yml` / `sync-nightly.yml` | `schedule` / `dispatch` | Unchanged (`13 × 3600s` fuzz; 3-retry advisory sync) | `NOT_RUN` (this session) | `save-if: matrix.target == 'canon_decode'` | `NOT_RUN` |

## 10. CI/CD Performance

`python scripts/ci/replay_history.py --limit 25` (including new `browser_e2e` job estimate `150s`):
- `commits_replayed=25` (`19` selective, `6` full, `3` docs-only).
- `est_full_runner_min=897.5`, `est_selective_runner_min=568.6` (**`36.6%` `ESTIMATED` savings**).
- Note: These are model-based `ESTIMATED` savings from historical commit diffs, not measured hosted billing savings on the Post-Alpha.2 workflow.

## 11. Browser E2E

Refactored `scripts/e2e/run-pg-stack.mjs` (`CORRO_PG_MODE=docker|direct`, loopback + `^corro_e2e` guard, 30 realistic seeded findings with Unicode, long text, `"fixed"` remediation, and XSS-safe literal comment) and expanded `web/e2e/console.spec.ts` to `23` checks (auth, expired `401`, cross-tenant `403`, dashboard, projects, findings pagination parity, filtering, sorting, evidence, audit, reports, SLA, fleet, incidents, sync, empty/error states, network interruption recovery, read-only assertion, Tab/Escape focus, `768x1024` & `320x700` zero overflow).
- `web/` `typecheck`, `lint`, `build`: `VERIFIED` (`exit 0`).
- Live PG16 E2E (`task-4830`): `chromium=0`, `firefox=0`, `webkit=0` (**`23 checks, 0 page errors, 0 mutating requests` each**).
- Hosted `ubuntu-24.04` `browser-e2e` CI job: `NOT_RUN` until pushed.

## 12. Platform Compatibility (Table D)

| Product | Target | Build | Runtime | Package | Reproducibility | Signing |
| --- | --- | --- | --- | --- | --- | --- |
| `corro`, `corro-server`, `corro-agent` | `x86_64-pc-windows-msvc` | `VERIFIED` (Post-Alpha.2 debug + release standalone) | `VERIFIED` (M5 smoke + M7 + M9) | `VERIFIED` (`22,327,577` B zip, full `PASS`) | `VERIFIED` (`REPRO_MATCH=True`, `sha256:ea18ca9a...`) | Preview (`alpha.2`); prod `BLOCKED` |
| `corro`, `corro-server`, `corro-agent` | `x86_64-unknown-linux-musl` | `VERIFIED` (`alpha.2` `53277751643`) | `VERIFIED` (`alpha.2`); Post-Alpha.2 `NOT_RUN` | `VERIFIED` (`alpha.2`) | `VERIFIED` (`alpha.2` parallel rebuild) | Preview (`alpha.2`); prod `BLOCKED` |
| `corro`, `corro-server`, `corro-agent` | `aarch64-unknown-linux-musl` | `VERIFIED` (`alpha.2` `53277751643`) | `VERIFIED` (`alpha.2`); Post-Alpha.2 `NOT_RUN` | `VERIFIED` (`alpha.2`) | `VERIFIED` (`alpha.2` parallel rebuild) | Preview (`alpha.2`); prod `BLOCKED` |
| `corro`, `corro-server`, `corro-agent` | `aarch64-apple-darwin` | `VERIFIED` (`alpha.2` `53277751643`) | `VERIFIED` (`alpha.2`); Post-Alpha.2 `NOT_RUN` | `VERIFIED` (`alpha.2`; `RC-F15` fixes Bash 3.2) | `NOT_RUN` (non-musl target) | Preview (`alpha.2`); prod `BLOCKED` |
| `corro`, `corro-server`, `corro-agent` | `x86_64-apple-darwin` | `VERIFIED` (`alpha.2` `53277751643`) | `NOT_RUN` (no native Intel runner) | `--static-only` Mach-O/archive wired (`RC-F07`) | `NOT_RUN` | Preview (`alpha.2`); prod `BLOCKED` |
| `corro-engine-sca`, `corro-engine-static` | `wasm32-wasip2` | `VERIFIED` (`task-4864`) | `VERIFIED` (`task-4876`, `4/4` + leak `1/1`) | Bundled & `trust-verify` `PASS` | `VERIFIED` (reproducible plugin build) | Dev key locally; prod `BLOCKED` |

## 13. Package Verification

`cargo xtask verify-package` checks `SHA256SUMS`, strict archive allowlist, ELF/Mach-O/PE magic & CPU type across all 5 target triples, `trusted-keys.json` + both plugin signatures, SBOM JSON validity, `web/index.html`, and (unless `--static-only`) out-of-workspace read-only smoke tests under a Unicode + space path for `corro` (`--version`, `--help`, `exit-codes`, `init`, `aup show`, `config check`, `engagement`, `scan`), `corro-server` (`--version`, `--help`, invalid-config exit `2`), and `corro-agent` (`--version`, `--help`, missing-state exit `2`, `verify-update` valid `0` / downgrade `5` / tampered `5`).
- Verified unified release archive size (`x86_64-pc-windows-msvc`): **`22,327,577` bytes (`21.29 MiB`)**. Unified archive retained over split archives (full breakdown in [rc-performance.md](rc-performance.md) §4).

## 14. SBOM Coverage

`cargo xtask sbom-bundle --out <dir>` (`xtask/src/sbom.rs`) emits deterministic workspace CycloneDX 1.7 (`corroborant-workspace.cdx.json`, `194,339` B, `489` runtime components) and SPDX 2.3 (`corroborant-workspace.spdx.json`, `303,000` B, `490` packages) covering all 3 binaries, both WASM plugins, resolved Rust runtime dependencies (excluding `xtask` and dev deps), and `web/package-lock.json` non-dev npm runtime deps.
- Verified required inclusions (`corro`, `corro-server`, `corro-agent`, `corro-engine-sca`, `corro-engine-static`, `axum`, `tonic`, `semver`, `wit-bindgen`, `react`, `react-dom`) and zero dev leakage (`proptest`, `vite`, `eslint`, `playwright-core`): `MISSING=[] LEAKED=[]`.

## 15. Performance Benchmarks (Table E)

Full Before/After tables, `EXPLAIN ANALYZE`, component sizes, and limitations in [rc-performance.md](rc-performance.md).

| Metric | Baseline (Before) | Current (After) | Difference | Environment | Limitations |
| --- | --- | --- | --- | --- | --- |
| SQLite `10k` keyset p2 warm avg (`perf_bench --release`) | `150.431 ms` (`full_read_sort`) | `14.247 ms` (`sql_p2_warm_avg`) | `10.56x` faster | Local Windows release (`1.66s`) | Single-host SQLite file |
| PG16 `1k load` throughput (`k6 v2.3.0`) | `82.37 req/s` | `104.79 req/s` | `+27.2%` | Win release server + Docker PG16 | Loopback 8 VUs, 28s |
| PG16 `10k load` `auth_findings_p1` `p50` / `p95` | `388.06` / `583.71 ms` | `108.03` / `362.98 ms` | `3.59x` faster `p50` | Win release server + Docker PG16 | No `(boundary_id, priority_score DESC, id ASC)` index yet (`RC-F14`) |
| PG16 `10k load` `auth_findings_p2` `p50` / `p95` | `386.08` / `663.86 ms` | `93.24` / `275.02 ms` | `4.14x` faster `p50` | Win release server + Docker PG16 | `p99` `NOT_RUN` in captured JSONs |
| PG16 `10k load` `auth_summary` `p50` / `p95` | `434.18` / `678.18 ms` | `364.86` / `784.71 ms` | `1.19x` `p50` (still N+1) | Win release server + Docker PG16 | Engagement loop open (`RC-F14`) |
| PG16 `10k stress` (24 VUs) throughput / RSS / CPU | `34.42 req/s`, `101.15 MB`, `35.41s` | `61.57 req/s`, `86.07 MB`, `22.30s` | `+78.9%` throughput, `-14.9%` RSS | Win release server + Docker PG16 | `2–4h` soak `NOT_RUN` |
| `100k`-link evidence incremental verify (`--release`) | `35.81s` (P5 `task-3801`) | `25.02s` (`task-4876`) | `1.43x` faster | Win release host | Ignored perf test |

## 16. Database Integrity

- Migrations `0001_p0.sql` through `0006_p5_hardening.sql` (`6/12` per backend) remain **100% frozen** (`cargo xtask migrations-frozen` `exit 0`).
- `corro-store-conformance` expanded from `27` to **`28` cases** (case #28 `"findings-page-keyset"`).
- SQLite `28/28` passed in `task-4950`; Docker PG16 `28/28` + RLS/pool-reuse/privileged-role/upgrade/checksum + `postgres_server_cross_tenant_http_isolation` passed in `task-4852`.

## 17. Backup / Restore

- **PostgreSQL 16 (`corro_backup`, `NOSUPERUSER BYPASSRLS SELECT`-only):** Rehearsal passed (`PG_CORRO_BACKUP_REHEARSAL=PASS elapsed_ms=20010`); `INSERT`/`DELETE` rejected (`42501`); `pg_dump` -> `pg_restore` -> idempotent `corro-server migrate` -> restarted `corro-server` confirmed `/audit/status` & `/evidence/<e>/status` `intact=true`, identical migration checksums (`6`), heads, blob SHA-256 (`3d2ec57f...`), hold (`1`), job (`1`), cross-tenant `403`, and RLS (`0` in `b2`, `1` in `b1`). Exact SQL documented in [operations.md](../reference/operations.md).
- **SQLite:** Plain copy refused fail-closed on Windows (`DACL permissions are too open: grants mask 0x1f01ff to SID S-1-5-18`, confirming [ADR 0007](../decisions/0007-windows-key-file-dacl.md)); after `icacls <key> /inheritance:r /grant:r "<DOMAIN>\<USER>:F"`, `evidence verify --full --anchor` (`5` links) and `audit verify --full` (`14` links) exited `0`.

## 18. Distributed Reliability

Verified via `corro-kernel --test p2` (`4/4 ok`, `0.80s`), `corro-server --test p2_routes` (`1/1 ok`, `0.78s`), `corro-server --test server_integration` (`4/4 ok`, `0.98s`), and PG16 conformance `28/28` (`task-4852`), covering concurrent job claims, leader lease fencing (`StoreError::Fenced`), optimistic concurrency, durable remote-write `unknown` journal, outbox retries, and atomic completions. Multi-host physical failover under packet loss remains `NOT_RUN` locally.

## 19. Rolling Upgrade Compatibility

- Schema stays at `6/12` migrations (`0001`–`0006`), ensuring **100% forward and backward schema compatibility with `v0.1.0-alpha.2`**.
- Note: Rolling upgrade against `v0.1.0-alpha.1` is `NOT_RUN` because `alpha.1` shipped a stub `corro-server`.

## 20. AI Evaluation Limitations

`cargo test -p corro-kernel --locked --test claim_corpus -- --nocapture` (`2/2 ok`, `0.45s`) emits deterministic `CLAIM_CORPUS_REPORT_JSON` (`schema: "corro.claim-corpus-report/v1"`, `mode: "synthetic-fixture-mechanics"`, `live_llm_evaluation: "NOT_RUN"`, `min_sufficient_samples: 5`):
- All `11` reported kinds (`claim-review`, `correlation-note`, `dynamic-analysis`, `exec-command`, `investigation-note`, `reachability`, `risk-summary`, `severity-change`, `static-analysis`, `threat-assessment`, `vex-justification`) carry `insufficient_sample: true` (`0`–`3` fixtures each; `exec-command` has `unsupported: 1, precision_bps: null`; `reachability` `tp:1 fp:1 precision_bps:5000`; `severity-change` `tp:1 fp:1 precision_bps:5000`).
- These fixtures prove **claim-gate mechanics only**, never production LLM accuracy.

## 21. Architecture Compliance

- `cargo xtask layering`: `19` crates checked, `0` violations (`3/4` binaries, `6/12` migrations/backend, `30/40` config keys).
- `cargo xtask migrations-frozen`: `2` backends checked, `0` changed.
- `cargo xtask lint-sources`: `0` forbidden calls in product sources.
- `cargo xtask schemas`: `4` documents valid against pinned official schemas.
- `cargo xtask traceability`: `26` capability rows, `105` invariant rows, `20` requirement rows valid.
- ADRs `0006` (`ring`), `0007` (Windows DACL), `0008` (self-hosted), and `0009` (release channel & signing policy) honored.

## 22. Full Regression Results (Table B)

See full per-gate breakdown in [rc-verification.md](rc-verification.md).

| Gate | Command | Before (`alpha.2`) | After (Post-Alpha.2) | Result | Evidence |
| --- | --- | --- | --- | --- | --- |
| Formatting | `cargo fmt --all --check` | PASS | `exit 0` (`8.5s`) | `VERIFIED` | `task-4950` |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS | `exit 0` (`67.7s`) | `VERIFIED` | `task-4950` |
| Check & MSRV `1.98.0` | `cargo check` / `rustup run 1.98.0 cargo check` | PASS | `exit 0` (`51.2s` / `75.0s`) | `VERIFIED` | `task-4950` |
| `xtask` governance (5/5) | `layering`, `migrations-frozen`, `lint-sources`, `schemas`, `traceability` | PASS | `5/5 exit 0` | `VERIFIED` | `task-4950` |
| Standalone binary builds | `cargo build --locked -p <pkg> --bin <pkg>` (x3) | Unified build only | `3/3 exit 0` (`1.5s`/`59.0s`/`19.5s`) | `VERIFIED` | `task-4950` |
| CLI config examples | `corro --config examples/config/<f> config check` (x5) | PASS | `5/5 exit 0` | `VERIFIED` | `task-4950` |
| Workspace tests | `cargo test --workspace --locked` | `590` passed, `7` ignored | **`95` suites, `593` passed, `0` failed, `7` ignored** | `VERIFIED` | `task-4950` (`postgres_rls` skipped w/o env) |
| CLI doc sync | `cargo test -p corro --locked --test cli_docs` | PASS | `1/1 ok` (`37.8s`) | `VERIFIED` | `task-4950` |
| Supply chain | `cargo deny --locked check` & `cargo audit --deny warnings` | PASS | `exit 0` (`25.0s` / `9.7s`, `544` crates) | `VERIFIED` | `task-4950` |
| Python CI / replay / JS / YAML | `unittest`, `replay_history.py`, `node --check`, `yaml.safe_load` | `46` Python tests | **`50/50`**, `36.6%` est., `exit 0`, `5/5` YAML | `VERIFIED` | `task-4951` |
| PG16 conformance & RLS | `postgres_rls` + `postgres_server_cross_tenant_http_isolation` | `27/27` | **`28/28` + HTTP isolation ok** | `VERIFIED` | `task-4852` |
| `actionlint` & `shellcheck` | Local Windows check | `NOT_RUN` | `NOT_RUN` (run in hosted `workflow-lint`) | `NOT_RUN` | Absent on Windows host |

### Release Gates (Table F)

| Gate | Valid Scenario | Invalid Scenario | Actual Result | Evidence |
| --- | --- | --- | --- | --- |
| Release channel classification | `v0.1.0-alpha.3`, `v0.1.0-beta.1`, `v0.1.0-rc.1`, `v0.1.0`, `v0.1.0+build-1` | `v0.1.0-foo.1`, `v01.0.0`, `v0.1.0-alpha.01`, missing `Cargo.toml` | Identical Rust & Python outputs on all `27` vectors | `xtask release_check` + `task-4951` |
| `rc` / `stable` signing gate | Populated valid trust root + both plugin sigs + retention sig (isolated fixture) | Empty/missing trust root, missing SCA/static sig, bad sig, dev key in `rc`/`stable`, version mismatch | Distinct refusal categories; zero dev-key fallback | `xtask release_check` (`16` fixture tests, `task-4950`) |
| Publisher integrity | Fresh draft, resume matching, `.sigstore.json` verified resume | Missing tag (404), duplicate draft, size/digest conflict, unexpected asset, post-upload mismatch, HTTP `429` | Refuses publish & preserves draft on any error | `PublishReleaseTests` (`task-4951`, `50/50`) |
| Package verification | Valid signed release archive (`verify-package` full & `--static-only`) | Tampered archive, wrong arch header, path traversal, downgrade/tampered agent update | Exits `0` valid, refuses invalid/downgrade (`5`) | `task-4864` (`VF=0`, `VS=0`) |

## 23. Ignored Test Reconciliation

`6/7` ignored tests executed separately and **passed** in `task-4876` (`corro-plugin-host --ignored` `4/4`, `corro --test leak --ignored` `1/1` `47.64s`, `corro-kernel --release --test evidence` `100k` `1/1` `25.02s`). The `7th` (`corro-advisory::tests::sync_nightly::nightly_sync_default_urls_over_https`) requires live external HTTPS and remains `NOT_RUN / BLOCKED` outside `sync-nightly.yml`. Full table in [rc-verification.md](rc-verification.md) §3.

## 24. Remaining Technical Debt

- `RC-F14`: (a) `routes.rs::boundary_summary` and `review_queue` engagement loops (`auth_summary p95=784.71ms` at `10k` load); (b) missing composite index `(boundary_id, priority_score DESC, id ASC)` (add in future forward-only `0007` migration); (c) `corro-engine-static` runs via `StaticAnalyzer` in `corro-plugin-host` tests rather than `corro scan` CLI subcommands.
- `k6` `p99` capture on next run, `100k` PG16 dataset, and 2–4h soak test (`NOT_RUN`).
- Native `x86_64-apple-darwin` Intel macOS runner absent (`--static-only` used instead).

## 25. Remaining External Blockers (Table G)

| Blocker | Owner | Scope | Exact Resolution Steps |
| --- | --- | --- | --- |
| `release/trusted-keys.json` empty (`INV-77b`) | Maintainer(s) | `v0.1.0-rc.1`, `v0.1.0` | Generate hardware-token Ed25519 key(s), commit genesis `sequence: 1` per [release/README.md](../../release/README.md) |
| Offline plugin `manifest.sig` & retention policy sig | Maintainer(s) | `v0.1.0-rc.1`, `v0.1.0` | Run `cargo xtask build-plugins`, sign printed `corro.plugin-manifest.v1` digests offline, commit `release/plugins/*/manifest.sig` (+ `default.policy.sig` if shipped), run `release-check --tag v0.1.0-rc.1 --verify-crypto` |
| GitHub `main` branch protection absent (`HTTP 404`) | Repo Admin | All PRs / releases | Enable branch protection/ruleset requiring `ci-required` after first green Post-Alpha.2 hosted run |
| `release-signing` env `protection_rules: []` | Repo Admin | `release.yml` `sign-and-publish` | Add required human reviewers and disable admin bypass on `release-signing` environment |
| Two-maintainer review on `crates/corro-kernel/` | Maintainers | `40` files (`CONTRIBUTING.md`) | Complete human review of P1–P5 + Post-Alpha.2 kernel changes |
| Hosted CI run on Post-Alpha.2 diff + `sync_nightly` | Maintainer / GitHub | Post-Alpha.2 commit | Commit with DCO, open PR, confirm `17/17` jobs incl. `browser-e2e` and `workflow-lint` green |

## 26. Maintainer Action Checklist & Signing Ceremony

1. Review the uncommitted diff (`git diff --stat`), commit using the logical plan below with genuine DCO `Signed-off-by:` trailers, and push to a PR branch.
2. Confirm hosted Full CI (`ci.yml`) succeeds on the exact commit, including `workflow-lint` (`actionlint` + `shellcheck`), `browser-e2e`, and `test` on all 3 OSes.
3. Enable `ci-required` branch protection on `main` and required reviewers on the `release-signing` GitHub environment.
4. For **`v0.1.0-alpha.3`** (optional preview milestone): tag `v0.1.0-alpha.3` (uses preview key under ADR 0009, exercises Bash 3.2 fix, `sbom-bundle`, `--static-only`, and draft-404 publisher on GitHub Actions).
5. For **`v0.1.0-rc.1`** (requires Table G cleared):
   - Enroll hardware-token Ed25519 genesis entry `sequence: 1` in `release/trusted-keys.json`.
   - Build plugins without `--dev-key` (`cargo xtask build-plugins`).
   - Sign both `corro.plugin-manifest.v1` digests offline on hardware token(s) -> `release/plugins/corro-engine-sca/manifest.sig` and `release/plugins/corro-engine-static/manifest.sig` (plus `cargo xtask retention-digest` -> `default.policy.sig` if distributed).
   - Verify locally: `cargo xtask trust-verify ...` and `cargo xtask release-check --tag v0.1.0-rc.1 --verify-crypto`.
   - Complete two-maintainer review on `crates/corro-kernel/` and tag `v0.1.0-rc.1`.

## 27. Proposed Post-Alpha.2 Commit Plan (9 Logical Commits) & PR Summary

1. `feat(release): enforce unified SemVer channel policy and ADR 0009` — `arch/release-channel-vectors.json`, `docs/decisions/0009-*.md`, `docs/decisions/README.md`, `xtask/Cargo.toml`, `Cargo.lock`, `xtask/src/release_check.rs`, `xtask/src/main.rs`, `scripts/ci/release_policy.py` (`cargo test -p xtask --locked release_check`).
2. `fix(ci): verify draft-404 lookup and post-upload digests in publish_release.py` — `scripts/ci/publish_release.py`, `scripts/ci/test_ci_cd.py` (`python -m unittest discover -s scripts/ci -p "test_*.py"`).
3. `ci: add standalone binary builds, exact-SHA pagination, and browser-e2e wiring` — `.github/workflows/ci.yml`, `arch/ci-dependencies.toml`, `arch/ci-plan.schema.json`, `scripts/ci/{detect_changes,evaluate_required,verify_release_ci,replay_history}.py` (`check_docs.py`, `test_ci_cd.py`).
4. `test(e2e): support direct PG mode and expand Playwright coverage to 23 checks` — `scripts/e2e/run-pg-stack.mjs`, `web/e2e/console.spec.ts` (live PG16 3-browser run).
5. `feat(packaging): add workspace sbom-bundle, binary header checks, and --static-only` — `xtask/src/sbom.rs`, `xtask/src/lib.rs`, `xtask/src/verify_package.rs`, `.github/workflows/release.yml` (includes Bash 3.2 `RC-F15` fix).
6. `perf(store,server): add SQL keyset pagination for findings (conformance #28)` — `crates/corro-store/src/lib.rs`, `crates/corro-store-{sqlite,postgres}/src/{lib,read}.rs`, `crates/corro-store-conformance/src/lib.rs`, `crates/corro-server/src/routes.rs`.
7. `test(perf): measure real SQLite queries and tagged loopback k6 workloads` — `crates/corro-store-sqlite/tests/perf_bench.rs`, `scripts/bench/k6-local.js`.
8. `test(kernel): emit reproducible synthetic claim-corpus precision report` — `crates/corro-kernel/tests/claim_corpus.rs`.
9. `docs: sync ops runbook, CI/release guides, traceability, and RC readiness reports` — `docs/ci-cd.md`, `docs/reference/operations.md`, `release/README.md`, `docs/reports/ci-cd-optimization.md`, `docs/reports/traceability.md`, `docs/plans/rc-*.md`, `docs/reports/rc-*.md`.

> **Draft PR Title:** `chore(rc): post-alpha.2 hardening, unified release policy, keyset pagination & E2E`
> **Draft PR Body Summary:** Implements ADR 0009 strict SemVer release channels (`rc` fail-closed), draft-404-safe publisher with post-upload verification, standalone binary CI builds, Bash 3.2 `release.yml` fix, hosted PG16 Playwright E2E (23 checks), workspace CycloneDX/SPDX SBOM + 5-target `verify-package`, SQL keyset pagination (zero migration edits, `3.59x`–`4.14x` faster `10k` `p50`), and verified `corro_backup` PG16/SQLite recovery runbook. Local M9 sweep green (`95` suites, `593` passed, `0` failed, `6/7` ignored verified, `50/50` Python, PG16 `28/28`). `v0.1.0-rc.1` remains blocked on external signing/governance items (`RC-F13`).

## 28. Proposed Next Version, Draft Release Notes & Upgrade Guide

- **Recommended next version:** **`v0.1.0-alpha.3`** (preview) until `RC-F13` clears; then **`v0.1.0-rc.1`** (production-signed RC). Do **not** bump `Cargo.toml` until maintainer chooses to release.
- **Draft Release Notes (`v0.1.0-alpha.3` preview / `v0.1.0-rc.1` template):**
  - *Highlights:* Unified ADR 0009 SemVer release policy (fail-closed `rc`/`stable`), workspace CycloneDX 1.7 + SPDX 2.3 SBOM (`489` runtime components), 5-target archive header validation (`x86_64-apple-darwin` `--static-only`), SQL keyset pagination (`3.59x`–`4.14x` faster `10k` `p50` findings queries), verified `corro_backup` PG16 & DACL-enforced SQLite recovery procedures, 3-browser Playwright E2E coverage.
  - *Compatibility:* Zero database schema changes from `v0.1.0-alpha.2` (`6/12` migrations, `0001`–`0006`).
  - *Known Limitations:* `boundary_summary`/`review_queue` engagement loops & composite `finding` index deferred (`RC-F14`); `corro-engine-static` not yet wired into `corro scan` CLI subcommand; `x86_64-apple-darwin` verified `--static-only` (no native Intel runner); `alpha.3` uses ephemeral preview plugin keys (not production-ready).
  - *Verification:* Verify `SHA256SUMS` + `cosign verify-blob` bundle (exact command in [release/README.md](../../release/README.md)).
- **Upgrade & Rollback (`v0.1.0-alpha.2` -> next):**
  - *SQLite:* Stop `corro`, back up DB + `-wal`/`-shm` + `keys/` (preserving owner-only perms/DACL), export detached evidence anchor, replace binary, run `config check`, `evidence verify --full --anchor`, `audit verify --full`.
  - *PostgreSQL:* Dump with dedicated `corro_backup` role (`pg_dump -U corro_backup --format=custom`), replace `corro-server`/`corro-agent`, confirm `corro-server migrate` is a no-op (`6` migrations unchanged), restart on `corro_app`, check `/readyz`, `/audit/status`, `/evidence/<e>/status`.
  - *Rollback:* Because migrations `0001`–`0006` are untouched, reverting binaries to `v0.1.0-alpha.2` is safe without DB restore; if restoring from backup, verify detached anchors and chains before resuming traffic.

## 29. Release Candidate Readiness (Table H)

Full 14-dimension breakdown in [rc-readiness.md](rc-readiness.md).

| Dimension | Status | Evidence | Remaining Actions |
| --- | --- | --- | --- |
| Implementation (defensive) | `VERIFIED` | `RC-F01`–`RC-F12`, `RC-F15` fixed; `C16b` `EXCLUDED` | Defer `RC-F14` to next minor/migration cycle |
| Local verification | `VERIFIED` | `task-4950` (`593/0/7`), `task-4876` (`6/7` ignored), `task-4951` (`50/50`), `task-4852` (PG16 `28/28`) | Run `sync_nightly` in hosted workflow |
| Hosted CI (Post-Alpha.2 diff) | `NOT_RUN` | Historical `alpha.2` `53276990268` green; new diff uncommitted | Commit, PR, run `ci.yml` + enable `ci-required` |
| Browser E2E | `VERIFIED` (local) / `NOT_RUN` (hosted) | `task-4830`: Chromium/Firefox/WebKit `23/23` | Run hosted `browser-e2e` on PR |
| Cross-platform | `MEASURED` (Win+PG16) / `NOT_RUN` (new Linux/macOS) | `alpha.2` `4/5` verified; Intel macOS `--static-only` | Run Post-Alpha.2 CI/release on all runners |
| Performance | `MEASURED` (`1k`/`10k`) / `NOT_RUN` (soak/`100k` PG) | SQLite + PG16 Before/After + `100k` evidence `25.02s` | Capture `p99`, 2–4h soak, resolve `RC-F14` |
| Operational | `VERIFIED` (local) / `NOT_RUN` (prod SLO) | `corro_backup` PG16 (`20s`) + SQLite DACL restore | Set prod RPO/RTO & telemetry |
| Packaging | `VERIFIED` (Win release) | `21.29 MiB` zip, `REPRO_MATCH=True`, full + `--static-only` | Verify Linux/macOS `tar.gz` post-push |
| Supply-chain | `VERIFIED` (local) / `BLOCKED` (prod sigs) | `deny`/`audit` `0`, `sbom-bundle` `489`/`490` | Enroll prod trust root & offline sigs |
| Hardware signing | `BLOCKED` | `trusted-keys.json` `lists: []`, `manifest.sig` absent | Maintainer signing ceremony (`RC-F13`) |
| Human review | `BLOCKED` | `40` kernel files `READY FOR TWO-MAINTAINER REVIEW` | Two-maintainer review + DCO commits |
| Beta / Alpha.3 (`v0.1.0-alpha.3`) | `NOT_RUN` (post-commit) | Preview allowed per ADR 0009; local gates green | Commit, run hosted CI, tag `v0.1.0-alpha.3` |
| **Release Candidate (`v0.1.0-rc.1`)** | **`BLOCKED`** | ADR 0009 fails closed without prod trust root & sigs | Clear all Table G blockers (`RC-F13`) |

## 30. Stable Release Readiness (`v0.1.0`)

**Status: `BLOCKED`** — requires clearing every Table G blocker (`RC-F13`), green hosted Full CI + `release.yml` on the exact release commit, `sync_nightly` live HTTPS verification, production soak/sizing benchmarks (`NOT_RUN`), `RC-F14` triage, field validation of `v0.1.0-rc.1`, and `cargo xtask release-check --tag v0.1.0 --verify-crypto` exiting `0`.
