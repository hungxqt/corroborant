# Post-Alpha.2 Verification Record

- **Base HEAD:** `42e527c44e8e615d4f8f61020b25e0aeca66ed16` (`v0.1.0-alpha.2`, uncommitted Post-Alpha.2 working tree)
- **Host environment:** Windows x86_64 (`rustc 1.101.0` active, MSRV `1.98.0`), Docker PostgreSQL 16 (`corro-pg16-rc`, cleaned up post-test), Node.js, Python 3.14, `k6 v2.3.0`.
- **Integrity policy:** Unexecuted or externally gated items are explicitly labeled `NOT_RUN`, `BLOCKED`, or `EXCLUDED`.

## 1. Final M9 Regression Sweep (`task-4950` & `task-4951`)

Executed on the final formatted working tree (after `RC-F15` fix in `.github/workflows/release.yml`, with zero subsequent edits to Rust, Python, JS/TS, or workflow files).

| Gate | Command | Result | Duration | Notes |
| --- | --- | --- | ---: | --- |
| Formatting | `cargo fmt --all --check` | `VERIFIED` (`exit 0`) | `8.5s` | Clean |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | `VERIFIED` (`exit 0`) | `67.7s` | Zero warnings |
| Type/compile check | `cargo check --workspace --all-targets --locked` | `VERIFIED` (`exit 0`) | `51.2s` | Clean |
| MSRV check | `rustup run 1.98.0 cargo check --workspace --all-targets --locked` | `VERIFIED` (`exit 0`) | `75.0s` | Clean |
| Layering & budgets | `cargo xtask layering` | `VERIFIED` (`exit 0`) | `4.2s` | `19` crates checked, `0` violations |
| Frozen migrations | `cargo xtask migrations-frozen` | `VERIFIED` (`exit 0`) | `0.5s` | `2` backends checked, `0` changed (`6/12` SQL each) |
| Source lint | `cargo xtask lint-sources` | `VERIFIED` (`exit 0`) | `3.6s` | `0` forbidden calls in product sources |
| Official schemas | `cargo xtask schemas` | `VERIFIED` (`exit 0`) | `1.0s` | `4` documents valid (CycloneDX 1.7/1.6, SPDX 2.3, SARIF 2.1.0) |
| Traceability | `cargo xtask traceability` | `VERIFIED` (`exit 0`) | `0.7s` | `26` capability rows, `105` invariant rows, `20` requirement rows valid |
| Standalone `corro` | `cargo build --locked -p corro --bin corro` | `VERIFIED` (`exit 0`) | `1.5s` | Isolated feature resolution |
| Standalone `corro-server` | `cargo build --locked -p corro-server --bin corro-server` | `VERIFIED` (`exit 0`) | `59.0s` | Isolated feature resolution |
| Standalone `corro-agent` | `cargo build --locked -p corro-agent --bin corro-agent` | `VERIFIED` (`exit 0`) | `19.5s` | Guards `tokio/signal` regression (`42e527c`) |
| Config examples (5/5 CLI) | `target\debug\corro.exe --config examples/config/<f> config check` | `VERIFIED` (`exit 0`) | `0.1s` each | `ci.toml`, `dev.toml`, `local.toml`, `postgres.toml`, `server.toml` (`agent.toml` is `corro-agent` config, not CLI `corro` schema) |
| Workspace tests | `cargo test --workspace --locked` | `VERIFIED` (`exit 0`) | `685.3s` | **`95` suites, `593` passed, `0` failed, `7` ignored**. SQLite conformance ran `28/28`; `postgres_rls` skipped cleanly because `CORRO_TEST_PG_*` was unset (see §2 for real PG16 run) |
| `xtask` unit/integration | (inside `cargo test --workspace --locked`) | `VERIFIED` (`exit 0`) | — | `45/45` (`35` lib + `2` `config_keys` + `4` `layering` + `3` `schemas` + `1` `sources`) |
| CLI doc sync | `cargo test -p corro --locked --test cli_docs` | `VERIFIED` (`exit 0`) | `37.8s` | `cli_reference_doc_matches_command_tree ... ok` |
| Supply chain (`deny`) | `cargo deny --locked check` | `VERIFIED` (`exit 0`) | `25.0s` | `advisories ok, bans ok, licenses ok, sources ok` |
| Supply chain (`audit`) | `cargo audit --deny warnings` | `VERIFIED` (`exit 0`) | `9.7s` | `544` crate dependencies, `1729` advisories loaded |
| Python CI unit tests | `python -m unittest discover -s scripts/ci -p "test_*.py" -v` | `VERIFIED` (`exit 0`) | `3.42s` | `50/50` passed (detector, evaluator, release policy vectors, exact-SHA verifier, publisher draft-404 & M2 cases) |
| CI historical replay | `python scripts/ci/replay_history.py --limit 25` | `VERIFIED` (`exit 0`) | — | `19` selective, `6` full, `3` docs-only; `est_full=897.5`, `est_selective=568.6` (`36.6%` `ESTIMATED` savings) |
| `k6` script syntax | `node --check scripts/bench/k6-local.js` | `VERIFIED` (`exit 0`) | — | Valid syntax |
| YAML syntax | Python `yaml.safe_load` | `VERIFIED` (`exit 0`) | — | `5/5` files valid (`.github/workflows/*.yml`, `.github/actions/setup-rust/action.yml`) |
| `actionlint` & `shellcheck` | Local Windows host check | `NOT_RUN` | — | Binaries absent on Windows host; executed in hosted `workflow-lint` job on `ubuntu-24.04` |

## 2. Targeted M4–M8 Verification Runs (Same Code Logic)

`task-4950` verified the final formatted Rust tree after M4–M8; the dedicated PostgreSQL 16, Playwright, release packaging, WASM/leak, and backup runs below executed on identical Rust/JS/TS logic (only `cargo fmt --all` whitespace + `.github/workflows/release.yml` Bash 3.2 fix followed):

| Milestone | Verification | Result | Evidence |
| --- | --- | --- | --- |
| M4 — Frontend build | `web/` `npm run typecheck && npm run lint && npm run build` | `VERIFIED` (`exit 0`) | `index.html` `0.77 kB`, CSS `4.68 kB`, JS `257.72 kB` (`76.83 kB` gzip) |
| M4 — Live PG16 Playwright E2E | `scripts/e2e/run-pg-stack.mjs` + `web/e2e/console.spec.ts` | `VERIFIED` (`task-4830`) | `chromium=0`, `firefox=0`, `webkit=0` (`23 checks, 0 page errors, 0 mutating requests` each) |
| M5 — Release standalone builds | Release `corro.exe`, `corro-server.exe`, `corro-agent.exe` | `VERIFIED` (`BUILD_REL=0`) | `36,125,696` / `19,989,504` / `4,712,960` bytes |
| M5 — Plugins, SBOM, determinism, verify | `build-plugins --dev-key`, `trust-verify`, `sbom-bundle`, double `package`, `release-manifest`, `verify-package` | `VERIFIED` (`task-4864` + SBOM script) | `SBOM_CDX_COUNT=489 SBOM_SPDX_PKGS=490 MISSING=[] LEAKED=[]`; `REPRO_MATCH=True` (`sha256:ea18ca9a...`, `22,327,577` B); `verify-package` full `PASS` & `--static-only` `PASS_STATIC` |
| M7 — PG16 conformance & RLS | `corro-store-postgres` `postgres_rls` + `server_integration` HTTP isolation | `VERIFIED` (`task-4852`) | `PASS postgres conformance: 28/28 cases`, RLS/pool-reuse/privileged-role/upgrade/checksum pass, `postgres_server_cross_tenant_http_isolation ... ok` |
| M7 — PG16 `corro_backup` rehearsal | `pg_dump` (`corro_backup`, `NOSUPERUSER BYPASSRLS SELECT`-only) -> `pg_restore` -> migrate -> restart -> verify | `VERIFIED` (`task-4830`) | `PG_CORRO_BACKUP_REHEARSAL=PASS elapsed_ms=20010` (`42501` on `INSERT`/`DELETE`, `migrations=6`, `boundary=2`, `finding=1`, `blob=1:sha256:3d2ec57f...`, `evidence=1`, `audit=3`, `hold=1`, `job=1`) |
| M7 — SQLite backup/restore | Plain copy + `icacls` DACL restore + `evidence verify --full --anchor` + `audit verify --full` | `VERIFIED` | Plain copy refused (`DACL permissions are too open: grants mask 0x1f01ff to SID S-1-5-18`, confirming ADR 0007); post-`icacls`: `SCAN=0 ANCHOR=0 SQLITE_EV_VERIFY=0` (`5` links) `SQLITE_AUDIT_VERIFY=0` (`14` links) |
| M7 — Distributed reliability tests | `corro-kernel --test p2`, `corro-server --test p2_routes`, `server_integration` | `VERIFIED` | `p2` `4/4 ok` (`0.80s`), `p2_routes` `1/1 ok` (`0.78s`), `server_integration` `4/4 ok` (`0.98s`) |
| M8 — Claim corpus report | `cargo test -p corro-kernel --locked --test claim_corpus -- --nocapture` | `VERIFIED` (`2/2 ok`, `0.45s`) | Emits `CLAIM_CORPUS_REPORT_JSON` (`mode: "synthetic-fixture-mechanics"`, `live_llm_evaluation: "NOT_RUN"`) |

## 3. Reconciliation of All 7 Ignored Workspace Tests

Ignored tests are **never** counted inside the `593` passed count of `cargo test --workspace --locked`.

| # | Crate | Test Binary | Test Name | Ignore Reason | Separate Run Status | Evidence |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `corro-plugin-host` | unit (`src/lib.rs`) | `run::tests::the_real_analyzer_gives_byte_identical_output_twice` | Needs `cargo xtask build-plugins --dev-key` | `VERIFIED` (`PASS`, `16.51s`) | `task-4876` (`PH=0`) |
| 2 | `corro-plugin-host` | `tests/dev_bundle.rs` | `the_dev_bundle_from_xtask_verifies` | Needs `cargo xtask build-plugins --dev-key` | `VERIFIED` (`PASS`, `0.03s`) | `task-4876` (`PH=0`) |
| 3 | `corro-plugin-host` | `tests/run_sca.rs` | `run_sca_real_engine_completes_through_the_real_gate` | Needs `cargo xtask build-plugins --dev-key` | `VERIFIED` (`PASS`, `18.81s`) | `task-4876` (`PH=0`) |
| 4 | `corro-plugin-host` | `tests/static_wasm.rs` | `runs_signed_static_wasm_component_and_redacts_secrets` | Needs `cargo xtask build-plugins --dev-key` | `VERIFIED` (`PASS`, `4.68s`) | `task-4876` (`PH=0`) |
| 5 | `corro` | `tests/leak.rs` | `real_wasm_scan_never_leaks_credentials_or_env_secrets` | Needs `cargo xtask build-plugins --dev-key` | `VERIFIED` (`PASS`, `47.64s`) | `task-4876` (`LEAK=0`) |
| 6 | `corro-kernel` | `tests/evidence.rs` | `incremental_verification_of_a_long_chain_is_fast` | Performance check (`--release`) | `VERIFIED` (`PASS`, `25.02s`) | `task-4876` (`EV100K=0`) |
| 7 | `corro-advisory` | `tests/sync_nightly.rs` | `nightly_sync_default_urls_over_https` | Hits live external HTTPS advisory URLs (`sync-nightly.yml`) | `NOT_RUN / BLOCKED` | External network / scheduled workflow only |

> **Result:** **6/7** ignored tests executed separately and **passed**; **1/7** (`nightly_sync_default_urls_over_https`) remains `NOT_RUN / BLOCKED` locally.

## 4. Cleanup Verification

After `task-4950` completed, the following temporary artifacts were removed:
- Docker container `corro-pg16-rc` (`docker rm -f corro-pg16-rc`).
- `target\dev-keys`, `target\plugins`, `$env:TEMP\corro-m5-rc`, and `scripts\ci\__pycache__`.
