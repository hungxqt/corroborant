# Phase P5 Verification Log

> Recorded strictly from executed command outputs. Zero fabricated results.

- **Base HEAD:** `260e4368795fd13be96339d148ef4ad488c1d2d9`
- **Pre-P5 Source Fingerprint:** `files=585 sha256=360c01cdf3a7e87c30fb105803a0b90291d23024a53c686ae44f5d2b52f72ecf`
- **Final P5 Source Fingerprint:** `files=619 sha256=8381b5fb790ea6f20763cb4c44cb09abf4b64d331de963b00989855f5c154ffc` (computed over sorted tracked + untracked source files excluding `.git/`, `target/`, `web/node_modules/`, `web/dist/` before final P5 doc writes; zero code/config edits afterward)

## Ignored Test Reconciliation (All 7 `#[ignore]` Tests Accounted For)

| # | Crate | Test Binary | Test Name | Ignore Reason | Result | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `corro` | `tests/leak.rs` | `real_wasm_scan_never_leaks_credentials_or_env_secrets` | Needs `cargo xtask build-plugins --dev-key` | **PASS** | `task-4044` (`43.99s`) |
| 2 | `corro-plugin-host` | `src/lib.rs` | `run::tests::the_real_analyzer_gives_byte_identical_output_twice` | Needs `cargo xtask build-plugins --dev-key` | **PASS** | `task-4044` (`22.83s`) |
| 3 | `corro-plugin-host` | `tests/dev_bundle.rs` | `the_dev_bundle_from_xtask_verifies` | Needs `cargo xtask build-plugins --dev-key` | **PASS** | `task-4044` (`0.04s`) |
| 4 | `corro-plugin-host` | `tests/run_sca.rs` | `run_sca_real_engine_completes_through_the_real_gate` | Needs `cargo xtask build-plugins --dev-key` | **PASS** | `task-4044` (`22.59s`) |
| 5 | `corro-plugin-host` | `tests/static_wasm.rs` | `runs_signed_static_wasm_component_and_redacts_secrets` | Needs `cargo xtask build-plugins --dev-key` | **PASS** | `task-4044` (`6.08s`) |
| 6 | `corro-kernel` | `tests/evidence.rs` | `incremental_verification_of_a_long_chain_is_fast` | Performance check (100k links, release mode) | **PASS** | `task-3801` (`35.81s`; zero `corro-kernel` logic edits since `task-3801`) |
| 7 | `corro-advisory` | `tests/sync_nightly.rs` | `nightly_sync_default_urls_over_https` | Hits live external advisory URLs (`.github/workflows/sync-nightly.yml`) | **NOT_RUN / BLOCKED** | External network intentionally omitted in offline P5 verification |

## Final Quality-Gate Suite (`task-4044`, 19/19 Gates Exit `0`, Duration `18m57s`)

| # | Gate | Command | Result | Key Output |
| --- | --- | --- | --- | --- |
| 1 | Format | `cargo fmt --all --check` | PASS | Clean |
| 2 | Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS | `29.86s`, 0 warnings |
| 3 | Check | `cargo check --workspace --all-targets --locked` | PASS | `37.57s` |
| 4 | Layering & Budgets | `cargo xtask layering` | PASS | `19 crates checked, no violations` (`3/4` binaries, `6/12` migrations/backend, `30/40` config keys) |
| 5 | Frozen Migrations | `cargo xtask migrations-frozen` | PASS | `2 backend(s) checked, no frozen migration changed` |
| 6 | Source Lint | `cargo xtask lint-sources` | PASS | `no forbidden calls in product sources` |
| 7 | Official Schemas | `cargo xtask schemas` | PASS | `4 documents valid against pinned official schemas` |
| 8 | Traceability | `cargo xtask traceability` | PASS | `26 capability rows, 105 invariant rows, 20 requirement rows valid` |
| 9 | Dev Plugins | `cargo xtask build-plugins --dev-key` | PASS | `corro-engine-sca` & `corro-engine-static` built & dev-signed |
| 10 | Trust Verify | `cargo xtask trust-verify --trusted-keys target/dev-keys/trusted-keys.json --plugins-dir target/plugins` | PASS | `1 active key(s), both plugin bundles verified` |
| 11 | Product Binaries | `cargo build --locked -p corro -p corro-server -p corro-agent` | PASS | All 3 binaries compiled cleanly |
| 12 | Config Examples | `corro --config examples/config/{local,dev,ci,server,postgres}.toml config check` | PASS | 5/5 `config ok` (`exit 0`) |
| 13 | Supply Chain Policy | `cargo deny --locked check` | PASS | `advisories ok, bans ok, licenses ok, sources ok` |
| 14 | Vulnerability Audit | `cargo audit --deny warnings` | PASS | `544 crate dependencies` scanned, exit `0` |
| 15 | Web UI | `npm --prefix web run {typecheck,lint,build}` | PASS | `index-DjhgdJ_N.js` `257.72 kB` (`76.83 kB` gzip) |
| 16 | Workspace Tests | `cargo test --workspace --locked` | PASS | `95` suites, **`588` passed, `0` failed, `7` ignored** |
| 17 | Plugin Host Ignored | `cargo test -p corro-plugin-host --locked -- --ignored` | PASS | `4/4` real WASM plugin tests passed |
| 18 | Leak Ignored | `cargo test -p corro --locked --test leak -- --ignored` | PASS | `1/1` passed (`43.99s`) |
| 19 | CLI Doc Sync | `cargo test -p corro --locked --test cli_docs` | PASS | `1/1` passed (`0.02s`) |

## External-Stack, E2E, Backup/Restore & Release Dry-Run Verifications

| Check | Task / Run | Result | Evidence |
| --- | --- | --- | --- |
| SQLite Conformance (`27/27`) | `task-3741` / `task-4044` | **PASS** | `conformance.rs` + `migrations.rs` (`7/7`) + `writes.rs` (`12/12`) |
| Docker PG16 RLS & Conformance (`27/27`) | `task-3805` | **PASS** (`24.92s`) | `0001`–`0006` upgrade, dynamic `ENABLE/FORCE RLS`, `corro_halt_advancer`, `42501` append-only revokes, pool reuse, tampered checksum refusal |
| Docker PG16 Backup/Restore (`pg_dump` -> `pg_restore`) | PG16 rehearsal | **PASS** (`3631ms`) | `postgres` (`BYPASSRLS`) dump -> `corro_restore`: `migrations=6`, 15 `0006` indexes, only `corro_migrations` exempt from RLS |
| Docker PG16 Cross-Tenant HTTP Isolation | `task-4059` (post-edit) | **PASS** (`1.47s`) | `postgres_server_cross_tenant_http_isolation ... ok` |
| Playwright Browser E2E (Real Chrome + PG16 + EdDSA OIDC JWKS) | `task-4059` (post-edit) | **PASS** | `web e2e: PASS (15 checks, 0 page errors, 0 mutating requests)` |
| `k6 v2.3.0` Loopback Load Test (Live PG16 `corro-server` debug) | `task-3962` | **PASS** | `3,516` reqs (`152.76 req/s`), `100.00%` checks, `0.00%` errors, `p(95)=81.58ms`, `p(99)=124.44ms` |
| SQLite Release Benchmark (`1k` / `10k` + EQP) | `task-3836` | **PASS** (`1.22s`) | `10k`: `seed_ms=794.34` (`12,589.1/s`), `page_ms=0.017`, all 5 hot indexes hit |
| 100k-Link Evidence Release Verification | `task-3801` | **PASS** (`35.81s`) | `incremental_verification_of_a_long_chain_is_fast ... ok` |
| M8 Multi-Package Determinism + `verify-package` + `release-check` | `task-4053` (post-edit) | **PASS** | Byte-identical `corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip` (`33,718,866` bytes, `sha256:698f2ff7...`); plain & space paths pass; `v0.1.0` exit `1`, `v0.1.0-alpha.1` exit `0` |
| Docker Cleanup | `task-4059` | **PASS** | `docker ps -a` completely empty |
| Git Mutation Safety | Post-check | **PASS** | `HEAD` remains `260e4368795fd13be96339d148ef4ad488c1d2d9` |
