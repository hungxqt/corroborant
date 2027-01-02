# Phase P5 Final Report — Independent Review, Hardening & Release Readiness

> **Evidence Discipline:** Every claim in this report is explicitly tagged **`Verified`**, **`Measured`**, **`Estimated`**, **`Not measured`**, **`Blocked`**, or **`Excluded`**. Zero fabricated metrics, signatures, approvals, or benchmarks appear anywhere in this document.
>
> **Overall Status Distinction:** Code hardening and automated local/PG16/E2E verification (`M1`–`M9`) are **`PASS`** within defensive scope, **and production stable release (`v0.1.0+`) remains `BLOCKED`** on external human-owned maintainer actions (Table H). Active offensive execution (`C16b`) remains strictly **`EXCLUDED`**.

---

## 1. Executive Summary

- **Goal:** Independently audit all P0–P4 code in `C:\cmd-folder\corroborant`, fix every actionable defect, verify database/tenant/evidence/API/CLI/UI/performance/CI/packaging behavior end-to-end, and evaluate release readiness honestly.
- **Result (`Verified`):**
  - **44 findings** logged (`10` `CRITICAL`, `18` `HIGH`, `13` `MEDIUM`, `3` `LOW`); **44/44 fixed and verified** (`0` open `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` code findings).
  - **19/19 final workspace quality gates passed** (`task-4044`, `18m57s`): `fmt`, `clippy -D warnings`, `check --all-targets --locked`, `xtask layering` (`19` crates, `3/4` binaries, `6/12` migrations/backend, `30/40` config keys), `migrations-frozen`, `lint-sources`, `schemas`, `traceability`, dev plugin build + `trust-verify`, 3-binary build, 5/5 config checks, `cargo deny`, `cargo audit` (`544` deps, `0` advisories), `web` typecheck/lint/build, **`cargo test --workspace --locked` (`95` suites, `588` passed, `0` failed, `7` ignored)**, `corro-plugin-host --ignored` (`4/4`), `corro --test leak --ignored` (`1/1`), `corro --test cli_docs` (`1/1`).
  - **Real Docker PostgreSQL 16 (`Verified`):** `27/27` conformance + `0001`–`0006` upgrade + dynamic `ENABLE/FORCE RLS` + `corro_halt_advancer` + `42501` append-only table revokes (`task-3805`, `24.92s`), `pg_dump`/`pg_restore` rehearsal (`3,631 ms`, documenting `BYPASSRLS` backup role), cross-tenant HTTP isolation (`task-4059`, `1.47s`).
  - **Real Chrome Playwright E2E + `k6 v2.3.0` (`Verified`/`Measured`):** `15/15` read-only browser E2E checks against live PG16 `corro-server` + EdDSA OIDC JWKS (`0` page errors, `0` mutating requests; `task-4059`); `k6` `3,516` reqs (`152.76 req/s`), `100.00%` checks, `0.00%` failed, `p(95)=81.58ms`, `p(99)=124.44ms` (`task-3962`).
  - **M8 Multi-Package Determinism (`Verified`):** Two independent `cargo xtask package` runs produced byte-identical `corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip` (`33,718,866` bytes, `sha256:698f2ff78876168c645546a54fce5a3d1157f95310b846cd3247db7bc3cf8552`); `verify-package` passed on plain and space-containing paths; `release-check --tag v0.1.0` failed closed (`exit 1`) while `v0.1.0-alpha.1` passed with pre-release notice (`exit 0`).
  - **Safety & Boundaries (`Verified`):** Zero Git mutations (`HEAD` remains `260e4368795fd13be96339d148ef4ad488c1d2d9`); zero running Docker containers; `0001_p0.sql`–`0005_p4.sql` unmodified; `C16b` strictly `EXCLUDED`.

## 2. Baseline Before P5

- Branch: `main`, base HEAD: `260e4368795fd13be96339d148ef4ad488c1d2d9` (`ci: use literal RUSTUP_TOOLCHAIN value in msrv job env`, `v0.1.0-alpha.1`).
- Pre-P5 source fingerprint (`Verified`): `files=585 sha256=360c01cdf3a7e87c30fb105803a0b90291d23024a53c686ae44f5d2b52f72ecf`.
- Untracked clutter before `.gitignore` update: `5,325` untracked entries (`5,196` from `web/node_modules` and `web/dist`).
- Prior baseline figures (reference only, re-verified in P5): `580` tests passed (`100` suites, `7` ignored), `22/22` PG16 conformance cases, `web/` bundle `245.72 kB` JS (`74.48 kB` gzip) / `4.14 kB` CSS (`1.36 kB` gzip), `release/trusted-keys.json` empty (`{"lists":[],"schema":"corro.trusted-keys/v1"}`).
- Final P5 source fingerprint (`Verified`): `files=619 sha256=8381b5fb790ea6f20763cb4c44cb09abf4b64d331de963b00989855f5c154ffc` (`81` tracked modified files: `15,605` insertions, `1,153` deletions + `163` clean untracked files).

## 3. Scope Reviewed

- **Workspace crates (19):** `corro`, `corro-model`, `corro-kernel`, `corro-store`, `corro-store-sqlite`, `corro-store-postgres`, `corro-store-conformance`, `corro-pipeline`, `corro-config`, `corro-export`, `corro-advisory`, `corro-engine-sca`, `corro-engine-static`, `corro-plugin-sdk`, `corro-plugin-host`, `corro-server`, `corro-agent`, `corro-testkit`, `xtask`.
- **Frontend & Scripts:** `web/` (React/TypeScript/Vite + Playwright E2E), `scripts/e2e/run-pg-stack.mjs`, `scripts/bench/k6-local.js`.
- **CI/CD, Release & Config:** `.github/workflows/{ci,release,fuzz-nightly,sync-nightly}.yml`, `arch/layering.toml`, `deny.toml`, `release/{README.md,trusted-keys.json}`, `examples/config/{local,dev,ci,server,postgres,agent}.toml`, `docs/`.
- **Review Process:** Four independent read-only adversarial audits (`P5-F01`–`P5-F36`) followed by a fresh final read-only `Final P5 Diff Auditor` pass (`P5-F37`–`P5-F43`). Note: AI review never substitutes for required two-maintainer human review on `crates/corro-kernel/`.

## 4. Milestone `M1`–`M9` Results

See **Table A** for compact summary.
- **M1 (`PASS`):** Split monolithic `corro-kernel/src/{p2,p4}.rs` into 10 domain modules (`advisory_intel`, `campaign`, `notifications`, `publishing`, `scheduler`, `fleet`, `incident`, `response`, `cloud_posture`, `data_governance`), eliminated all 6 P4 `too_many_arguments` allows, and remediated all `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` security/correctness issues.
- **M2 (`PASS`):** Added automated `cargo xtask traceability` validator; split `INV-77` into `INV-77a` (`PASS`) and `INV-77b` (`BLOCKED`); clarified `INV-71` external legal counsel applies strictly to excluded offensive `C16b`; expanded `claim_corpus` exact bps boundary & CLI exit-2 tests.
- **M3 (`PASS`):** Executed full `task-4044` regression suite (`588` passed, `0` failed, `7` ignored) and reconciled every single `#[ignore]` test individually (§12).
- **M4 (`PASS`):** Added forward-only `0006_p5_hardening.sql` (SQLite + PG, `6/12` per backend), revoked `UPDATE`/`DELETE` on 18 PG append-only tables, enforced backing-blob integrity in `append_evidence`, expanded conformance `22 -> 27`, fixed PG `READ COMMITTED` races and SQLite `INSERT OR IGNORE` error swallowing, verified PG16 `pg_dump`/`pg_restore`.
- **M5 (`PASS`):** Hardened `corro-server` (OIDC, CORS, security headers, 256 KiB JWKS cap, auth-before-parse on `triage_finding`/`retest_finding`, redacted gRPC + checked `append_audit`), `corro-agent`, `corro` CLI/MCP/IDE/push, and `web/` read-only console; verified 15/15 Playwright E2E checks against real PG16 + Chrome.
- **M6 (`PASS`):** Measured 100k evidence release (`35.81s`), SQLite `1k`/`10k` + `EQP`, PG16 `EXPLAIN ANALYZE`, `k6 v2.3.0` (`3,516` reqs, `152.76 req/s`, `p95=81.58ms`), and `web/` bundle size delta (`+2.35 kB` gzip).
- **M7 (`PASS` local / `BLOCKED` hosted run):** Added `xtask ci_changes` reverse-dep detector; upgraded `.github/workflows/ci.yml` with PG16 service, `migrations-frozen`, `traceability`, `web/`, 3 binaries, and `ci-required` (all actions pinned by full 40-char commit SHA).
- **M8 (`PASS` local / `BLOCKED` stable signing):** Added `xtask/{trust_verify,package,verify_package,release_check}.rs` + `dist.rs` multi-binary support; updated `release.yml` (both plugins, 3 binaries, `web/dist`, SBOMs in `SHA256SUMS`/SLSA/cosign, digest-conflict guard replacing `--clobber`); verified determinism, extraction, and fail-closed stable check.
- **M9 (`PASS`):** Added 6 config templates (`examples/config/*.toml`, 5/5 `config check` exit `0`), updated EN/VI quickstarts, `operations.md`, `governance-handbook.md`, `release/README.md`, completed final independent diff audit, full verification suite (`task-4044`), and this final report.

## 5. Findings by Severity

Full register: [`docs/reports/p5-review-findings.md`](p5-review-findings.md) (`P5-F01`–`P5-F44`). See **Table B**.
- `CRITICAL`: `10` found (`P5-F01`–`P5-F10`), `10` fixed & verified, `0` remaining.
- `HIGH`: `18` found (`P5-F11`–`P5-F26`, `P5-F35`, `P5-F36`), `18` fixed & verified, `0` remaining.
- `MEDIUM`: `13` found (`P5-F27`–`P5-F29`, `P5-F31`–`P5-F34`, `P5-F37`–`P5-F42`), `13` fixed & verified, `0` remaining.
- `LOW`: `3` found (`P5-F30`, `P5-F43` [7 grouped polish/doc fixes], `P5-F44`), `3` fixed & verified, `0` remaining.

## 6. Root Cause and Remediation Highlights

- **Caller-trusted crypto / missing trust roots (`P5-F01`, `P5-F02`, `P5-F06`):** Enforced server-configured `trusted_update_keys`/`trusted_advisory_keys` (fail closed when empty), `verify_strict` + `!is_weak()`, framed `domains::ADVISORY_RETRACTION`, and signed key rotation (`next_key_id`/`next_pubkey_hex`).
- **Evidence backing-blob & publish-gate gaps (`P5-F03`, `P5-F04`, `P5-F12`):** Atomic `Write::PutBlob` (canonical JCS) before `AppendEvidence`, store-level blob+SHA-256 verification inside `append_evidence`, and unified `ConfirmationGate::is_publishable_with_bars` in reports.
- **Database concurrency & defense-in-depth (`P5-F07`, `P5-F14`, `P5-F15`, `P5-F16`):** PG `FOR UPDATE`, `rows_affected() == 1`, `ON CONFLICT DO NOTHING` + re-read, `PutKev` advisory lock, `UPDATE`/`DELETE` revokes on all 18 append-only PG tables, targeted SQLite `ON CONFLICT` replacing `INSERT OR IGNORE`.
- **Server/CLI/Agent/Web hardening (`P5-F08`, `P5-F11`, `P5-F17`, `P5-F18`, `P5-F23`, `P5-F24`, `P5-F26`, `P5-F37`–`P5-F39`):** Wired OIDC/CORS/mTLS/tombstone/trust flags, single auth-before-parse via `require_authz_for`, 256 KiB JWKS response cap, redacted gRPC errors + checked `append_audit`, atomic pre-offer `next_seq` save, valid CSP (removed invalid `http://[::1]:*`), `Quality History` empty state, `Promise.allSettled` viewer isolation.
- **Operational & CI/release hardening (`P5-F09`, `P5-F10`, `P5-F35`, `P5-F40`–`P5-F44`):** `xtask` release/traceability/CI tooling, `safe_join` + 512 MiB gzip cap, fail-closed legal files, removed `|| true` & unused `attestations: write`, documented `BYPASSRLS` backup role, fixed positional `evidence anchor <eng-id>`, strict `k6` loopback authority parser.

## 7. Architecture Changes

- Split `crates/corro-kernel/src/p2.rs` -> `advisory_intel.rs`, `campaign.rs`, `notifications.rs`, `publishing.rs`, `scheduler.rs` (preserving `pub use` façade in `p2.rs`).
- Split `crates/corro-kernel/src/p4.rs` -> `fleet.rs`, `incident.rs`, `response.rs`, `cloud_posture.rs`, `data_governance.rs` (preserving `pub use` façade in `p4.rs`).
- Added forward-only `crates/corro-store-{sqlite,postgres}/migrations/0006_p5_hardening.sql` (15 hot-path indexes + widened `rollout_plan.state CHECK` including `'paused'`). Released `0001_p0.sql`–`0005_p4.sql` untouched.
- Added `xtask/src/{ci_changes,trust_verify,package,verify_package,release_check,traceability}.rs` using workspace-locked `flate2` and `zip` (zero new external crates, zero `corro-*` deps in `xtask`).
- Budgets (`Verified`, `cargo xtask layering`): `3/4` product binaries (`corro`, `corro-server`, `corro-agent`), `6/12` migrations/backend, `30/40` configuration keys.

## 8. Code Quality Assessment

- `unsafe_code = "forbid"` maintained across all product crates (`Verified`, `cargo xtask lint-sources` + Final Diff Audit).
- Zero `unwrap()`, `expect()`, `todo!()`, `unimplemented!()`, `dbg!()` in modified/added production files (`Verified`).
- Zero `openssl`, `aws-lc-sys`, or `native-tls` Cargo dependencies (`ring` retained per ADR 0006; only transitive `openssl-probe` under `rustls-native-certs`).
- **Complete production `#[allow(...)]` inventory (`Verified` by Final Diff Audit):**
  - `#[allow(deprecated)]` (`3`, `rustls::crypto::ring::default_provider().install_default()`): `crates/corro/src/push.rs:290`, `crates/corro-agent/src/lib.rs:32`, `crates/corro-server/src/auth.rs:26`.
  - `#[allow(dead_code)]` (`2`, after removing `p2_routes.rs:311` in `P5-F43`): `crates/corro-store-sqlite/src/codec.rs:164`, `crates/corro-store-postgres/src/codec.rs:170`.
  - `#[allow(clippy::too_many_arguments)]` (`11`, pre-P5; all 6 P4 allows eliminated in `P5-F29`): `crates/corro-config/src/purge.rs:325`, `crates/corro-kernel/src/finding.rs:{213,252,519}`, `crates/corro-kernel/src/report.rs:148`, `crates/corro-kernel/src/sla.rs:42`, `crates/corro-kernel/src/sync.rs:299`, `crates/corro-pipeline/src/run.rs:153`, `crates/corro-store-sqlite/src/write.rs:1863`, `crates/corro-store-postgres/src/write.rs:1881`, `xtask/src/traceability.rs:135`.

## 9. Requirement and Invariant Coverage

Full matrix: [`docs/reports/traceability.md`](traceability.md) (`cargo xtask traceability` verified exit `0`). See **Table D**.
- **Capabilities:** `25` original (`26` rows with `C16a` `PASS` / `C16b` `EXCLUDED`).
- **Invariants (`INV-1`–`INV-105`, excluding unused `INV-74`):** `104` original (`105` rows with `INV-77a` `PASS` / `INV-77b` `BLOCKED`).
- **Architecture requirements (`R-1`–`R-20`):** `20/20` `PASS`.
- **`INV-71` distinction:** Governance validation (`signoff.engagement_id == engagement_id`, fail-closed counsel review flag) is `PASS`; real external legal counsel review applies only to excluded offensive `C16b`, not to the defensive-only release.

## 10. Test Inventory

- **`cargo test --workspace --locked` (`task-4044`, `Verified`):** `95` test binaries/suites executed (`588` passed, `0` failed, `7` ignored).
- Notable suites: `corro-model` (`91` lib + `1` golden + `8` risk_order), `corro-kernel` (`61` lib + `11` integration incl. `claim_corpus`, `evidence`, `finding`, `gate`, `p2`, `p3`, `p4`), `corro-advisory` (`61` lib + `10` integration), `corro-export` (`37` lib + `3` integration), `corro-config` (`23` lib + `3` retention_governance), `corro-plugin-host` (`32` lib + `4` ignored real WASM tests), `corro-store-sqlite` (`5` lib + `27/27` conformance + `7` migrations + `12` writes + `1` `perf_bench`), `corro-store-postgres` (`postgres_rls` `27/27` on Docker PG16), `corro-server` (`3` lib + `p1_routes`, `p2_routes`, `p3_routes`, `p4_fleet_mtls`, `server_integration` + PG16 cross-tenant HTTP), `corro` (`9` lib + `cli` `11` + `cli_docs` + `coverage_disclosure` + `leak` + `p4_rehearsal`), `xtask` (`30` lib + `10` integration), `web/e2e/console.spec.ts` (`15` Playwright Chrome checks).

## 11. Full Regression Results

Executed as `task-4044` (`18m57s`, exit `0`, zero failures) on the final unmodified source code. See **Table C** and [`docs/reports/p5-verification.md`](p5-verification.md).

## 12. Ignored Tests Reconciliation (All 7 Individually Verified/Accounted)

| # | Crate | Test | Result | Evidence |
| --- | --- | --- | --- | --- |
| 1 | `corro` | `leak::real_wasm_scan_never_leaks_credentials_or_env_secrets` | **PASS** (`Verified`) | `task-4044` (`43.99s`) |
| 2 | `corro-plugin-host` | `run::tests::the_real_analyzer_gives_byte_identical_output_twice` | **PASS** (`Verified`) | `task-4044` (`22.83s`) |
| 3 | `corro-plugin-host` | `dev_bundle::the_dev_bundle_from_xtask_verifies` | **PASS** (`Verified`) | `task-4044` (`0.04s`) |
| 4 | `corro-plugin-host` | `run_sca::run_sca_real_engine_completes_through_the_real_gate` | **PASS** (`Verified`) | `task-4044` (`22.59s`) |
| 5 | `corro-plugin-host` | `static_wasm::runs_signed_static_wasm_component_and_redacts_secrets` | **PASS** (`Verified`) | `task-4044` (`6.08s`) |
| 6 | `corro-kernel` | `evidence::incremental_verification_of_a_long_chain_is_fast` | **PASS** (`Verified`) | `task-3801` (`35.81s` release; zero `corro-kernel` logic edits after) |
| 7 | `corro-advisory` | `sync_nightly::nightly_sync_default_urls_over_https` | **NOT_RUN / BLOCKED** | Requires live external advisory URLs (`.github/workflows/sync-nightly.yml`) |

## 13. Database Integrity Results

- **Migrations (`Verified`):** Forward-only `0001_p0.sql`–`0006_p5_hardening.sql` (`6/12` per backend); `0001`–`0005` untouched; `cargo xtask migrations-frozen` passes; tampered checksums refused; opening newer DB with older binary refused (`exit 2`).
- **Store conformance parity (`Verified`):** **`27/27`** passing on both SQLite (`task-3741`/`task-4044`) and real Docker PG16 (`task-3805`, `24.92s`), covering `evidence-requires-backing-blob`, concurrent races, `INSERT OR IGNORE` elimination, and zero-row `UPDATE` rejection.

## 14. Tenant Isolation Results

- **PostgreSQL 16 RLS (`Verified`, `task-3805`):** Dynamic `ENABLE` + `FORCE ROW LEVEL SECURITY` on every tenant-owned table (`corro_migrations` is the sole global schema ledger exempted, `relrowsecurity=f, relforcerowsecurity=f`); `corro_app` denied `UPDATE`/`DELETE` on all 18 append-only tables and `DELETE` on `blob` (`42501`); `corro_halt_advancer` isolated strictly to `response_halt_fence` (+ `SELECT corro_migrations`); privileged-role startup rejection, pool reuse, empty/missing/wrong boundary rejection all passed.
- **Cross-tenant HTTP (`Verified`, `task-4059`):** `postgres_server_cross_tenant_http_isolation` passed (`1.47s`) on fresh Docker PG16; Playwright browser E2E confirmed switching to `bnd2` with `bnd1` OIDC JWT returns `401 unauthenticated`.

## 15. Concurrency and Recovery Results

- **Concurrency (`Verified`):** `FinishScanRun`/`AdvanceSyncRun`/`FinishSyncRun` use `SELECT ... FOR UPDATE` + `rows_affected() == 1`; `put_blob`/`PutAupAcceptance`/`EnqueueJob` use `ON CONFLICT DO NOTHING` + re-read; `PutKev` acquires advisory lock; optimistic finding version conflicts roll back cleanly (`27/27` conformance).
- **Backup & Restore (`Verified` / `Measured`):** `pg_dump -U postgres --format=custom` -> `pg_restore --role=corro_migrator -d corro_restore` succeeded in **`3,631 ms`** (`migrations=6`, 15 `0006` indexes present). Confirmed `FORCE ROW LEVEL SECURITY` intentionally blocks table-owner `corro_migrator` dumps (`P5-F44` documented in `operations.md` §2/§3). No production RPO/RTO SLA claimed (`Not measured`).

## 16. Evidence and Audit Verification

- **Atomic blob + link (`Verified`):** `governance::evaluate_proposal` (`P5-F03`) and detections commit `Write::PutBlob` (canonical JCS) with `Write::AppendEvidence`; `append_evidence` validates backing blob presence and SHA-256 (`P5-F12`).
- **100k-link chain (`Measured`, `task-3801`):** Release-mode `incremental_verification_of_a_long_chain_is_fast` passed in **`35.81s`**.
- **Tamper & custody (`Verified`):** `corro --test leak --ignored` passed; `evidence.tamper_detected` emits `CRITICAL:` and exits `6` even with `--quiet`; `FleetGrpc` fails RPC if `append_audit` fails (`P5-F38`).

## 17. API, CLI, and Web UI Verification

- **HTTP & gRPC API (`Verified`):** Single auth-before-parse on `triage_finding` and `retest_finding` (`P5-F37`); `256 KiB` JWKS cap (`P5-F39`); exact CORS origin + unconditional `Vary: Origin`; aligned CSP (`style-src 'self'; object-src 'none'; form-action 'none'`); `corro-server` PG16 cross-tenant HTTP passed (`task-4059`).
- **CLI (`Verified`):** `corro` `cli` (`11/11`), `cli_docs` (`1/1`), `coverage_disclosure` (`2/2`), `p4_rehearsal` (`2/2`, verifying `expire-chain` exit `5` on unexpired links & expiry at `2035-06-01`), `examples/config/{local,dev,ci,server,postgres}.toml` (`5/5` `config check` exit `0`).
- **Web UI (`Verified`, `task-4059`):** `web/e2e/console.spec.ts` passed **15/15** read-only checks on real Chrome against live PG16 `corro-server` + EdDSA OIDC JWKS (`0` page errors, `0` mutating requests, expired JWT `401`, wrong boundary `401`, Dashboard, Engagements, Projects `Quality History` empty state + Close/Escape, Findings + Detail/Retests/Assignments/Reachability, Review Queue, Custody & Sync both chains, SLA empty state, Claims, Incidents + DLQ + Timeline, Fleet, Reports, 320px responsive no-overflow, Disconnect).

## 18. MCP and AI Benchmark Results

- **MCP host (`Verified`):** `mcp_pins_engagement_exposes_only_propose_claim_and_redacts_secrets` passed — engagement-pinned, `propose_claim` only, executor-free, `1 MiB` line cap, monotonic machine tainting (`caller_marks_machine || kind == Machine`).
- **Confidence thresholds (`Verified`):** Exact basis-point boundary tests pass at `7499`/`7500`/`9499`/`9500`/`9900`/`9901` (`corro-config` + `claim_corpus` + CLI exit `2`).
- **Scope caveat (`Not measured` for real LLMs):** `claim_corpus` tests **deterministic fixture logic and threshold enforcement**, NOT live LLM production precision/recall. No external AI service was called and no LLM precision metric is claimed.

## 19. Performance Benchmark Before/After

Full details: [`docs/reports/p5-performance.md`](p5-performance.md). See **Table E**.
- 100k evidence chain (`release`, `Measured`): `35.81s` (`task-3801`).
- SQLite `1k`/`10k` (`release`, `Measured`, `task-3836`): `1k` `seed_ms=83.42` (`11,987.2/s`), `page_ms=0.001`; `10k` `seed_ms=794.34` (`12,589.1/s`), `page_ms=0.017`, `db_bytes=6,168,576`; all 5 sampled hot indexes hit.
- PG16 `EXPLAIN ANALYZE` (`enable_seqscan=off`, empty restored DB, `Measured`): index scans `0.047 ms`–`0.574 ms`.
- `k6 v2.3.0` (`debug` `corro-server` + live PG16, `Measured`, `task-3962`): `3,516` reqs (`152.76 req/s`), `100.00%` checks, `0.00%` errors, `avg=21.88ms`, `p(95)=81.58ms`, `p(99)=124.44ms`.
- `web/` bundle (`Measured`): JS `245.72 -> 257.72 kB` (`74.48 -> 76.83 kB` gzip, `+2.35 kB` gzip), CSS `4.14 -> 4.68 kB` (`1.36 -> 1.51 kB` gzip), build `1.61s -> 1.59s`.

## 20. CI/CD Optimization Before/After

See **Table F**. Workflows upgraded locally (`Verified` via YAML audit + `ci_changes` unit tests); GitHub runner-minutes remain **`Not measured`** because working tree is uncommitted.
- `.github/workflows/ci.yml`: added `changes` reverse-dep job, PG16 service (`27/27` conformance + RLS), `migrations-frozen`, `traceability`, `web/`, 3-binary build, and strict `ci-required` aggregator (all actions pinned to full 40-char commit SHAs).
- `.github/workflows/release.yml`: multi-binary packaging (3 binaries + both plugins + `web/dist`), SBOMs inside `SHA256SUMS`/SLSA/cosign, removed `--clobber` and unused `attestations: write`, asset-count check before `gh release download` (no `|| true`), fail-closed `release-check`.

## 21. Package Size and Release Verification

- **`task-4053` (`Verified`/`Measured`):** `corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip` = **`33,718,866` bytes** (debug binaries + both release WASM plugins + `web/dist` + legal files + synthetic dry-run SBOMs).
- **Determinism (`Verified`):** Run 1 and Run 2 both produced `sha256:698f2ff78876168c645546a54fce5a3d1157f95310b846cd3247db7bc3cf8552`.
- **Verification (`Verified`):** `verify-package` passed on plain dir and `"...\corro final space"` (`keys=1, binaries=3, plugins=2`, offline `corro init` + `config check`).
- **Fail-closed gate (`Verified`):** `release-check --tag v0.1.0` exited `1` (empty `release/trusted-keys.json` + missing offline-signed `manifest.sig` for both plugins); `--tag v0.1.0-alpha.1` exited `0` with pre-release notice.
- Release-profile Linux/macOS/Windows archive sizes: **`Not measured`** (CI pending committed push/tag).

## 22. Cross-Platform Compatibility

- **Runtime verified locally (`Verified`):** Windows `x86_64-pc-windows-msvc` (`rustc 1.101.0`), `wasm32-wasip2` (both plugins), Linux container PostgreSQL 16 (`postgres:16-alpine`), paths with spaces (`verify-package`).
- **Not run locally (`Blocked` on hosted CI push):** Native Linux `x86_64`/`aarch64`, static `musl` reproducible rebuilds, macOS Apple Silicon/Intel.

## 23. Documentation Status

All updated and synced (`Verified`): `README.md`, `README.vi.md`, `docs/quickstart.{en,vi}.md`, `docs/reference/{cli,refusal-codes,operations,governance-handbook}.md`, `release/README.md`, `examples/config/{local,dev,ci,server,postgres,agent}.toml`, `docs/plans/p5-progress.md`, `docs/reports/{traceability,p5-review-findings,p5-verification,p5-performance,p5-release-readiness,p5-final-report}.md`. `cli_docs` (`task-4044`) and `xtask traceability` pass.

## 24. Remaining Technical Debt

- `corro-agent` `check_client_key_permissions` enforces `0600` on Unix and is a documented no-op on Windows (whereas `signing_key` enforces `windows-acl` DACL via `corro-kernel::identity::OperatorKey`).
- `10` pre-existing modified/added `crates/corro-kernel/src/*.rs` files (`action`, `authn`, `authz`, `evidence`, `identity`, `lib`, `policy`, `project`, `sync`, `tsa`) do not yet carry an inline `READY FOR TWO-MAINTAINER REVIEW` doc comment (all 40 files are tracked below in §26).
- `11` pre-P5 `#[allow(clippy::too_many_arguments)]` suppressions remain outside P4 (§8).
- Separate per-product archives (CLI-only vs Server-only vs Agent-only) can be split later if artifact size warrants; currently one deterministic archive ships all 3 binaries preserving CLI naming compatibility.

## 25. External Blockers

1. **`INV-77b` (`BLOCKED`):** `release/trusted-keys.json` intentionally ships empty (`"lists": []`), and offline hardware-token `manifest.sig` files for both plugins + `default.policy.sig` do not exist.
2. **GitHub `release-signing` environment (`BLOCKED`):** Required-reviewer branch/environment protection rules on GitHub cannot be configured by this agent.
3. **Two-maintainer `corro-kernel` review (`BLOCKED`):** AI review cannot substitute for required human maintainer sign-off per `CONTRIBUTING.md`.
4. **Hosted cross-platform CI & release-profile benchmarks (`BLOCKED`):** Working tree is uncommitted; native Linux/macOS/musl CI runs and real-corpus LLM evaluation require committed push/external environment.
5. **`INV-71` external legal counsel (`EXCLUDED` for defensive release):** Required only before enabling excluded offensive `C16b` in production.

## 26. Required Maintainer Actions (`corro-kernel` Review Inventory)

All **40** modified/added `crates/corro-kernel/` files below are **`READY FOR TWO-MAINTAINER REVIEW`** (none are `REVIEWED`):

- **Modified tracked (13):** `Cargo.toml`, `src/action.rs`, `src/authn.rs`, `src/authz.rs`, `src/authz_policy.cedar`, `src/authz_policy.sha256`, `src/authz_schema.cedarschema`, `src/evidence.rs`, `src/identity.rs`, `src/lib.rs`, `src/policy.rs`, `tests/evidence.rs`, `tests/ui/foreign_action.stderr`.
- **Added / untracked (27):** `src/advisory_intel.rs`, `src/campaign.rs`, `src/claim.rs`, `src/cloud_posture.rs`, `src/data_governance.rs`, `src/finding.rs`, `src/fleet.rs`, `src/governance.rs`, `src/incident.rs`, `src/notifications.rs`, `src/p2.rs`, `src/p4.rs`, `src/project.rs`, `src/publishing.rs`, `src/reachability.rs`, `src/report.rs`, `src/response.rs`, `src/scheduler.rs`, `src/sla.rs`, `src/sync.rs`, `src/tsa.rs`, `tests/claim_corpus.rs`, `tests/finding.rs`, `tests/fixtures/claim_corpus.json`, `tests/p2.rs`, `tests/p3.rs`, `tests/p4.rs`.

## 27. Release Candidate Readiness

**`PASS` (local dry-run, `Verified`).** Pre-release tags (`v0.1.0-alpha.*`, `v0.1.0-rc.*`) pass `release-check` with explicit pre-release notice, bundle all 3 binaries + both signed plugins + `web/dist`, verify byte determinism, and pass `verify-package` on plain and space-containing paths.

## 28. Production Stable Release Readiness

**`BLOCKED`.** Do **not** cut a stable `v0.1.0` tag until every item in **Table H** is completed and `cargo xtask release-check --tag v0.1.0` exits `0` with green cross-platform CI on the tagged commit.

## 29. Final Recommendation

1. Keep the repository **defensive-only** (`C16b` excluded).
2. Human maintainers complete **Table H** in order: two-maintainer `corro-kernel` review -> DCO-signed PR & full hosted CI (Linux/macOS/musl/PG16/Playwright) -> hardware-token enrollment & offline plugin/policy signing -> GitHub `release-signing` reviewer rules -> optional `v0.1.0-rc.1` soak & release-profile PG16 benchmark -> stable `v0.1.0`.

---

## Summary Tables (`A`–`H`)

### A. Milestone Status

| Milestone | Scope | Result | Evidence | Remaining Issues |
| --- | --- | --- | --- | --- |
| M1 | Independent source review & core fixes | PASS | `task-4044`, `P5-F01`–`F43` | Two-maintainer review of 40 `corro-kernel` files |
| M2 | Invariant & traceability verification | PASS | `cargo xtask traceability` (`26`/`105`/`20`) | `INV-77b` `BLOCKED`; `C16b` `EXCLUDED` |
| M3 | Full regression & ignored test reconciliation | PASS | `task-4044` (588 pass, 0 fail, 7 ign; 5 run), `task-3801` | `sync_nightly` `NOT_RUN` (external network) |
| M4 | DB integrity, concurrency & recovery | PASS | `task-3805` (PG16 27/27 + RLS), PG16 restore `3631ms` | None |
| M5 | Web UI, API, CLI, MCP & Playwright E2E | PASS | `task-4059` (PG16 HTTP + 15 Chrome checks), `cli_docs` | None |
| M6 | Performance benchmarks & `k6` load test | PASS | `task-3801`, `task-3836`, `task-3962` | Release-profile Linux PG16 load `Not measured` |
| M7 | CI/CD selective execution & hardening | PASS (local) | `ci_changes` tests, full SHA pinning | Hosted CI run `BLOCKED` (uncommitted tree) |
| M8 | Release engineering & multi-package | PASS (local) | `task-4053` (deterministic, plain+space pass) | Production signing `BLOCKED` (`INV-77b`) |
| M9 | Operational readiness & final acceptance | PASS | 5/5 `config check`, all P5 reports finalized | External blockers in Table H |

### B. Findings Summary

| Severity | Found | Fixed | Remaining | Blocked |
| --- | ---: | ---: | ---: | ---: |
| CRITICAL | 10 | 10 | 0 | 0 |
| HIGH | 18 | 18 | 0 | 0 |
| MEDIUM | 13 | 13 | 0 | 0 |
| LOW | 3 | 3 | 0 | 0 |
| **Total** | **44** | **44** | **0** | **0** |

*(External signing/review/CI blockers are operational release gates tracked in Tables G & H rather than open code defects.)*

### C. Test Summary

| Suite | Passed | Failed | Ignored | Not Run | Evidence |
| --- | ---: | ---: | ---: | ---: | --- |
| `cargo test --workspace --locked` (`95` suites) | 588 | 0 | 7 | 0 | `task-4044` (`Verified`) |
| `corro-plugin-host --ignored` | 4 | 0 | 0 | 0 | `task-4044` (`Verified`) |
| `corro --test leak --ignored` | 1 | 0 | 0 | 0 | `task-4044` (`Verified`) |
| `corro-kernel --release --test evidence -- --ignored` (100k) | 1 | 0 | 0 | 0 | `task-3801` (`Verified`, `35.81s`) |
| `corro-advisory --test sync_nightly -- --ignored` | 0 | 0 | 0 | 1 | `NOT_RUN / BLOCKED` (external network) |
| `corro-store-postgres` `postgres_rls` (`27/27` + RLS) | 1 | 0 | 0 | 0 | `task-3805` (`Verified`, `24.92s`) |
| `corro-server` PG16 cross-tenant HTTP isolation | 1 | 0 | 0 | 0 | `task-4059` (`Verified`, `1.47s`) |
| `corro-store-sqlite --release --test perf_bench` | 1 | 0 | 0 | 0 | `task-3836` (`Verified`, `1.22s`) |
| `corro --test cli_docs` | 1 | 0 | 0 | 0 | `task-4044` (`Verified`, `0.02s`) |
| `web/e2e/console.spec.ts` (Playwright Chrome + PG16) | 15 checks | 0 | 0 | 0 | `task-4059` (`Verified`) |
| `k6 v2.3.0` (`scripts/bench/k6-local.js`) | 3,516 checks | 0 | 0 | 0 | `task-3962` (`Measured`) |

### D. Requirements Coverage

| Category | Total | PASS | FAIL | BLOCKED | NOT RUN | EXCLUDED |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Capabilities (`C1`–`C25`; `C16` split into `C16a`/`C16b`) | 26 | 25 | 0 | 0 | 0 | 1 (`C16b`) |
| Invariants (`INV-1`–`INV-105`, excl. `INV-74`; `INV-77` split) | 105 | 104 | 0 | 1 (`INV-77b`) | 0 | 0 |
| Architecture requirements (`R-1`–`R-20`) | 20 | 20 | 0 | 0 | 0 | 0 |

### E. Performance Comparison

| Metric | Before | After | Difference | Measurement Environment |
| --- | --- | --- | --- | --- |
| `web/` JS bundle | `245.72 kB` (`74.48 kB` gzip) | `257.72 kB` (`76.83 kB` gzip) | `+12.00 kB` (`+2.35 kB` gzip) | `Measured` (`vite build`, Windows) |
| `web/` CSS bundle | `4.14 kB` (`1.36 kB` gzip) | `4.68 kB` (`1.51 kB` gzip) | `+0.54 kB` (`+0.15 kB` gzip) | `Measured` (`vite build`, Windows) |
| PG16 `postgres_rls` | `20.86s` (`22/22` cases) | `24.92s` (`27/27` cases) | `+4.06s` (`+5` cases) | `Measured` (Docker `postgres:16-alpine`) |
| 100k evidence release verify | Not measured in P5 start | `35.81s` | — | `Measured` (`task-3801`, release, Windows) |
| SQLite `10k` findings seed / page | Not measured in P5 start | `794.34ms` (`12,589.1/s`) / `0.017ms` | — | `Measured` (`task-3836`, release, Windows) |
| PG16 `pg_dump`/`pg_restore` | Not measured in P5 start | `3,631ms` | — | `Measured` (Docker `postgres:16-alpine`, empty DB) |
| `k6` HTTP load (`1->8 VUs`) | Not measured in P5 start | `152.76 rps`, `p95=81.58ms`, `p99=124.44ms`, `0.00%` fail | — | `Measured` (`task-3962`, debug `corro-server` + PG16) |
| Multi-binary zip (debug dry-run) | Not measured (CLI-only before) | `33,718,866` bytes (deterministic) | — | `Measured` (`task-4053`, Windows) |

### F. CI/CD Comparison

| Workflow | Before | After | Runner-Minutes | Cache Effectiveness |
| --- | --- | --- | --- | --- |
| `.github/workflows/ci.yml` | No PG16 service, no `web/`, no `migrations-frozen`/`traceability`/`ci-required` | Selective `changes` job (reverse-deps), PG16 service, `migrations-frozen`, `traceability`, `web/`, 3 binaries, strict `ci-required`, 40-char SHA pins | `Not measured` (uncommitted local tree) | `Estimated` improved on docs-only/web-only PRs; shared `rust-cache` preserved |
| `.github/workflows/release.yml` | `corro` + SCA only, existence-only `.sig`, unhashed SBOMs, `--clobber` | 3 binaries + 2 plugins + `web/dist`, `trust-verify`, `package`/`verify-package`, SBOMs in `SHA256SUMS`/SLSA/cosign, digest-conflict guard, fail-closed `release-check` | `Not measured` (no tag pushed) | Reproducible builds keep isolated target caches (no cross-cache) |
| `.github/workflows/sync-nightly.yml` | Existing SHA-pinned workflow | Unchanged | `Not measured` | N/A |
| `.github/workflows/fuzz-nightly.yml` | Existing SHA-pinned workflow | Unchanged | `Not measured` | N/A |

### G. Release Readiness

| Requirement | Status | Evidence | Required Action |
| --- | --- | --- | --- |
| Defensive implementation completeness | PASS (`Verified`) | `M1`–`M9`, `0` stubs | None |
| Automated local/PG16/E2E verification | PASS (`Verified`) | `task-4044`, `task-3805`, `task-4059`, `task-3962` | None locally |
| Two-maintainer `corro-kernel` review | BLOCKED | 40 files listed in §26 (`READY FOR TWO-MAINTAINER REVIEW`) | Two human maintainers review & sign off |
| Cross-platform hosted CI (Linux/macOS/musl) | BLOCKED | Windows/WASM/PG16 container verified locally | Commit/push PR & confirm green CI |
| Hardware-token trust root & offline sigs (`INV-77b`) | BLOCKED | `release-check --tag v0.1.0` exit `1` (`task-4053`) | Enroll key & sign both plugin manifests + retention policy |
| GitHub `release-signing` reviewer rules | BLOCKED | YAML declares `environment: release-signing` | Enable required human reviewers in GitHub UI |
| Offensive `C16b` & legal counsel (`INV-71`) | EXCLUDED | `docs/plans/p3-plan.md` §3 | N/A for defensive-only release |

### H. Remaining Maintainer Actions

| Action | Reason | Dependency | Exact Procedure |
| --- | --- | --- | --- |
| 1. Two-maintainer review of `crates/corro-kernel/` | Required by `CONTRIBUTING.md` (AI review does not count) | Human reviewers | Review all 40 files listed in §26, record sign-off in PR |
| 2. Commit with DCO & open PR | Working tree has zero Git mutations | Action 1 (or parallel draft PR) | Verify `git diff`, commit with `-s`, push branch, open PR |
| 3. Verify hosted cross-platform CI | Validate Linux/macOS/musl/PG16/Playwright on GitHub | Action 2 | Confirm `ci-required` green across all matrix jobs |
| 4. Enroll hardware-token trust root & offline-sign | Clears `INV-77b` & stable `release-check` | Maintainer HSM/token | Follow `release/README.md`: populate `release/trusted-keys.json` (`seq: 1`), run `cargo xtask build-plugins`, sign both `manifest.sig` + retention policy, verify `cargo xtask trust-verify` & `cargo xtask release-check --tag v0.1.0` |
| 5. Configure GitHub `release-signing` protection | Prevents unauthorized cosign signing | Repo admin | Settings -> Environments -> `release-signing` -> add required human reviewers |
| 6. Cut `v0.1.0-rc.1` soak & release-profile PG16 bench | Validate release binaries & archive sizes | Actions 3–5 | Tag RC, verify `SHA256SUMS` + `cosign verify-blob`, benchmark release PG16 before tagging `v0.1.0` |
