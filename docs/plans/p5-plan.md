# Phase P5 Implementation Plan — Independent Review, Hardening & Release Readiness

> **Status:** IN_PROGRESS
> **Baseline:** `main` @ `260e4368795fd13be96339d148ef4ad488c1d2d9` (`v0.1.0-alpha.1`) + uncommitted P0–P4 working tree (`files=585`, `sha256=360c01cdf3a7e87c30fb105803a0b90291d2d9` — exact SHA-256: `360c01cdf3a7e87c30fb105803a0b90291d23024a53c686ae44f5d2b52f72ecf`).
> **Scope Rule:** Strictly defensive. Active offensive execution (`C16b`) remains `EXCLUDED`. Zero git commits/pushes/tags/resets, zero DCO self-certification, zero fake hardware/human/legal approvals.

---

## Milestones & Execution Order

| Milestone | Scope | Exit Criteria |
| --- | --- | --- |
| **M1** | Independent source code review (`corro-*`, `xtask`, `web/`), domain-module split of `p2.rs`/`p4.rs` (preserving 100% API compatibility), elimination of P4 `clippy::too_many_arguments`, strict Ed25519 verification, removal of dead code / silent fallbacks, critical/high security fixes across kernel/server/CLI/agent | All findings logged in `docs/reports/p5-review-findings.md`; CRITICAL/HIGH fixed with regression tests; `layering`, `lint-sources`, `clippy -D warnings` pass |
| **M2** | Invariant & traceability verification (`C1`–`C25` w/ `C16a`/`C16b`, 104 `INV-1..105` excl. `INV-74`, `R-1..20`), `INV-71` defensive-release clarification, `INV-77` split (`INV-77a` PASS / `INV-77b` BLOCKED), `cargo xtask traceability`, confidence threshold boundary tests (`7499`/`7500`/`9499`/`9500`/`9900`/`9901`) & raised-bar corpus | `cargo xtask traceability` exits `0`; zero `PASS` without code & test evidence; config/CLI exit-2 boundary tests pass |
| **M3** | Full regression & cross-platform test audit, explicit reconciliation of all 7 `#[ignore]` tests, Windows/Unix/WASM/musl status | Exact per-test ignored reconciliation table; all runnable suites green on final working tree |
| **M4** | Forward-only `0006_p5_hardening.sql` (SQLite + PG RLS, hot-path indexes), PG append-only revokes across all chain tables, atomic `append_evidence` backing-blob check, PG `READ COMMITTED` race fixes (`finish_scan_run`/`advance_sync_run`/`finish_sync_run`/`put_blob`/`PutAupAcceptance`/`EnqueueJob`/`PutKev`), `REPEATABLE READ` multi-statement reads, SQLite `INSERT OR IGNORE` -> `ON CONFLICT DO NOTHING` (11 sites), zero-row `UPDATE` guards (7 sites), `UpsertAgent` revocation permanence, `PutAgentTelemetry` monotonicity, `EraseDerivedProjections` real row count, expanded `corro-store-conformance` (`27/27`), PG16 `pg_dump`/restore rehearsal | Conformance `27/27` on SQLite & Docker PG16; PG16 dynamic RLS + append-only `42501` + `corro_halt_advancer` + backup/restore pass |
| **M5** | Web UI hardening (`Promise.allSettled`, Incidents/Fleet read-only views, `AbortController`, cross-boundary state reset, `401` vs `403`, WCAG AA contrast, responsive fixes, CSP), Playwright real-browser E2E against live `corro-server` (OIDC + CORS + synthetic DB), API/CLI/MCP/IDE parity & exit-code contract fixes | `npm ci`, `typecheck`, `lint`, `build`, Playwright E2E pass; CLI/API/MCP/IDE parity verified |
| **M6** | Reproducible performance benchmarks (100k evidence release test, 1k/10k SQLite scale bench, PG16 `EXPLAIN ANALYZE`, local `k6 v2.3.0` HTTP load test against `corro-server`, Web bundle size) | Before/After real measurements recorded in `docs/reports/p5-performance.md` (zero fabricated metrics) |
| **M7** | Selective CI execution (`cargo xtask affected-crates` via `cargo metadata`), `ci.yml` (+ `migrations-frozen`, `traceability`, PG16 service container, `web/`, Playwright, `corro-server`/`corro-agent` smoke, `ci-required`), `release.yml` hardening, `fuzz-nightly.yml` improvements | YAML validated, `affected-crates` unit tests cover all 17 change classes, remote runtime honestly noted as `NOT_RUN` until pushed |
| **M8** | Multi-package release engineering (`xtask/src/{dist,trust_verify,package,verify_package,release_check}.rs`) for CLI (`corro` + BOTH WASM plugins), Server (`corro-server` + `web/dist` + migrations), and Agent (`corro-agent`); deterministic archives; `SHA256SUMS` covering standalone SBOMs; real Ed25519 trust/manifest/policy verification; no `--clobber` overwrites; local dry-run & out-of-the-box archive verification (clean dir + path w/ spaces) | Deterministic double-package hash match; extracted binary smoke tests pass; `release-check --tag v0.1.0` fails closed on missing trust root |
| **M9** | Credential-free config examples (`examples/config/`), structured logging + `x-request-id` + `/readyz` schema check + `SIGTERM` shutdown, failure-recovery tests, doc sync (`README`, `README.vi`, quickstarts, CLI/refusal/governance/operations/release docs), fresh independent final review, FINAL full verification suite on unmodified final working tree, 29-section + 8-table `docs/reports/p5-final-report.md` | All feasible gates pass on final working-tree fingerprint; 7 readiness dimensions reported separately & honestly |

## Architecture Budgets & Constraints
- `product_binaries <= 4` (remains `3/4`: `corro`, `corro-server`, `corro-agent`; all P5 tooling lives inside `xtask` with `deps = []`).
- `migrations_per_backend <= 12` (`5/12` -> `6/12` with `0006_p5_hardening.sql`; `0001`–`0005` untouched).
- `config_keys <= 40` (keep `<= 40`; verified `30/40` baseline).
- Single TLS provider: `rustls` + `ring` (ADR `0006`).
- `unsafe_code = "forbid"` in all non-glue crates.
- All `crates/corro-kernel/` modifications marked `READY FOR TWO-MAINTAINER REVIEW`.
