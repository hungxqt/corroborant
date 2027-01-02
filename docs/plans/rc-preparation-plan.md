# Post-Alpha.2 Stabilization, Hardening & RC Preparation Plan

- **Baseline commit:** `42e527c44e8e615d4f8f61020b25e0aeca66ed16` (`main`, `v0.1.0-alpha.2`)
- **Workspace layout:** 19 Rust crates (`18` in `crates/` + `xtask`), 3 product binaries (`corro`, `corro-server`, `corro-agent`), 2 WASM plugins (`corro-engine-sca`, `corro-engine-static`), 6 frozen SQL migrations per backend (`0001`–`0006`).
- **Scope:** Defensive hardening and RC readiness (`M0`–`M10`). `C16b` remains `EXCLUDED`. No git commits, pushes, tags, releases, or external repository mutations are performed in this working tree.

## Milestones & Dependencies

| Milestone | Priority | Objective | Dependencies |
| --- | --- | --- | --- |
| M0 | P0 | Baseline snapshot, tracking documents, ADR 0009 | None |
| M1 | P0 | Unified SemVer release channel policy (`arch/release-channel-vectors.json`), strict `rc`/`stable` signing gate, fix `release-dry-run` false positive | M0 |
| M2 | P0 | Publisher post-upload remote verification, tag existence checks, error classification, non-deterministic Sigstore bundle resume safety, mock-runner test suite | M1 |
| M3 | P0–P1 | Standalone per-binary CI builds (`corro`, `corro-server`, `corro-agent`), `browser-e2e` / `scripts/bench/**` / release-vector CI wiring, paginated exact-SHA `verify_release_ci.py` | M1 |
| M4 | P1 | Hosted Playwright Browser E2E (`CORRO_PG_MODE=docker\|direct`, 30 seeded findings, 22+ checks, multi-browser & responsive viewports) | M3 |
| M5 | P0–P1 | `verify-package` ELF/Mach-O/PE header checks + `--static-only` + Unicode/space smoke tests for all 3 binaries + complete workspace CycloneDX/SPDX SBOM (`cargo xtask sbom-bundle`) | M1 |
| M6 | P1 | Real SQL benchmarks in `perf_bench.rs` (`black_box`), SQL keyset pagination `Store::list_findings_page` (no migration edits), loopback `k6` endpoint-tagged benchmark & Before/After profiling | None |
| M7 | P0–P1 | Non-superuser `corro_backup` (`BYPASSRLS`, `SELECT` only) PG16 backup/restore rehearsal + SQLite backup/restore + distributed reliability tests | M6 |
| M8 | P1 | Reconcile `P5-F01`–`P5-F44`, verify architecture budgets / ADRs 0006–0009 / traceability, deterministic per-claim-kind `claim_corpus` report | M1–M7 |
| M9 | P0 | Full regression sweep on final working tree, reconcile all 7 ignored tests, sync current-state docs (preserving historical P5 reports), clean temp artifacts | M1–M8 |
| M10 | P0 | Finalize `rc-findings.md`, `rc-verification.md`, `rc-performance.md`, `rc-readiness.md`, `rc-final-report.md` | M9 |

## Hard Guardrails

- Preserve `unsafe_code = "forbid"` and zero `unwrap`/`expect`/`todo`/`unimplemented`/`dbg` in production code.
- Never alter frozen migrations `0001`–`0006` or rewrite historical P5 reports.
- Never weaken security invariants, fabricate human approvals/DCO/production trust roots, or fall back to development keys for `rc`/`stable`.
- Report unexecuted or externally gated items honestly as `NOT_RUN`, `BLOCKED`, or `EXCLUDED`.
