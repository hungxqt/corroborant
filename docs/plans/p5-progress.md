# Phase P5 Progress Checkpoint

> **Status taxonomy:** `PENDING` | `IN_PROGRESS` | `PASS` | `FAIL` | `BLOCKED` | `NOT_RUN` | `EXCLUDED`.
> **Rule:** Never mark `PASS` without fresh command evidence on the current working tree.

## Checkpoint Header

| Field | Value |
| --- | --- |
| **Branch** | `main` |
| **Base HEAD** | `260e4368795fd13be96339d148ef4ad488c1d2d9` (zero Git mutations performed) |
| **Pre-P5 Source Fingerprint** | `files=585 sha256=360c01cdf3a7e87c30fb105803a0b90291d23024a53c686ae44f5d2b52f72ecf` |
| **Final P5 Source Fingerprint** | `files=619 sha256=8381b5fb790ea6f20763cb4c44cb09abf4b64d331de963b00989855f5c154ffc` (computed prior to final P5 report writes; code/config unchanged after) |
| **Current Milestone** | `M1`–`M9` complete within technical defensive scope; production stable release remains `BLOCKED` on external maintainer actions |
| **External Blockers** | (1) `release/trusted-keys.json` maintainer hardware-token enrollment & offline `manifest.sig` (both plugins) + `default.policy.sig` (`INV-77b`); (2) GitHub `release-signing` env required-reviewer rules; (3) two-maintainer review on all 40 modified/added `crates/corro-kernel/` files (`READY FOR TWO-MAINTAINER REVIEW`); (4) real GitHub-hosted Linux/macOS/musl CI execution on committed PR/tag; (5) `INV-71` external legal counsel review (applicable only to excluded offensive `C16b`, NOT the defensive-only release) |
| **Next Actionable Task** | Human maintainer actions listed in `docs/reports/p5-final-report.md` Table H |

## Milestone Tracker

| Milestone | Status | Findings Found | Findings Fixed | Key Verification Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| **Step 0** Hygiene & P5 Docs | PASS | `P5-F36` | `P5-F36` | `.gitignore` updated; 6 living P5 docs created | `web/node_modules` & `web/dist` ignored |
| **M1** Independent Code Review & Core Fixes | PASS | `P5-F01`–`F36` (initial audits) + `P5-F37`–`F43` (final diff audit) | All 43 fixed | `task-4044` (`fmt`, `clippy`, `check`, `lint-sources`, `layering`, `cargo test --workspace`) | Split `p2.rs` & `p4.rs` into domain modules; 0 CRITICAL/HIGH open |
| **M2** Invariants, Traceability & Boundary Tests | PASS | `P5-F20`, `P5-F34` | All fixed | `cargo xtask traceability` (`26`/`105`/`20`); `claim_corpus` + CLI exit-2 | `INV-77a` `PASS`, `INV-77b` `BLOCKED`; `C16b` `EXCLUDED` |
| **M3** Full Regression & Ignored Reconciliation | PASS | — | — | `task-4044` (95 suites, 588 passed, 0 failed, 7 ignored; 5 ignored run & passed); `task-3801` (100k evidence release, 35.81s) | 1 external-network ignored test (`sync_nightly`) `NOT_RUN` / `BLOCKED` |
| **M4** DB Integrity, Concurrency & Recovery | PASS | `P5-F03`, `F04`, `F07`, `F12`–`F16`, `F27`, `F30`, `F44` | All fixed | `task-3741` (SQLite 27/27), `task-3805` (PG16 27/27 + RLS + `42501`), PG16 backup/restore (`3631ms`), `task-4059` | `0006_p5_hardening.sql` (6/12); `0001`–`0005` untouched |
| **M5** Web UI, API, CLI, MCP & Browser E2E | PASS | `P5-F08`, `F11`, `F23`, `F24`, `F26`, `F28`, `F37`–`F39` | All fixed | `task-4044` (`web` build, `corro` + `corro-server` + `cli_docs`), `task-4059` (PG16 HTTP isolation + 15 Playwright Chrome checks, 0 page errors, 0 mutating requests) | Read-only Web UI verified against real PG16 + EdDSA OIDC JWKS |
| **M6** Performance Benchmarks & `k6` Load Test | PASS | `P5-F27` | Fixed | `task-3801` (100k evidence `35.81s`), `task-3836` (`perf_bench` 1k/10k + EQP), `task-3962` (`k6` 3,516 reqs, 152.76 rps, p95 81.58ms, 0% fail), PG16 `EXPLAIN ANALYZE` | Debug `corro-server` loopback baseline; limitations documented |
| **M7** CI/CD Selective Execution | PASS (local) / BLOCKED (hosted run) | `P5-F09`, `F43` | All fixed | `xtask ci_changes` unit tests (`task-3836`); SHA-pinned `.github/workflows/{ci,release}.yml` | Hosted Linux/macOS/musl runs require committed push/PR |
| **M8** Release Engineering & Multi-Package | PASS (local) / BLOCKED (stable sign) | `P5-F10`, `F40`, `F41` | All fixed | `task-4053` (double `package` SHA-256 identical, `33,718,866` bytes; `verify-package` plain + space path; `release-check` `v0.1.0` exit `1`, `v0.1.0-alpha.1` exit `0`) | Production hardware-token signing remains `BLOCKED` |
| **M9** Operational Readiness & Final Report | PASS | `P5-F25`, `F35`, `F42`, `F44` | All fixed | All 5 `examples/config/*.toml` `config check` exit `0`; `docs/reports/p5-final-report.md` (29 sections + Tables A–H) | Zero Git mutations; zero leftover Docker containers |

## Final Safety Snapshot

- `git log -1 --oneline`: `260e436 ci: use literal RUSTUP_TOOLCHAIN value in msrv job env`
- `git diff --stat`: `81 files changed, 15605 insertions(+), 1153 deletions(-)` + `163` untracked files
- `docker ps -a`: empty (zero containers)
