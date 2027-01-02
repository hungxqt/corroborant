# Phase P5 Release Readiness Assessment

> Distinguishes all 7 readiness dimensions independently. Zero single "PASS" conflating code completion with production stable release readiness.

## 7 Readiness Dimensions

| # | Dimension | Status | Rationale & Evidence |
| --- | --- | --- | --- |
| 1 | Implementation completion (defensive scope) | **PASS** | P0–P4 defensive features + P5 hardening (`P5-F01`–`P5-F44`) implemented with zero production stubs, zero mocks in production paths, `3/4` product binaries, `6/12` migrations/backend, `30/40` config keys. |
| 2 | Automated verification completion | **PASS** | `task-4044` (19/19 gates, `95` suites, `588` passed, `0` failed, `7` ignored with `5` run & passed), `task-3801` (100k evidence release, `35.81s`), `task-3805` (PG16 `27/27` conformance & RLS), `task-4059` (PG16 HTTP isolation + 15 Playwright Chrome E2E), `task-3962` (`k6`), `task-4053` (M8 dry-run). *Note:* 1 external-network ignored test (`sync_nightly`) is `NOT_RUN` / `BLOCKED`. |
| 3 | Independent review completion | **IN_PROGRESS / BLOCKED (human gate)** | Four initial adversarial AI read-only audits + Final P5 Diff Audit complete (0 CRITICAL/HIGH open). **Two-maintainer human review required** on all 40 modified/added `crates/corro-kernel/` files (`READY FOR TWO-MAINTAINER REVIEW`, never `REVIEWED`). |
| 4 | Cross-platform verification | **PARTIAL / BLOCKED (CI run pending)** | Runtime verified locally on **Windows `x86_64-pc-windows-msvc`** + **`wasm32-wasip2`** + **Linux container PostgreSQL 16**. Native Linux `x86_64`/`aarch64`, static `musl` repro-build, and macOS Apple Silicon/Intel CI execution require a committed PR/push on GitHub Actions. |
| 5 | Release candidate readiness (`v0.1.0-alpha.*` / `-rc.*`) | **PASS (local dry-run)** | `cargo xtask release-check --tag v0.1.0-alpha.1` exits `0` with pre-release notice; `package` is byte-deterministic (`33,718,866` bytes debug archive, `sha256:698f2ff7...`); `verify-package` passes on plain and space-containing paths (`keys=1, binaries=3, plugins=2`); `release.yml` pins all actions by full 40-char SHA, removes `--clobber`, and includes SBOMs in `SHA256SUMS`/SLSA/cosign. |
| 6 | Production stable release readiness (`v0.1.0+`) | **BLOCKED** | Blocked by: (1) empty `release/trusted-keys.json` & missing offline hardware-token `manifest.sig` for both plugins + `default.policy.sig` (`INV-77b`; `release-check --tag v0.1.0` fails closed exit `1`), (2) GitHub `release-signing` environment required-reviewer protection rules, (3) DCO-signed commits + branch/PR flow, (4) two-maintainer review on 40 `crates/corro-kernel/` files, (5) green hosted Linux/macOS/musl CI on the tagged commit, (6) production-signed SBOMs & real-dataset release-profile benchmarks. |
| 7 | Original full roadmap completion | **EXCLUDED / BLOCKED** | Active offensive execution (`C16b`: recon, active web scan, exploit chains, payloads, credential theft, evasion) is strictly **`EXCLUDED`**. External legal counsel review (`INV-71`) applies only to excluded offensive `C16b` production clearance, not to the defensive-only release. |

## Multi-Package Distribution Matrix (`xtask package` / `release.yml`)

| Product | Packaged Contents | Local Dry-Run (`task-4053`) | Notes |
| --- | --- | --- | --- |
| `corro` (CLI) | `bin/corro(.exe)`, `lib/corroborant/plugins/{corro-engine-sca,corro-engine-static}/{component.wasm,manifest.json,manifest.sig}`, `trusted-keys.json`, legal files (`LICENSE`, `LICENSE-MIT`, `NOTICE`, `TRADEMARKS.md`), `sbom/*` | **PASS** (bundled in unified deterministic archive; `init` + `config check` smoke test passed on plain & space paths) | Both engines verified via `trust-verify` before packaging |
| `corro-server` | `bin/corro-server(.exe)`, `share/corroborant/web/*` (`web/dist`), legal files, `sbom/*` | **PASS** (`--version` verified from extracted archive; PG16 + Playwright E2E + `k6` verified separately against `target/debug/corro-server.exe`) | Migrations compiled into binary; TLS terminates at reverse proxy for HTTP (mTLS built in for Fleet gRPC) |
| `corro-agent` | `bin/corro-agent(.exe)`, legal files, `sbom/*` | **PASS** (`--version` verified from extracted archive; mTLS enroll/heartbeat/telemetry/offer tested in `p4_fleet_mtls`) | Unix `0600` client-key check enforced; Windows `signing_key` uses `windows-acl` DACL |

> Note: `xtask package` currently bundles all 3 products (`corro`, `corro-server`, `corro-agent`), both plugins, `web/dist`, `trusted-keys.json`, legal notices, and `sbom/*` into one deterministic per-target archive (`corroborant-<ver>-<target>.{zip,tar.gz}`) alongside standalone SBOMs and `SHA256SUMS`. This preserves full CLI archive naming compatibility while shipping all 3 binaries with zero extra product binary count (`3/4` budget).

## Offline Hardware-Token Signing Instructions (Required Before Stable Tag)

See [`release/README.md`](../../release/README.md):
1. Enroll hardware-token Ed25519 key list (`sequence: 1`) into `release/trusted-keys.json`.
2. Build plugins without `--dev-key` (`cargo xtask build-plugins`) and offline-sign the printed `corro.plugin-manifest.v1` digests into `release/plugins/corro-engine-sca/manifest.sig` and `release/plugins/corro-engine-static/manifest.sig`.
3. Offline-sign the default retention policy digest (`cargo xtask retention-digest <policy-file>`).
4. Verify locally: `cargo xtask trust-verify --trusted-keys release/trusted-keys.json --plugins-dir release/plugins` and `cargo xtask release-check --tag v0.1.0` (must exit `0`).
5. Configure GitHub `release-signing` environment with required human reviewers before tagging.
