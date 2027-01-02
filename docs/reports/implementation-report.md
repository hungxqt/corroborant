# Corroborant Implementation Report (P0–P4)

> **Status taxonomy:** `PASS` | `FAIL` | `BLOCKED` | `NOT RUN` | `EXCLUDED` (no aggregate percentage masks gaps).
> **Two-maintainer review rule:** All modified/created files under `crates/corro-kernel/` are `READY FOR TWO-MAINTAINER REVIEW` (never `REVIEWED`).
> **Git/Release rule:** Zero `git commit`, `git push`, `git merge`, `git tag`, `git reset`, DCO self-certifications, GitHub permission edits, or published releases were performed.

---

## 1. Executive Summary

Autonomous implementation completed the feasible engineering scope of **P0** (pre-stable fixes & hardening), **P1** (findings lifecycle, PostgreSQL + RLS, team server, signed sync & RFC 3161, project/code assurance, reachability, bounded AI/MCP + corpus, reporting/provenance/SLA, read-only Web UI & IDE socket, server retention), **P2** (CSAF/OpenVEX advisory intelligence, re-test campaigns, transactional outbox & remote-write journal, distributed fair scheduling, self-hosted ADR), **P3 defensive-only** (ordered governance gate, dual-human approval metadata, kill-switch halt/resume fence, pure in-memory `SIMULATED` synthetic simulator), and **P4 defensive-only** (`corro-agent` mTLS gRPC fleet agent, runtime detection custody & deterministic correlation, governed reversible fixture response & separate `corro_halt_advancer` role, read-only allowlisted cloud posture, legal holds/export/projection-only erasure/7-year signed tombstones, local packaging/upgrade/backup-restore rehearsal).

Active offensive execution (`C16b`) is strictly **`EXCLUDED`**. Real production release signing/trust root (`P0.2`/`INV-77`), GitHub `release-signing` environment required-reviewer rules, external legal counsel review (`INV-71`), and two-maintainer review for `crates/corro-kernel/` remain **open external actions (`BLOCKED` / `READY FOR TWO-MAINTAINER REVIEW`)**. Implementation completion is therefore **distinct from** production release readiness (§24).

## 2. Repository Baseline

| Field | Value |
| --- | --- |
| Repository | `https://github.com/hungxqt/corroborant` |
| Branch | `main` |
| Base HEAD | `260e4368795fd13be96339d148ef4ad488c1d2d9` (`v0.1.0-alpha.1`) |
| Working Tree | Uncommitted local changes across P0–P4 |
| Host OS | Microsoft Windows NT `10.0.26300.0` (`x86_64-pc-windows-msvc`) |
| Rust Toolchain | `rustc 1.101.0 (4fe83d837 2026-12-22)` / `cargo 1.101.0 (6b5fa4792 2026-12-16)` + `wasm32-wasip2` |
| Node / npm | `v24.21.0` / `12.2.3` |
| Docker | `29.8.0` (`postgres:16-alpine` cached locally; zero leftover containers) |
| External QA Tools | `wasm-tools`, `cargo-deny`, `cargo-audit` in `$env:TEMP\corro-qa-tools\bin` |

## 3. Phase P0 Implementation Status

- **Code implemented fully?** Yes (`P0.1`, `P0.3`–`P0.6`, `P0-B1`–`B4`).
- **Behavior verified?** Yes (`task-892`, `task-1125`, `task-3016`, `task-3053`, `task-2986` Windows DACL fail-closed refusal).
- **Acceptance criteria met in scope?** Yes for engineering scope; `P0.2` (`release/trusted-keys.json` & offline signatures) is **`BLOCKED`** externally.
- **Missing vs original roadmap?** Enrolled maintainer hardware-token public key(s) in `release/trusted-keys.json`, offline `manifest.sig` / `default.policy.sig`, and GitHub `release-signing` environment required-reviewer rules (`protection_rules: []`).

Key outcomes: all 7 GitHub Actions pinned to verified 40-char commit SHAs; single `rustls`+`ring` TLS provider retained (ADR `0006`); safe `windows-acl = "0.3.0"` owner-only DACL guard under `unsafe_code = "forbid"` (ADR `0007`, verified failing closed on a broad copied key ACL in `p4_rehearsal.rs`); retention shortening, pre-scan custody check (exit `6`), multi-project quickstart, and `init --data-dir` starter config fixed with regression tests.

## 4. Phase P1 Implementation Status

- **Code implemented fully?** Yes (`P1.1`–`P1.10`).
- **Behavior verified?** Yes (`task-999`, `task-1117`, `task-1564`, `task-1988`/`task-2991` `web/`, `task-2056`, `task-2077`, `task-2104`, re-verified inside `task-3016` and `task-3057`/`task-3061`).
- **Acceptance criteria met in scope?** Yes.
- **Missing vs original roadmap?** Two-maintainer review of `crates/corro-kernel/` files.

Delivered: stable finding IDs & optimistic concurrency with shared `ConfirmationGate`; `corro-store-postgres` (`sqlx`, `ENABLE/FORCE ROW LEVEL SECURITY`, privileged-role refusal); `corro-server` (`axum`/`tower`/`sqlx`, canonical path guard, Ed25519/OIDC exact `(issuer, subject)` auth, enqueue-only jobs); `corro push` signed sync + pure-Rust DER RFC 3161 TSA; `Project` aggregate & signed `wasm32-wasip2` `corro-engine-static` (SAST/secrets/IaC); bounded archives/OCI/SARIF/SBOM import + SPDX 3.0.1; reachability with complete-evidence negative rule; executor-free engagement-pinned MCP host & 10-kind labelled claim corpus (`precision_bps: None` on empty); deterministic HTML-escaped/MD/JSON reports, multi-producer provenance, bounded SLA & self-expiring accepted risk; read-only React 19 + TS 5.8 + Vite 6.4 console (`web/`) and IDE stdio/Unix-socket SARIF server; server retention floors (`30/40` config keys).

## 5. Phase P2 Implementation Status

- **Code implemented fully?** Yes (`P2.1`–`P2.5`, `0003_p2.sql`).
- **Behavior verified?** Yes (`task-2447`, `task-2458`, re-verified inside `task-3016` and `task-3057`).
- **Acceptance criteria met in scope?** Yes.
- **Missing vs original roadmap?** Real production telemetry for re-evaluating self-hosted architecture (documented honestly in ADR `0008`, continuing self-hosted model).

Delivered: CSAF 2.0 parser, affected PURL union, alias dedup, Ed25519 signed retractions, isolated advisory hits, OpenVEX 0.2.0 export; distinct re-test campaigns, immutable snapshots, comparable-coverage delta, governed sign-off supersession; atomic comments + bounded human mentions + transactional outbox with un-mutable `custody.break`, remote-write journal (`unknown` blocks blind resend), canonical HTTPS validation; atomic leader leases, `RequireLeaderFence` (`StoreError::Fenced`), fair boundary scheduling; ADR `0008`.

## 6. Phase P3 Implementation Status & Explicit Exclusions

- **Code implemented fully (defensive scope)?** Yes (`P3.1`–`P3.3`, `0004_p3.sql`).
- **Behavior verified?** Yes (`task-2570`, `task-2579`, re-verified inside `task-3016` and `task-3057`).
- **Acceptance criteria met in defensive scope?** Yes. **Original full P3 is NOT marked complete.**
- **Explicitly excluded (`EXCLUDED`):** `C16b` — active reconnaissance, active vulnerability probing on real or realistic targets, exploitation, exploit chains, payloads, credential theft, and detection evasion. No executor, payload, adapter, or call path was created or delegated.
- **External blocker:** Real legal counsel review required for production clearance (`INV-71`).

Delivered defensive scope: ordered cheapest-refusal-first governance gate, mechanical risk classification, bare IP refusal, narrow-only risk cap, local-mode refusal (`production-requires-team-server`), fail-closed counsel review flag, distinct dual-human single-use approvals with sealed approval evidence, monotonic kill-switch halt/resume fence, pure in-memory synthetic event simulator (`SIMULATED` banner, DB `CHECK (is_simulated = 1)`, `--export-real` exits `5`), and 90-day synthetic capture content purge keeping hashes and honoring legal holds.

## 7. Phase P4 Implementation Status

- **Code implemented fully (defensive scope)?** Yes (`P4.1`–`P4.6`, `0005_p4.sql`).
- **Behavior verified?** Yes (`task-2931`, `task-2986`, `task-2991`, `task-3016`, `task-3053`, `task-3057`, `task-3061`).
- **Acceptance criteria met in scope?** Yes for engineering scope; real production host/firewall/cloud mutations are excluded (isolated test fixtures/loopback only), and hardware release signing remains `BLOCKED`.
- **Missing vs original roadmap?** Real host/cloud adapters (intentionally kept fixture/read-only), hardware-token release signing, published release.

Delivered:
- **`P4.1` Fleet Agent (`corro-agent` + `corro-server::fleet_grpc`)**: Replaced stub `corro-agent` with `tonic` (`tls-ring`) + `prost` client (`enroll`, `run`, `status`, `verify-update`; zero `corro-config`/`corro-store`/`sqlx`/`wasmtime`, zero `protoc` required). Server implements `corro.fleet.v1.FleetService` with strict mTLS (`client_auth_optional(false)`), leaf cert fingerprint verification, single-use hashed enrollment tokens, cert revocation, version-floor check, framed Ed25519 telemetry & update manifest verification, downgrade blocking, and canary rollout auto-halt on unhealthy beacon.
- **`P4.2` Runtime Detection & Incidents**: Redacted detections sealed atomically with backing `Write::PutBlob` custody blob (fixed a real `content-missing` exit-`6` bug caught by `p4_rehearsal.rs` in `corro-kernel/src/p4.rs::seal_evidence_in_uow`), deterministic replayable correlation ordered by `(received_at, id)` with storm cap and poison-pill `correlation_dlq` isolation, and event-sourced incidents rejecting backdated events.
- **`P4.3` Governed Defensive Response**: Closed predefined fixture action enum (`isolate-network-fixture`, `quarantine-artifact-fixture`, `stop-process-fixture`) with mandatory 1:1 typed reversal, zero arbitrary commands, `applied != verified`, ambiguous outcome rollback/manual intervention fallback, durable journal, and separate PostgreSQL `corro_halt_advancer` role (`SELECT, INSERT` on `response_halt_fence` only under RLS; `corro_app` denied `UPDATE`/`DELETE` with `42501`).
- **`P4.4` Read-Only Cloud Posture**: Closed allowlist (`read_iam_policies`, `read_storage_encryption`, `read_network_exposure`, `read_logging_status`), rejects write ops (`delete_bucket` exit `5`) and embedded credential keys with zero echo, seals snapshot blob + evidence, deterministic coverage disclosure.
- **`P4.5` Complete Data Governance**: Legal hold place/release (fail-closed on hold or checker error), deterministic subject export with SHA-256, hard-allowlisted projection-only erasure (`finding`/`engagement` only; chains refused exit `5`; idempotent retry after `Failed`), and separate 7-year whole-chain expiry producing Ed25519-signed tombstone + signed expiry checkpoint (`tombstone_signer` unset fails closed HTTP `503`).
- **`P4.6` Supply-Chain & Packaging Rehearsal**: `crates/corro/tests/p4_rehearsal.rs` (populated P0 `0001` -> P4 `0005` SQLite upgrade, backup/restore, Windows loose-DACL fail-closed refusal, exit `6` + `CRITICAL:` under `--quiet`, `SHA256SUMS` check), `docs/reference/operations.md` runbook, `README.md`/`README.vi.md` sync, regenerated `docs/reference/cli.md`.

## 8. Architecture Changes

- Single governance kernel (`corro-kernel`) retained across CLI, CI, IDE, HTTP server, and fleet gRPC.
- Single TLS stack (`rustls` + `ring`) retained for HTTP, OIDC, RFC 3161, advisory sync, and gRPC mTLS (ADR `0006`).
- `corro-agent` strictly layered (`deps = ["corro-model", "corro-kernel"]`; `forbid = ["sqlx", "wasmtime"]`, zero `corro-config`/`corro-store`).
- `TcpListener` and `TcpListenerStream` confined exclusively to `crates/corro-server/src/listen.rs` via `BoundListener` and `into_incoming` (zero edits to `xtask/src/sources.rs`).
- Architecture budgets verified within limits: `product_binaries = 3/4` (`corro`, `corro-server`, `corro-agent`), `migrations_per_backend = 5/12`, `config_keys = 30/40`.
- Zero `unsafe` in product source code (only an error message string literal `"unsafe archive entry path rejected"` matched in `crates/corro-pipeline/src/inventory_ext.rs:43`).

## 9. Architecture Decisions

- Existing ADRs `0001`–`0005` preserved.
- [ADR 0006](../decisions/0006-tls-provider-ring.md): Retain single `rustls` + `ring` provider (no `aws-lc-sys`/`openssl`/`native-tls`).
- [ADR 0007](../decisions/0007-windows-key-file-dacl.md): Safe `windows-acl = "0.3.0"` owner-only DACL wrapper on Windows under `unsafe_code = "forbid"`.
- [ADR 0008](../decisions/0008-post-p2-self-hosted-evaluation.md): Continue self-hosted model post-P2; explicitly notes insufficient production telemetry/support data.

## 10. Database Changes

- Forward-only migrations (`5/12` per backend); `0001_p0.sql`–`0004_p3.sql` frozen and verified by `cargo xtask migrations-frozen`.
- New `0005_p4.sql` (SQLite + PostgreSQL) adds 20 tables (`agent_enrollment_token`, `agent_record`, `agent_cert_revocation`, `agent_telemetry`, `rollout_plan`, `update_manifest`, `detection_record`, `correlation_checkpoint`, `correlation_dlq`, `incident_event`, `incident_projection`, `response_operation`, `response_journal`, `response_halt_fence`, `cloud_snapshot`, `cloud_posture_result`, `erasure_record`, `data_export_job`, `chain_tombstone`, `expiry_checkpoint`).
- PostgreSQL `0005_p4.sql` enables `ENABLE` + `FORCE ROW LEVEL SECURITY` on all 20 P4 tables (dynamically verified across every non-ledger table in `postgres_rls.rs`).
- `crates/corro-store-postgres/src/migrate.rs` wraps `response_halt_fence` `REVOKE UPDATE, DELETE` from `corro_app` and conditional `GRANT SELECT, INSERT` to `corro_halt_advancer` in `IF to_regclass('response_halt_fence') IS NOT NULL` so `MIGRATIONS[..1] -> MIGRATIONS[..5]` upgrades work cleanly.
- Shared `corro-store-conformance` expanded to **22 cases** (all `22/22` pass on SQLite and real Docker PostgreSQL 16).
- `crates/corro-model/tests/golden/model-v1.txt`: +22 P4 domain lines appended after `sim-event`; 0/85 existing lines altered.

## 11. API Changes

- **gRPC mTLS (`corro.fleet.v1.FleetService`)**: `Enroll`, `Heartbeat`, `SubmitTelemetry`, `FetchUpdateOffer` (client cert mandatory).
- **HTTP `/v1/boundaries/{bnd}/...` (`crates/corro-server/src/p4_routes.rs`)**:
  - `fleet/{agents|enroll-tokens|revocations|rollouts|rollouts/{id}/promote|update-manifests}`
  - `detections`, `incidents`, `incidents/{id}/events`
  - `responses`, `responses/{id}/{approve|apply|verify|rollback}`, `responses/halt`
  - `cloud/posture`
  - `governance/{holds|holds/{id}/release|exports|erasure|chain-expiry}`
- Prior P1–P3 `/v1/*` routes preserved; server `tombstone_signer` defaults `None` and fails closed HTTP `503`.

## 12. CLI Changes

- **`corro-agent`**: `enroll`, `run`, `status`, `verify-update`.
- **`corro`**: added `fleet {token|agents|revoke|rollout {create|list|promote}}`, `incident {ingest|correlate|list|show|transition}`, `response {list|propose|approve|apply|verify|rollback|halt}`, `cloud posture`, and extended `governance` with `hold`, `release-hold`, `export`, `erase`, `expire-chain`.
- Exit-code contract (`0`–`6`, `4 > 3`, custody exit `6` + non-suppressible `CRITICAL:`) preserved.
- `docs/reference/cli.md` regenerated and verified via `cli_docs` (`task-2931`, `task-3016`).

## 13. Frontend Changes

- Read-only React 19 + TypeScript 5.8 (strict) + Vite 6.4 SPA in `web/` connected to live persisted `/v1/*` APIs (zero mock data, loading/empty/error/permission-denied states, responsive accessible layout).
- Re-verified in `task-2991`: `npm run typecheck` (`tsc --noEmit`), `npm run lint` (`eslint src --max-warnings=0`), and `npm run build` (`vite v6.4.6`, `dist/index.html 0.48 kB`, `dist/assets/index-B2JlkLo1.css 4.14 kB`, `dist/assets/index-C2ACZ7e1.js 245.72 kB | gzip: 74.48 kB`, 0 warnings/errors).

## 14. Security Verification

- Single execution path & unforgeable `Permit<A>` preserved (`lint-sources` PASS, `task-3016`).
- Zero `process::Command` / shell execution in product crates (`lint-sources` PASS).
- Mutual TLS rejects rogue self-signed client certs; revoked certs & stale versions rejected fail-closed (`p4_fleet_mtls` PASS, `task-3053`).
- Real WASM sandbox & leak tests pass (`corro-plugin-host --ignored` and `corro --test leak --ignored` PASS, `task-3016`).
- Cloud posture rejects non-allowlisted write ops and credential keys with zero secret echoed (`p4_rehearsal` PASS, `task-2986`).
- Windows key-file DACL rejects broad inherited permissions fail-closed (`p4_rehearsal` PASS, `task-2986`).
- Supply-chain checks: `cargo deny --locked check` (`advisories ok, bans ok, licenses ok, sources ok`) and `cargo audit --deny warnings` (`540 crate dependencies`, 0 vulnerabilities) PASS (`task-3016`).
- Zero `unwrap`/`expect`/`todo!`/`unimplemented!`/`dbg!` in P4/governance/fleet/listen/agent production code (verified by read-only scan).

## 15. Multi-Tenant Isolation Verification

- Verified against real Docker PostgreSQL `16-alpine` (`corro-pg16-p4`, `task-3057` & `task-3061`):
  - Dynamic catalog check confirmed EVERY table (except `corro_migrations`) has `ENABLE` + `FORCE ROW LEVEL SECURITY` (including all 20 P4 tables).
  - Cross-tenant reads/writes/joins, missing/empty/invalid `app.boundary_id`, connection-pool reuse hygiene, concurrent multi-tenant reads, and `42501` RLS `WITH CHECK` rejection all passed.
  - Privileged roles (`corro_migrator`, `postgres` superuser, `corro_bypass`) rejected on runtime connect.
  - Separate `corro_halt_advancer` role verified: unbound sees `0` rows, scoped `INSERT`/`SELECT` on `response_halt_fence` succeeds, `SELECT` on `response_operation`/`finding`/`evidence_link`/`audit_link` denied (`42501`), and `corro_app` denied `UPDATE`/`DELETE` on `response_halt_fence` (`42501`).
  - `server_integration::postgres_server_cross_tenant_http_isolation` passed (`1.68s`).

## 16. Evidence & Audit Verification

- Bug caught & fixed during P4 E2E testing: `corro-kernel/src/p4.rs::seal_evidence_in_uow` previously omitted `Write::PutBlob` when sealing detection/cloud evidence links, causing `corro evidence verify --full` to exit `6` (`content-missing`). Fixed to persist the content-addressed custody blob atomically in the same transaction (`task-2986`).
- Verified P0 (`0001`) -> P4 (`0005`) upgrade preserves evidence & audit chains (`evidence verify --full` and `audit verify --full` exit `0`).
- Verified backup/restore preserves detached signed anchor verification (exit `0`).
- Verified post-restore tampered anchor triggers exit `6` and non-suppressible `CRITICAL:` even under `--quiet`.
- Verified projection-only erasure leaves evidence & audit chains intact (`exit 0`), and 7-year floor blocks premature chain expiry (`exit 5`) while `2015-01-01` produces verified signed tombstone + checkpoint.

## 17. Compatibility Assessment

- **Windows (`x86_64-pc-windows-msvc`, Rust `1.101.0`)**: Built & verified directly, including safe owner-only DACL enforcement (ADR `0007`).
- **Linux / macOS / musl**: CI workflows hardened and SHA-pinned (`P0.3`), Unix `0700`/`0600` key-file mode retained, single `ring` TLS provider retained (ADR `0006`); **not** executed natively on Linux/macOS runners in this local Windows session (rely on CI runners post-commit).
- **WASM (`wasm32-wasip2`)**: Both `corro-engine-sca` and `corro-engine-static` built with `--dev-key` and verified under Wasmtime (`task-3016` gates 8 & 11).
- **SQLite / PostgreSQL parity**: `22/22` shared conformance cases pass identically on both backends.
- **Database upgrades**: Tested forward-only P0 (`0001`) -> P4 (`0005`) with populated data on both SQLite (`task-2986`) and PostgreSQL 16 (`task-3057`).

## 18. Test Commands & Actual Results

All tests executed on base commit `260e4368795fd13be96339d148ef4ad488c1d2d9` (Windows NT `10.0.26300.0`, Rust `1.101.0`, Docker `29.8.0` / PG `16-alpine`, Node `v24.21.0`).

| Command | Scope | Result | Evidence |
| --- | --- | --- | --- |
| `cargo fmt --all --check` | Workspace formatting | PASS (2.7s) | `task-3016`, re-verified `task-3053` |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Workspace lints | PASS (11.18s, 0 warnings) | `task-3053` (after 3 `#[allow(clippy::too_many_arguments)]` in `p4.rs` & `struct EphemeralPki` in `p4_fleet_mtls.rs`) |
| `cargo check --workspace --all-targets --locked` | Compile check | PASS (57.6s) | `task-3016` |
| `cargo xtask layering` | Layering + budgets (`3/4`, `5/12`, `30/40`) | PASS (1.4s) | `task-3016` |
| `cargo xtask migrations-frozen` | Frozen SQL checksums | PASS (1.0s) | `task-3016` |
| `cargo xtask lint-sources` | No sockets/DNS/shells/`Permit::new` | PASS (6.3s) | `task-3016` |
| `cargo xtask schemas` | CycloneDX/SPDX/SARIF/product schemas | PASS (1.1s) | `task-3016` |
| `cargo xtask build-plugins --dev-key` | Dev-key WASM plugin builds | PASS (7.1s) | `task-3016` |
| `cargo build --locked -p corro -p corro-server -p corro-agent` | All 3 product binaries | PASS (158s) | `task-3016` |
| `cargo test --workspace --locked` | Full workspace tests | PASS (748.3s) | `task-3016` |
| `cargo test -p corro-plugin-host --locked -- --ignored` | Real Wasmtime plugin tests | PASS (115.6s) | `task-3016` |
| `cargo test -p corro --locked --test leak -- --ignored` | Real WASM secret-leak test | PASS (108.7s) | `task-3016` (`suites=100 passed=580 failed=0 ignored=7` across gates 10–12) |
| `cargo deny --locked check` | Advisories, bans, licenses, sources | PASS (24.4s) | `task-3016` (`advisories ok, bans ok, licenses ok, sources ok`) |
| `cargo audit --deny warnings` | RustSec advisory DB | PASS (11.3s) | `task-3016` (`540 crate dependencies`, 0 vulns) |
| `cargo test -p corro-server --locked --test p4_fleet_mtls` | Loopback mTLS gRPC & P4 HTTP | PASS (0.58s, `2/2`) | `task-3053` |
| `cargo test -p corro-store-postgres --locked --test postgres_rls -- --nocapture` | Real Docker PG16 (`22/22`, RLS, `corro_halt_advancer`) | PASS (20.86s, `1/1`) | `task-3057` |
| `cargo test -p corro-server --locked --test server_integration postgres_server_cross_tenant_http_isolation -- --nocapture` | Real Docker PG16 HTTP isolation | PASS (1.68s, `1/1`) | `task-3061` |
| `npm run typecheck; npm run lint; npm run build` (`web/`) | Frontend strict TS, ESLint, Vite | PASS (25s, 0 errors/warnings) | `task-2991` |
| `cargo test -p corro --locked --test cli_docs` | CLI docs sync | PASS (0.02s, `1/1`) | `task-2931`, `task-3016` |
| `cargo test -p corro --locked --test p4_rehearsal` | P4 CLI E2E + P0->P4 upgrade/restore/DACL/checksum | PASS (3.90s, `2/2`) | `task-2986`, `task-3016` |

> **Transparency note:** After `task-3016` completed, only three `#[allow(clippy::too_many_arguments)]` lint attributes in `crates/corro-kernel/src/p4.rs` (zero logic change) and `struct EphemeralPki` in `crates/corro-server/tests/p4_fleet_mtls.rs` (zero logic change) were applied, followed immediately by passing `fmt-check`, full workspace `clippy -D warnings`, `p4_fleet_mtls`, `postgres_rls`, and `postgres_server_cross_tenant_http_isolation`.

## 19. Performance Benchmarks

No synthetic throughput/latency benchmark claims are fabricated. Measured test/build wall-clock timings from actual tool runs on Windows NT `10.0.26300.0` debug profile:
- `cargo clippy --workspace --all-targets --locked -- -D warnings` (warm): `11.18s`.
- `cargo build --locked -p corro -p corro-server -p corro-agent`: `158s`.
- `cargo test --workspace --locked`: `748.3s` (`suites=100 passed=580 failed=0 ignored=7` combined with ignored WASM/leak tests).
- `postgres_rls` (`22/22` conformance + RLS + upgrade + role separation on Docker PG16): `20.86s`.
- `p4_fleet_mtls` (ephemeral `rcgen` CA + mTLS gRPC + HTTP): `0.58s`.
- `web/` production Vite bundle: `245.72 kB` JS (`74.48 kB` gzip), `4.14 kB` CSS (`1.36 kB` gzip), built in `1.61s`.

## 20. Requirements Traceability

Full item-by-item matrix covering all **25 capabilities (`C1`–`C25`, splitting `C16a`/`C16b`)**, all **104 invariants (`INV-1`–`INV-105`, excluding unused `INV-74`)**, and all **20 requirements (`R-1`–`R-20`)** is maintained in [traceability.md](traceability.md).

## 21. Remaining Technical Debt

- Three functions in `crates/corro-kernel/src/p4.rs` carry `#[allow(clippy::too_many_arguments)]` matching sibling functions in the same file; could be grouped into input structs during a future refactor.
- Local-only `corro-agent` TLS integration tests run against loopback ephemeral `rcgen` CAs; long-soak multi-agent fleet stress/failover benchmarks have not been run.
- `corro-server` `tombstone_signer` requires explicit operator wiring for 7-year chain-expiry HTTP endpoints (fails closed `503` otherwise).
- Full `cargo test --workspace` was not re-run a second time after the non-behavioral `#[allow]` and `EphemeralPki` edits (only `fmt`, `clippy`, `p4_fleet_mtls`, `postgres_rls`, and `postgres_server_cross_tenant_http_isolation` ran after those edits).

## 22. Known Limitations

- Active offensive capability `C16b` is strictly **`EXCLUDED`**.
- Real host/firewall/cloud mutations are omitted; `P4.3` governs predefined fixture operations and `P4.4` enforces a read-only allowlist.
- Linux, macOS, and static `musl` reproducible release builds were not executed locally on this Windows host.
- `web/` is read-only (no browser-side triage/approval mutation flows).
- `corro` CLI was built with dev-key WASM plugins (`--dev-key`) for local testing only; no production-signed plugin bundle exists yet.

## 23. External Blockers

1. **`P0.2` / `INV-77` — Release Trust Root & Offline Signing (`BLOCKED`)**: `release/trusted-keys.json` lacks enrolled maintainer hardware-token public keys; offline `manifest.sig` and `default.policy.sig` are not signed.
2. **GitHub `release-signing` Environment Rules (`BLOCKED`)**: Repository environment currently shows `protection_rules: []` (requires maintainer configuration in GitHub Settings).
3. **`INV-71` — Real Legal Counsel Review (`BLOCKED`)**: Code enforces fail-closed `counsel_reviewed` flag, but real legal sign-off is an external human/legal process.
4. **Two-Maintainer Review (`READY FOR TWO-MAINTAINER REVIEW`)**: Required by `CONTRIBUTING.md` for every modified/created file under `crates/corro-kernel/` (`Cargo.toml`, `src/{action,authn,authz,claim,evidence,finding,governance,identity,lib,p2,p4,policy,project,reachability,report,sla,sync,tsa}.rs`, `authz_policy.{cedar,sha256}`, `authz_schema.cedarschema`, `tests/{claim_corpus,evidence,finding,p2,p3,p4}.rs`, `tests/fixtures/`, `tests/ui/foreign_action.stderr`).

## 24. Release Readiness (Separated from Implementation Completion)

| Dimension | Status | Rationale |
| --- | --- | --- |
| **Implementation Completion (P0–P2, P3 defensive, P4 defensive)** | **PASS** | All in-scope code, migrations (`0001`–`0005`), CLI, server, mTLS agent, Web UI, docs, and local/PG16/WASM verification passed. |
| **Original Full Roadmap Completion** | **INCOMPLETE (`EXCLUDED` / `BLOCKED`)** | `C16b` is strictly `EXCLUDED`; `P0.2`/`INV-77`, GitHub `release-signing` rules, and `INV-71` legal review remain `BLOCKED`. |
| **Production Stable Release Readiness** | **NOT READY (`BLOCKED`)** | Still requires two-maintainer `corro-kernel` review, DCO-signed commits, Linux/macOS/musl CI matrix green on the committed tree, enrolled hardware-token trust root, offline signatures, GitHub `release-signing` approval rules, and legal counsel review for any production clearance. |

## 25. Remaining Actions Requiring Maintainer Intervention

1. Inspect and commit the working tree changes with genuine human DCO sign-off (`git commit -s`); open PRs cleanly.
2. Complete **two-maintainer review** on all files listed under `crates/corro-kernel/` (§23).
3. Enroll real hardware-token release signing public key(s) into `release/trusted-keys.json` and produce offline `manifest.sig` and `default.policy.sig` per [release/README.md](../../release/README.md).
4. Configure required-reviewer protection rules on the GitHub `release-signing` environment.
5. Verify the full Linux/macOS/static-`musl` CI matrix, SBOM, SLSA provenance, and keyless Sigstore/cosign signing workflows on GitHub Actions before tagging any release.
6. Obtain real legal counsel review (`INV-71`) before authorizing any production Level-3 clearance.
7. Gather real operator deployment telemetry/support data before re-evaluating the self-hosted architecture decision ([ADR 0008](../decisions/0008-post-p2-self-hosted-evaluation.md)).
