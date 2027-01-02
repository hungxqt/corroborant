# Phase P1 Implementation Plan — Findings, Code Assurance, Reachability, Bounded AI & Team Server

> **Status:** Active (`P1.1` starting in Wave 1 after P0 completion).
> **Baseline:** `main` @ `260e4368795fd13be96339d148ef4ad488c1d2d9` (`v0.1.0-alpha.1`).
> **Sources of Truth:** [proposal.md](../design/proposal.md) §9/§11, [functional-spec.md](../design/functional-spec.md), [proposal-appendix-traceability.md](../design/proposal-appendix-traceability.md), [p0-plan.md](p0-plan.md).

---

## 1. Objectives

Deliver Phase P1 of Corroborant across ten cohesive milestones (`P1.1`–`P1.10`):

1. Full findings and triage lifecycle with stable identities, optimistic concurrency, immutable history, explicit state graph, and shared confirmation gate.
2. PostgreSQL backend (`corro-store-postgres`) enforcing Row-Level Security (RLS) and passing the shared `corro-store-conformance` suite alongside SQLite.
3. Optional self-hosted team server (`corro-server`) built on `axum`/`tower`/`tokio`/`sqlx` reusing the single governance kernel and pipeline.
4. Signed incremental synchronization (`corro push`), initial local-to-server migration into an empty boundary, and RFC 3161 trusted timestamp anchoring.
5. Long-lived `Project` aggregate, first-party WASM code assurance (SAST, secret fingerprinting/redaction, IaC), archive/image scanning, external SBOM import, licence analysis, SBOM quality score, and SPDX 3.0.1 export.
6. Dependency reachability analysis and independent sealed verdicts with strict complete-evidence rules for negative claims.
7. Bounded AI assistance through an executor-free, engagement-pinned MCP host with fixed-point basis-point confidence bars (`7500`/`9500`/`9900`, raise-only) and a real labelled benchmark corpus.
8. Deterministic safe-template reporting (zero AI calls), multi-producer run provenance, and deterministic bounded SLA governance.
9. Read-only React/TypeScript/Vite Web UI connected to real persisted `corro-server` APIs plus IDE local-socket SARIF integration.
10. Server-side retention governance (90d raw/tool logs, project+2y finding history, 7y chains, fail-closed legal hold).

## 2. Scope

- Capabilities: complete `C8`, `C5`, `C6`, `C7`, `C9`, `C12`, `C14`, `C15`, and P1 increments of `C2` (enqueue-only server posture), `C3` (archives, images, external SBOM, licences, quality score, SPDX 3.0.1), `C10` (RFC 3161, chain export/import), `C11` (Postgres per-boundary chain locking), `C23` (credential rotation/revocation, OIDC exact issuer+subject linking, memberships), `C24` (server retention floors), `C25` (IDE local socket SARIF).
- Workspace additions: `crates/corro-store-postgres`, `crates/corro-server` (promoted from stub), optional WASM plugins (`corro-engine-static`, `corro-engine-reachability`), and `web/` (React/TypeScript/Vite SPA).

## 3. Explicit Exclusions

- Continuous advisory monitoring, CSAF scheduled sync, signed retractions, OpenVEX, advisory hits → Phase P2.
- Re-test campaigns (multi-engagement snapshots/deltas/sign-off) → Phase P2.
- Transactional notification outbox, bounded mentions fan-out, remote-write journal → Phase P2.
- Distributed fair scheduling and leader election → Phase P2.
- Offensive governance & offline synthetic simulation → Phase P3 (defensive only; active exploitation/recon/payloads/evasion excluded).
- `corro-agent`, runtime detection/incidents, governed response, cloud posture, 7-year tombstone expiry, erasure commands → Phase P4.
- Hosted/managed SaaS service → out of scope (self-hosted only; re-evaluated at P2.5).

## 4. Architecture

Local-first architecture is preserved: every single P1 capability that does not require a second remote human identity or shared PostgreSQL runs offline via `corro`. `corro-server` never constructs untrusted analyzer runners directly on request handlers (enqueue-only posture, `C2`); workers re-check authorization, scope, and window immediately before executing inside Wasmtime.

```text
  CLI (corro) ──┐
  IDE socket ───┼──> corro-kernel (single Cedar + Gate + ConfirmationGate + Evidence + Audit)
  Web UI (read) ┘          │
       │                   ▼
       │            corro-pipeline (single execution path, R-14)
       ▼                   │
  corro-server (axum) ─────┴──> corro-store (trait + WorkQueue)
                                  ├── corro-store-sqlite (local, WAL)
                                  └── corro-store-postgres (server, RLS + FORCE RLS)
```

## 5. Crate and Module Responsibilities

| Crate / Dir | Licence | Responsibility in P1 |
| --- | --- | --- |
| `corro-model` | Apache-2.0 | `FindingKind`, `FindingClass`, `TriageStatus`, `RemediationStatus`, `RetestOutcome`, `FindingPriority`, `ProjectId`, `Claim` closed enum (`INV-45`), basis-point confidence bar types, reachability verdict types, SLA scoring (`INV-61..64`), sync event envelopes, SPDX 3.0.1 types |
| `corro-store` | Apache-2.0 | Extended `Store`/`WorkQueue` traits and record structs for findings lifecycle, projects, snapshots, claims/verdicts, reachability, SLA, sync events, OIDC links, credentials, memberships, RFC 3161 anchors |
| `corro-store-sqlite` | Apache-2.0 | Forward-only `0002_p1.sql` migration, SQLite implementations of P1 store methods, P0→P1 upgrade tests |
| `corro-store-postgres` | Apache-2.0 | New crate; `0001_p0.sql` + `0002_p1.sql` with RLS + `FORCE ROW LEVEL SECURITY`, separate migrator/app roles, startup privilege check |
| `corro-store-conformance` | Apache-2.0 | Shared test suite expanded for finding optimistic concurrency, project isolation, claim/verdict guards, sync replay, and RLS checks |
| `corro-kernel` | Apache-2.0 | `finding.rs` (`ConfirmationGate` + triage/remediation/comment/assign/retest services), `authz` P1 operations + Cedar schema/policy, `claim.rs` (propose→verify→confirm, confidence bars), `project.rs`, `sync.rs`, `sla.rs`, `oidc.rs` |
| `corro-config` | Apache-2.0 | Compact P1 keys (<= 10 added; total <= 29 <= 40 budget): confidence bar overrides (raise-only), server DB/bind/OIDC/TSA settings, server retention defaults |
| `corro-export` | Apache-2.0 | Deterministic safe-template report renderer (HTML/Markdown/JSON, no AI calls), SPDX 3.0.1 JSON-LD, SBOM quality scoring |
| `corro-pipeline` | Apache-2.0 | Multi-producer manifest assembly, SAST/secrets/IaC plugin ports, archive/image ingestion, reachability analysis step, IDE SARIF mode |
| `corro` | Apache-2.0 | `findings show/triage/remediate/comment/assign/retest`, `push`, `project`, `claim`, `report`, `sla`, `ide serve`, `mcp serve` |
| `corro-server` | Apache-2.0 | Versioned `/v1/*` HTTP/JSON API, Cedar + boundary middleware, credential rotation/revocation, OIDC linking, `/healthz`, `/readyz`, graceful shutdown, read-only Web UI static asset serving |
| `web/` | Apache-2.0 | React + TypeScript + Vite read-only SPA consuming `/v1/*` APIs |

## 6. Dependency Graph

- `corro-store-postgres` depends only on `corro-model`, `corro-store`, `sqlx` (`postgres`, `runtime-tokio`, `tls-rustls-ring`). Forbidden: `reqwest`, `hyper`, `wasmtime`.
- `corro-server` depends on `corro-model`, `corro-config`, `corro-store`, `corro-store-postgres`, `corro-kernel`, `corro-pipeline`, `corro-export`, `axum`, `tower`, `tokio`. Never links engine crates directly (`R-14`).
- `corro-kernel` remains runtime-agnostic (no `tokio`, `sqlx`, `reqwest`, `hyper`, `wasmtime`).
- `arch/layering.toml` adds `corro-store-postgres` and scopes `xtask/src/sources.rs` socket allowance exclusively to `corro-server` listener binding while keeping `corro-kernel`, engines, `corro-plugin-host`, `corro-pipeline`, `corro-model`, `corro-export`, and `corro-advisory` 100% forbidden from sockets/name resolution (`INV-3`). `process::Command` (`INV-11`) and `Permit::new` (`INV-96`) remain universally forbidden.

## 7. Data Model

- **Finding lifecycle:** `TriageStatus` (`new`, `triaging`, `confirmed`, `remediated`, `accepted-not-a-problem`, `reopened`, `not-reproduced`) decoupled from `RemediationStatus` (`open`, `being-fixed`, `fixed`, `risk-accepted`). Reopen counter increments strictly on terminal→`reopened`.
- **Claims & Verdicts:** Closed typed `ClaimPayload` (`reachability`, `static-analysis`, `dynamic-analysis`, `threat-assessment`, `severity-change`, `claim-review`, `vex-justification`, `risk-summary`, `correlation-note`, `investigation-note`). Basis-point thresholds: standard `7500`, proof `9500`, deterministic proof `9900`, max configurable `9900`.
- **Project:** Long-lived identity `prj-<32hex>` independent of `EngagementId` (`INV-33`), credential-free HTTPS git source binding (`INV-34`), branch-scoped immutable snapshots, quality profiles/measures/ratings.
- **Sync Event:** Append-only hash-chained `SyncEvent` with deterministic `event_id`, Ed25519 signature, `boundary_id`, `prev_hash`, `event_hash`, schema version, canonical payload.
- **SLA:** Deterministic bounded score `[0, 100]` mapped to fixed tier deadlines anchored to original detection timestamp (`INV-61..63`); self-expiring accepted risk (`INV-64`).

## 8. Database Schema

All P1 schema additions live in ONE consolidated forward-only migration per backend (`0002_p1.sql`; total migrations = `2 <= 12` budget). `0001_p0.sql` is untouched.

- **Altered table (`finding`):** adds `class`, `remediation_status`, `reopen_count`, `assignee_id`, `proposed_by`, `proposed_by_machine`, `confirmed_by`, `confirmed_confidence_bps`, `priority_score`, `updated_at`.
- **New tables (`STRICT` on SQLite; typed + RLS + `FORCE ROW LEVEL SECURITY` on PostgreSQL):**
  - P1.1: `finding_history`, `finding_comment`, `finding_retest`, `finding_assignment`
  - P1.3: `oidc_link`, `boundary_membership`
  - P1.4: `sync_event`, `sync_cursor`, `rfc3161_anchor`
  - P1.5: `project`, `project_snapshot`, `quality_measure`, `quality_profile`, `secret_fingerprint`, `licence_finding`, `sbom_import`
  - P1.6: `reachability_verdict`, `reachability_cache`
  - P1.7: `claim`, `claim_verdict`, `confidence_bar_audit`
  - P1.8: `sla_state`, `risk_acceptance`, `rendered_report`
- **PostgreSQL RLS policy pattern on every tenant table:**
  ```sql
  ALTER TABLE <t> ENABLE ROW LEVEL SECURITY;
  ALTER TABLE <t> FORCE ROW LEVEL SECURITY;
  CREATE POLICY <t>_boundary_isolation ON <t>
    USING (boundary_id = NULLIF(current_setting('app.boundary_id', true), ''))
    WITH CHECK (boundary_id = NULLIF(current_setting('app.boundary_id', true), ''));
  ```
- **PostgreSQL roles:** `corro_migrator` (owns schema, runs migrations only), `corro_app` (non-owner, `NOBYPASSRLS`, DML only; server refuses startup if role is superuser, `BYPASSRLS`, or owns tables).

## 9. Migration Strategy

- Forward-only, checksummed in `corro_migrations`.
- `0001_p0.sql` remains frozen; `0002_p1.sql` adds nullable/defaulted columns and new tables without rewriting existing P0 rows or chain hashes.
- Upgrade tests open a populated P0 SQLite DB (migrated to v1), insert boundaries/engagements/scan runs/findings/evidence/audit rows, close, reopen at v2, and assert all P0 records, evidence chains, and audit chains remain intact.
- Interrupted migrations roll back atomically inside a single transaction (SQLite `BEGIN IMMEDIATE`, PostgreSQL DDL transaction).

## 10. API Contracts (`corro-server`, `/v1/*`)

- Canonical path rejection before authn (rejects `..`, duplicate slashes, percent-encoded separators, trailing slash mismatches).
- Auth: Ed25519 signed request headers (key SHA-256 looked up in `credential`) or verified OIDC JWT mapped to an admin-linked `(issuer, subject)` row (`INV-90`).
- Read endpoints (also backing read-only Web UI):
  - `GET /healthz`, `GET /readyz`
  - `GET /v1/boundaries/{bnd}/summary`
  - `GET /v1/boundaries/{bnd}/engagements`, `GET /v1/boundaries/{bnd}/engagements/{eng}`
  - `GET /v1/boundaries/{bnd}/projects`, `GET /v1/boundaries/{bnd}/projects/{prj}/snapshots`
  - `GET /v1/boundaries/{bnd}/findings` (filter, sort, cursor pagination), `GET /v1/boundaries/{bnd}/findings/{fnd}`
  - `GET /v1/boundaries/{bnd}/review-queue`
  - `GET /v1/boundaries/{bnd}/evidence/{eng}/status`, `GET /v1/boundaries/{bnd}/audit/status`
  - `GET /v1/boundaries/{bnd}/sla`, `GET /v1/boundaries/{bnd}/reports`, `GET /v1/boundaries/{bnd}/sync/status`
- Write endpoints (all gated by Cedar + atomic audit):
  - `POST /v1/boundaries/{bnd}/sync/initial`, `POST /v1/boundaries/{bnd}/sync/events`
  - `POST /v1/boundaries/{bnd}/findings/{fnd}/{triage|remediate|comment|assign|retest}`
  - `POST /v1/boundaries/{bnd}/credentials`, `DELETE /v1/boundaries/{bnd}/credentials/{fp}`
  - `POST /v1/boundaries/{bnd}/oidc-links`, `DELETE /v1/boundaries/{bnd}/oidc-links/{id}`
  - `POST /v1/boundaries/{bnd}/claims`, `POST /v1/boundaries/{bnd}/claims/{id}/verify`
  - `POST /v1/boundaries/{bnd}/reports/render`
- Restricted source text (e.g., `.env`, key material) is never served on diff or measure routes (`INV-36`).
- Request body limits (`<= 16 MiB`, configurable lower), timeouts, structured `corro.error/v1` JSON errors with stable refusal codes.

## 11. CLI Contracts

- `corro findings {list|show|triage|remediate|comment|assign|retest}`
- `corro push --server <url> [--initial]`
- `corro project {new|list|show|scan|history}`
- `corro claim {propose|verify|accept|list}`
- `corro report render --engagement <id> --format <html|md|json> --out <path>`
- `corro sla {status|accept-risk}`
- `corro ide serve --socket <path>`
- `corro mcp serve --engagement <id>`
- Exit code contract preserved: `0` success, `1` runtime, `2` usage/config (including invalid confidence bar), `3` incomplete coverage, `4` findings over threshold (beats `3`), `5` refused, `6` custody not intact (`CRITICAL:` un-suppressible).

## 12. Security Requirements

- Single `ExecutionGate`, single `ConfirmationGate` (`INV-39`, `INV-40`), single Cedar `Authorizer` (`INV-89`).
- Machine actors never confirm, approve, accept risk, or sign off (`INV-1`, `INV-43`, `INV-64`).
- Immediate secret redaction before storage/log/evidence/AI context; fingerprint + location only (`INV-31`).
- No restricted source text exposed via APIs (`INV-36`).
- OIDC requires exact pre-linked `(issuer, subject)`; zero auto-provisioning or privilege elevation from claims (`INV-90`).
- MCP host has zero execution tools, pins one engagement, validates closed claim payloads strictly (`INV-45`, `R-17`).
- PostgreSQL server fails closed if connected with overly privileged role or unset `app.boundary_id` (`INV-95`).
- TLS uses single `rustls` + `ring` provider (ADR `0006`).

## 13. Applicable Invariants

- Primary P1 invariants: `INV-1`, `INV-24`..`INV-40`, `INV-42`..`INV-45`, `INV-49` (RFC 3161), `INV-53`, `INV-54`, `INV-59`..`INV-64`, `INV-89`, `INV-90`, `INV-93`, `INV-95`, `INV-97`, `INV-100`, `INV-101`, `INV-104` (server retention).
- Derived requirements: `R-3`, `R-4`, `R-5`, `R-8`, `R-13`, `R-15`, `R-17`.

## 14. Functional Requirements

- Full triage workflow with optimistic concurrency and reopen counters (`P1.1`).
- Two-tenant PostgreSQL RLS isolation + SQLite/Postgres parity (`P1.2`).
- Authenticated, boundary-scoped `corro-server` with credential lifecycle & OIDC (`P1.3`).
- Verified signed sync (`corro push`) with idempotent replay, rollback on error, RFC 3161 anchoring (`P1.4`).
- Independent project history, WASM SAST/secret/IaC, archive/image inventory, external SBOM, licences, quality score, SPDX 3.0.1 (`P1.5`).
- Complete-evidence reachability verdicts with cache-key safety and audited withdrawal (`P1.6`).
- Executor-free MCP server + basis-point confidence bar validation + real benchmark corpus (`P1.7`).
- Deterministic localized reports, multi-producer provenance, bounded SLA + expiring accepted risk (`P1.8`).
- Responsive accessible read-only Web UI + IDE local socket SARIF (`P1.9`).
- Server retention defaults + fail-closed legal hold (`P1.10`).

## 15. Non-Functional Requirements

- Determinism: fixed input + locale + timezone produces byte-identical reports, manifests, and canonical events (`INV-99`).
- Isolation: zero cross-tenant leakage under connection pool reuse and concurrent transactions (`INV-95`).
- Safety: zero panics (`unwrap_used`/`expect_used` denied), `unsafe_code = "forbid"`.
- Accessibility: WCAG-oriented keyboard navigation, semantic landmarks, focus outlines, contrast, responsive mobile/tablet/desktop layouts in Web UI.
- Performance: cursor pagination on findings/history; bounded request/upload limits; blocking hashing off async executor threads.

## 16. Implementation Milestones

1. **P1.1** — Findings & Triage Lifecycle (`corro-model`, `0002_p1.sql`, `corro-store`, `corro-store-sqlite`, `corro-kernel`, `corro`, conformance).
2. **P1.2** — PostgreSQL Backend & RLS (`corro-store-postgres`, real Docker PG tests, conformance parity).
3. **P1.3** — Team Server (`corro-server`, axum/tower, authn/Cedar/OIDC, credential lifecycle, health/readiness, graceful shutdown).
4. **P1.4** — Signed Sync (`corro push`, initial migration, incremental replay, RFC 3161 client + local mock TSA tests).
5. **P1.5** — Project & Code Assurance (`Project` aggregate, SAST/secrets/IaC WASM analyzer, archives/images/external SBOM/licences/quality score/SPDX 3.0.1).
6. **P1.6** — Reachability & Independent Verdicts (`INV-24..29`, cache key completeness, tighten-only supersession, audited withdrawal).
7. **P1.7** — Bounded AI Assistance via MCP & Benchmark Corpus (executor-free engagement-pinned MCP, basis-point bars `7500/9500/9900`, labelled corpus + real TP/FP/precision metrics).
8. **P1.8** — Deterministic Reporting, Provenance & SLA (`INV-53..54`, `INV-59..64`).
9. **P1.9** — Read-Only React/TS/Vite Web UI + IDE Local Socket SARIF.
10. **P1.10** — Server Retention Governance (90d raw/tool logs, project+2y finding history, 7y chains, fail-closed legal hold).

## 17. Critical Path

`P0 complete` → `P1.1` → `P1.2` → `P1.3` → `P1.4` → `P1.8` → `P1.9` → `P1.10`.
(`P1.5`, `P1.6`, and `P1.7` can execute right after `P1.1`/`P1.3` before `P1.8`/`P1.9` so the Web UI displays live projects, reachability, claims, reports, and SLA.)

## 18. Acceptance Criteria

- Two concurrent writers on the same finding version result in exactly one commit and one conflict with zero partial rows.
- Every `corro-store-conformance` case passes on both SQLite and real PostgreSQL.
- Cross-tenant reads, writes, joins, missing/empty/invalid `app.boundary_id`, pooled connection reuse, and privileged-role startup all fail closed on PostgreSQL.
- Invalid confidence bar config (`< 7500` standard, `< 9500` proof, `> 9900`) exits `2` on startup.
- Benchmark corpus reports real TP, FP, precision, sample size, unsupported, and insufficient-sample counts (empty corpus is never reported as 100%).
- Reports render byte-identically across repeated runs for fixed input/locale/timezone and refuse broken evidence chains (exit `6`).
- Web UI builds cleanly with TypeScript strict mode, passes lint/unit/E2E checks against live `corro-server` persisted data, with zero hardcoded production data.

## 19. Testing Strategy

- Unit, state-machine, property, golden, tamper-injection, concurrency, migration-upgrade (P0→P1), fault-injection, leak tests (secret redaction + restricted source routes).
- Real PostgreSQL integration tests via local Docker container (multi-tenant, RLS, pooling, role checks, concurrent commits).
- Local mock RFC 3161 TSA and local mock OIDC IdP in integration tests (zero external writes).
- Frontend: `tsc --noEmit`, lint, `vite build`, and live API integration/render checks.
- Architecture lint: `cargo xtask layering`, `cargo xtask lint-sources`, `cargo xtask schemas`, `cli_docs`.

## 20. Performance Considerations

- Cursor pagination on findings, history, comments, sync events, and audit links.
- Composite indexes on `(boundary_id, engagement_id, ...)`, `(boundary_id, project_id, ...)`, `(boundary_id, dedup_key)`.
- Offload SHA-256/BLAKE3/archive decompression/WASM execution from async executor threads via `spawn_blocking`.
- Connection pool bounds on PostgreSQL and explicit request/body/timeout limits in `tower`.

## 21. Operational Considerations

- Separate migration CLI/role from serving app role; `/readyz` fails until schema matches binary version.
- Graceful `SIGTERM`/`SIGINT` shutdown draining in-flight HTTP requests before closing pool.
- Structured redacted `tracing` logs; operational logs remain separate from hash-chained audit records.
- Backup/restore preserves evidence/audit chain integrity and RLS grants.

## 22. Compatibility Requirements

- Local SQLite P0 databases upgrade cleanly forward-only via `0002_p1.sql` without modifying `0001_p0.sql` or breaking P0 CLI contracts.
- Existing `corro.scan/v1`, CycloneDX 1.6/1.7, SPDX 2.3, SARIF 2.1.0, and exit codes `0`–`6` remain backward compatible.
- `risk-order` v1 behavior remains intact.

## 23. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Connection pool leaks `app.boundary_id` across tenants | Always set with transaction-local `SET LOCAL app.boundary_id = ...` inside a transaction; verify via pooling reuse test |
| `corro-server` trips `xtask/src/sources.rs` `TcpListener` ban | Scope socket ban narrowly so `corro-kernel`, engines, and `pipeline` stay completely forbidden |
| Machine/AI actor bypasses confirmation gate via re-test | Route initial confirm, re-test confirm, and report publish through the single `ConfirmationGate` (`INV-39`/`INV-40`) |
| Config key budget exceeded (`> 40`) | Group P1 keys cleanly under compact `[server]`, `[confidence]`, `[oidc]` tables |
| Empty benchmark corpus misrepresented as 100% precision | Explicit `insufficient_sample` status; emit `null` precision when denominator is 0 |

## 24. Definition of Done

1. All `P1.1`–`P1.10` code implemented with zero stubs/placeholders/hardcoded UI data.
2. Full test matrix green (unit, conformance SQLite + real Docker PG, RLS, mock OIDC/TSA, WASM plugins, leak, migration upgrade, Web UI build/lint/typecheck/tests).
3. Independent 7-category phase review completed and all findings fixed.
4. `docs/plans/implementation-progress.md`, `docs/reports/traceability.md`, and CLI/API docs synchronized; `corro-kernel` changes clearly marked `READY FOR TWO-MAINTAINER REVIEW`.
5. Production release readiness assessed separately from implementation completion (external signing keys / maintainer reviews remain tracked honestly).
