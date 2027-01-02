# Phase P2 Implementation Plan — Vulnerability Intelligence, Re-Test Campaigns, Integrations & Distributed Scheduling

> **Status:** Planned (executes after Phase P1).
> **Baseline:** `main` @ `260e4368795fd13be96339d148ef4ad488c1d2d9` (`v0.1.0-alpha.1`).
> **Sources of Truth:** [proposal.md](../design/proposal.md) §9/§11, [functional-spec.md](../design/functional-spec.md), [proposal-appendix-traceability.md](../design/proposal-appendix-traceability.md).

---

## 1. Objectives

Deliver Phase P2 of Corroborant across five milestones (`P2.1`–`P2.5`):

1. Continuous vulnerability intelligence: CSAF support, scheduled sync, union/alias reconciliation, monotonic revisions, conservative signed retractions, honest partial sync, advisory hit lifecycle separate from findings, OpenVEX, and multi-format SBOM/VEX exports.
2. Re-test campaigns distinguishing re-test engagements from in-engagement re-scans, immutable sealed snapshots, comparable-coverage `fixed` semantics, and governed sign-off with supersession on reopen.
3. Transactional outbox notifications with mandatory un-mutable custody-break alerts, bounded human-only mentions, and a durable remote-write journal (`queued`/`sending`/`confirmed`/`rejected`/`unknown`) with destination validation.
4. Distributed fair scheduling across boundaries, leases, leader election, fencing tokens, worker crash recovery, and backpressure — validated with local fake services (IdP, TSA, ticketing, notification).
5. Post-P2 architecture evaluation documenting whether to continue self-hosted operation or revisit hosted architecture based on real evidence.

## 2. Scope

- Capabilities: complete `C4`, `C13`, `C21`, `C22`, and P2 increments of `C8` (bounded human mentions atomicity `INV-41`), `C12` (OpenVEX + multi-format VEX/SBOM export).
- Reuses existing binaries (`corro`, `corro-server`, `corro-agent`); zero new binaries added (`3 <= 4`).

## 3. Explicit Exclusions

- External writes to real Slack/Teams/Jira/GitHub/Confluence/TSA/IdP services (all integration tests use isolated local mock services).
- Offensive capabilities & offline simulation → Phase P3.
- `corro-agent`, runtime detection/incidents, governed response, cloud posture, erasure/7-year tombstone expiry → Phase P4.
- Launching a hosted SaaS service (evaluation checkpoint only at `P2.5`).

## 4. Architecture

```text
  Scheduler (fair per-boundary + leader election + fencing token)
       ├──> Advisory Sync Worker (OSV / CSAF / KEV / EPSS) ──> Advisory Hits (separate from Findings)
       ├──> Notification Outbox Dispatcher ──> Local Test Sink / Configured Adapter (custody-break mandatory)
       └──> Remote-Write Journal Worker ──> queued → sending → confirmed | rejected | unknown (reconcile-first)
```

## 5. Crate and Module Responsibilities

| Crate | Responsibility in P2 |
| --- | --- |
| `corro-model` | CSAF document normalization, advisory hit lifecycle types, OpenVEX types, campaign/snapshot/sign-off types, outbox event schema (versioned), remote-write journal states |
| `corro-advisory` | CSAF parser, scheduled sync planner, union + alias reconciliation, signed retraction verifier (`INV-19`), continuous reconciliation against stored inventory |
| `corro-store` / `sqlite` / `postgres` | Forward-only `0003_p2.sql` migration, outbox + journal + campaign + advisory_hit + leader_lease methods, conformance cases |
| `corro-kernel` | Mention bounds & atomicity guard (`INV-41`), campaign sign-off governance (`INV-58`), remote-write review authorization & canonical HTTPS destination validation (`INV-88`), custody-break un-mutable alert rule (`INV-86`) |
| `corro-export` | OpenVEX export, multi-format VEX/SBOM bundle export |
| `corro-pipeline` | Campaign snapshot computation strictly from stored run IDs (`INV-56`) and comparable-coverage delta engine (`INV-57`) |
| `corro-server` / `corro` | Campaign, advisory-hit, notification, outbox/journal, and scheduler endpoints/commands; Web UI read-only views |

## 6. Dependency Graph

- No new product binaries; no engine crate linked directly into `corro-pipeline`/`corro-server`.
- Outbound integration adapters stay strictly behind traits in `corro-server` (never in `corro-kernel` or `corro-advisory`).

## 7. Data Model

- **Advisory hit:** deterministic id keyed by `(boundary, advisory_id, purl, asset_ref)`, lifecycle `present -> absent -> retracted`, completely isolated from `finding` triage state.
- **Campaign:** `open -> completed -> (reopen) -> archived`, linking engagements (`INV-55`).
- **Snapshot:** immutable, hashed, computed from stored `scan_run_id` (`INV-56`), state `final | replaced`.
- **Sign-off:** `drafting -> in-force -> replaced`; high/critical cohort override requires explicit whole-cohort reason; incomplete-verification cohorts cannot be overridden (`INV-58`).
- **Outbox event:** deterministic idempotency key, committed atomically inside the state-change transaction (`INV-85`), `pre-enablement` events dropped without retroactive spam.
- **Remote-write journal:** `queued -> sending -> confirmed | rejected | unknown`; `unknown` blocks blind resend and requires reconciliation marker (`INV-87`).
- **Leader lease:** `(lease_name, holder_id, fencing_token, expires_at)`.

## 8. Database Schema

Consolidated forward-only `0003_p2.sql` in both SQLite and PostgreSQL (with RLS + `FORCE ROW LEVEL SECURITY` on PostgreSQL; total migrations = `3 <= 12` budget):

- `advisory_retraction`, `advisory_hit`, `sync_schedule`
- `campaign`, `campaign_engagement`, `campaign_snapshot`, `campaign_delta`, `campaign_signoff`
- `finding_mention`
- `outbox_event`, `notification_rule`, `remote_write_journal`, `publish_destination`
- `leader_lease`, `scheduler_cursor`

## 9. Migration Strategy

- Forward-only `0003_p2.sql`; never alters `0001_p0.sql` or `0002_p1.sql`.
- Verified with fresh DB creation and upgrade from populated P0→P1 DBs on both SQLite and PostgreSQL.

## 10. API Contracts

- `GET/POST /v1/boundaries/{bnd}/advisory-hits`, `GET /v1/boundaries/{bnd}/advisory/schedules`
- `GET/POST /v1/boundaries/{bnd}/campaigns`, `POST /v1/boundaries/{bnd}/campaigns/{id}/snapshots`, `GET /v1/boundaries/{bnd}/campaigns/{id}/delta`, `POST /v1/boundaries/{bnd}/campaigns/{id}/signoff`
- `GET /v1/boundaries/{bnd}/notifications`, `GET/POST /v1/boundaries/{bnd}/remote-writes`, `POST /v1/boundaries/{bnd}/remote-writes/{id}/reconcile`
- Versioned event payload schema `corro.event/v1`.

## 11. CLI Contracts

- `corro vuln sync --all`, `corro vuln hits`, `corro vex export --format openvex`
- `corro campaign {new|list|snapshot|compare|signoff}`
- `corro outbox status`, `corro publish {queue|reconcile}`

## 12. Security Requirements

- Retractions require newer, complete, same-namespace, signed documents; missing sync data never triggers retraction (`INV-19`).
- Custody-break notifications cannot be muted, disabled, or dropped (`INV-86`).
- Outbound destinations must be canonical HTTPS with zero embedded credentials and require review authority (`INV-88`).
- Human-only bounded mentions; machine actors cannot be mentioned (`INV-41`).
- Unknown remote-write outcome never auto-retries blindly (`INV-87`).

## 13. Applicable Invariants

- `INV-18`..`INV-23`, `INV-41`, `INV-55`..`INV-58`, `INV-85`..`INV-88`, `INV-100`, `INV-105`.
- Derived requirements: `R-9`, `R-13`, `R-15`, `R-16`.

## 14. Functional Requirements

- CSAF ingestion, scheduled sync, alias reconciliation, signed retraction, advisory hit lifecycle, OpenVEX export (`P2.1`).
- Re-test vs re-scan separation, immutable snapshots, comparable-coverage comparison, governed sign-off (`P2.2`).
- Transactional outbox, atomic comments+mentions+notifications, un-mutable custody alert, remote-write journal (`P2.3`).
- Weighted fair tenant scheduling, leader election, fencing tokens, crash recovery, backpressure (`P2.4`).
- Written self-hosted architecture evaluation (`P2.5`).

## 15. Non-Functional Requirements

- No tenant starvation under skewed workloads (`R-9`).
- Replay-safe idempotency for advisory sync, outbox delivery, remote-write markers, and fenced job completion (`INV-105`).
- Bounded queues and retry backoff with explicit backpressure signals.

## 16. Implementation Milestones

1. **P2.1** — Advisory Intelligence (CSAF, scheduled sync, union/alias/retraction, advisory hits, OpenVEX).
2. **P2.2** — Re-Test Campaigns (snapshots, delta engine, comparable-coverage fixed semantics, sign-off).
3. **P2.3** — Notifications & Integrations (outbox, mentions, mandatory custody-break alert, remote-write journal, local mock sinks).
4. **P2.4** — Distributed Fair Scheduling (fairness, leases, leader election, fencing tokens, crash recovery, backpressure).
5. **P2.5** — Self-Hosted Architecture Evaluation (evidence-based memo; explicitly records insufficient production telemetry if unavailable and continues self-hosted model).

## 17. Critical Path

`P1 complete` → `P2.1` → `P2.2` → `P2.3` → `P2.4` → `P2.5`.

## 18. Acceptance Criteria

- Partial sync, late-arriving revisions, duplicate revisions, interrupted sync, and unsigned/invalid retractions behave conservatively with exact counts.
- Campaign comparison refuses to mark findings `fixed` when scanner disabled, engine missing, coverage incompatible, analysis failed, or snapshot unverified.
- Comment + valid mentions + event + outbox commit atomically; rolling back comment rolls back outbox.
- Unknown remote-write state halts duplicate sending until reconciled; duplicate delivery produces zero duplicate records.
- Stale worker / superseded leader with lower fencing token is rejected (`StoreError::Fenced`).
- Self-hosted evaluation explicitly documents evidence gaps and keeps self-hosted mode.

## 19. Testing Strategy

- Property tests for advisory union/retraction/monotonicity, concurrency tests for leader election/fencing/stale workers, fairness/starvation tests across uneven tenants, state-machine tests for campaigns/sign-off/remote-write journal, atomicity fault-injection tests for outbox, conformance parity on SQLite + PostgreSQL, local mock servers for IdP/TSA/ticketing/notification.

## 20. Performance Considerations

- Batched advisory ingestion with resumable checkpoints; round-robin/weighted boundary fair-queue SQL indexes avoiding full table scans; bounded outbox dispatcher concurrency.

## 21. Operational Considerations

- Metrics/logs for queue depth, per-boundary fairness, sync lag, outbox pending/failed/unknown counts, and leader lease status.
- Operators inspect and reconcile `unknown` remote-write rows via CLI/API.

## 22. Compatibility Requirements

- Existing `corro.scan/v1`, `corro.engagement/v1`, CycloneDX, SPDX 2.3/3.0.1, SARIF, and exit codes preserved.
- Advisory hits never retroactively alter P0/P1 finding triage records.

## 23. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Duplicate external ticket creation on ambiguous timeout | Durable remote-write journal with `unknown` state and unique idempotency marker (`INV-87`) |
| False `fixed` claims after scanner config drift | Strict comparable-coverage guard on both sides of campaign delta (`INV-57`) |
| Starvation by one noisy tenant | Fair scheduling keyed independently of boundary ID order (`R-9`) |
| Split-brain scheduler leaders | Atomic DB leader lease with monotonic fencing token checked on every terminal write |

## 24. Definition of Done

1. All `P2.1`–`P2.5` implemented with real persistence and local mock integration tests (zero external writes).
2. All unit, property, conformance (SQLite + PostgreSQL), concurrency, fairness, and recovery tests pass.
3. Independent 7-category phase review completed and findings fixed.
4. `implementation-progress.md`, `traceability.md`, and `P2.5` evaluation memo updated.
