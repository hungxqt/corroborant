# Phase P4 Implementation Plan — Fleet Agent, Runtime Detection, Governed Response, Cloud Posture, Data Governance & Supply-Chain Hardening

> **Status:** Implemented (verification in progress; real production release signing keys & GitHub approval rules remain external blockers, and `crates/corro-kernel/` changes are `READY FOR TWO-MAINTAINER REVIEW`).
> **Baseline:** `main` @ `260e4368795fd13be96339d148ef4ad488c1d2d9` (`v0.1.0-alpha.1`).
> **Sources of Truth:** [proposal.md](../design/proposal.md) §9/§11, [functional-spec.md](../design/functional-spec.md), [proposal-appendix-traceability.md](../design/proposal-appendix-traceability.md).

---

## 1. Objectives

Deliver Phase P4 across six milestones (`P4.1`–`P4.6`):

1. Replace stub `corro-agent` with a defensive fleet agent featuring one-time enrollment, mTLS over `tonic`+`rustls`, certificate rotation/revocation, signed canonical telemetry/update manifests, staged canary rollout, downgrade prevention, and automatic rollout halt on unhealthy signals.
2. Runtime detection and event-sourced incident management with evidence custody, deterministic replayable correlation, late-event handling, storm limits, poison-pill isolation, and resumable checkpoints.
3. Governed defensive response limited to predefined, reversible, typed operations with mandatory reversal, `applied != verified`, durable operation journal, independent verification, and a separate halt authority with monotonic fence.
4. Read-only allowlisted cloud posture evaluation from snapshots or authorized read-only local/fixture adapters with out-of-band credentials, coverage disclosure, and deterministic output.
5. Complete data governance: legal hold management, governed data export, projection-only erasure (never altering evidence/audit chains), and separate 7-year chain expiry via signed tombstones and signed checkpoints.
6. Supply-chain hardening and local packaging rehearsal: SBOM, VEX, SLSA provenance docs/tooling, cosign verification checks, checksums, offline signature verification tooling, reproducible build checks, fresh install, P0 upgrade, backup/restore, and post-restore evidence/audit verification.

## 2. Scope

- Capabilities: complete `C17`, `C18`, `C19` (defensive predefined ops only), `C20`, `C24`, and `R-7` (response halt authority).
- Promotes `corro-agent` from stub to full binary (`3 <= 4` product binary budget unchanged).

## 3. Explicit Exclusions

- Controlling real production hosts/firewalls/cloud accounts (tests run strictly on isolated disposable fixtures/mocks).
- Shell execution or arbitrary command execution in `corro-agent` or response actions (`INV-11`).
- Mutating cloud resources (read-only allowlist only, `INV-84`).
- Publishing actual GitHub releases, pushing tags, or fabricating hardware signatures/approvals.

## 4. Architecture

```text
  corro-agent (mTLS via tonic + rustls, signed canonical telemetry)
       │
       ├──> Enroll (one-time token) → Client Cert → Revocation Check → Version Floor
       ├──> Canary Rollout Controller (canary group → health gate → promote | auto-halt; no downgrade)
       └──> Telemetry Stream ──> Evidence Custody (INV-78) ──> Deterministic Correlator ──> Event-Sourced Incidents
                                                                                                  │
  Cloud Posture (read-only allowlist, fixture/mock adapter) ──> Evidence + Coverage              │
                                                                                                  ▼
  Halt Authority + Fence (separate DB role) ──> Governed Response Journal (predefined typed reversible ops only)
```

## 5. Crate and Module Responsibilities

| Crate | Responsibility in P4 |
| --- | --- |
| `corro-model` | Agent enrollment/cert/rollout/telemetry envelopes, detection/incident event-sourced types, correlation checkpoint types, predefined defensive response catalog + typed reversals, cloud posture snapshot/check types, tombstone & 7-year expiry checkpoint types |
| `corro-agent` | Enrollment client, mTLS gRPC client (`tonic` + `rustls`), signed telemetry sender, update manifest verifier (no downgrade, key rotation via signed release), health beacon, isolated test runner |
| `corro-server` | Fleet gRPC mTLS service, enrollment token issuance, cert revocation, rollout planner/canary controller, correlation engine, incident/response/cloud/data-governance `/v1/*` APIs |
| `corro-store` / `sqlite` / `postgres` | Forward-only `0005_p4.sql` migration, fleet/detection/incident/response/cloud/erasure/tombstone tables, separate `corro_halt_advancer` role on PostgreSQL |
| `corro-kernel` | Response action allowlist & reversal validator (`INV-81`), separate halt fence authority (`INV-83`), cloud read-only operation authorizer (`INV-84`), legal-hold/erasure/tombstone governance (`INV-92`, `INV-104`) |
| `corro` | `fleet`, `incident`, `response`, `cloud posture`, `governance {hold|export|erase|expire-chain}` CLI commands |

## 6. Dependency Graph

- `corro-agent` adds `tonic`, `prost`, `rustls` (ring provider, ADR `0006`), `tokio`, `corro-kernel` (crypto/canonical verification helpers) as approved in `arch/layering.toml`.
- Zero shell/arbitrary command execution (`process::Command` remains globally banned by `xtask/src/sources.rs`).
- Socket allowance in `xtask/src/sources.rs` covers only `corro-server` and `corro-agent` transport modules.

## 7. Data Model

- **AgentRecord:** `agent_id`, `cert_serial`, `cert_fingerprint`, `group`, `version`, `status` (`active | revoked | stale`), `last_heartbeat_at`.
- **RolloutPlan:** `target_version`, `canary_groups`, `state` (`canary | promoted | halted`), `halt_reason`, `version_floor`. Downgrades strictly rejected.
- **Detection & Incident:** append-only detection sealed to evidence chain; event-sourced incident (`reported -> acknowledged -> under-investigation -> contained -> eradicated -> recovered -> closed`, reopen allowed; separate disposition & risk; backdated events rejected).
- **ResponseOperation:** predefined typed enum (`isolate-network-fixture`, `quarantine-artifact-fixture`, `stop-process-fixture` — zero arbitrary commands!), mandatory typed reversal, blast radius, reversibility class, idempotency key, state (`proposed -> approved -> applied -> verified | failed | rolled-back | manual-intervention-required`).
- **CloudPostureResult:** snapshot provenance, read-only operation name, coverage disclosure, deterministic canonical findings.
- **DataGovernance:** `LegalHold`, `ExportJob`, `ErasureRecord` (projection tables only; never touches `evidence_link`/`audit_link`), `ChainTombstone` + `SignedExpiryCheckpoint` (7-year whole-chain expiry only).

## 8. Database Schema

Consolidated forward-only `0005_p4.sql` (SQLite + PostgreSQL with RLS + `FORCE ROW LEVEL SECURITY`; total migrations = `5 <= 12` budget):

- `agent_enrollment_token`, `agent_record`, `agent_cert_revocation`, `agent_telemetry`, `rollout_plan`, `update_manifest`
- `detection_record`, `correlation_checkpoint`, `correlation_dlq`, `incident_event`, `incident_projection`
- `response_operation`, `response_journal`, `response_halt_fence`
- `cloud_snapshot`, `cloud_posture_result`
- `erasure_record`, `data_export_job`, `chain_tombstone`, `expiry_checkpoint`
- Separate PostgreSQL role `corro_halt_advancer` granting write access ONLY to `response_halt_fence`.

## 9. Migration Strategy

- Forward-only `0005_p4.sql`; preserves `0001_p0.sql`–`0004_p3.sql`.
- Tested on fresh installs and full P0→P1→P2→P3→P4 upgrades with populated P0 data, checking evidence & audit chain intactness after migration.

## 10. API Contracts

- gRPC mTLS (`corro.fleet.v1`): `Enroll`, `Heartbeat`, `SubmitTelemetry`, `FetchUpdateOffer`, `FetchCommands` (all payloads Ed25519-signed canonical JSON inside mTLS).
- HTTP `/v1/boundaries/{bnd}/...`:
  - `fleet/{agents|enroll-tokens|rollouts}`
  - `incidents`, `incidents/{id}/events`, `detections`
  - `responses`, `responses/{id}/{approve|apply|verify|rollback}`, `responses/halt`
  - `cloud/posture`
  - `governance/{holds|exports|erasure|chain-expiry}`

## 11. CLI Contracts

- `corro-agent {enroll|run|status|verify-update}`
- `corro fleet {agents|token|revoke|rollout}`
- `corro incident {list|show|transition}`
- `corro response {propose|approve|apply|verify|rollback|halt}`
- `corro cloud posture --snapshot <file>`
- `corro governance {hold|release-hold|export|erase|expire-chain}`

## 12. Security Requirements

- One-time enrollment tokens hashed & single-use; client certs revoked fail-closed; stale versions below floor rejected (`INV-75`).
- All telemetry/commands/update manifests signed & canonical; key rotation ships new key in release signed by current key (`INV-76`, `INV-77`).
- No unconditional fleet-wide update; no downgrade; canary health required before promotion; automatic halt on unhealthy signals (`INV-77`).
- Halt authority runs on an isolated DB role/fence (`INV-83`).
- Cloud posture uses strict read-only allowlist and out-of-band credentials (never in argv/logs/telemetry, `INV-84`).
- Erasure never mutates evidence/audit chains; legal hold and hold-check failure block erasure & purge fail-closed (`INV-92`, `INV-104`).
- Zero arbitrary command execution or real host mutations.

## 13. Applicable Invariants

- `INV-75`..`INV-84`, `INV-92`, `INV-104`, `INV-105`, `R-7` (response halt), `R-11`, `R-13`, `R-16`, `R-19`.

## 14. Functional Requirements

- Isolated mTLS fleet lifecycle + canary rollout (`P4.1`).
- Detection custody + deterministic correlation + event-sourced incidents + poison-pill isolation (`P4.2`).
- Governed reversible defensive response + `applied != verified` + separate halt fence (`P4.3`).
- Read-only cloud posture evaluation from snapshots/local fixture adapters (`P4.4`).
- Legal holds, export, projection-only erasure, 7-year tombstone+checkpoint chain expiry (`P4.5`).
- Supply-chain packaging rehearsal + fresh/upgrade/backup/restore verification (`P4.6`).

## 15. Non-Functional Requirements

- Replay determinism for runtime correlation (`INV-79`).
- Poison-pill liveness: one malformed detection increments dead-letter count without stalling other detections (`INV-80`).
- Bounded event storm handling (`INV-79`).
- Reproducible musl builds and verified artifact integrity.

## 16. Implementation Milestones

1. **P4.1** — Fleet Agent (`corro-agent` mTLS, enrollment, revocation, signed telemetry/updates, canary rollout, no downgrade, auto-halt).
2. **P4.2** — Runtime Detection & Incident Management (`C18`, custody, deterministic correlation, poison-pill isolation, resumable checkpoints).
3. **P4.3** — Governed Defensive Response (`C19`, typed reversals, `applied != verified`, durable journal, separate halt fence).
4. **P4.4** — Read-Only Cloud Posture (`C20`, snapshot/fixture read-only allowlist, out-of-band credentials, coverage disclosure).
5. **P4.5** — Complete Data Governance (`C24`, holds, export, projection-only erasure, 7-year tombstones + signed checkpoints).
6. **P4.6** — Supply-Chain Hardening & Packaging Rehearsal (SBOM/VEX/SLSA/cosign/checksum docs & scripts, fresh install, P0 upgrade, backup/restore + custody/audit verify).

## 17. Critical Path

`P3.3` → `P4.1` → `P4.2` → `P4.3` → `P4.4` → `P4.5` → `P4.6`.

## 18. Acceptance Criteria

- Isolated agent enrolls once, connects via mTLS, rejects revoked cert and version below floor, rejects unsigned/downgraded update manifest, halts canary rollout on injected unhealthy signal.
- Replaying the same detection stream produces identical incident IDs, timelines, and order; poisoned detection never stalls queue.
- Response op marked `applied` does not report `verified` without independent check; ambiguous outcome transitions to rollback/manual intervention; stale halt/resume fence rejected.
- Cloud posture rejects non-allowlisted/write operations and leaks zero credentials in argv/logs/telemetry.
- Erasure deletes only permitted derived projections, leaves evidence/audit chains intact, fails closed on hold-check error, and supports idempotent retry after interrupted purge.
- 7-year chain expiry produces signed tombstone + signed checkpoint verified cleanly.
- Packaging rehearsal verifies fresh install, P0→P4 upgrade, backup/restore, and post-restore evidence + audit verification.

## 19. Testing Strategy

- Isolated in-process/loopback mTLS fleet tests with ephemeral test CAs (zero external hosts).
- Correlation replay/golden/storm/poison-pill fault-injection tests.
- Response state-machine, idempotency, rollback, and concurrent halt-fence tests.
- Cloud posture fixture & negative allowlist tests + credential leak grep test.
- Erasure boundary/concurrent-hold/hold-check-failure/interrupted-purge/retry/idempotency tests.
- Packaging rehearsal script exercising fresh install, P0 DB upgrade, backup, restore, evidence verify, audit verify, checksum verify.

## 20. Performance Considerations

- Streaming/bounded gRPC telemetry batches; incremental correlation checkpoints avoiding full history re-scans; bounded retention purge batch sizes.

## 21. Operational Considerations

- Comprehensive upgrade, backup/restore, certificate rotation, rollout halt/recovery, and offline-signing runbooks.
- Separate `corro_halt_advancer` role minimizes blast radius of halt authority.

## 22. Compatibility Requirements

- Forward-only `0005_p4.sql`; full backward compatibility with P0 data, canonical formats, and exit codes.
- Re-use single `ring` TLS provider (ADR `0006`) for both HTTP and gRPC mTLS.

## 23. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Agent self-update downgrade or malicious release | Strict monotonic SemVer check + Ed25519 signature + key-rotation chaining (`INV-77`) |
| Ambiguous response action causes silent state drift | Mandatory `applied != verified` + durable journal + rollback/manual fallback (`INV-82`) |
| Erasure corrupts evidence/audit chain | Hard table allowlist for projection erasure; evidence/audit expiry only via separate signed tombstone workflow (`INV-92`, `INV-104`) |
| Real cloud credentials leaked into logs/CLI | Out-of-band env/provider handle only; redactor + leak test (`INV-84`) |

## 24. Definition of Done

1. All `P4.1`–`P4.6` implemented and verified on isolated test fleets/fixtures (zero real host control, zero cloud writes).
2. All 13+ workspace quality gates, PG RLS tests, Web UI checks, and packaging rehearsal pass.
3. Independent 7-category phase review completed and findings fixed.
4. `docs/reports/implementation-report.md` (all 25 sections), `docs/reports/traceability.md`, and `docs/plans/implementation-progress.md` finalized with honest release-readiness vs implementation-completion assessment.
