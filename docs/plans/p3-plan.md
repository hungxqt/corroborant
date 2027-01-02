# Phase P3 Implementation Plan — Defensive Governance Workflow & Offline Synthetic Simulation

> **Status:** Planned (executes after Phase P2).
> **Scope Notice:** **STRICTLY DEFENSIVE.** This phase implements governance workflow validation, access control, approval evidence custody, and an in-memory synthetic event simulator only. All active offensive tooling is **explicitly excluded** and marked `EXCLUDED` in [traceability.md](../reports/traceability.md).
> **Baseline:** `main` @ `260e4368795fd13be96339d148ef4ad488c1d2d9` (`v0.1.0-alpha.1`).

---

## 1. Objectives

Deliver Phase P3's permitted defensive governance and offline simulation scope across three milestones (`P3.1`–`P3.3`):

1. Full defensive governance workflow: proposal management, authorization/scope/window/RoE/risk-cap validation, mechanical risk classification, three-level clearance records, single/dual-human independent approvals, legal documentation validation, sealed approval evidence, and deterministic refusal reasons.
2. In-memory synthetic event simulator strictly isolated from real networks, targets, processes, customer data, and authoritative evidence/findings across DB, API, CLI, UI, and exports.
3. Exhaustive governance verification over synthetic events: authorization denial, missing/expired approvals, separation of duties, kill-switch halt & governed monotonic resume, replay prevention, out-of-order/late events, SOC notification through a test sink, and 90-day content retention purge preserving hashes while respecting legal holds.

## 2. Scope

- `P3.1`: Governance proposal workflow, policy/allowlist document sync validation, mechanical risk class computation (read-only/disruption/reversibility), approval binding (single-use, normalized human identity, dual-human for high risk), 3-level clearance checker (failing closed in local mode for production with `production-requires-team-server`), counsel/legal template record validation, halt authority & governed resume (`R-7`).
- `P3.2`: In-memory synthetic event simulator (`corro-simulation` module inside `corro-pipeline` or standalone crate only if justified; no new binary) generating explicitly labelled `simulated = true` events from synthetic fixtures.
- `P3.3`: Verification suite proving every defensive governance control against synthetic events, including 90-day retention content purge keeping hashes and honoring legal holds.

## 3. Explicit Exclusions (Mark `EXCLUDED` in Traceability Matrix)

The following capabilities from the original roadmap's `C16` are **strictly excluded** from implementation, tooling, adapters, and delegation:

- Active reconnaissance against real or realistic targets.
- Active vulnerability scanning or dynamic web crawling/probing against targets.
- Exploit execution, payloads, weaponization, or attack-chain runners.
- Credential harvesting, dumping, brute-forcing, or theft.
- Detection evasion, obfuscation, or anti-forensics.
- Any executor, subprocess wrapper, network adapter, or call path capable of triggering any excluded behavior above.
- **Note:** Original full Phase P3 is NEVER reported as complete; completion is tracked strictly against this defensive governance & offline simulation scope.

## 4. Architecture

```text
  Governance Proposal ──> Ordered Governance Gate (cheapest refusal first, INV-73)
       1. Registry metadata check (abstract defensive policy entry)
       2. Prohibited class check
       3. Non-empty in-scope target check (reject bare IP at proposal)
       4. Complete RoE metadata check
       5. Single shared window rule (INV-6)
       6. Risk cap check (narrow-only)
       7. Clearance level (1/2/3; local mode stops at `proposed` for 2/3)
       8. Risk-scaled human approvals (dual-human distinct for high)
       9. Seal approval evidence before grant (INV-70)
      10. Atomic audit -> GovernancePermit (NO executor attached!)

  Synthetic Event Simulator (in-memory only, simulated=true, zero network/target I/O)
       └──> Exercises Gate, Halt/Resume Fence, SOC Test Sink & 90d Retention Purge
```

## 5. Crate and Module Responsibilities

| Crate | Responsibility in P3 |
| --- | --- |
| `corro-model` | Abstract governance policy entry types, mechanical risk classification, clearance level enum (`Lab`, `OwnedProduction`, `ThirdPartyOrCloud`), simulation label envelope (`is_simulated: true`), halt/resume epoch records, `offensive-capture` 90-day retention metadata |
| `corro-kernel` | Ordered defensive governance gate (`INV-65`..`INV-73`, without any offensive executor), dual-human approval verifier, legal template validity checks, kill-switch halt & monotonic governed resume (`R-7`), local-mode production refusal (`production-requires-team-server`) |
| `corro-store` / `sqlite` / `postgres` | Forward-only `0004_p3.sql` migration keeping simulated records segregated by `is_simulated` flag and never joining into authoritative evidence/report tables |
| `corro-pipeline` | In-memory synthetic event simulator (`simulation` module) with zero network/subprocess/target calls |
| `corro-server` / `corro` | Governance proposal/approval/clearance/halt/resume & simulation endpoints/commands, clear `SIMULATED` badges across CLI/API/UI/export |

## 6. Dependency Graph

- Zero offensive/network/scanner dependencies added.
- Simulator runs purely in memory over deterministic synthetic data; `xtask/src/sources.rs` keeps `process::Command` and sockets banned in `corro-kernel` and `corro-pipeline`.

## 7. Data Model

- **GovernanceProposal:** `id`, `boundary_id`, `engagement_id`, `policy_entry_id`, `target_ref`, `risk_class` (mechanically derived), `clearance_level`, `status` (`proposed | refused | approved | halted | completed`), `is_simulated`, `created_at`.
- **GovernanceApproval:** single-use, bound to `(proposal_id, policy_entry_id, target_hash)`, distinct normalized human identity, `role` (optional `asset_owner`), sealed evidence link ref.
- **LegalTemplateRecord:** versioned template hash, counsel review metadata (external — never fabricated!), revocation status.
- **HaltEvent / ResumeAuthorization:** monotonic `(halt_id, resume_epoch)` through separate halt fence (`R-7`, `INV-83`).
- **SimulationEvent:** strictly in-memory or segregated table with non-removable `simulated = true` marker; never convertible to real evidence or client-facing findings.

## 8. Database Schema

Consolidated forward-only `0004_p3.sql` (SQLite + PostgreSQL with RLS + `FORCE ROW LEVEL SECURITY`; total migrations = `4 <= 12` budget):

- `governance_policy_entry`, `governance_proposal`, `governance_approval`
- `clearance_record`, `legal_template`, `legal_signoff`
- `halt_event`, `resume_authorization`
- `simulation_run`, `simulation_event` (explicit `CHECK (is_simulated = 1)` / `CHECK (is_simulated = true)`)
- Note: `offensive-capture` retention class stores synthetic-only sample hashes for verifying the 90-day post-completion content purge keeping hashes and honoring legal holds.

## 9. Migration Strategy

- Forward-only `0004_p3.sql`; preserves `0001_p0.sql`–`0003_p2.sql`.
- Upgraded DB tests verify zero cross-contamination between real findings/evidence and simulated rows.

## 10. API Contracts

- `GET/POST /v1/boundaries/{bnd}/governance/proposals`
- `POST /v1/boundaries/{bnd}/governance/proposals/{id}/approve`
- `POST /v1/boundaries/{bnd}/governance/proposals/{id}/evaluate` (returns refusal code or governance decision — never executes an external action)
- `POST /v1/boundaries/{bnd}/governance/halt`, `POST /v1/boundaries/{bnd}/governance/resume`
- `POST /v1/boundaries/{bnd}/simulations/run`, `GET /v1/boundaries/{bnd}/simulations/{id}` (all responses include `"simulated": true` banner/field)

## 11. CLI Contracts

- `corro governance {propose|approve|evaluate|clearance|halt|resume}`
- `corro simulate run --fixture <path>` (prints prominent `SIMULATED` header; rejects any attempt to export simulated output as real report)

## 12. Security Requirements

- Approval records never fabricated; real counsel review/legal sign-off missing ⇒ fail closed (`INV-71`).
- Local mode ALWAYS refuses clearance level 2/3 execution with `production-requires-team-server` (`INV-93`, `INV-103`).
- `is_simulated` flag is non-removable and blocks admission into real `finding`, `evidence_link` (production reports), and client deliverables (`R-18`).
- Bare IPs refused at proposal (`INV-72`); risk class cannot be manually downgraded (`INV-66`); risk cap narrow-only (`INV-69`); prohibited class has zero approval route (`INV-66`).
- Zero subprocess execution, zero target network connections, zero offensive adapters.

## 13. Applicable Invariants

- Defensive governance subset implemented & verified: `INV-6` (shared window rule), `INV-8` (RoE completeness validation), `INV-65` (allowlist/doc sync, abstract entries only), `INV-66`, `INV-67`, `INV-68` (schema validation only), `INV-69`, `INV-70`, `INV-71` (record validation, fails closed without external counsel review), `INV-72`, `INV-73`, `INV-93` (local stops at `proposed`), `INV-103` (governance gate checks only), `INV-104` (90-day synthetic sample content purge keeping hashes).
- Derived requirements: `R-1`, `R-7` (kill switch & governed resume), `R-18` (simulation labeling).
- **Explicitly `EXCLUDED`:** active target execution, dynamic web crawling/active scan helper, exploitation chain runner, recon/payload/evasion adapters of `C16`.

## 14. Functional Requirements

- Ordered governance gate with deterministic refusal codes (`P3.1`).
- Synthetic in-memory simulator with end-to-end simulation labeling across DB/API/CLI/UI/export (`P3.2`).
- Verification suite covering authz denial, missing/expired approval, SoD, halt/resume monotonicity, replay, out-of-order/late events, SOC test sink, and 90-day purge (`P3.3`).

## 15. Non-Functional Requirements

- Complete network/target isolation in simulator (provably zero I/O sockets).
- Deterministic simulation output for fixed synthetic seed/event list.
- Zero leakage of simulated data into real evidence or published reports.

## 16. Implementation Milestones

1. **P3.1** — Governance Workflow (proposals, allowlist metadata, risk class, 3-level clearance, dual-human approval, legal docs validation, halt/resume fence).
2. **P3.2** — Offline In-Memory Synthetic Simulator (segregated DB/API/CLI/UI/export labeling, zero network/target/command execution).
3. **P3.3** — Governance Verification Suite (all §8 defensive scenarios + 90-day retention purge test).

## 17. Critical Path

`P2 complete` → `P3.1` → `P3.2` → `P3.3` → `P4.1`.

## 18. Acceptance Criteria

- Every missing condition in the ordered gate produces its exact stable refusal reason in cheapest-refusal-first order (`INV-73`).
- Local mode stops clearance level 2/3 at `proposed` (`production-requires-team-server`).
- Dual-human approval rejects duplicate user, machine actor, expired approval, reused single-use approval, and mismatched target/policy hash.
- Simulator produces zero outbound connections, zero subprocesses, and refuses conversion of simulated runs into real evidence/reports.
- Halt halts simulated runs within deadline; stale resume epoch is rejected; valid resume requires human identity + halt id + reason + active window.
- Synthetic `offensive-capture` sample content is purged after 90 days post-completion while keeping hashes and respecting legal holds.
- Excluded `C16` execution capabilities are explicitly marked `EXCLUDED` in `docs/reports/traceability.md`.

## 19. Testing Strategy

- Ordered-gate table tests, property tests (risk class monotonicity, single-use approvals, no self-approval), simulation segregation tests (DB/API/CLI/UI/export), replay/out-of-order/late-event tests, concurrent halt/resume fence tests, SOC test-sink verification, 90-day purge + legal hold tests, `arch-lint` confirming zero forbidden execution paths.

## 20. Performance Considerations

- Pure in-memory deterministic event processing; bounded event buffer per simulation run.

## 21. Operational Considerations

- Simulation mode clearly flagged in operational logs and UI banners; production clearance records require genuine external legal counsel documentation outside this repository.

## 22. Compatibility Requirements

- Additive `0004_p3.sql`; P0/P1/P2 CLI/API/schema contracts unaffected.

## 23. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Simulated results mistaken for real findings | Mandatory `is_simulated` DB check constraint, separate tables, non-suppressible `SIMULATED` label, report gate rejection |
| Accidental introduction of executable offensive path | Zero executor traits/adapters/subprocess calls; verified via `cargo xtask lint-sources` and phase security review |
| Misrepresenting defensive P3 as full original P3 | Explicit `EXCLUDED` rows in `traceability.md` and distinct reporting in `implementation-report.md` |

## 24. Definition of Done

1. `P3.1`–`P3.3` implemented and verified with zero offensive execution code.
2. All governance gate, clearance, dual-approval, halt/resume, simulator isolation, SOC sink, and 90-day purge tests pass.
3. Excluded `C16` capabilities documented clearly as `EXCLUDED`; original roadmap gap recorded honestly.
4. Independent 7-category phase review completed; `implementation-progress.md` and `traceability.md` updated.
