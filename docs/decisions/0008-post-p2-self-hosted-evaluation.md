# 0008 — Post-P2 self-hosted architecture evaluation

Status: accepted (2027-01-02). Records the Phase P2.5 evaluation checkpoint required by Proposal §8.1 and §9.

## Context

Proposal §9 specifies a post-P2 checkpoint to re-evaluate whether Corroborant should continue its optional self-hosted team-server model or consider operating a hosted multi-tenant service.

## Verified Technical Evidence (P1–P2)

- **Multi-tenant database isolation (`INV-95`)**: `corro-store-postgres` enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with transaction-scoped `app.boundary_id` across every tenant-owned table (`0001_p0.sql` through `0003_p2.sql`), rejects privileged/superuser/`BYPASSRLS`/table-owner application roles at startup, and passes pool-reuse and cross-tenant HTTP isolation tests against real Docker PostgreSQL 16.
- **Single-kernel parity (`INV-93`)**: Local SQLite CLI (`corro`) and self-hosted `corro-server` share the exact same `corro-kernel`, Cedar policy, `Store` trait, and `corro-store-conformance` suite (20 cases).
- **Leader fencing and tenant fairness (`R-9`, `INV-105`)**: Atomic per-boundary leader leases increment monotonic fencing tokens; stale workers are rejected with `StoreError::Fenced`. `select_fairest_boundary` prevents lexicographic or noisy-tenant starvation.
- **Integration safety (`INV-85`–`INV-88`)**: Transactional outbox, un-mutable `custody.break` alerts, canonical credential-free HTTPS destination validation, and durable remote-write reconciliation (`unknown` blocks blind resends) are verified against isolated local loopback mock sinks with zero external writes.

## Evidence Gaps (Honest Assessment)

No real multi-customer production deployment telemetry, support-ticket volume, SLA incident history, SRE staffing data, or unit-economics cost measurements exist in this repository. Operating a hosted SaaS service requires security operations staffing, incident response SLAs, billing/abuse controls, and legal/compliance assessments (e.g. customer-data residency and breach notification obligations) that are unverified here.

## Decision

**Continue the local-first, optional self-hosted architecture.** Do **not** provision or launch a hosted service at this checkpoint. Re-evaluate only after concrete evidence satisfies all triggers below.

## Re-evaluation Triggers

1. Verified multi-tenant production telemetry from real self-hosted operators quantifying operational burden, upgrade failure rates, and support volume.
2. External security penetration testing and legal/privacy sign-off covering multi-customer hosted tenancy.
3. Dedicated SRE staffing and sustainable cost model for operating continuous PostgreSQL HA, RFC 3161 anchoring, and incident response.
4. Zero unresolved external blockers in `P0.2` (hardware-token signing root and GitHub `release-signing` protection rules) and `corro-kernel` two-maintainer reviews.
