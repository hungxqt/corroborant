# 0005 — P0 store and model hardening

Date: 2026-12-31. Status: accepted.

Records the design choices made while resolving the remaining M1–M2 minor hardening items
(F9, F12, F14, F18) before `v0.1.0`:

1. **Unreleased `0001_p0.sql` composite foreign keys (F12).** Because P0 has not been released and
   no production database exists (`migrations/FROZEN.sha256` lists no file), composite foreign keys
   (`(boundary_id, engagement_id)` on `evidence_link` and `evidence_checkpoint`,
   `(boundary_id, first_seen_run)` and `(boundary_id, last_seen_run)` on `finding`, and
   `(boundary_id, finding_id)` on `ranking`) are added directly in `0001_p0.sql` rather than as
   SQLite table-rebuild migrations. After `0.1.0`, every schema change is a new forward-only file.

2. **Operational exemptions in `corro-store` (F9).**
   - `WorkQueue::claim` is intentionally unaudited: its signature carries no actor or audit draft
     because lease acquisition is operational dispatch. Terminal outcomes (`Succeeded`, `Failed`,
     `Retry`) are always audited atomically through `WorkQueue::complete` (INV-52).
   - `Store::list_boundaries` is local bootstrap-only and is the sole read that does not take a
     `BoundaryId` (INV-95).

3. **Canonical derived-ID validation (F14).** `corro-store-sqlite` enforces the natural-key ID
   formulas of plan §3.2 on write for `EngagementId`, `ScanRunId` (`{"engagement","ordinal"}`),
   `FindingId` (`{"engagement","dedup_key"}`), `SyncRunId`, and `JobId`
   (`{"boundary","kind","idempotency_key"}`). `EnqueueJob` rejects an existing ID with a
   different kind, idempotency key, or payload as `Conflict`.

4. **`risk_order::policy_sha256` uses plain SHA-256 (F18).** The canonical JCS descriptor of
   `corro.risk-order` v1 is hashed as a standalone artifact with plain SHA-256 rather than a
   framed hash domain, so third parties can verify the published policy hash directly with
   `sha256sum` on the canonical JSON bytes. Existing golden vectors stay unchanged.
