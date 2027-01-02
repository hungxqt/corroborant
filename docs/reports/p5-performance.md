# Phase P5 Performance & Scalability Report

> Only measured real data is recorded here. Zero fabricated throughput/latency numbers.

## Environment
- Host OS: Microsoft Windows NT `10.0.26300.0` (`x86_64-pc-windows-msvc`)
- Rust: `rustc 1.101.0` / `cargo 1.101.0`
- Docker: `29.8.0` (`postgres:16-alpine`)
- Load tool: `k6 v2.3.0` (`windows/amd64`)
- Node / npm: `v24.21.0` / `12.2.3`

## Baseline (Pre-P5 Reference Measurements)
- `web/` production bundle: `dist/assets/index-C2ACZ7e1.js` `245.72 kB` (`74.48 kB` gzip), CSS `4.14 kB` (`1.36 kB` gzip), built in `1.61s`.
- Full Rust test suite (`task-3016`, debug): `748.3s`.
- Docker PG16 `postgres_rls` (`task-3057`, 22 conformance + RLS): `20.86s`.

## Measured Results (P5 / M6)

### 1. 100k-Link Evidence Chain Release Verification
- Command: `cargo test -p corro-kernel --release --locked --test evidence incremental_verification_of_a_long_chain_is_fast -- --ignored --nocapture`
- Result (`task-3801`): **PASS** in `35.81s` (release profile).

### 2. SQLite 1k / 10k Findings & Index Plans (`0006_p5_hardening.sql`)
- Command: `cargo test -p corro-store-sqlite --release --locked --test perf_bench -- --nocapture`
- Result (`task-3836`): **PASS** in `1.22s` (release profile).

| Scale (`n`) | `open_ms` | `seed_ms` | `findings_per_sec` | `read_sort_ms` | `page_ms` | `ev_read_ms` | `db_bytes` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1,000` | `48.21` | `83.42` | `11,987.2` | `11.54` | `0.001` | `0.377` | `4,096` (uncheckpointed WAL) |
| `10,000` | `60.16` | `794.34` | `12,589.1` | `124.71` | `0.017` | `0.530` | `6,168,576` |

> Note: At `n=1,000`, `db_bytes=4096` reflects the main SQLite database header before WAL checkpointing; all rows were live in the `-wal` file during measurement.

SQLite `EXPLAIN QUERY PLAN` (all 5 sampled hot-path queries hit indexes):
- `idx_audit_link_action_subject`: `SEARCH audit_link USING COVERING INDEX idx_audit_link_action_subject (boundary_id=? AND action=? AND subject=?)`
- `idx_incident_proj_eng_seen`: `SEARCH incident_projection USING COVERING INDEX idx_incident_proj_eng_seen (boundary_id=? AND engagement_id=?)`
- `idx_job_claim_kind`: `SEARCH job USING COVERING INDEX idx_job_claim_kind (kind=? AND state=? AND not_before<?) | USE TEMP B-TREE FOR ORDER BY`
- `idx_finding_suppression_finding`: `SEARCH finding_suppression USING INDEX idx_finding_suppression_finding (boundary_id=? AND finding_id=? AND revoked_at=?)`
- `idx_rendered_report_eng`: `SEARCH rendered_report USING INDEX idx_rendered_report_eng (boundary_id=? AND engagement_id=?)`

### 3. PostgreSQL 16 Backup/Restore, Conformance & `EXPLAIN ANALYZE`
- Conformance + RLS (`task-3805`): `27/27` conformance, `0001`–`0006` upgrade, dynamic `ENABLE/FORCE RLS`, `42501` append-only protections in `24.92s` (vs pre-P5 `20.86s` for `22/22`).
- Backup/restore rehearsal (`pg_dump -U postgres --format=custom` -> `pg_restore --role=corro_migrator -d corro_restore`): **`PG_BACKUP_RESTORE_MS=3631`** (`migrations=6`, all `15` `0006_p5_hardening.sql` indexes present, only `corro_migrations` exempt from RLS).
  - Real operational finding: `FORCE ROW LEVEL SECURITY` intentionally blocks table-owner `corro_migrator` dumps; documented using a dedicated `BYPASSRLS` backup role or superuser in `docs/reference/operations.md` §2 and §3.
- `EXPLAIN ANALYZE` (`SET enable_seqscan = off`, empty restored schema):
  - `audit_link`: `Index Scan Backward using idx_audit_link_action_subject` (`Planning: 1.143 ms`, `Execution: 0.087 ms`)
  - `incident_projection` (`last_event_at`): `Index Scan using idx_incident_proj_eng_seen` (`Planning: 1.919 ms`, `Execution: 0.574 ms`)
  - `job`: `Index Scan using job_by_claim_order` (`Planning: 1.349 ms`, `Execution: 0.047 ms`)
  - `finding_suppression`: `Index Scan using finding_suppression_pkey` (`Planning: 0.549 ms`, `Execution: 0.053 ms`)
  - `rendered_report`: `Index Scan using idx_rendered_report_eng` (`Planning: 0.815 ms`, `Execution: 0.093 ms`)

### 4. Local `k6 v2.3.0` HTTP Load Test (`corro-server` Debug + Live PG16)
- Command: `node scripts/e2e/run-pg-stack.mjs` (`task-3962`, running `scripts/bench/k6-local.js` against `http://127.0.0.1:18089`, loopback only)
- Scenarios: `baseline` (`1 VU` for `5s`) + `ramp` (`2 -> 8 VUs` for `18s`, max `9 VUs`), hitting `/healthz`, `/readyz`, unauth `/v1/.../findings?limit=25` (`expectedStatuses(401)`), and OIDC-authenticated `/v1/.../findings?limit=25` (`200`).
- Results (**exit `0`**, all thresholds passed):
  - `http_reqs`: **`3,516`** (**`152.76 req/s`**)
  - `checks_succeeded`: **`100.00%`** (`3,516 / 3,516`: `healthz 200`, `readyz 200`, `unauth findings 401`, `auth findings 200`)
  - `http_req_failed`: **`0.00%`** (`0 / 3,516`)
  - `http_req_duration`: `avg=21.88ms`, `min=0s`, `med=5.46ms`, `p(90)=69.89ms`, **`p(95)=81.58ms`** (`<250ms`), **`p(99)=124.44ms`** (`<500ms`), `max=392.65ms`
  - `iterations`: `879` (`38.19/s`), `data_received=2.9 MB` (`128 kB/s`), `data_sent=662 kB` (`29 kB/s`)

### 5. Web UI Bundle Size (Before / After)
| Metric | Pre-P5 Baseline | Final P5 Build (`task-3956`) | Delta |
| --- | ---: | ---: | ---: |
| JS bundle | `245.72 kB` (`74.48 kB` gzip) | `257.72 kB` (`76.83 kB` gzip) | `+12.00 kB` (`+2.35 kB` gzip) |
| CSS bundle | `4.14 kB` (`1.36 kB` gzip) | `4.68 kB` (`1.51 kB` gzip) | `+0.54 kB` (`+0.15 kB` gzip) |
| `index.html` | — | `0.77 kB` (`0.44 kB` gzip) | — |
| Build time | `1.61s` | `1.59s` | `-0.02s` |

> Bundle delta reflects adding read-only Incidents + DLQ + Timeline, Fleet + Rollout Plans, `Quality History` empty state, `AbortController`, `Promise.allSettled`, `401`/`403` handling, and WCAG AA accessibility improvements with zero new runtime dependencies.

## Limitations
- `k6` measured a **debug** `corro-server` binary on Windows loopback against a small synthetic dataset (2 findings, 2 tenants); release-profile Linux throughput and large-table (100k+ row) PostgreSQL query plans were not measured on dedicated hardware.
- `EXPLAIN ANALYZE` ran with `enable_seqscan = off` on an empty restored schema; planner choices will differ at production table cardinalities.
- No production RPO/RTO SLA is claimed from local Docker timings.

### 6. Multi-Binary Archive Size (Debug Dry-Run, `task-4053`)
- `corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip`: **`33,718,866` bytes** (`32.16 MiB`), SHA-256 `698f2ff78876168c645546a54fce5a3d1157f95310b846cd3247db7bc3cf8552` (identical across two independent runs).
- Contains **debug** `corro.exe`, `corro-server.exe`, `corro-agent.exe` + both release `wasm32-wasip2` plugins + `web/dist` + legal files + synthetic dry-run SBOMs; release-profile CI archives are expected to be substantially smaller (not yet measured on GitHub runners).
