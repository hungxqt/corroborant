# Post-Alpha.2 Performance, Scalability & Package Size Report

- **Base HEAD:** `42e527c44e8e615d4f8f61020b25e0aeca66ed16` (`v0.1.0-alpha.2`, uncommitted Post-Alpha.2 working tree)
- **Measurement date:** 2027-01-02
- **Environment:** Local Windows x86_64 host (`corro-server.exe` `--release` build) + isolated Docker PostgreSQL 16 (`corro-pg16-rc`, `127.0.0.1:55432`) + `k6 v2.3.0`.
- **Scope note:** All numbers below are `MEASURED` on local loopback synthetic datasets unless explicitly marked `NOT_RUN` or `ESTIMATED`. Do **not** extrapolate these loopback numbers to multi-node production capacity.

## 1. SQLite Release Benchmark (`crates/corro-store-sqlite/tests/perf_bench.rs`)

Replaced the prior in-memory `Vec::iter()` micro-benchmark (`RC-F09`) with direct SQLite queries (cold page 1, cold page 2, 10x warm page 2 average, full read + in-memory sort comparison, evidence chain read) using `std::hint::black_box`.

Command: `cargo test -p corro-store-sqlite --release --locked --test perf_bench -- --nocapture` (`1.66s` runtime).

| Dataset (`n`) | `open_ms` | `seed_ms` | `findings/s` | `full_read_sort_ms` | `sql_p1_cold_ms` | `sql_p2_cold_ms` | `sql_p2_warm_avg_ms` | `ev_read_ms` | `db_bytes` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1,000` | `81.15` | `103.79` | `9,634.4` | `14.458` | `2.672` | `1.769` | `1.998` | `0.462` | `4,096` (uncheckpointed WAL) |
| `10,000` | `88.22` | `897.13` | `11,146.6` | `150.431` | `12.802` | `15.048` | `14.247` | `0.380` | `6,168,576` |

- `EXPLAIN QUERY PLAN` checks on all 5 `0006_p5_hardening.sql` hot-path queries: **PASS**.
- Keyset pagination (`sql_p2_warm_avg_ms`) at `10,000` rows is **`10.56x` faster** than full read + in-memory sort (`14.247 ms` vs `150.431 ms`).

## 2. PostgreSQL 16 Release `corro-server` Before vs After (`k6 v2.3.0`)

**Change measured (`RC-F10`):** Replaced `routes.rs::list_findings` multi-engagement `store.findings()` loop + in-memory filter/sort/paginate with parameterized SQL keyset pagination (`Store::list_findings_page` in `corro-store`, `corro-store-sqlite`, `corro-store-postgres`, conformance case #28 `"findings-page-keyset"`). Zero edits to frozen migrations `0001`–`0006`.

All 6 runs recorded **`http_req_failed = 0.00000`** and **`100%` JSON business check pass rate**.

### 2.1 Throughput, Error Rate & Server Resource Usage

| Dataset / Scenario | Variant | Total Reqs | Throughput (req/s) | Delta | Business Checks | `http_req_failed` | Peak RSS (MB) | CPU (s) | k6 Exit |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| `N=1,000` `load` (5s@1 + 23s ramp→8 VUs) | Before | `2,316` | `82.37` | — | `3,860/3,860` | `0` | `55.59` | `15.09` | `0` |
| `N=1,000` `load` (5s@1 + 23s ramp→8 VUs) | After | `2,940` | `104.79` | `+27.2%` | `4,900/4,900` | `0` | `54.58` | `13.31` | `99` (`auth_summary p95=291.09 > 250ms`) |
| `N=10,000` `load` (5s@1 + 23s ramp→8 VUs) | Before | `774` | `27.63` | — | `1,290/1,290` | `0` | `72.69` | `29.34` | `99` (all 3 auth `p95 > 250ms`) |
| `N=10,000` `load` (5s@1 + 23s ramp→8 VUs) | After | `1,308` | `46.52` | `+68.4%` | `2,180/2,180` | `0` | `59.78` | `18.56` | `99` (all 3 auth `p95 > 250ms`) |
| `N=10,000` `stress` (25s ramp→24 VUs) | Before | `888` | `34.42` | — | `1,480/1,480` | `0` | `101.15` | `35.41` | `99` (auth `p95 > 250ms`, `readyz > 100ms`) |
| `N=10,000` `stress` (25s ramp→24 VUs) | After | `1,548` | `61.57` | `+78.9%` | `2,580/2,580` | `0` | `86.07` | `22.30` | `99` (auth `p95 > 250ms`, `readyz > 100ms`) |

### 2.2 Per-Endpoint Tagged Latency (ms)

| Scenario | Endpoint | Before `p50` | After `p50` | `p50` Ratio | Before `p90` | After `p90` | Before `p95` | After `p95` | Before `max` | After `max` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1k load` | `auth_findings_p1` | `113.54` | `62.99` | `1.80x` faster | `170.30` | `121.73` | `204.14` | `163.60` | `566.12` | `881.49` |
| `1k load` | `auth_findings_p2` | `114.29` | `59.29` | `1.93x` faster | `173.87` | `123.91` | `199.30` | `152.88` | `655.87` | `977.92` |
| `1k load` | `auth_summary` | `136.32` | `111.97` | `1.22x` faster | `217.09` | `214.98` | `245.72` | `291.09` | `486.64` | `1124.15` |
| `1k load` | `healthz` | `0.71` | `0.65` | `1.09x` faster | `2.29` | `2.16` | `3.16` | `3.21` | `12.09` | `31.68` |
| `1k load` | `readyz` | `12.15` | `10.64` | `1.14x` faster | `26.18` | `25.58` | `34.42` | `33.46` | `109.78` | `176.09` |
| `1k load` | `unauth_findings` | `0.59` | `0.61` | `~same` | `2.16` | `2.14` | `3.18` | `2.75` | `11.10` | `9.43` |
| `10k load` | `auth_findings_p1` | `388.06` | `108.03` | **`3.59x` faster** | `536.95` | `283.61` | `583.71` | `362.98` | `724.44` | `1269.87` |
| `10k load` | `auth_findings_p2` | `386.08` | `93.24` | **`4.14x` faster** | `584.39` | `171.23` | `663.86` | `275.02` | `784.38` | `1390.92` |
| `10k load` | `auth_summary` | `434.18` | `364.86` | `1.19x` faster | `626.27` | `562.67` | `678.18` | `784.71` | `979.46` | `1571.24` |
| `10k load` | `healthz` | `2.19` | `1.01` | `2.17x` faster | `11.58` | `5.81` | `16.19` | `14.92` | `35.92` | `43.86` |
| `10k load` | `readyz` | `31.11` | `16.30` | `1.91x` faster | `65.95` | `58.02` | `86.14` | `79.43` | `149.96` | `244.29` |
| `10k load` | `unauth_findings` | `1.12` | `0.58` | `1.93x` faster | `3.53` | `1.75` | `5.48` | `2.98` | `24.18` | `18.50` |
| `10k stress` | `auth_findings_p1` | `768.36` | `303.96` | **`2.53x` faster** | `1141.87` | `578.65` | `1218.05` | `685.69` | `1440.77` | `1082.05` |
| `10k stress` | `auth_findings_p2` | `791.62` | `294.09` | **`2.69x` faster** | `1160.18` | `478.45` | `1283.87` | `577.04` | `1474.70` | `1003.98` |
| `10k stress` | `auth_summary` | `881.92` | `678.84` | `1.30x` faster | `1344.55` | `1009.54` | `1529.53` | `1260.22` | `1678.77` | `1527.76` |
| `10k stress` | `healthz` | `2.60` | `3.21` | `0.81x` | `15.86` | `19.43` | `20.83` | `22.82` | `159.76` | `53.23` |
| `10k stress` | `readyz` | `77.21` | `60.26` | `1.28x` faster | `142.02` | `141.12` | `173.31` | `155.69` | `257.70` | `306.26` |
| `10k stress` | `unauth_findings` | `1.19` | `1.39` | `0.86x` | `4.46` | `5.11` | `7.47` | `7.79` | `26.21` | `23.07` |

### 2.3 PostgreSQL 16 `EXPLAIN ANALYZE` (`N=10,000`, role `corro_app`)

- Plan: `Seq Scan on finding` (`rows=9000`) -> `Sort Method: top-N heapsort Memory: 31kB`
- `Planning Time: 1.192 ms`
- `Execution Time: 9.432 ms`
- **Root cause (`RC-F14`):** Frozen migrations `0001`–`0006` contain no composite index `(boundary_id, priority_score DESC, id ASC)`. Deferred intentionally to keep `6/12` migrations and `100%` schema compatibility with `v0.1.0-alpha.2`. Adding that index in a forward-only `0007` migration in the next minor release line will eliminate the seq-scan.
- **Secondary bottleneck (`RC-F14`):** `routes.rs::boundary_summary` and `routes.rs::review_queue` still iterate engagements calling `store.findings()`. At `10k` load, `auth_summary` (`p50=364.86 ms`, `p95=784.71 ms`) accounts for the majority of remaining tail latency and `max` spikes.

## 3. Limitations & Unexecuted Scenarios

| Scenario / Metric | Status | Note |
| --- | --- | --- |
| `p99` latency values in tables above | `NOT_RUN` (in captured JSONs) | `summaryTrendStats: ["avg","min","med","max","p(90)","p(95)","p(99)"]` was added to [`scripts/bench/k6-local.js`](../../scripts/bench/k6-local.js) after the 6 runs were captured; future runs will emit `p(99)`. |
| `N=100,000` PG16 dataset | `NOT_RUN` | Local single-host run scoped to `1k` and `10k`; `100k` evidence-chain incremental verify **was** measured in release mode (`25.02s`, `task-4876`). |
| 2–4 hour soak / spike / recovery / multi-tenant sustained workload | `NOT_RUN` | Exceeds local single-session budget; configurable scenarios are prepared in `scripts/bench/k6-local.js`. |
| Production RPO/RTO & hardware sizing | `NOT_RUN` | Requires target production hardware and operator SLOs. |
| Lock wait time, DB pool saturation, queue depth under fault | `NOT_RUN` | Requires dedicated Prometheus/OTel metrics exporter under sustained multi-node load. |

## 4. Release Component Sizes & Unified vs Split Archive Trade-Off

Measured from Windows `x86_64-pc-windows-msvc` `--release` standalone builds (`task-4872`, `SOURCE_DATE_EPOCH=1798761600`):

| Component | Exact Size (bytes) | Size (MiB) |
| --- | ---: | ---: |
| `target/release/corro.exe` | `36,125,696` | `34.45` |
| `target/release/corro-server.exe` | `19,989,504` | `19.06` |
| `target/release/corro-agent.exe` | `4,712,960` | `4.49` |
| `target/plugins/corro-engine-sca/component.wasm` | `557,387` | `0.53` |
| `target/plugins/corro-engine-static/component.wasm` | `161,825` | `0.15` |
| `web/dist` (total built assets) | `263,172` | `0.25` |
| `corroborant-workspace.cdx.json` | `194,339` | `0.19` |
| `corroborant-workspace.spdx.json` | `303,000` | `0.29` |
| **Unified archive** `corroborant-0.1.0-alpha.2-x86_64-pc-windows-msvc.zip` | **`22,327,577`** | **`21.29`** |

- Double-run determinism check: `REPRO_MATCH=True`, `sha256:ea18ca9ada59cc0c50c0166c75641b92599ccd5f543167fb521c390e9551644f`.
- **Decision (unified vs split distribution):** Keep the **unified archive** (`21.29 MiB` compressed on Windows; `17.9`–`21.5 MB` across 5 targets in `alpha.2` run `53277751643`) for `v0.1.0`. Splitting into 3 separate archives adds `3x` archive/signature/provenance/matrix verification overhead while saving only ~`7–8 MiB` compressed for CLI-only users (and ~`19 MiB` only for `corro-agent`). Re-evaluate split `corro-agent`-only bundles if fleet deployments exceed hundreds of constrained edge hosts.
