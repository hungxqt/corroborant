# Governance Handbook

Maps core invariants (`INV-*`) and architectural rules (`R-*`) to their enforcing crate,
module, and verification tests. For the full cross-phase matrix see
[`docs/reports/traceability.md`](../reports/traceability.md).

## Core invariants enforced in the foundation layer

| ID | Summary | Enforced in | Primary tests |
| --- | --- | --- | --- |
| INV-2 | Malformed scope entries never grant; malformed deny denies every target | `corro-kernel::scope` | `scope::tests`, `fuzz/fuzz_targets/scope_parse.rs` |
| INV-3 | Deny always wins after normalisation (case, escapes, registry aliases) | `corro-kernel::scope` | `scope::tests` (property + bypass matrix) |
| INV-4 | Active engagement status required for execution | `corro-kernel::engagement`, `corro-kernel::gate` | `corro-kernel/tests/gate.rs` |
| INV-5 | Bounded window and explicit tool families required for re-tests | `corro-kernel::engagement`, `corro-kernel::gate` | `corro-kernel/tests/engagement.rs`, `gate.rs` |
| INV-6 | Execution refused outside `[window.start, window.end]` with skew | `corro-kernel::window`, `corro-kernel::gate` | `corro-kernel/tests/gate.rs` |
| INV-7 | Tool family must be permitted by RoE and not in an active blackout | `corro-kernel::action`, `corro-kernel::gate` | `corro-kernel/tests/gate.rs` |
| INV-9 | Refusals use stable codes (`RefusalReason`) and exit code 5 | `corro-kernel::refusal`, `corro::exit` | `docs/reference/refusal-codes.md` doc-sync, `corro/tests/cli.rs` |
| INV-10 | Every execution needs an audited `Permit<A>` minted by `ExecutionGate::admit` | `corro-kernel::gate`, `corro-kernel::permit` | `corro-kernel/tests/ui/admit_needs_store.rs`, `forge_authorization.rs`, `foreign_action.rs` |
| INV-11 | No product crate spawns subprocesses | `xtask::sources` (`lint-sources` CI job) | `xtask/tests/sources.rs` |
| INV-12 | Analyzer runs inside a Wasmtime component sandbox with no FS/network | `corro-plugin-host::sandbox`, `run` | `corro-plugin-host/tests/run_sca.rs` |
| INV-13 | Zero/unavailable resource limits refuse admission (`resource-limits-unavailable`) | `corro-plugin-host::limits`, `corro-pipeline::scheduler` | `run_sca.rs`, `corro/tests/coverage_disclosure.rs` |
| INV-14 | Deterministic WASI context and reproducible output bytes | `corro-plugin-host::run`, `corro-engine-sca` | `run_sca.rs` double-run equality |
| INV-15 | Honest coverage disclosure (`complete` vs `partial` with reason codes) | `corro-pipeline::run`, `corro-export::json`, `corro-advisory::catalogue` | `corro/tests/coverage_disclosure.rs` |
| INV-16 | Stable dedup identity `(engagement, dedup_key)` | `corro-pipeline::run`, `corro-store-sqlite::write` | `corro-store-sqlite/tests/writes.rs` |
| INV-17 | Non-empty conflicting checksum sets are flagged | `corro-engine-sca` | `corro-engine-sca` parser tests |
| INV-18 | Advisory matching takes the union of all stored revisions | `corro-advisory::catalogue`, `corro-store-sqlite::read` | `corro-advisory` SQLite union tests |
| INV-19 | No unsigned retraction path in P0 (partial) | `corro-advisory::matching` | — |
| INV-20 | Exact ecosystem-specific version semantics (SemVer / PEP 440) | `corro-advisory::version` | version vector + property tests |
| INV-21 | Non-live sources and mismatched/closed sync runs cannot write revisions | `corro-advisory::catalogue`, `corro-store-sqlite::write` | `stale-advisory-rejected` conformance |
| INV-22 | Honest sync counts (`processed`, `skipped`, `quarantined`, `unattached`, `failed`/`partial`) | `corro-advisory::catalogue`, `corro-store-sqlite::write` | `terminal-runs-not-rewritten`, `catalogue_batches.rs` |
| INV-23 | Older advisory revisions, KEV versions and EPSS dates are rejected | `corro-store-sqlite::write`, `corro-advisory::catalogue` | `stale-advisory-rejected` conformance |
| INV-37 | Finding identity derived from `(engagement, dedup_key)` (partial) | `corro-pipeline::run`, `corro-store-sqlite::write` | `writes.rs` F14 tests |
| INV-46 | Single linear evidence chain per engagement (no forks, no gaps) | `corro-kernel::evidence`, `corro-store-sqlite::write`, `0001_p0.sql` | `evidence-single-successor`, `evidence-fork-rejected` |
| INV-47 | Tamper detection emits non-suppressible `CRITICAL:` warning + exit 6 | `corro-kernel::evidence`, `corro::context` | `corro-kernel/tests/evidence.rs`, `corro/tests/cli.rs` |
| INV-48 | Truncation caught via exported anchors and audited heads | `corro-kernel::evidence` | `evidence.rs` truncation + anchor tests |
| INV-49 | Checkpoints and anchors sign only after full verification (partial) | `corro-kernel::evidence` | `evidence.rs` B1/M1/M2 tests |
| INV-50 | Evidence sealing is idempotent by `(engagement, idempotency_key)` | `corro-store-sqlite::write`, `corro-kernel::evidence` | `seal-idempotent` conformance, 16-way race test |
| INV-51 | Append-only hash-linked audit chain per boundary | `corro-model::chain`, `corro-store-sqlite::write` | `audit-is-last` conformance |
| INV-52 | Domain writes and audit commit atomically in one transaction | `corro-store-sqlite::lib`, `corro-config::retention_policy` | `failed-write-rolls-back-audit`, trigger rollback test |
| INV-59 | Canonical run and producer manifests with SHA-256 hashes (partial) | `corro-pipeline::documents`, `run` | `corro-pipeline/tests/pipeline.rs` |
| INV-60 | Complete coverage definition for `sca` dimension (partial) | `corro-pipeline::run`, `report` | `corro/tests/coverage_disclosure.rs` |
| INV-86 | CLI critical warning cannot be silenced by `--quiet` (partial) | `corro::context`, `commands` | `corro/tests/cli.rs` |
| INV-89 | Kernel-owned authentication and ordered Cedar authorisation | `corro-kernel::authn`, `authz` | `corro-kernel/tests/gate.rs` |
| INV-90 | Credentials stored as public-key SHA-256; private keys stay on disk (`0600`) | `corro-kernel::identity`, `authn` | `identity.rs` tests, decision `0004` |
| INV-91 | Current AUP acceptance required in the authorisation's boundary | `corro-kernel::aup` | `gate.rs`, `run_sca.rs` |
| INV-92 | Purge fails closed on legal holds or checker errors (partial) | `corro-kernel::evidence::purge_content`, `corro-config::purge` | `retention_governance.rs`, `evidence.rs` |
| INV-93 | Single execution path through job queue (partial) | `corro-pipeline::job`, `scheduler` | `corro-pipeline/tests/pipeline.rs` |
| INV-94 | Forward-only migrations; newer DB refuses to open with exit 2 | `corro-store-sqlite::migrate`, `corro::context` | `migrations.rs`, `cli.rs` |
| INV-95 | Per-boundary isolation on every store record and composite FK (partial) | `corro-store`, `0001_p0.sql` | `boundary-isolation` conformance |
| INV-96 | Unforgeable `Permit<A>` type-state token | `corro-kernel::permit`, `action` | `trybuild` UI tests |
| INV-97 | Custody evidence keeps content and longest retention class (partial) | `corro-store-sqlite::write`, `corro-model::retention` | `writes.rs` F6 tests |
| INV-98 | Audited allow/refusal decisions and operational claim exemption | `corro-store`, `corro-kernel::gate` | decision `0005` |
| INV-99 | Canonical JCS encoding, framed SHA-256, strict decoding | `corro-model::canon`, `hash`, `time`, `duration` | `golden.rs`, `fuzz/fuzz_targets/canon_decode.rs` |
| INV-100 | Incomplete coverage and missing required catalogues block exit 0 (partial) | `corro::gate`, `corro-export` | `coverage_disclosure.rs`, decision `0002` |
| INV-102 | Local gate reuses the single `corro-kernel` crate | `corro-kernel` | workspace layering |
| INV-104 | Retention floors, signed overrides, redaction of URLs/logs/audits (partial) | `corro-model::redact`, `chain`, `corro-config` | `redact.rs`, `writes.rs` F15, `corro/tests/leak.rs` |
| INV-105 | Deterministic job IDs, leases and fencing tokens (partial) | `corro-store-sqlite::queue`, `corro-pipeline::job` | `job-claim-lease-fencing`, `concurrent-job-claim` |

## Architectural rules enforced in P0

| Rule | Enforcement |
| --- | --- |
| R-1, R-2, R-6, R-10, R-11, R-16 | Enforced via `corro-model` risk vocabulary, `corro-kernel` boundaries, deterministic ordering, and release-mode perf test (`cargo test -p corro-kernel --release --test evidence -- --ignored`). |
| R-12 | Typed `clap` CLI with doc-sync tests for `docs/reference/cli.md` and `docs/reference/exit-codes.md`. |
| R-13 | Shared `corro-store-conformance` suite (`27/27`) executed against `corro-store-sqlite` and `corro-store-postgres`. |
| R-14 | `arch/layering.toml` forbids engine dependencies outside `corro-plugin-host` / WASM boundary. |
| R-15 | Decision notes `0001`–`0008` and generated reference tables in `docs/reference/`. |
| R-19 | `cargo xtask layering` enforces product binary, config key, and migration budgets. |
| R-20 | `cargo xtask layering` runs `xtask::migrations::check_backfills` on `-- corro:backfill expires=<ver>`. |
