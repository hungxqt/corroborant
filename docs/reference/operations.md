# Corroborant Operations Runbook

Operational guidance for local and self-hosted Corroborant deployments (`corro`,
`corro-server`, and `corro-agent`).

## 1. Fresh Installation

### Local mode (SQLite, offline-capable)

```sh
corro init --non-interactive --accept-aup 1 --data-dir /var/lib/corroborant
corro --config /var/lib/corroborant/corro.toml config check
```

Store operator keys strictly per-user (`0700` directory / `0600` file on Unix,
current-user-only DACL on Windows; see [ADR 0007](../decisions/0007-windows-key-file-dacl.md)).

### Self-hosted team server (PostgreSQL + RLS)

1. Provision four separated PostgreSQL roles (never grant `SUPERUSER`, `BYPASSRLS`,
   or table ownership to runtime roles):
   - `corro_migrator` — owns schema tables and runs forward-only migrations.
   - `corro_app` — DML-only runtime role for `corro-server` (refused on startup if privileged).
   - `corro_halt_advancer` — optional dedicated role granted `SELECT, INSERT` strictly on
     `response_halt_fence` (under RLS) to isolate halt-fence advancement from execution.
   - Optional read/audit monitoring role per organizational policy.
2. Run forward-only migrations with `corro_migrator` (`PostgresStore::migrate`), which
   records SHA-256 checksums in `corro_migrations` and enables `ENABLE` + `FORCE ROW LEVEL SECURITY`
   on every tenant-owned table.
3. Start `corro-server` connected strictly as `corro_app`. Keep `corro_migrator` and
   `corro_halt_advancer` credentials out of normal request-handling environments.
4. Configure an explicit `--tombstone-key` / `CORRO_TOMBSTONE_KEY_FILE` Ed25519 key file if
   7-year chain expiry endpoints are enabled; otherwise chain-expiry endpoints fail closed with
   HTTP `503`.

## 2. Forward-Only Upgrades (P0 → Current)

Migrations are strictly forward-only (`0001_p0.sql` through `0006_p5_hardening.sql`,
6/12 per backend). Released migrations are frozen and verified by SHA-256 on every startup.

### SQLite

1. Stop active `corro` processes targeting the store.
2. Take a full consistent backup (database file + `-wal`/`-shm` if present + `keys/`).
3. Run a read/verify command with the newer `corro` binary:
   ```sh
   corro --config /path/to/corro.toml config check
   corro --config /path/to/corro.toml evidence verify --full
   corro --config /path/to/corro.toml audit verify --full
   ```
   Missing migrations apply in a single transaction; opening a newer schema with an
   older binary fails closed with exit code `2`.

### PostgreSQL

1. Provision a dedicated least-privilege non-superuser `corro_backup` role once:
   ```sql
   CREATE ROLE corro_backup LOGIN PASSWORD '<strong-password>'
     NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
   GRANT CONNECT ON DATABASE corro TO corro_backup;
   GRANT USAGE ON SCHEMA public TO corro_backup;
   GRANT SELECT ON ALL TABLES IN SCHEMA public TO corro_backup;
   ALTER DEFAULT PRIVILEGES FOR ROLE corro_migrator IN SCHEMA public
     GRANT SELECT ON TABLES TO corro_backup;
   ```
   `FORCE ROW LEVEL SECURITY` intentionally blocks table-owner `corro_migrator` dumps;
   `corro_backup` has `BYPASSRLS` with `SELECT`-only access (verified `INSERT`/`DELETE`
   denied with SQLSTATE `42501`).
2. Back up with `pg_dump -U corro_backup --format=custom corro -f corro.dump`, and verify
   restore in a clean staging database (`pg_restore --no-owner --role=corro_migrator -d <staging-db> corro.dump`).
   Re-apply `GRANT` statements on the restored database for `corro_backup` and `corro_app`.
3. Apply pending migrations using `corro_migrator` inside its advisory-locked transaction
   (idempotent when already up to date).
4. Verify `corro_migrations` checksums, audit/evidence chain statuses, blob digests, holds,
   jobs, and cross-tenant RLS (`corro_app`), then restart `corro-server` on `corro_app`.
   An unmigrated schema refuses startup until `corro_migrator` completes.

## 3. Backup, Restore, and Custody Verification

1. Before backup, export a detached signed evidence head anchor for each active engagement:
   ```sh
   corro evidence anchor <eng-id> --out anchor-<eng-id>.json
   ```
2. Back up:
   - SQLite: close writers, copy `corro.db` (or run SQLite online backup) plus `keys/`.
   - PostgreSQL: run `pg_dump -U corro_backup --format=custom` using the dedicated
     non-superuser `BYPASSRLS` `SELECT`-only `corro_backup` role provisioned in §2
     (`FORCE ROW LEVEL SECURITY` intentionally blocks `corro_migrator` dumps) and store
     off-host with access controls.
   - Store detached anchor files outside the host running `corro`.
3. After restoring to a clean directory or database, ensure restored key files retain
   strict owner-only permissions (`0700` directory / `0600` file on Unix, current-user-only
   DACL on Windows — a plain file copy into a shared directory is refused fail-closed per
   [ADR 0007](../decisions/0007-windows-key-file-dacl.md)), then verify integrity before
   resuming use:
   ```sh
   corro --config <restored.toml> evidence verify --full --anchor anchor-<eng-id>.json
   corro --config <restored.toml> audit verify --full
   ```
   Any chain break, truncated prefix, or anchor mismatch emits a non-suppressible
   `CRITICAL:` alert and exits with code `6` (`custody-not-intact`).

## 4. Fleet Agent Certificate Lifecycle & Canary Rollout Operations

### Enrollment and revocation

1. Issue a single-use, time-bounded enrollment token:
   ```sh
   corro fleet token --group canary --ttl-seconds 600
   ```
2. Enroll `corro-agent` with mutual TLS (`tonic` + `rustls` `ring` provider per
   [ADR 0006](../decisions/0006-tls-provider-ring.md)). The enrollment token is consumed
   atomically and never retained after enrollment.
3. Rotate client certificates by issuing a new certificate from the fleet CA and revoking
   the old certificate once replaced:
   ```sh
   corro fleet revoke <agent-id> --reason "scheduled certificate rotation"
   ```
   Revoked certificates are rejected fail-closed on subsequent heartbeats, telemetry, and
   update-offer RPCs.

### Staged canary rollout and halt recovery

1. Create a rollout plan naming explicit canary groups and a minimum SemVer version floor
   (downgrades and empty canary groups are refused):
   ```sh
   corro fleet rollout create --current 0.1.0 --target 0.2.0 --floor 0.1.0 --canary-group canary
   ```
2. Monitor `corro fleet rollout list`. Any unhealthy heartbeat from an active canary agent
   automatically transitions the rollout to `halted`, blocking further update offers and
   promotion.
3. Remediate the unhealthy canary group, verify healthy heartbeats on the target version,
   create a fresh rollout plan, and promote only after canary health passes:
   ```sh
   corro fleet rollout promote <rollout-id>
   ```

## 5. Offline Release Signing & Artifact Verification

Production release keys are never stored in the repository or CI. Use
[release/README.md](../../release/README.md) for offline hardware-token signing of both plugin
bundles (`corro-engine-sca` and `corro-engine-static`), `release/trusted-keys.json`, and signed
retention policies. Pre-release checks run via `cargo xtask release-check --tag <tag>` (stable
tags fail closed until enrolled keys and offline signatures exist), `cargo xtask trust-verify`,
`cargo xtask package`, and `cargo xtask verify-package`. Verify downloaded archives with
`SHA256SUMS` and `cosign verify-blob` before deploying.
