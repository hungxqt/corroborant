//! Forward-only PostgreSQL migrator with checksum ledger and RLS privilege verification.

use corro_model::UtcTimestamp;
use sqlx::Row;
use sqlx::postgres::PgPool;

use crate::OpenError;
use crate::codec;

/// One embedded PostgreSQL migration. Forward-only; never edited once released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// 1-based version.
    pub version: u32,
    /// Short name.
    pub name: &'static str,
    /// SQL text.
    pub sql: &'static str,
}

impl Migration {
    /// SHA-256 of the SQL text, in display form.
    pub fn sha256(&self) -> String {
        corro_model::sha256(self.sql.as_bytes()).to_string()
    }
}

/// Embedded PostgreSQL migrations.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "p0",
        sql: include_str!("../migrations/0001_p0.sql"),
    },
    Migration {
        version: 2,
        name: "p1",
        sql: include_str!("../migrations/0002_p1.sql"),
    },
    Migration {
        version: 3,
        name: "p2",
        sql: include_str!("../migrations/0003_p2.sql"),
    },
    Migration {
        version: 4,
        name: "p3",
        sql: include_str!("../migrations/0004_p3.sql"),
    },
    Migration {
        version: 5,
        name: "p4",
        sql: include_str!("../migrations/0005_p4.sql"),
    },
    Migration {
        version: 6,
        name: "p5_hardening",
        sql: include_str!("../migrations/0006_p5_hardening.sql"),
    },
];

/// Migration sequence errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MigrationError {
    /// Versions must be 1, 2, 3, … without gaps.
    #[error("migration out of sequence: expected version {expected}, found {found}")]
    OutOfSequence {
        /// Expected version.
        expected: u32,
        /// Version found.
        found: u32,
    },
}

/// Checks that versions start at 1 and increase by one.
pub fn check_migration_sequence(migrations: &[Migration]) -> Result<(), MigrationError> {
    for (expected, migration) in (1_u32..).zip(migrations) {
        if migration.version != expected {
            return Err(MigrationError::OutOfSequence {
                expected,
                found: migration.version,
            });
        }
    }
    Ok(())
}

const CREATE_LEDGER: &str = "CREATE TABLE IF NOT EXISTS corro_migrations (
    version     BIGINT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    applied_at  TEXT NOT NULL
)";

fn unavailable(error: impl std::fmt::Display) -> OpenError {
    OpenError::Unavailable(error.to_string())
}

fn validate_role_name(role: &str) -> Result<(), OpenError> {
    let valid = !role.is_empty()
        && role.len() <= 63
        && role
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(OpenError::InvalidRoleName(role.to_owned()))
    }
}

/// Applies missing migrations atomically inside a transaction and grants DML-only
/// access (plus narrow job-claim execute) to `app_role`.
pub(crate) async fn apply(
    pool: &PgPool,
    migrations: &'static [Migration],
    app_role: &str,
    now: UtcTimestamp,
) -> Result<(), OpenError> {
    check_migration_sequence(migrations)?;
    validate_role_name(app_role)?;
    let mut tx = pool.begin().await.map_err(unavailable)?;
    // Serialize concurrent migrators.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('corro:migrations'))")
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    sqlx::raw_sql(CREATE_LEDGER)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    let applied = verify_applied(&mut tx, migrations).await?;
    for migration in &migrations[applied as usize..] {
        sqlx::raw_sql(migration.sql)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        sqlx::query(
            "INSERT INTO corro_migrations (version, name, sha256, applied_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(i64::from(migration.version))
        .bind(migration.name)
        .bind(migration.sha256())
        .bind(now.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    }
    // Grant DML only (never ownership, never BYPASSRLS).
    // `app_role` was validated to `[a-z_][a-z0-9_]{0,62}` by `validate_role_name`.
    let grant_tables = format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{app_role}\""
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_tables))
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    let grant_claim = format!(
        "GRANT EXECUTE ON FUNCTION corro_claim_job(TEXT, TEXT[], TEXT, TEXT) TO \"{app_role}\""
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_claim))
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    let revoke_ledger =
        format!("REVOKE INSERT, UPDATE, DELETE ON corro_migrations FROM \"{app_role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(revoke_ledger))
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    // P4.3 & P5 (INV-51, INV-83, R-7): revoke UPDATE, DELETE from `app_role` across all
    // append-only custody/audit/history/event chains (and DELETE on `blob`; content purge
    // uses `UPDATE blob SET content = NULL, purged_at = ...`). Guarded with `to_regclass`
    // so `migrate_with(&MIGRATIONS[..1])` works cleanly during P0 -> P5 upgrades.
    let append_only_tables = [
        "audit_link",
        "evidence_link",
        "evidence_checkpoint",
        "sync_event",
        "halt_event",
        "resume_authorization",
        "chain_tombstone",
        "expiry_checkpoint",
        "response_halt_fence",
        "finding_history",
        "finding_assignment",
        "claim_verdict",
        "confidence_bar_audit",
        "agent_cert_revocation",
        "agent_telemetry",
        "incident_event",
        "response_journal",
        "simulation_event",
    ];
    let mut revoke_stmts = String::new();
    for tbl in append_only_tables {
        revoke_stmts.push_str(&format!(
            "IF to_regclass('{tbl}') IS NOT NULL THEN \
               EXECUTE 'REVOKE UPDATE, DELETE ON {tbl} FROM \"{app_role}\"'; \
             END IF; "
        ));
    }
    let fence_grants = format!(
        "DO $$ BEGIN \
           {revoke_stmts} \
           IF to_regclass('blob') IS NOT NULL THEN \
             EXECUTE 'REVOKE DELETE ON blob FROM \"{app_role}\"'; \
           END IF; \
           IF to_regclass('response_halt_fence') IS NOT NULL \
              AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corro_halt_advancer') THEN \
             EXECUTE 'GRANT SELECT, INSERT ON response_halt_fence TO \"corro_halt_advancer\"'; \
             EXECUTE 'GRANT SELECT ON corro_migrations TO \"corro_halt_advancer\"'; \
           END IF; \
         END $$;"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(fence_grants))
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)
}

/// Verifies the connecting role is non-privileged and does not own schema tables (INV-95).
pub(crate) async fn verify_app_role_unprivileged(pool: &PgPool) -> Result<(), OpenError> {
    let row = sqlx::query(
        "SELECT current_user AS name, r.rolsuper, r.rolbypassrls, \
         EXISTS (SELECT 1 FROM pg_tables t WHERE t.schemaname = current_schema() \
                 AND t.tableowner = current_user) AS owns_tables \
         FROM pg_roles r WHERE r.rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .map_err(unavailable)?;
    let name: String = row.try_get("name").map_err(unavailable)?;
    let rolsuper: bool = row.try_get("rolsuper").map_err(unavailable)?;
    let rolbypassrls: bool = row.try_get("rolbypassrls").map_err(unavailable)?;
    let owns_tables: bool = row.try_get("owns_tables").map_err(unavailable)?;
    if rolsuper || rolbypassrls || owns_tables {
        return Err(OpenError::PrivilegedRole {
            role: name,
            superuser: rolsuper,
            bypass_rls: rolbypassrls,
            owns_tables,
        });
    }
    Ok(())
}

/// Checks applied migration versions and checksums match `migrations` exactly (for app startup).
pub(crate) async fn verify_schema_current(
    pool: &PgPool,
    migrations: &'static [Migration],
) -> Result<(), OpenError> {
    check_migration_sequence(migrations)?;
    let mut tx = pool.begin().await.map_err(unavailable)?;
    let applied = verify_applied(&mut tx, migrations).await?;
    let expected = u32::try_from(migrations.len()).map_err(unavailable)?;
    if applied < expected {
        return Err(OpenError::MissingMigrations {
            database: applied,
            binary: expected,
        });
    }
    tx.commit().await.map_err(unavailable)
}

async fn verify_applied(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    migrations: &'static [Migration],
) -> Result<u32, OpenError> {
    let rows = sqlx::query("SELECT version, name, sha256 FROM corro_migrations ORDER BY version")
        .fetch_all(&mut **tx)
        .await
        .map_err(unavailable)?;
    let binary = u32::try_from(migrations.len()).map_err(unavailable)?;
    let mut applied = 0_u32;
    for row in &rows {
        let version = codec::uint32(row, "version").map_err(unavailable)?;
        let sha256 = codec::text(row, "sha256").map_err(unavailable)?;
        let name = codec::text(row, "name").map_err(unavailable)?;
        if version > binary {
            let database = rows
                .iter()
                .filter_map(|r| codec::uint32(r, "version").ok())
                .max()
                .unwrap_or(version);
            return Err(OpenError::NewerSchema { database, binary });
        }
        applied += 1;
        if version != applied {
            return Err(MigrationError::OutOfSequence {
                expected: applied,
                found: version,
            }
            .into());
        }
        let embedded = &migrations[(version - 1) as usize];
        if embedded.sha256() != sha256 || embedded.name != name {
            return Err(OpenError::MigrationModified { version, name });
        }
    }
    Ok(applied)
}
