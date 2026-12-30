//! Forward-only migrator (plan §3.3). Migrations are embedded with
//! `include_str!`; table `corro_migrations` records each applied version with
//! the SHA-256 of its text. Opening fails closed when an applied migration
//! differs from the embedded one or when the database is newer than the binary.

use corro_model::UtcTimestamp;
use sqlx::sqlite::SqlitePool;

use crate::OpenError;
use crate::codec;

/// One embedded migration. Forward-only; never edited once released.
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

/// Embedded migrations of this binary.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "p0",
    sql: include_str!("../migrations/0001_p0.sql"),
}];

/// Migration list errors.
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
    version     INTEGER NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    applied_at  TEXT NOT NULL
) STRICT";

fn unavailable(error: impl std::fmt::Display) -> OpenError {
    OpenError::Unavailable(error.to_string())
}

/// Verifies applied migrations and applies the missing ones in one transaction.
pub(crate) async fn apply(
    pool: &SqlitePool,
    migrations: &'static [Migration],
    now: UtcTimestamp,
) -> Result<(), OpenError> {
    check_migration_sequence(migrations)?;
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(unavailable)?;
    sqlx::raw_sql(CREATE_LEDGER)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    let rows = sqlx::query("SELECT version, name, sha256 FROM corro_migrations ORDER BY version")
        .fetch_all(&mut *tx)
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
    for migration in &migrations[applied as usize..] {
        sqlx::raw_sql(migration.sql)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        sqlx::query(
            "INSERT INTO corro_migrations (version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
        )
        .bind(i64::from(migration.version))
        .bind(migration.name)
        .bind(migration.sha256())
        .bind(now.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    }
    tx.commit().await.map_err(unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_versions_must_be_contiguous() {
        assert_eq!(check_migration_sequence(MIGRATIONS), Ok(()));
        let gap = [
            Migration {
                version: 1,
                name: "a",
                sql: "",
            },
            Migration {
                version: 3,
                name: "b",
                sql: "",
            },
        ];
        assert_eq!(
            check_migration_sequence(&gap),
            Err(MigrationError::OutOfSequence {
                expected: 2,
                found: 3
            })
        );
    }
}
