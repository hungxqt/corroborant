//! SQLite backend of the local store (WAL, single file). Milestone M2 adds the
//! `sqlx` implementation of `corro_store::Store`.

/// Connection settings applied to every SQLite connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSettings {
    /// Busy timeout in milliseconds.
    pub busy_timeout_ms: u32,
}

impl Default for SqliteSettings {
    fn default() -> Self {
        Self {
            busy_timeout_ms: 5_000,
        }
    }
}

impl SqliteSettings {
    /// PRAGMA statements, in the order they are applied.
    pub fn pragmas(&self) -> Vec<String> {
        vec![
            "PRAGMA journal_mode = WAL".to_owned(),
            "PRAGMA synchronous = FULL".to_owned(),
            "PRAGMA foreign_keys = ON".to_owned(),
            format!("PRAGMA busy_timeout = {}", self.busy_timeout_ms),
            "PRAGMA trusted_schema = OFF".to_owned(),
        ]
    }
}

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

/// Embedded migrations; M2 adds `0001_p0.sql`.
pub const MIGRATIONS: &[Migration] = &[];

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_is_the_first_pragma() {
        let pragmas = SqliteSettings::default().pragmas();
        assert_eq!(
            pragmas.first().map(String::as_str),
            Some("PRAGMA journal_mode = WAL")
        );
        assert!(pragmas.contains(&"PRAGMA busy_timeout = 5000".to_owned()));
    }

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
