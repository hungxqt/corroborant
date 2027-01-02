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

    #[tokio::test]
    async fn p0_database_with_data_upgrades_cleanly_to_p1() {
        use corro_model::{
            AuditDraft, AuditOutcome, BoundaryId, EngagementId, EngagementStatus, FindingId,
            PrincipalId, ScanRunId, sha256,
        };
        use corro_store::{
            BoundaryRecord, CoverageStatus, EngagementRecord, FindingUpsert, PrincipalKind,
            PrincipalRecord, ScanRunRecord, ScanStatus, Store, UnitOfWork, Write,
        };
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("upgrade.db");
        let b = BoundaryId::derive(&json!({"install_key": "upgrade-p0"})).unwrap();
        let actor =
            PrincipalId::derive(&json!({"boundary": b, "kind": "human", "key_fp": "k"})).unwrap();
        let eng = EngagementId::derive(&json!({"boundary": b, "slug": "legacy"})).unwrap();
        let run = ScanRunId::derive(&json!({"engagement": eng, "ordinal": 1})).unwrap();
        let fnd = FindingId::derive(&json!({"engagement": eng, "dedup_key": "dependency:old@1"}))
            .unwrap();
        let now = UtcTimestamp::EPOCH;

        // Open at P0 (migration 1 only) and write real P0 rows using raw SQL so it mirrors an
        // actual P0 binary on disk before migration 2 exists.
        let p0 = crate::SqliteStore::open_with(
            &db_path,
            &crate::SqliteSettings::default(),
            &MIGRATIONS[..1],
            now,
        )
        .await
        .unwrap();
        sqlx::query("INSERT INTO boundary (id, kind, install_key_fp, created_at) VALUES (?, 'local', 'fp', ?)")
            .bind(b.as_str())
            .bind(now.to_string())
            .execute(&p0.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO principal (boundary_id, id, kind, display_name, created_at) VALUES (?, ?, 'human', 'Alice', ?)")
            .bind(b.as_str())
            .bind(actor.as_str())
            .bind(now.to_string())
            .execute(&p0.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO engagement (boundary_id, id, slug, status, version, policy_jcs, policy_sha256, created_at) VALUES (?, ?, 'legacy', 'active', 1, '{}', ?, ?)")
            .bind(b.as_str())
            .bind(eng.as_str())
            .bind(sha256(b"{}").to_string())
            .bind(now.to_string())
            .execute(&p0.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO scan_run (boundary_id, id, engagement_id, ordinal, target, status, admitted_at, finished_at, run_manifest_sha256, coverage_status) VALUES (?, ?, ?, 1, '/old', 'completed', ?, ?, ?, 'complete')")
            .bind(b.as_str())
            .bind(run.as_str())
            .bind(eng.as_str())
            .bind(now.to_string())
            .bind(now.to_string())
            .bind(sha256(b"m").to_string())
            .execute(&p0.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO finding (boundary_id, id, engagement_id, dedup_key, kind, status, first_seen_run, last_seen_run, version) VALUES (?, ?, ?, 'dependency:old@1', 'dependency', 'new', ?, ?, 1)")
            .bind(b.as_str())
            .bind(fnd.as_str())
            .bind(eng.as_str())
            .bind(run.as_str())
            .bind(run.as_str())
            .execute(&p0.pool)
            .await
            .unwrap();
        p0.close().await;

        // Reopen with full P1 MIGRATIONS and confirm P0 rows upgraded with safe defaults & P1 writes work.
        let p1 = crate::SqliteStore::open(&db_path, now).await.unwrap();
        let upgraded = p1.finding(&b, &fnd).await.unwrap().unwrap();
        assert_eq!(upgraded.status, "new");
        assert_eq!(upgraded.version, 1);
        assert_eq!(upgraded.reopen_count, 0);
        assert_eq!(upgraded.priority_score, 1);
        let receipt = p1
            .commit(
                &b,
                UnitOfWork::new().with(Write::TransitionFindingTriage {
                    finding: fnd.clone(),
                    expected_version: 1,
                    status: corro_model::TriageStatus::Triaging,
                    reopen_count: 0,
                    confirmed_by: None,
                    confirmed_confidence_bps: None,
                    actor: actor.clone(),
                    event_kind: "triage.transition".to_owned(),
                    detail_jcs: "{}".to_owned(),
                    at: now,
                }),
                AuditDraft::new(
                    actor.clone(),
                    "findings.triage",
                    fnd.as_str(),
                    AuditOutcome::Allowed,
                    now,
                ),
            )
            .await
            .unwrap();
        assert_eq!(receipt.audit_seq, 1);
        assert_eq!(p1.finding_history(&b, &fnd).await.unwrap().len(), 1);
        // Suppress unused warnings for imported types if any.
        let _ = (
            BoundaryRecord {
                id: b,
                kind: "local".into(),
                install_key_fp: "fp".into(),
                created_at: now,
            },
            PrincipalRecord {
                id: actor,
                kind: PrincipalKind::Human,
                display_name: "Alice".into(),
                created_at: now,
            },
            EngagementRecord {
                id: eng,
                slug: "legacy".into(),
                status: EngagementStatus::Active,
                version: 1,
                policy_jcs: "{}".into(),
                policy_sha256: sha256(b"{}"),
                created_at: now,
                archived_at: None,
            },
            ScanRunRecord {
                id: run.clone(),
                engagement: EngagementId::derive(
                    &json!({"boundary": "bnd-00000000000000000000000000000000", "slug": "x"}),
                )
                .unwrap(),
                ordinal: 1,
                target: "/old".into(),
                status: ScanStatus::Completed,
                admitted_at: now,
                finished_at: Some(now),
                run_manifest_sha256: Some(sha256(b"m")),
                coverage_status: Some(CoverageStatus::Complete),
            },
            FindingUpsert::dependency(fnd, "dependency:old@1".into()),
        );
        p1.close().await;
    }
}
