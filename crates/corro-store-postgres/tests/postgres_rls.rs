//! Real PostgreSQL integration tests for `corro-store-postgres`:
//! 1. All shared `corro_store_conformance::CASES` on PostgreSQL (R-13).
//! 2. Multi-tenant Row-Level Security (RLS) enforcement, pool-reuse hygiene,
//!    privileged-role refusal, `corro_halt_advancer` role separation (P4.3),
//!    forward-only P0 -> current upgrade, and parity checks (INV-95).
//!
//! Skipped with an explicit stderr note ONLY when `CORRO_TEST_PG_MIGRATOR_URL`
//! and `CORRO_TEST_PG_APP_URL` are unset. When set, every test fails loudly on error.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corro_model::{
    AuditDraft, AuditOutcome, Blake3Digest, BoundaryId, EngagementId, EngagementStatus,
    EvidenceDraft, EvidenceLink, FindingClass, FindingId, JobId, PrincipalId, RemediationStatus,
    RetentionClass, ScanRunId, TriageStatus, UtcTimestamp, sha256,
};
use corro_store::{
    BoundaryRecord, CoverageStatus, EngagementRecord, FindingUpsert, JobKind, JobSpec,
    PrincipalKind, PrincipalRecord, ScanRunRecord, ScanStatus, Store, StoreError, UnitOfWork,
    WorkQueue, WorkerId, Write,
};
use corro_store_postgres::{MIGRATIONS, OpenError, PostgresSettings, PostgresStore};
use serde_json::json;
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;

const ENV_MIGRATOR: &str = "CORRO_TEST_PG_MIGRATOR_URL";
const ENV_APP: &str = "CORRO_TEST_PG_APP_URL";
const ENV_ADMIN: &str = "CORRO_TEST_PG_ADMIN_URL";
const ENV_BYPASS: &str = "CORRO_TEST_PG_BYPASS_URL";
const ENV_HALT: &str = "CORRO_TEST_PG_HALT_URL";
const APP_ROLE: &str = "corro_app";

struct PgEnv {
    migrator_url: String,
    app_url: String,
    admin_url: Option<String>,
    bypass_url: Option<String>,
    halt_url: Option<String>,
}

fn pg_env() -> Option<PgEnv> {
    let migrator_url = std::env::var(ENV_MIGRATOR).ok()?;
    let app_url = std::env::var(ENV_APP).ok()?;
    if migrator_url.trim().is_empty() || app_url.trim().is_empty() {
        return None;
    }
    let admin_url = std::env::var(ENV_ADMIN)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let bypass_url = std::env::var(ENV_BYPASS)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let halt_url = std::env::var(ENV_HALT)
        .ok()
        .filter(|s| !s.trim().is_empty());
    Some(PgEnv {
        migrator_url,
        app_url,
        admin_url,
        bypass_url,
        halt_url,
    })
}

fn at(seconds: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_micros((1_798_761_600 + seconds) * 1_000_000)
        .unwrap_or(UtcTimestamp::EPOCH)
}

async fn reset_all_tables(migrator_url: &str) {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(migrator_url)
        .await
        .expect("connect migrator for reset");
    // Dynamically truncate every table except `corro_migrations` so forward-only migrations stay covered.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename <> 'corro_migrations' ORDER BY tablename",
    )
    .fetch_all(&pool)
    .await
    .expect("list tables for reset");
    if !tables.is_empty() {
        let joined = tables
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("TRUNCATE TABLE {joined} CASCADE");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .expect("truncate tables");
    }
    pool.close().await;
}

async fn drop_schema_objects(migrator_url: &str) {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(migrator_url)
        .await
        .expect("connect migrator for clean drop");
    sqlx::raw_sql("DROP FUNCTION IF EXISTS corro_claim_job(TEXT, TEXT[], TEXT, TEXT);")
        .execute(&pool)
        .await
        .expect("drop claim function");
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename",
    )
    .fetch_all(&pool)
    .await
    .expect("list tables for drop");
    if !tables.is_empty() {
        let joined = tables
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("DROP TABLE IF EXISTS {joined} CASCADE");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .expect("drop schema tables");
    }
    pool.close().await;
}

async fn seed_tenant(
    store: &PostgresStore,
    name: &str,
    slug: &str,
) -> (BoundaryId, PrincipalId, EngagementId, ScanRunId, FindingId) {
    let boundary = BoundaryId::derive(&json!({ "install_key": name })).expect("boundary id");
    let principal =
        PrincipalId::derive(&json!({"boundary": boundary, "kind": "human", "key_fp": name}))
            .expect("principal id");
    let engagement =
        EngagementId::derive(&json!({"boundary": boundary, "slug": slug})).expect("engagement id");
    let scan_run =
        ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).expect("scan run id");
    let dedup_key = format!("dep:{name}:pkg");
    let finding = FindingId::derive(&json!({"engagement": engagement, "dedup_key": dedup_key}))
        .expect("finding id");
    let policy_jcs = format!(r#"{{"slug":"{slug}"}}"#);
    let policy_sha256 = sha256(policy_jcs.as_bytes());
    let mut uow = UnitOfWork::new();
    uow.push(Write::PutBoundary(BoundaryRecord {
        id: boundary.clone(),
        kind: "team".to_owned(),
        install_key_fp: name.to_owned(),
        created_at: at(0),
    }));
    uow.push(Write::PutPrincipal(PrincipalRecord {
        id: principal.clone(),
        kind: PrincipalKind::Human,
        display_name: name.to_owned(),
        created_at: at(0),
    }));
    uow.push(Write::PutEngagement {
        record: EngagementRecord {
            id: engagement.clone(),
            slug: slug.to_owned(),
            status: EngagementStatus::Active,
            version: 1,
            policy_jcs,
            policy_sha256,
            created_at: at(1),
            archived_at: None,
        },
        expected_version: None,
    });
    uow.push(Write::PutScanRun(ScanRunRecord {
        id: scan_run.clone(),
        engagement: engagement.clone(),
        ordinal: 1,
        target: "repo".to_owned(),
        status: ScanStatus::Running,
        admitted_at: at(2),
        finished_at: None,
        run_manifest_sha256: None,
        coverage_status: None,
    }));
    uow.push(Write::UpsertFindings {
        engagement: engagement.clone(),
        scan_run: scan_run.clone(),
        findings: vec![FindingUpsert::dependency(finding.clone(), dedup_key)],
    });
    let audit = AuditDraft::new(
        principal.clone(),
        "seed.tenant",
        boundary.as_str(),
        AuditOutcome::Recorded,
        at(3),
    );
    store
        .commit(&boundary, uow, audit)
        .await
        .expect("seed tenant");
    (boundary, principal, engagement, scan_run, finding)
}

#[tokio::test]
async fn postgres_conformance_and_rls_suite() {
    let Some(env) = pg_env() else {
        eprintln!(
            "SKIP postgres_conformance_and_rls_suite: set {ENV_MIGRATOR} and {ENV_APP} to run against real PostgreSQL"
        );
        return;
    };

    // 1. P0 -> P1 forward-only upgrade test (runs first from empty schema).
    drop_schema_objects(&env.migrator_url).await;
    PostgresStore::migrate_with(&env.migrator_url, APP_ROLE, &MIGRATIONS[..1], at(0))
        .await
        .expect("apply P0 migration");
    {
        let migrator_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&env.migrator_url)
            .await
            .expect("migrator pool for P0 seed");
        let b = BoundaryId::derive(&json!({"install_key": "p0-upgrade"})).expect("b");
        let p = PrincipalId::derive(&json!({"boundary": b, "kind": "human", "key_fp": "p0"}))
            .expect("p");
        let e = EngagementId::derive(&json!({"boundary": b, "slug": "eng-p0"})).expect("e");
        let r = ScanRunId::derive(&json!({"engagement": e, "ordinal": 1})).expect("r");
        let f = FindingId::derive(&json!({"engagement": e, "dedup_key": "k-p0"})).expect("f");
        let policy = r#"{"slug":"eng-p0"}"#;
        let policy_hash = sha256(policy.as_bytes()).to_string();
        let mut tx = migrator_pool.begin().await.expect("begin P0 seed");
        sqlx::query("SELECT set_config('app.boundary_id', $1, true)")
            .bind(b.as_str())
            .execute(&mut *tx)
            .await
            .expect("set boundary for P0 seed");
        sqlx::query("INSERT INTO boundary (id, kind, install_key_fp, created_at) VALUES ($1,'team','p0',$2)")
            .bind(b.as_str()).bind(at(0).to_string()).execute(&mut *tx).await.expect("insert b");
        sqlx::query("INSERT INTO principal (boundary_id, id, kind, display_name, created_at) VALUES ($1,$2,'human','p0',$3)")
            .bind(b.as_str()).bind(p.as_str()).bind(at(0).to_string()).execute(&mut *tx).await.expect("insert p");
        sqlx::query("INSERT INTO engagement (boundary_id, id, slug, status, version, policy_jcs, policy_sha256, created_at) VALUES ($1,$2,'eng-p0','active',1,$3,$4,$5)")
            .bind(b.as_str()).bind(e.as_str()).bind(policy).bind(policy_hash).bind(at(0).to_string()).execute(&mut *tx).await.expect("insert e");
        sqlx::query("INSERT INTO scan_run (boundary_id, id, engagement_id, ordinal, target, status, admitted_at) VALUES ($1,$2,$3,1,'repo','running',$4)")
            .bind(b.as_str()).bind(r.as_str()).bind(e.as_str()).bind(at(1).to_string()).execute(&mut *tx).await.expect("insert r");
        sqlx::query("INSERT INTO finding (boundary_id, id, engagement_id, dedup_key, kind, status, first_seen_run, last_seen_run, version) VALUES ($1,$2,$3,'k-p0','vuln','new',$4,$4,1)")
            .bind(b.as_str()).bind(f.as_str()).bind(e.as_str()).bind(r.as_str()).execute(&mut *tx).await.expect("insert f");
        tx.commit().await.expect("commit P0 seed");
        migrator_pool.close().await;

        // App must refuse missing migration before newer migrations are applied.
        let expected_binary = u32::try_from(MIGRATIONS.len()).unwrap();
        let missing = PostgresStore::connect(&env.app_url, &PostgresSettings::default()).await;
        assert!(
            matches!(
                missing,
                Err(OpenError::MissingMigrations {
                    database: 1,
                    binary,
                }) if binary == expected_binary
            ),
            "expected MissingMigrations(1, {expected_binary}), got {missing:?}"
        );
    }

    // Upgrade P0 -> latest and verify idempotency.
    PostgresStore::migrate(&env.migrator_url, APP_ROLE, at(10))
        .await
        .expect("upgrade P0 -> latest");
    PostgresStore::migrate(&env.migrator_url, APP_ROLE, at(11))
        .await
        .expect("idempotent re-migrate");

    // Verify EVERY tenant table (except `corro_migrations`) enforces ENABLE + FORCE ROW LEVEL SECURITY.
    {
        let rls_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&env.migrator_url)
            .await
            .expect("migrator pool for RLS check");
        let missing_rls: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() AND c.relkind = 'r' \
               AND c.relname <> 'corro_migrations' \
               AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity) \
             ORDER BY c.relname",
        )
        .fetch_all(&rls_pool)
        .await
        .expect("check RLS flags");
        rls_pool.close().await;
        assert!(
            missing_rls.is_empty(),
            "tables missing ENABLE/FORCE ROW LEVEL SECURITY: {missing_rls:?}"
        );
    }

    let store = PostgresStore::connect(&env.app_url, &PostgresSettings::default())
        .await
        .expect("connect unprivileged app role");
    {
        let b = BoundaryId::derive(&json!({"install_key": "p0-upgrade"})).expect("b");
        let p = PrincipalId::derive(&json!({"boundary": b, "kind": "human", "key_fp": "p0"}))
            .expect("p");
        let e = EngagementId::derive(&json!({"boundary": b, "slug": "eng-p0"})).expect("e");
        let f = FindingId::derive(&json!({"engagement": e, "dedup_key": "k-p0"})).expect("f");
        let loaded = store
            .finding(&b, &f)
            .await
            .expect("read upgraded finding")
            .expect("exists");
        assert_eq!(loaded.class, FindingClass::ActionableThirdParty);
        assert_eq!(loaded.remediation_status, RemediationStatus::Open);
        assert_eq!(loaded.reopen_count, 0);
        assert_eq!(loaded.priority_score, 1);
        assert_eq!(loaded.version, 1);

        let mut uow = UnitOfWork::new();
        uow.push(Write::TransitionFindingTriage {
            finding: f.clone(),
            expected_version: 1,
            status: TriageStatus::Confirmed,
            reopen_count: 0,
            confirmed_by: Some(p.clone()),
            confirmed_confidence_bps: Some(9500),
            actor: p.clone(),
            event_kind: "triage.confirm".to_owned(),
            detail_jcs: r#"{"note":"post-upgrade"}"#.to_owned(),
            at: at(12),
        });
        store
            .commit(
                &b,
                uow,
                AuditDraft::new(
                    p,
                    "finding.triage",
                    f.as_str(),
                    AuditOutcome::Allowed,
                    at(12),
                ),
            )
            .await
            .expect("triage upgraded finding");
    }

    // 2. Privileged role rejection (migrator owns tables; superuser if admin_url provided).
    let migrator_connect =
        PostgresStore::connect(&env.migrator_url, &PostgresSettings::default()).await;
    assert!(
        matches!(
            migrator_connect,
            Err(OpenError::PrivilegedRole {
                owns_tables: true,
                ..
            })
        ),
        "migrator role must be refused, got {migrator_connect:?}"
    );
    if let Some(admin_url) = &env.admin_url {
        let admin_connect = PostgresStore::connect(admin_url, &PostgresSettings::default()).await;
        assert!(
            matches!(
                admin_connect,
                Err(OpenError::PrivilegedRole {
                    superuser: true,
                    ..
                })
            ),
            "superuser role must be refused, got {admin_connect:?}"
        );
    }
    if let Some(bypass_url) = &env.bypass_url {
        let bypass_connect = PostgresStore::connect(bypass_url, &PostgresSettings::default()).await;
        assert!(
            matches!(
                bypass_connect,
                Err(OpenError::PrivilegedRole {
                    bypass_rls: true,
                    ..
                })
            ),
            "BYPASSRLS role must be refused, got {bypass_connect:?}"
        );
    }

    // 3. Full 18-case shared conformance suite (R-13).
    for case in corro_store_conformance::CASES {
        reset_all_tables(&env.migrator_url).await;
        corro_store_conformance::run_case(&store, case)
            .await
            .unwrap_or_else(|err| panic!("postgres conformance case {case:?} failed: {err}"));
    }
    eprintln!(
        "PASS postgres conformance: {}/{} cases",
        corro_store_conformance::CASES.len(),
        corro_store_conformance::CASES.len()
    );

    // 4. Multi-tenant RLS isolation suite (INV-95).
    reset_all_tables(&env.migrator_url).await;
    let (ba, pa, ea, ra, fa) = seed_tenant(&store, "tenant-alpha", "alpha-eng").await;
    let (bb, _pb, eb, _rb, fb) = seed_tenant(&store, "tenant-beta", "beta-eng").await;

    // 4a. Seal evidence and add a blob in tenant-alpha.
    let blob_bytes = b"alpha-secret-evidence".to_vec();
    let blob_blake3 = Blake3Digest::from_bytes(*blake3::hash(&blob_bytes).as_bytes());
    let blob_sha256 = sha256(&blob_bytes);
    let ev_link = EvidenceLink::build(
        &ba,
        &ea,
        None,
        EvidenceDraft {
            content_sha256: blob_sha256,
            content_blake3: blob_blake3,
            content_type: "application/json".to_owned(),
            size: blob_bytes.len() as u64,
            captured_at: at(20),
            producer: "corro".to_owned(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "alpha-ev-1".to_owned(),
        },
    )
    .expect("evidence link");
    let mut uow = UnitOfWork::new();
    uow.push(Write::PutBlob(corro_store::BlobWrite {
        blake3: blob_blake3,
        sha256: blob_sha256,
        bytes: blob_bytes,
        retention_class: RetentionClass::Custody,
        created_at: at(20),
    }));
    uow.push(Write::AppendEvidence {
        expected_head: None,
        link: ev_link,
    });
    uow.push(Write::FinishScanRun(ScanRunRecord {
        id: ra.clone(),
        engagement: ea.clone(),
        ordinal: 1,
        target: "repo".to_owned(),
        status: ScanStatus::Completed,
        admitted_at: at(2),
        finished_at: Some(at(20)),
        run_manifest_sha256: None,
        coverage_status: Some(CoverageStatus::Complete),
    }));
    store
        .commit(
            &ba,
            uow,
            AuditDraft::new(
                pa.clone(),
                "alpha.evidence",
                ea.as_str(),
                AuditOutcome::Recorded,
                at(20),
            ),
        )
        .await
        .expect("alpha evidence commit");

    // 4b. Cross-tenant reads return None / empty.
    assert!(
        store
            .get_engagement(&bb, &ea)
            .await
            .expect("read")
            .is_none()
    );
    assert!(store.finding(&bb, &fa).await.expect("read").is_none());
    assert!(
        store
            .get_blob(&bb, &blob_blake3)
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        store
            .evidence_links(&bb, &ea, 1, 10)
            .await
            .expect("read")
            .is_empty()
    );
    assert!(
        store
            .principals(&bb)
            .await
            .expect("read")
            .iter()
            .all(|p| p.id != pa)
    );
    assert!(
        store
            .list_engagements(&bb)
            .await
            .expect("read")
            .iter()
            .all(|e| e.id != ea)
    );
    assert!(store.findings(&bb, &ea).await.expect("read").is_empty());
    assert!(store.list_boundaries().await.is_err());

    // 4c. Cross-tenant write rejected (NotFound / RLS WITH CHECK 42501).
    let mut bad_uow = UnitOfWork::new();
    bad_uow.push(Write::TransitionFindingTriage {
        finding: fa.clone(),
        expected_version: 1,
        status: TriageStatus::AcceptedNotAProblem,
        reopen_count: 0,
        confirmed_by: None,
        confirmed_confidence_bps: None,
        actor: pa.clone(),
        event_kind: "triage.cross".to_owned(),
        detail_jcs: "{}".to_owned(),
        at: at(21),
    });
    let err = store
        .commit(
            &bb,
            bad_uow,
            AuditDraft::new(
                pa.clone(),
                "cross.write",
                fa.as_str(),
                AuditOutcome::Refused,
                at(21),
            ),
        )
        .await;
    assert!(
        matches!(err, Err(StoreError::NotFound(_))),
        "expected NotFound, got {err:?}"
    );

    // 4d. Raw SQL RLS checks: unbound, empty, invalid boundary, cross-tenant join, WITH CHECK insert.
    let single_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&env.app_url)
        .await
        .expect("single-conn app pool");

    // Unbound (missing app.boundary_id).
    let unbound_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding")
        .fetch_one(&single_pool)
        .await
        .expect("unbound count");
    assert_eq!(unbound_count, 0, "unbound session must see 0 rows");

    // Empty string boundary.
    {
        let mut tx = single_pool.begin().await.expect("begin empty");
        sqlx::query("SELECT set_config('app.boundary_id', '', true)")
            .execute(&mut *tx)
            .await
            .expect("set empty");
        let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding")
            .fetch_one(&mut *tx)
            .await
            .expect("empty count");
        assert_eq!(cnt, 0, "empty boundary must see 0 rows");
        tx.commit().await.expect("commit empty");
    }

    // Invalid boundary.
    {
        let mut tx = single_pool.begin().await.expect("begin invalid");
        sqlx::query("SELECT set_config('app.boundary_id', 'invalid-boundary-xyz', true)")
            .execute(&mut *tx)
            .await
            .expect("set invalid");
        let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM engagement")
            .fetch_one(&mut *tx)
            .await
            .expect("invalid count");
        assert_eq!(cnt, 0, "invalid boundary must see 0 rows");
        tx.commit().await.expect("commit invalid");
    }

    // Cross-tenant join under beta sees ONLY beta (no WHERE clause!).
    {
        let mut tx = single_pool.begin().await.expect("begin join");
        sqlx::query("SELECT set_config('app.boundary_id', $1, true)")
            .bind(bb.as_str())
            .execute(&mut *tx)
            .await
            .expect("set beta");
        let rows = sqlx::query(
            "SELECT f.id AS fid, e.id AS eid FROM finding f JOIN engagement e ON e.id = f.engagement_id",
        )
        .fetch_all(&mut *tx)
        .await
        .expect("cross-tenant join");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<String, _>("fid"), fb.as_str());
        assert_eq!(rows[0].get::<String, _>("eid"), eb.as_str());

        // Cross-tenant INSERT with alpha's boundary_id while scoped to beta must fail RLS WITH CHECK (42501).
        let insert_res = sqlx::query(
            "INSERT INTO boundary (id, kind, install_key_fp, created_at) VALUES ($1, 'team', 'evil', $2)",
        )
        .bind(ba.as_str())
        .bind(at(30).to_string())
        .execute(&mut *tx)
        .await;
        assert!(
            insert_res.is_err(),
            "cross-tenant INSERT must be rejected by RLS"
        );
        let code = match insert_res.unwrap_err() {
            sqlx::Error::Database(db) => db.code().map(|c| c.into_owned()),
            other => panic!("expected DB error 42501, got {other:?}"),
        };
        assert_eq!(code.as_deref(), Some("42501"));
        tx.rollback().await.expect("rollback failed insert");
    }

    // Pool reuse hygiene: same single connection after committed/rolled-back scoped tx sees 0 rows.
    let after_reuse_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding")
        .fetch_one(&single_pool)
        .await
        .expect("after reuse count");
    assert_eq!(
        after_reuse_count, 0,
        "pooled connection must never retain app.boundary_id across transactions"
    );
    single_pool.close().await;

    // 4e. Direct unbound SELECT on job returns 0, while SECURITY DEFINER corro_claim_job works.
    let job_key = r#"{"k":"pg-job-1"}"#.to_owned();
    let job_id = JobId::derive(&json!({
        "boundary": ba,
        "kind": JobKind::Scan.as_str(),
        "idempotency_key": {"k": "pg-job-1"},
    }))
    .expect("job id");
    let spec = JobSpec {
        id: job_id,
        kind: JobKind::Scan,
        idempotency_key: job_key,
        payload_jcs: r#"{"target":"repo"}"#.to_owned(),
        not_before: at(0),
    };
    let mut job_uow = UnitOfWork::new();
    job_uow.push(Write::EnqueueJob(spec));
    store
        .commit(
            &ba,
            job_uow,
            AuditDraft::new(
                pa,
                "job.enqueue",
                "pg-job-1",
                AuditOutcome::Recorded,
                at(22),
            ),
        )
        .await
        .expect("enqueue job");
    let unbound_jobs_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&env.app_url)
        .await
        .expect("jobs pool");
    let unbound_jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM job")
        .fetch_one(&unbound_jobs_pool)
        .await
        .expect("unbound jobs");
    assert_eq!(
        unbound_jobs, 0,
        "app role cannot read jobs without boundary"
    );
    unbound_jobs_pool.close().await;

    let claimed = store
        .claim(&WorkerId("w1".to_owned()), &[JobKind::Scan], 60, at(23))
        .await
        .expect("claim via corro_claim_job")
        .expect("one job claimed");
    assert_eq!(claimed.boundary, ba);

    // 4f. Concurrent multi-tenant reads & rollback isolation on small shared pool.
    let shared_store = Arc::new(
        PostgresStore::connect(
            &env.app_url,
            &PostgresSettings {
                max_connections: 4,
                acquire_timeout_ms: 10_000,
            },
        )
        .await
        .expect("shared store"),
    );
    let mut handles = Vec::new();
    for i in 0..16 {
        let s = Arc::clone(&shared_store);
        let (target_b, expected_f, forbidden_f) = if i % 2 == 0 {
            (ba.clone(), fa.clone(), fb.clone())
        } else {
            (bb.clone(), fb.clone(), fa.clone())
        };
        handles.push(tokio::spawn(async move {
            assert!(
                s.finding(&target_b, &expected_f)
                    .await
                    .expect("read own")
                    .is_some()
            );
            assert!(
                s.finding(&target_b, &forbidden_f)
                    .await
                    .expect("read other")
                    .is_none()
            );
        }));
    }
    for h in handles {
        h.await.expect("join concurrent RLS task");
    }
    shared_store.close().await;

    // 4f-bis. P4.3 separate `corro_halt_advancer` role isolation & append-only fence (`INV-83`, `R-7`).
    if let Some(halt_url) = &env.halt_url {
        let halt_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(halt_url)
            .await
            .expect("connect corro_halt_advancer");
        // Unbound sees 0 rows under RLS.
        let unbound_fence: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM response_halt_fence")
            .fetch_one(&halt_pool)
            .await
            .expect("halt advancer unbound select");
        assert_eq!(unbound_fence, 0, "unbound halt advancer must see 0 rows");

        // Scoped to alpha: SELECT & INSERT succeed.
        {
            let mut tx = halt_pool.begin().await.expect("begin halt tx");
            sqlx::query("SELECT set_config('app.boundary_id', $1, true)")
                .bind(ba.as_str())
                .execute(&mut *tx)
                .await
                .expect("set alpha boundary for halt advancer");
            sqlx::query(
                "INSERT INTO response_halt_fence (boundary_id, id, epoch, halted, reason, advanced_by, advanced_at) \
                 VALUES ($1, 'rhf-00000000000000000000000000000001', 1, 1, 'drill', 'prn-halt', $2)",
            )
            .bind(ba.as_str())
            .bind(at(25).to_string())
            .execute(&mut *tx)
            .await
            .expect("halt advancer INSERT must succeed");
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM response_halt_fence")
                .fetch_one(&mut *tx)
                .await
                .expect("halt advancer scoped select");
            assert_eq!(count, 1);
            tx.commit().await.expect("commit halt fence");
        }

        // `corro_halt_advancer` can read `corro_migrations` for startup version checks.
        let mig_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM corro_migrations")
            .fetch_one(&halt_pool)
            .await
            .expect("halt advancer SELECT corro_migrations must succeed");
        assert_eq!(mig_count, i64::try_from(MIGRATIONS.len()).unwrap());

        // Denied (42501) on unrelated operational, finding, evidence, and audit tables.
        for table in [
            "response_operation",
            "finding",
            "evidence_link",
            "audit_link",
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let denied = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
                .fetch_one(&halt_pool)
                .await;
            let code = match denied.expect_err(&format!("halt advancer must be denied on {table}"))
            {
                sqlx::Error::Database(db) => db.code().map(|c| c.into_owned()),
                other => panic!("expected DB error 42501 on {table}, got {other:?}"),
            };
            assert_eq!(
                code.as_deref(),
                Some("42501"),
                "unexpected error code on {table}"
            );
        }
        halt_pool.close().await;

        // `corro_app` cannot UPDATE or DELETE append-only ledgers or DELETE blobs (42501).
        let app_fence_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&env.app_url)
            .await
            .expect("connect app role for append-only fence check");
        for stmt in [
            "UPDATE response_halt_fence SET reason = 'tamper'",
            "DELETE FROM response_halt_fence",
            "UPDATE audit_link SET action = 'tamper'",
            "DELETE FROM audit_link",
            "UPDATE evidence_link SET producer = 'tamper'",
            "DELETE FROM evidence_link",
            "UPDATE finding_history SET event_kind = 'tamper'",
            "DELETE FROM finding_history",
            "UPDATE sync_event SET kind = 'tamper'",
            "DELETE FROM sync_event",
            "UPDATE incident_event SET event_kind = 'tamper'",
            "DELETE FROM incident_event",
            "DELETE FROM blob",
        ] {
            let denied = sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&app_fence_pool)
                .await;
            let code = match denied.expect_err(&format!("corro_app must be denied on: {stmt}")) {
                sqlx::Error::Database(db) => db.code().map(|c| c.into_owned()),
                other => panic!("expected DB error 42501 on {stmt}, got {other:?}"),
            };
            assert_eq!(
                code.as_deref(),
                Some("42501"),
                "unexpected error code on {stmt}"
            );
        }
        app_fence_pool.close().await;
    }

    // 4g. Tampered migration checksum detection.
    {
        let migrator_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&env.migrator_url)
            .await
            .expect("migrator pool for checksum check");
        sqlx::query("UPDATE corro_migrations SET sha256 = 'deadbeef' WHERE version = 2")
            .execute(&migrator_pool)
            .await
            .expect("tamper checksum");
        migrator_pool.close().await;

        let tampered = PostgresStore::connect(&env.app_url, &PostgresSettings::default()).await;
        assert!(
            matches!(
                tampered,
                Err(OpenError::MigrationModified { version: 2, .. })
            ),
            "modified migration must be refused, got {tampered:?}"
        );
    }

    store.close().await;
    drop_schema_objects(&env.migrator_url).await;
    eprintln!("PASS postgres RLS, pool-reuse, privileged-role, upgrade, and checksum suite");
}
