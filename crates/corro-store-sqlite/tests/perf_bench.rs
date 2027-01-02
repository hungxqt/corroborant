//! Synthetic SQLite performance & query-plan benchmark verifying real SQL execution
//! (cold + warm with `std::hint::black_box`) and `0006_p5_hardening.sql` indexes across
//! 1,000 and 10,000 findings (`M6`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;
use std::time::Instant;

use corro_model::{
    AuditDraft, AuditOutcome, Blake3Digest, BoundaryId, EngagementId, EngagementStatus,
    EvidenceDraft, EvidenceLink, FindingClass, FindingId, PrincipalId, RetentionClass, ScanRunId,
    UtcTimestamp, sha256,
};
use corro_store::{
    BlobWrite, BoundaryRecord, CoverageStatus, EngagementRecord, FindingUpsert, FindingsCursor,
    FindingsPageQuery, FindingsSort, PrincipalKind, PrincipalRecord, ScanRunRecord, ScanStatus,
    Store, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use serde_json::json;
use sqlx::Row;
use sqlx::sqlite::SqlitePoolOptions;

fn ts(sec: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_micros(1_800_000_000_000_000 + sec * 1_000_000).unwrap()
}

async fn seed_and_measure(total_findings: usize) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join(format!("bench-{total_findings}.db"));
    let t_open = Instant::now();
    let store = SqliteStore::open(&db_path, ts(0)).await.unwrap();
    let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;

    let bnd = BoundaryId::derive(&json!({"bench": total_findings})).unwrap();
    let prn = PrincipalId::derive(&json!({"b": bnd, "k": "bench-op"})).unwrap();
    let eng = EngagementId::derive(&json!({"boundary": bnd, "slug": "bench-eng"})).unwrap();
    let run = ScanRunId::derive(&json!({"engagement": eng, "ordinal": 1})).unwrap();

    let mut init_uow = UnitOfWork::new();
    init_uow.push(Write::PutBoundary(BoundaryRecord {
        id: bnd.clone(),
        kind: "local".to_owned(),
        install_key_fp: "bench-fp".to_owned(),
        created_at: ts(0),
    }));
    init_uow.push(Write::PutPrincipal(PrincipalRecord {
        id: prn.clone(),
        kind: PrincipalKind::Human,
        display_name: "bench".to_owned(),
        created_at: ts(0),
    }));
    init_uow.push(Write::PutEngagement {
        record: EngagementRecord {
            id: eng.clone(),
            slug: "bench-eng".to_owned(),
            status: EngagementStatus::Active,
            version: 0,
            policy_jcs: "{}".to_owned(),
            policy_sha256: sha256(b"{}"),
            created_at: ts(0),
            archived_at: None,
        },
        expected_version: None,
    });
    init_uow.push(Write::PutScanRun(ScanRunRecord {
        id: run.clone(),
        engagement: eng.clone(),
        ordinal: 1,
        target: "/bench".to_owned(),
        status: ScanStatus::Completed,
        admitted_at: ts(0),
        finished_at: Some(ts(1)),
        run_manifest_sha256: Some(sha256(b"m")),
        coverage_status: Some(CoverageStatus::Complete),
    }));
    let blob = b"bench-evidence-payload".to_vec();
    let b3 = Blake3Digest::from_bytes(*blake3::hash(&blob).as_bytes());
    let s2 = sha256(&blob);
    let link = EvidenceLink::build(
        &bnd,
        &eng,
        None,
        EvidenceDraft {
            content_sha256: s2,
            content_blake3: b3,
            content_type: "application/json".to_owned(),
            size: blob.len() as u64,
            captured_at: ts(1),
            producer: "bench/1".to_owned(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "bench-ev-1".to_owned(),
        },
    )
    .unwrap();
    init_uow.push(Write::PutBlob(BlobWrite {
        blake3: b3,
        sha256: s2,
        bytes: blob,
        retention_class: RetentionClass::Custody,
        created_at: ts(1),
    }));
    init_uow.push(Write::AppendEvidence {
        expected_head: None,
        link,
    });
    store
        .commit(
            &bnd,
            init_uow,
            AuditDraft::new(
                prn.clone(),
                "bench.init",
                bnd.as_str(),
                AuditOutcome::Recorded,
                ts(1),
            ),
        )
        .await
        .unwrap();

    let t_seed = Instant::now();
    let chunk_size = 500_usize;
    for (seq, chunk_start) in (2_i64..).zip((0..total_findings).step_by(chunk_size)) {
        let chunk_end = (chunk_start + chunk_size).min(total_findings);
        let mut batch = Vec::with_capacity(chunk_end - chunk_start);
        for i in chunk_start..chunk_end {
            let dedup_key = format!("dep:CVE-2026-{i:06}:pkg:cargo/crate-{i}@1.0.0");
            let fid =
                FindingId::derive(&json!({"engagement": eng, "dedup_key": dedup_key})).unwrap();
            batch.push(FindingUpsert {
                id: fid,
                dedup_key,
                kind: "dependency.vuln".to_owned(),
                class: FindingClass::ActionableThirdParty,
                proposed_by: None,
                proposed_by_machine: false,
                priority_score: u8::try_from((i % 100) + 1).unwrap(),
            });
        }
        store
            .commit(
                &bnd,
                UnitOfWork::new().with(Write::UpsertFindings {
                    engagement: eng.clone(),
                    scan_run: run.clone(),
                    findings: batch,
                }),
                AuditDraft::new(
                    prn.clone(),
                    "bench.seed",
                    eng.as_str(),
                    AuditOutcome::Recorded,
                    ts(seq),
                ),
            )
            .await
            .unwrap();
    }
    let seed_ms = t_seed.elapsed().as_secs_f64() * 1000.0;

    // 1. Full read + sort baseline (for comparison against SQL keyset pagination).
    let t_full = Instant::now();
    let mut full_rows = black_box(store.findings(&bnd, &eng).await.unwrap());
    assert_eq!(full_rows.len(), total_findings);
    full_rows.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then(a.id.cmp(&b.id))
    });
    black_box(&full_rows);
    let full_read_sort_ms = t_full.elapsed().as_secs_f64() * 1000.0;

    // 2. Real SQL keyset pagination — cold page 1 + cold page 2 (fresh SQL query).
    let p1_query = FindingsPageQuery {
        engagement: Some(eng.clone()),
        sort: FindingsSort::Priority,
        limit: 50,
        ..Default::default()
    };
    let t_p1_cold = Instant::now();
    let p1 = black_box(store.list_findings_page(&bnd, &p1_query).await.unwrap());
    let sql_p1_cold_ms = t_p1_cold.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(p1.items.len(), 50);
    assert!(p1.has_more);

    let last = p1.items.last().unwrap();
    let p2_query = FindingsPageQuery {
        engagement: Some(eng.clone()),
        sort: FindingsSort::Priority,
        cursor: Some(FindingsCursor::Priority {
            priority_score: last.priority_score,
            id: last.id.as_str().to_owned(),
        }),
        limit: 50,
        ..Default::default()
    };
    let t_p2_cold = Instant::now();
    let p2 = black_box(store.list_findings_page(&bnd, &p2_query).await.unwrap());
    let sql_p2_cold_ms = t_p2_cold.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(p2.items.len(), 50);
    assert_ne!(p1.items[0].id, p2.items[0].id);

    // 3. Real SQL keyset pagination — warm average across 10 consecutive SQL queries.
    let iters = 10_usize;
    let t_p2_warm = Instant::now();
    for _ in 0..iters {
        let page = black_box(store.list_findings_page(&bnd, &p2_query).await.unwrap());
        assert_eq!(page.items.len(), 50);
    }
    let sql_p2_warm_ms = t_p2_warm.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let t_ev = Instant::now();
    let links = black_box(store.evidence_links(&bnd, &eng, 1, 100).await.unwrap());
    assert_eq!(links.len(), 1);
    let ev_ms = t_ev.elapsed().as_secs_f64() * 1000.0;

    let file_bytes = std::fs::metadata(&db_path).unwrap().len();
    println!(
        "SQLITE_BENCH n={total_findings} open_ms={open_ms:.2} seed_ms={seed_ms:.2} \
         findings_per_sec={:.1} full_read_sort_ms={full_read_sort_ms:.3} \
         sql_p1_cold_ms={sql_p1_cold_ms:.3} sql_p2_cold_ms={sql_p2_cold_ms:.3} \
         sql_p2_warm_avg_ms={sql_p2_warm_ms:.3} ev_read_ms={ev_ms:.3} db_bytes={file_bytes}",
        total_findings as f64 / (seed_ms / 1000.0).max(0.0001)
    );
    store.close().await;

    // Verify EXPLAIN QUERY PLAN uses the 0006_p5_hardening.sql indexes on hot paths.
    if total_findings == 1000 {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        let checks = [
            (
                "EXPLAIN QUERY PLAN SELECT seq FROM audit_link WHERE boundary_id = 'b' AND action = 'a' AND subject = 's' ORDER BY seq",
                "idx_audit_link_action_subject",
            ),
            (
                "EXPLAIN QUERY PLAN SELECT id FROM incident_projection WHERE boundary_id = 'b' AND engagement_id = 'e' ORDER BY first_seen_at, id",
                "idx_incident_proj_eng_seen",
            ),
            (
                "EXPLAIN QUERY PLAN SELECT id FROM job WHERE kind = 'scan' AND state = 'queued' AND not_before <= '2027' ORDER BY id",
                "idx_job_claim_kind",
            ),
            (
                "EXPLAIN QUERY PLAN SELECT id FROM finding_suppression WHERE boundary_id = 'b' AND finding_id = 'f' AND revoked_at IS NULL",
                "idx_finding_suppression_finding",
            ),
            (
                "EXPLAIN QUERY PLAN SELECT id FROM rendered_report WHERE boundary_id = 'b' AND engagement_id = 'e'",
                "idx_rendered_report_eng",
            ),
        ];
        for (sql, expected_idx) in checks {
            let plan_rows = sqlx::query(sql).fetch_all(&pool).await.unwrap();
            let details: Vec<String> = plan_rows
                .iter()
                .map(|r| r.get::<String, _>("detail"))
                .collect();
            let joined = details.join(" | ");
            println!("SQLITE_EQP idx={expected_idx} plan={joined}");
            assert!(
                joined.contains(expected_idx),
                "expected index {expected_idx} in query plan: {joined}"
            );
        }
        pool.close().await;
    }
}

#[tokio::test]
async fn sqlite_perf_1k_10k_and_index_plans() {
    seed_and_measure(1_000).await;
    seed_and_measure(10_000).await;
}
