//! Integration tests for M8 retention and data governance (M8.1, M8.2, M8.3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_config::{
    Config, ConfigError, LOAD_POLICY_ACTION, LegalHoldChecker, PolicyLoadError, RetentionRule,
    SignedRetentionPolicy, approve_retention, load_retention_policy, purge_job_id, run_retention,
    run_retention_purge,
};
use corro_kernel::evidence::{self, SealRequest, VerifyOptions};
use corro_kernel::identity::OperatorKey;
use corro_model::{
    AuditDraft, AuditOutcome, BoundaryId, CanonDuration, EngagementId, EngagementStatus,
    PrincipalId, RetentionClass, UtcTimestamp, sha256,
};
use corro_store::{
    BoundaryRecord, CommitReceipt, CredentialKind, CredentialRecord, EngagementRecord,
    LegalHoldRecord, PrincipalKind, PrincipalRecord, Role, RoleBinding, Store, StoreError,
    StoreResult, UnitOfWork, Write,
};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;
use serde_json::json;

/// 2027-01-01T00:00:00Z.
const T0: i64 = 1_798_761_600;
const DAY: i64 = 86_400;

struct Fixture {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    boundary: BoundaryId,
    admin: PrincipalId,
    admin_key: OperatorKey,
    analyst: PrincipalId,
    analyst_key: OperatorKey,
    engagement: EngagementId,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("store.sqlite"), at_seconds(T0))
            .await
            .unwrap();
        let admin_key = OperatorKey::from_secret(&[11; 32]);
        let analyst_key = OperatorKey::from_secret(&[22; 32]);
        let boundary = BoundaryId::derive(&json!({"install_key": "retention-test"})).unwrap();
        let admin = PrincipalId::derive(&json!({"boundary": boundary, "kind": "admin"})).unwrap();
        let analyst =
            PrincipalId::derive(&json!({"boundary": boundary, "kind": "analyst"})).unwrap();
        let engagement =
            EngagementId::derive(&json!({"boundary": boundary, "slug": "demo"})).unwrap();
        let policy_jcs = r#"{"schema":"corro.engagement/v1"}"#.to_owned();
        let work = UnitOfWork::new()
            .with(Write::PutBoundary(BoundaryRecord {
                id: boundary.clone(),
                kind: "local".into(),
                install_key_fp: admin_key.fingerprint().to_string(),
                created_at: at_seconds(T0),
            }))
            .with(Write::PutPrincipal(PrincipalRecord {
                id: admin.clone(),
                kind: PrincipalKind::Human,
                display_name: "Admin".into(),
                created_at: at_seconds(T0),
            }))
            .with(Write::PutCredential(CredentialRecord {
                key_sha256: admin_key.fingerprint(),
                principal: admin.clone(),
                kind: CredentialKind::LocalKey,
                created_at: at_seconds(T0),
                revoked_at: None,
            }))
            .with(Write::PutRoleBinding(RoleBinding {
                principal: admin.clone(),
                role: Role::Administrator,
            }))
            .with(Write::PutPrincipal(PrincipalRecord {
                id: analyst.clone(),
                kind: PrincipalKind::Human,
                display_name: "Analyst".into(),
                created_at: at_seconds(T0),
            }))
            .with(Write::PutCredential(CredentialRecord {
                key_sha256: analyst_key.fingerprint(),
                principal: analyst.clone(),
                kind: CredentialKind::LocalKey,
                created_at: at_seconds(T0),
                revoked_at: None,
            }))
            .with(Write::PutRoleBinding(RoleBinding {
                principal: analyst.clone(),
                role: Role::Analyst,
            }))
            .with(Write::PutEngagement {
                record: EngagementRecord {
                    id: engagement.clone(),
                    slug: "demo".into(),
                    status: EngagementStatus::Active,
                    version: 1,
                    policy_sha256: sha256(policy_jcs.as_bytes()),
                    policy_jcs,
                    created_at: at_seconds(T0),
                    archived_at: None,
                },
                expected_version: None,
            });
        let audit = AuditDraft::new(
            admin.clone(),
            "boundary.init",
            "test",
            AuditOutcome::Recorded,
            at_seconds(T0),
        );
        store.commit(&boundary, work, audit).await.unwrap();
        Self {
            _dir: dir,
            store,
            boundary,
            admin,
            admin_key,
            analyst,
            analyst_key,
            engagement,
        }
    }
}

/// Store wrapper that fails `commit` (simulating an audit write failure on policy load).
struct FailingCommitStore<'a>(&'a SqliteStore);

impl Store for FailingCommitStore<'_> {
    async fn commit(
        &self,
        _boundary: &BoundaryId,
        _work: UnitOfWork,
        _audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        Err(StoreError::Unavailable("audit chain unavailable".into()))
    }
    fn append_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = StoreResult<CommitReceipt>> + Send {
        self.0.append_audit(boundary, audit)
    }
    fn list_boundaries(&self) -> impl Future<Output = StoreResult<Vec<BoundaryRecord>>> + Send {
        self.0.list_boundaries()
    }
    fn get_boundary(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Option<BoundaryRecord>>> + Send {
        self.0.get_boundary(boundary)
    }
    fn audit_head(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Option<corro_model::ChainHead>>> + Send {
        self.0.audit_head(boundary)
    }
    fn audit_links(
        &self,
        boundary: &BoundaryId,
        from_seq: u64,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<corro_model::AuditLink>>> + Send {
        self.0.audit_links(boundary, from_seq, limit)
    }
    fn evidence_head(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<corro_model::ChainHead>>> + Send {
        self.0.evidence_head(boundary, engagement)
    }
    fn evidence_links(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        from_seq: u64,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<corro_model::EvidenceLink>>> + Send {
        self.0.evidence_links(boundary, engagement, from_seq, limit)
    }
    fn evidence_link_by_key(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
        idempotency_key: &str,
    ) -> impl Future<Output = StoreResult<Option<corro_model::EvidenceLink>>> + Send {
        self.0
            .evidence_link_by_key(boundary, engagement, idempotency_key)
    }
    fn latest_evidence_checkpoint(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<corro_store::EvidenceCheckpoint>>> + Send {
        self.0.latest_evidence_checkpoint(boundary, engagement)
    }
    fn get_blob(
        &self,
        boundary: &BoundaryId,
        blake3: &corro_model::Blake3Digest,
    ) -> impl Future<Output = StoreResult<Option<corro_store::Blob>>> + Send {
        self.0.get_blob(boundary, blake3)
    }
    fn retention_due(
        &self,
        boundary: &BoundaryId,
        class: RetentionClass,
        created_before: UtcTimestamp,
    ) -> impl Future<Output = StoreResult<Vec<corro_model::Blake3Digest>>> + Send {
        self.0.retention_due(boundary, class, created_before)
    }
    fn principals(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<PrincipalRecord>>> + Send {
        self.0.principals(boundary)
    }
    fn credential(
        &self,
        boundary: &BoundaryId,
        key_sha256: &corro_model::Digest32,
    ) -> impl Future<Output = StoreResult<Option<CredentialRecord>>> + Send {
        self.0.credential(boundary, key_sha256)
    }
    fn role_bindings(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> impl Future<Output = StoreResult<Vec<Role>>> + Send {
        self.0.role_bindings(boundary, principal)
    }
    fn aup_acceptances(
        &self,
        boundary: &BoundaryId,
        principal: &PrincipalId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::AupAcceptance>>> + Send {
        self.0.aup_acceptances(boundary, principal)
    }
    fn get_engagement(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Option<EngagementRecord>>> + Send {
        self.0.get_engagement(boundary, engagement)
    }
    fn list_engagements(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<EngagementRecord>>> + Send {
        self.0.list_engagements(boundary)
    }
    fn scan_run(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Option<corro_store::ScanRunRecord>>> + Send {
        self.0.scan_run(boundary, scan_run)
    }
    fn scan_runs(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::ScanRunRecord>>> + Send {
        self.0.scan_runs(boundary, engagement)
    }
    fn producer_manifests(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::ProducerManifestRecord>>> + Send {
        self.0.producer_manifests(boundary, scan_run)
    }
    fn components(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::ComponentRecord>>> + Send {
        self.0.components(boundary, scan_run)
    }
    fn component_edges(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::ComponentEdge>>> + Send {
        self.0.component_edges(boundary, scan_run)
    }
    fn coverage(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::CoverageEntry>>> + Send {
        self.0.coverage(boundary, scan_run)
    }
    fn matches(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::VulnMatch>>> + Send {
        self.0.matches(boundary, scan_run)
    }
    fn findings(
        &self,
        boundary: &BoundaryId,
        engagement: &EngagementId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::FindingRecord>>> + Send {
        self.0.findings(boundary, engagement)
    }
    fn finding(
        &self,
        boundary: &BoundaryId,
        finding: &corro_model::FindingId,
    ) -> impl Future<Output = StoreResult<Option<corro_store::FindingRecord>>> + Send {
        self.0.finding(boundary, finding)
    }
    fn ranking(
        &self,
        boundary: &BoundaryId,
        scan_run: &corro_model::ScanRunId,
    ) -> impl Future<Output = StoreResult<Option<corro_store::RankingRecord>>> + Send {
        self.0.ranking(boundary, scan_run)
    }
    fn advisory_sources(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::AdvisorySourceRecord>>> + Send {
        self.0.advisory_sources(boundary)
    }
    fn advisory_affected(
        &self,
        boundary: &BoundaryId,
        ecosystem: &str,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::AffectedRevision>>> + Send {
        self.0.advisory_affected(boundary, ecosystem, package)
    }
    fn advisory_revisions(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::AdvisoryRevisionRecord>>> + Send {
        self.0.advisory_revisions(boundary, advisory_id)
    }
    fn advisory_aliases(
        &self,
        boundary: &BoundaryId,
        advisory_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send {
        self.0.advisory_aliases(boundary, advisory_id)
    }
    fn kev(
        &self,
        boundary: &BoundaryId,
        cve_id: &str,
    ) -> impl Future<Output = StoreResult<Option<corro_store::KevRecord>>> + Send {
        self.0.kev(boundary, cve_id)
    }
    fn kev_entries(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::KevEntry>>> + Send {
        self.0.kev_entries(boundary)
    }
    fn catalogue_versions(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<corro_store::CatalogueVersions>> + Send {
        self.0.catalogue_versions(boundary)
    }
    fn newest_revisions(
        &self,
        boundary: &BoundaryId,
        source_id: &str,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::RevisionHead>>> + Send {
        self.0.newest_revisions(boundary, source_id)
    }
    fn epss(
        &self,
        boundary: &BoundaryId,
        cve_id: &str,
    ) -> impl Future<Output = StoreResult<Option<corro_store::EpssRecord>>> + Send {
        self.0.epss(boundary, cve_id)
    }
    fn sync_run(
        &self,
        boundary: &BoundaryId,
        sync_run: &corro_model::SyncRunId,
    ) -> impl Future<Output = StoreResult<Option<corro_store::SyncRunRecord>>> + Send {
        self.0.sync_run(boundary, sync_run)
    }
    fn catalogue_status(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::SourceStatus>>> + Send {
        self.0.catalogue_status(boundary)
    }
    fn job(
        &self,
        boundary: &BoundaryId,
        job: &corro_model::JobId,
    ) -> impl Future<Output = StoreResult<Option<corro_store::JobRecord>>> + Send {
        self.0.job(boundary, job)
    }
    fn retention_policies(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<corro_store::RetentionPolicyRecord>>> + Send {
        self.0.retention_policies(boundary)
    }
    fn legal_holds(
        &self,
        boundary: &BoundaryId,
    ) -> impl Future<Output = StoreResult<Vec<LegalHoldRecord>>> + Send {
        self.0.legal_holds(boundary)
    }
}

struct FailingHoldChecker;

impl LegalHoldChecker for FailingHoldChecker {
    async fn is_held(
        &self,
        _boundary: &BoundaryId,
        _class: RetentionClass,
        _subject: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::Unavailable("hold database offline".into()))
    }
}

#[tokio::test]
async fn retention_validator_accepts_longer_and_requires_signed_admin_policy_to_shorten() {
    let f = Fixture::new().await;
    let longer = Config::parse("[retention]\nraw_output = \"P60D\"").unwrap();
    let approved = approve_retention(&longer.retention, &f.store, &f.boundary, at_seconds(T0))
        .await
        .unwrap();
    assert_eq!(
        approved.duration(RetentionClass::RawOutput),
        Some(CanonDuration::from_days(60))
    );

    let shorter = Config::parse("[retention]\nraw_output = \"P7D\"").unwrap();
    assert!(matches!(
        approve_retention(&shorter.retention, &f.store, &f.boundary, at_seconds(T0)).await,
        Err(ConfigError::RetentionBelowFloor {
            class: RetentionClass::RawOutput,
            ..
        })
    ));

    // Policy signed by a non-Administrator is refused.
    let by_analyst = SignedRetentionPolicy::sign(
        f.boundary.clone(),
        vec![RetentionRule {
            class: RetentionClass::RawOutput,
            duration: CanonDuration::from_days(7),
            reason: "disk budget".into(),
        }],
        at_seconds(T0),
        None,
        &f.analyst_key,
    )
    .unwrap();
    assert_eq!(
        load_retention_policy(
            &f.store,
            &f.boundary,
            &f.analyst,
            &by_analyst.to_canonical_bytes().unwrap(),
            at_seconds(T0),
        )
        .await,
        Err(PolicyLoadError::SignerNotAdministrator)
    );

    // Policy signed by an Administrator fails closed if audit/commit fails (M8.2).
    let by_admin = SignedRetentionPolicy::sign(
        f.boundary.clone(),
        vec![RetentionRule {
            class: RetentionClass::RawOutput,
            duration: CanonDuration::from_days(7),
            reason: "approved disk quota".into(),
        }],
        at_seconds(T0),
        Some(at_seconds(T0 + 30 * DAY)),
        &f.admin_key,
    )
    .unwrap();
    let policy_bytes = by_admin.to_canonical_bytes().unwrap();
    let failing_store = FailingCommitStore(&f.store);
    assert!(matches!(
        load_retention_policy(
            &failing_store,
            &f.boundary,
            &f.admin,
            &policy_bytes,
            at_seconds(T0),
        )
        .await,
        Err(PolicyLoadError::Store(StoreError::Unavailable(_)))
    ));
    assert!(
        f.store
            .retention_policies(&f.boundary)
            .await
            .unwrap()
            .is_empty(),
        "audit failure must leave no policy stored"
    );

    // Real commit succeeds and audits actor, class, old/new and hash.
    let stored = load_retention_policy(
        &f.store,
        &f.boundary,
        &f.admin,
        &policy_bytes,
        at_seconds(T0),
    )
    .await
    .unwrap();
    let links = f.store.audit_links(&f.boundary, 2, 10).await.unwrap();
    let audit = links.last().unwrap();
    assert_eq!(audit.action, LOAD_POLICY_ACTION);
    assert_eq!(audit.actor, f.admin);
    assert_eq!(audit.details["sha256"], stored.sha256.to_string());
    assert_eq!(audit.details["changes"][0]["class"], "raw-output");
    assert_eq!(audit.details["changes"][0]["old"], "P30D");
    assert_eq!(audit.details["changes"][0]["new"], "P7D");

    // Now the shorter configuration is approved while the policy has not expired.
    let approved = approve_retention(
        &shorter.retention,
        &f.store,
        &f.boundary,
        at_seconds(T0 + DAY),
    )
    .await
    .unwrap();
    assert_eq!(
        approved.duration(RetentionClass::RawOutput),
        Some(CanonDuration::from_days(7))
    );

    // Once expired, it no longer authorises shortening.
    assert!(matches!(
        approve_retention(
            &shorter.retention,
            &f.store,
            &f.boundary,
            at_seconds(T0 + 31 * DAY),
        )
        .await,
        Err(ConfigError::RetentionBelowFloor { .. })
    ));

    // A policy for another boundary is refused.
    let other_boundary = BoundaryId::derive(&json!({"install_key": "other"})).unwrap();
    let wrong_boundary = SignedRetentionPolicy::sign(
        other_boundary,
        vec![RetentionRule {
            class: RetentionClass::RawOutput,
            duration: CanonDuration::from_days(7),
            reason: "cross boundary".into(),
        }],
        at_seconds(T0),
        None,
        &f.admin_key,
    )
    .unwrap();
    assert!(matches!(
        load_retention_policy(
            &f.store,
            &f.boundary,
            &f.admin,
            &wrong_boundary.to_canonical_bytes().unwrap(),
            at_seconds(T0),
        )
        .await,
        Err(PolicyLoadError::BoundaryMismatch { .. })
    ));
}

#[tokio::test]
async fn purge_removes_expired_raw_output_keeps_chain_intact_and_is_idempotent() {
    let f = Fixture::new().await;
    let old_link = evidence::seal(
        &f.store,
        &f.boundary,
        &f.admin,
        &SealRequest {
            engagement: f.engagement.clone(),
            content: b"old raw analyzer output".to_vec(),
            content_type: "application/json".into(),
            producer: "corro-test".into(),
            retention_class: RetentionClass::RawOutput,
            idempotency_key: "old-raw".into(),
        },
        at_seconds(T0),
    )
    .await
    .unwrap();
    let fresh_link = evidence::seal(
        &f.store,
        &f.boundary,
        &f.admin,
        &SealRequest {
            engagement: f.engagement.clone(),
            content: b"fresh raw analyzer output".to_vec(),
            content_type: "application/json".into(),
            producer: "corro-test".into(),
            retention_class: RetentionClass::RawOutput,
            idempotency_key: "fresh-raw".into(),
        },
        at_seconds(T0 + 20 * DAY),
    )
    .await
    .unwrap();
    let custody_link = evidence::seal(
        &f.store,
        &f.boundary,
        &f.admin,
        &SealRequest {
            engagement: f.engagement.clone(),
            content: b"custody manifest".to_vec(),
            content_type: "application/json".into(),
            producer: "corro-test".into(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "custody-1".into(),
        },
        at_seconds(T0),
    )
    .await
    .unwrap();

    // Daily operational logs: one expired (35 days old), one recent (5 days old).
    let log_dir = tempfile::tempdir().unwrap();
    let old_log = log_dir.path().join("corro-2027-01-01.jsonl");
    let recent_log = log_dir.path().join("corro-2027-01-31.jsonl");
    std::fs::write(&old_log, b"{\"msg\":\"old\"}\n").unwrap();
    std::fs::write(&recent_log, b"{\"msg\":\"recent\"}\n").unwrap();

    let retention = Config::default().retention.approve(|_| false).unwrap();
    let now = at_seconds(T0 + 35 * DAY); // 2027-02-05

    let report = run_retention(
        &f.store,
        &f.boundary,
        &f.admin,
        &retention,
        Some(log_dir.path()),
        now,
    )
    .await
    .unwrap();
    assert_eq!(report.purged_blobs, 1);
    assert_eq!(report.purged_logs, 1);
    assert_eq!(report.skipped_held, 0);
    assert_eq!(report.deferred_checker_error, 0);

    // Old blob content is gone while hashes remain; fresh and custody blobs stay intact.
    assert!(
        f.store
            .get_blob(&f.boundary, &old_link.content_blake3)
            .await
            .unwrap()
            .unwrap()
            .content
            .is_none()
    );
    assert!(
        f.store
            .get_blob(&f.boundary, &fresh_link.content_blake3)
            .await
            .unwrap()
            .unwrap()
            .content
            .is_some()
    );
    assert!(
        f.store
            .get_blob(&f.boundary, &custody_link.content_blake3)
            .await
            .unwrap()
            .unwrap()
            .content
            .is_some()
    );
    assert!(!old_log.exists());
    assert!(recent_log.exists());

    // Evidence chain verification stays intact after purge (M4.4 / M8.3).
    let check = evidence::verify(
        &f.store,
        &f.boundary,
        &f.engagement,
        &VerifyOptions {
            full: true,
            anchor: None,
        },
    )
    .await
    .unwrap();
    assert!(check.intact(), "chain broke: {:?}", check.broken);
    assert_eq!(check.purged, 1);

    // Running purge a second time is completely idempotent.
    let second = run_retention(
        &f.store,
        &f.boundary,
        &f.admin,
        &retention,
        Some(log_dir.path()),
        now,
    )
    .await
    .unwrap();
    assert_eq!(second.purged_blobs, 0);
    assert_eq!(second.purged_logs, 0);

    // Deterministic job ids.
    assert_eq!(
        purge_job_id(
            &f.boundary,
            RetentionClass::RawOutput,
            "blake3:abc",
            "2027-01-06"
        )
        .unwrap(),
        purge_job_id(
            &f.boundary,
            RetentionClass::RawOutput,
            "blake3:abc",
            "2027-01-06"
        )
        .unwrap()
    );
}

#[tokio::test]
async fn legal_hold_and_checker_error_fail_closed_and_enqueue_retry() {
    let f = Fixture::new().await;
    let held_link = evidence::seal(
        &f.store,
        &f.boundary,
        &f.admin,
        &SealRequest {
            engagement: f.engagement.clone(),
            content: b"held output".to_vec(),
            content_type: "application/json".into(),
            producer: "corro-test".into(),
            retention_class: RetentionClass::RawOutput,
            idempotency_key: "held".into(),
        },
        at_seconds(T0),
    )
    .await
    .unwrap();
    // Place an active engagement-level legal hold.
    let hold_audit = AuditDraft::new(
        f.admin.clone(),
        "legal_hold.place",
        f.engagement.as_str(),
        AuditOutcome::Recorded,
        at_seconds(T0 + DAY),
    );
    f.store
        .commit(
            &f.boundary,
            UnitOfWork::new().with(Write::PutLegalHold(LegalHoldRecord {
                id: "hold-1".into(),
                subject_kind: "engagement".into(),
                subject_id: f.engagement.as_str().to_owned(),
                placed_by: f.admin.clone(),
                reason: "investigation".into(),
                placed_at: at_seconds(T0 + DAY),
                released_at: None,
            })),
            hold_audit,
        )
        .await
        .unwrap();

    let retention = Config::default().retention.approve(|_| false).unwrap();
    let now = at_seconds(T0 + 40 * DAY);

    // Checker error fails closed: nothing deleted, retry job enqueued.
    let purger = corro_config::KernelContentPurger(&f.store);
    let err_report = run_retention_purge(
        &f.store,
        &f.boundary,
        &f.admin,
        &retention,
        None,
        now,
        &FailingHoldChecker,
        &purger,
    )
    .await
    .unwrap();
    assert_eq!(err_report.purged_blobs, 0);
    assert_eq!(err_report.deferred_checker_error, 1);
    assert_eq!(err_report.retry_jobs.len(), 1);
    assert!(
        f.store
            .job(&f.boundary, &err_report.retry_jobs[0])
            .await
            .unwrap()
            .is_some()
    );

    // Active legal hold skips deletion safely.
    let held_report = run_retention(&f.store, &f.boundary, &f.admin, &retention, None, now)
        .await
        .unwrap();
    assert_eq!(held_report.purged_blobs, 0);
    assert_eq!(held_report.skipped_held, 1);
    assert!(
        f.store
            .get_blob(&f.boundary, &held_link.content_blake3)
            .await
            .unwrap()
            .unwrap()
            .content
            .is_some(),
        "held blob content must stay intact"
    );
}
