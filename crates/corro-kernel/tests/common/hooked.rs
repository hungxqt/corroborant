//! A store wrapper with fault and race injection for gate tests.

#![allow(dead_code, clippy::unwrap_used)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use corro_model::{
    AuditDraft, AuditLink, AuditOutcome, Blake3Digest, BoundaryId, ChainHead, Digest32,
    EngagementId, EvidenceLink, FindingId, JobId, PrincipalId, RetentionClass, ScanRunId,
    SyncRunId, UtcTimestamp,
};
use corro_store::{
    AdvisoryRevisionRecord, AdvisorySourceRecord, AffectedRevision, AupAcceptance, Blob,
    BoundaryRecord, CatalogueVersions, CommitReceipt, ComponentEdge, ComponentRecord,
    CoverageEntry, CredentialRecord, EngagementRecord, EpssRecord, EvidenceCheckpoint,
    FindingRecord, JobRecord, KevEntry, KevRecord, LegalHoldRecord, PrincipalRecord,
    ProducerManifestRecord, RankingRecord, RetentionPolicyRecord, RevisionHead, Role,
    ScanRunRecord, SourceStatus, Store, StoreError, StoreResult, SyncRunRecord, UnitOfWork,
    VulnMatch, Write,
};

/// Delegates to `inner`, with injected faults.
pub struct Hooked<S> {
    pub inner: S,
    /// Fail the commit of every allowed `gate.admit` entry.
    pub fail_allow: AtomicBool,
    /// Fail every appended refusal.
    pub fail_refusal: AtomicBool,
    /// Applied (with its own audit entry) just before the next commit that asserts an
    /// engagement version: a lifecycle change racing with the gate.
    pub race: Mutex<Option<(UnitOfWork, AuditDraft)>>,
}

impl<S> Hooked<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            fail_allow: AtomicBool::new(false),
            fail_refusal: AtomicBool::new(false),
            race: Mutex::new(None),
        }
    }
}

fn down() -> StoreError {
    StoreError::Unavailable("injected fault".to_owned())
}

impl<S: Store> Store for Hooked<S> {
    async fn commit(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        if self.fail_allow.load(Ordering::SeqCst)
            && audit.action == "gate.admit"
            && audit.outcome == AuditOutcome::Allowed
        {
            return Err(down());
        }
        let asserts = work
            .writes()
            .iter()
            .any(|w| matches!(w, Write::AssertEngagementVersion { .. }));
        let race = if asserts {
            self.race.lock().unwrap().take()
        } else {
            None
        };
        if let Some((race_work, race_audit)) = race {
            self.inner.commit(boundary, race_work, race_audit).await?;
        }
        self.inner.commit(boundary, work, audit).await
    }

    async fn append_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> StoreResult<CommitReceipt> {
        if self.fail_refusal.load(Ordering::SeqCst) && audit.outcome == AuditOutcome::Refused {
            return Err(down());
        }
        self.inner.append_audit(boundary, audit).await
    }

    async fn list_boundaries(&self) -> StoreResult<Vec<BoundaryRecord>> {
        self.inner.list_boundaries().await
    }

    async fn get_boundary(&self, b: &BoundaryId) -> StoreResult<Option<BoundaryRecord>> {
        self.inner.get_boundary(b).await
    }

    async fn audit_head(&self, b: &BoundaryId) -> StoreResult<Option<ChainHead>> {
        self.inner.audit_head(b).await
    }

    async fn audit_links(
        &self,
        b: &BoundaryId,
        from: u64,
        limit: u32,
    ) -> StoreResult<Vec<AuditLink>> {
        self.inner.audit_links(b, from, limit).await
    }

    async fn evidence_head(
        &self,
        b: &BoundaryId,
        e: &EngagementId,
    ) -> StoreResult<Option<ChainHead>> {
        self.inner.evidence_head(b, e).await
    }

    async fn evidence_links(
        &self,
        b: &BoundaryId,
        e: &EngagementId,
        from: u64,
        limit: u32,
    ) -> StoreResult<Vec<EvidenceLink>> {
        self.inner.evidence_links(b, e, from, limit).await
    }

    async fn evidence_link_by_key(
        &self,
        b: &BoundaryId,
        e: &EngagementId,
        key: &str,
    ) -> StoreResult<Option<EvidenceLink>> {
        self.inner.evidence_link_by_key(b, e, key).await
    }

    async fn latest_evidence_checkpoint(
        &self,
        b: &BoundaryId,
        e: &EngagementId,
    ) -> StoreResult<Option<EvidenceCheckpoint>> {
        self.inner.latest_evidence_checkpoint(b, e).await
    }

    async fn get_blob(&self, b: &BoundaryId, blake3: &Blake3Digest) -> StoreResult<Option<Blob>> {
        self.inner.get_blob(b, blake3).await
    }

    async fn retention_due(
        &self,
        b: &BoundaryId,
        class: RetentionClass,
        before: UtcTimestamp,
    ) -> StoreResult<Vec<Blake3Digest>> {
        self.inner.retention_due(b, class, before).await
    }

    async fn principals(&self, b: &BoundaryId) -> StoreResult<Vec<PrincipalRecord>> {
        self.inner.principals(b).await
    }

    async fn credential(
        &self,
        b: &BoundaryId,
        key: &Digest32,
    ) -> StoreResult<Option<CredentialRecord>> {
        self.inner.credential(b, key).await
    }

    async fn role_bindings(&self, b: &BoundaryId, p: &PrincipalId) -> StoreResult<Vec<Role>> {
        self.inner.role_bindings(b, p).await
    }

    async fn aup_acceptances(
        &self,
        b: &BoundaryId,
        p: &PrincipalId,
    ) -> StoreResult<Vec<AupAcceptance>> {
        self.inner.aup_acceptances(b, p).await
    }

    async fn get_engagement(
        &self,
        b: &BoundaryId,
        e: &EngagementId,
    ) -> StoreResult<Option<EngagementRecord>> {
        self.inner.get_engagement(b, e).await
    }

    async fn list_engagements(&self, b: &BoundaryId) -> StoreResult<Vec<EngagementRecord>> {
        self.inner.list_engagements(b).await
    }

    async fn scan_run(&self, b: &BoundaryId, r: &ScanRunId) -> StoreResult<Option<ScanRunRecord>> {
        self.inner.scan_run(b, r).await
    }

    async fn scan_runs(&self, b: &BoundaryId, e: &EngagementId) -> StoreResult<Vec<ScanRunRecord>> {
        self.inner.scan_runs(b, e).await
    }

    async fn producer_manifests(
        &self,
        b: &BoundaryId,
        r: &ScanRunId,
    ) -> StoreResult<Vec<ProducerManifestRecord>> {
        self.inner.producer_manifests(b, r).await
    }

    async fn components(&self, b: &BoundaryId, r: &ScanRunId) -> StoreResult<Vec<ComponentRecord>> {
        self.inner.components(b, r).await
    }

    async fn component_edges(
        &self,
        b: &BoundaryId,
        r: &ScanRunId,
    ) -> StoreResult<Vec<ComponentEdge>> {
        self.inner.component_edges(b, r).await
    }

    async fn coverage(&self, b: &BoundaryId, r: &ScanRunId) -> StoreResult<Vec<CoverageEntry>> {
        self.inner.coverage(b, r).await
    }

    async fn matches(&self, b: &BoundaryId, r: &ScanRunId) -> StoreResult<Vec<VulnMatch>> {
        self.inner.matches(b, r).await
    }

    async fn findings(&self, b: &BoundaryId, e: &EngagementId) -> StoreResult<Vec<FindingRecord>> {
        self.inner.findings(b, e).await
    }

    async fn finding(&self, b: &BoundaryId, f: &FindingId) -> StoreResult<Option<FindingRecord>> {
        self.inner.finding(b, f).await
    }

    async fn ranking(&self, b: &BoundaryId, r: &ScanRunId) -> StoreResult<Option<RankingRecord>> {
        self.inner.ranking(b, r).await
    }

    async fn advisory_sources(&self, b: &BoundaryId) -> StoreResult<Vec<AdvisorySourceRecord>> {
        self.inner.advisory_sources(b).await
    }

    async fn advisory_affected(
        &self,
        b: &BoundaryId,
        ecosystem: &str,
        package: &str,
    ) -> StoreResult<Vec<AffectedRevision>> {
        self.inner.advisory_affected(b, ecosystem, package).await
    }

    async fn advisory_revisions(
        &self,
        b: &BoundaryId,
        id: &str,
    ) -> StoreResult<Vec<AdvisoryRevisionRecord>> {
        self.inner.advisory_revisions(b, id).await
    }

    async fn advisory_aliases(&self, b: &BoundaryId, id: &str) -> StoreResult<Vec<String>> {
        self.inner.advisory_aliases(b, id).await
    }

    async fn kev(&self, b: &BoundaryId, cve: &str) -> StoreResult<Option<KevRecord>> {
        self.inner.kev(b, cve).await
    }

    async fn kev_entries(&self, b: &BoundaryId) -> StoreResult<Vec<KevEntry>> {
        self.inner.kev_entries(b).await
    }

    async fn catalogue_versions(&self, b: &BoundaryId) -> StoreResult<CatalogueVersions> {
        self.inner.catalogue_versions(b).await
    }

    async fn newest_revisions(
        &self,
        b: &BoundaryId,
        source_id: &str,
    ) -> StoreResult<Vec<RevisionHead>> {
        self.inner.newest_revisions(b, source_id).await
    }

    async fn epss(&self, b: &BoundaryId, cve: &str) -> StoreResult<Option<EpssRecord>> {
        self.inner.epss(b, cve).await
    }

    async fn sync_run(&self, b: &BoundaryId, s: &SyncRunId) -> StoreResult<Option<SyncRunRecord>> {
        self.inner.sync_run(b, s).await
    }

    async fn catalogue_status(&self, b: &BoundaryId) -> StoreResult<Vec<SourceStatus>> {
        self.inner.catalogue_status(b).await
    }

    async fn job(&self, b: &BoundaryId, j: &JobId) -> StoreResult<Option<JobRecord>> {
        self.inner.job(b, j).await
    }

    async fn retention_policies(&self, b: &BoundaryId) -> StoreResult<Vec<RetentionPolicyRecord>> {
        self.inner.retention_policies(b).await
    }

    async fn legal_holds(&self, b: &BoundaryId) -> StoreResult<Vec<LegalHoldRecord>> {
        self.inner.legal_holds(b).await
    }
}
