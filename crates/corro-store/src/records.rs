//! Stored records of the P0 data model (plan §3.1). Every record belongs to
//! exactly one boundary; the boundary is passed separately to every store call.

use corro_model::{
    Blake3Digest, ClaimClass, ClaimId, ClaimStatus, Digest32, EngagementId, EngagementStatus,
    EpssPcm, FindingClass, FindingCommentId, FindingId, FindingRetestId, JobId, OidcLinkId,
    PrincipalId, ProjectId, ProjectSnapshotId, Purl, QualityProfileId, QualityRating,
    ReachabilityVerdictId, ReachabilityVerdictStatus, RemediationStatus, ReportId, RetentionClass,
    RetestOutcome, RiskAcceptanceId, ScanRunId, SlaTier, SuppressionId, SyncEventId, SyncRunId,
    UndecidedReason, UtcTimestamp,
};

/// Defines a closed set of names stored as kebab-case text.
macro_rules! named_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant),+
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Stable stored name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }

            /// Parses a stored name.
            pub fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|value| value.as_str() == text)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

named_enum!(
    /// Kind of principal.
    PrincipalKind {
        /// A person.
        Human => "human",
        /// A machine identity (scheduler, CI).
        Machine => "machine",
        /// The deployment operator created at `init`.
        DeploymentOperator => "deployment-operator",
    }
);

named_enum!(
    /// Kind of credential.
    CredentialKind {
        /// An operator key stored on the local machine.
        LocalKey => "local-key",
        /// The bootstrap credential of the deployment operator.
        BootstrapLocal => "bootstrap-local",
        /// In-memory credential kind derived from a verified admin-linked OIDC subject (INV-90, P1.3).
        /// Never stored in the `credential` table.
        OidcFederated => "oidc-federated",
    }
);

named_enum!(
    /// Roles of the built-in authorisation policy.
    Role {
        /// Full control of the boundary.
        Administrator => "administrator",
        /// Runs scans and works on findings.
        Analyst => "analyst",
        /// Reviews and approves.
        Reviewer => "reviewer",
        /// Reads only.
        Viewer => "viewer",
    }
);

named_enum!(
    /// State of a scan run.
    ScanStatus {
        /// Admitted and running.
        Running => "running",
        /// Finished and sealed.
        Completed => "completed",
        /// Stopped with an error.
        Failed => "failed",
    }
);

named_enum!(
    /// Coverage of a run or of one coverage entry.
    CoverageStatus {
        /// Every input was analysed.
        Complete => "complete",
        /// Some input was not analysed; gaps are listed.
        Partial => "partial",
    }
);

named_enum!(
    /// Status of a vulnerability match.
    MatchStatus {
        /// The component version is affected.
        Affected => "affected",
        /// A range could not be evaluated.
        Undecided => "undecided",
    }
);

named_enum!(
    /// Kind of advisory source.
    AdvisorySourceKind {
        /// OSV advisories.
        Osv => "osv",
        /// The KEV catalogue.
        Kev => "kev",
        /// EPSS scores.
        Epss => "epss",
    }
);

named_enum!(
    /// State of an advisory source; only `live` sources accept writes (INV-21).
    SourceState {
        /// Accepts imports.
        Live => "live",
        /// Kept but not updated.
        Disabled => "disabled",
        /// Retired.
        Archived => "archived",
    }
);

named_enum!(
    /// Outcome of an advisory import or sync.
    SyncStatus {
        /// Every record was processed.
        Complete => "complete",
        /// Some records were skipped, quarantined or unattached (INV-22).
        Partial => "partial",
        /// The run failed.
        Failed => "failed",
    }
);

named_enum!(
    /// Kind of job.
    JobKind {
        /// A scan through the pipeline.
        Scan => "scan",
        /// An advisory catalogue import.
        CatalogueImport => "catalogue-import",
        /// A retention purge.
        Purge => "purge",
    }
);

named_enum!(
    /// State of a job.
    JobState {
        /// Waiting to be claimed.
        Queued => "queued",
        /// Claimed by a worker until its lease expires.
        Leased => "leased",
        /// Finished successfully.
        Succeeded => "succeeded",
        /// Finished with an error.
        Failed => "failed",
    }
);

named_enum!(
    /// Status of a boundary membership (P1.3).
    MembershipStatus {
        /// Active member of the boundary.
        Active => "active",
        /// Removed from the boundary.
        Removed => "removed",
    }
);

/// An isolation boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryRecord {
    /// Identifier.
    pub id: corro_model::BoundaryId,
    /// Kind; `local` in P0.
    pub kind: String,
    /// Fingerprint of the install key.
    pub install_key_fp: String,
    /// Creation time.
    pub created_at: UtcTimestamp,
}

/// A principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalRecord {
    /// Identifier.
    pub id: PrincipalId,
    /// Kind.
    pub kind: PrincipalKind,
    /// Display name.
    pub display_name: String,
    /// Creation time.
    pub created_at: UtcTimestamp,
}

/// A credential; only the SHA-256 of the public key is stored (INV-90).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    /// SHA-256 of the public key; the credential's key.
    pub key_sha256: Digest32,
    /// Owner.
    pub principal: PrincipalId,
    /// Kind.
    pub kind: CredentialKind,
    /// Enrolment time.
    pub created_at: UtcTimestamp,
    /// Revocation time, once revoked.
    pub revoked_at: Option<UtcTimestamp>,
}

/// A role granted to a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBinding {
    /// Principal.
    pub principal: PrincipalId,
    /// Role.
    pub role: Role,
}

/// A principal's acceptance of an acceptable-use text (INV-91).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AupAcceptance {
    /// Principal.
    pub principal: PrincipalId,
    /// Accepted version.
    pub aup_version: String,
    /// SHA-256 of the accepted text.
    pub aup_sha256: Digest32,
    /// Acceptance time.
    pub accepted_at: UtcTimestamp,
}

/// An engagement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementRecord {
    /// Identifier.
    pub id: EngagementId,
    /// Slug, unique in the boundary.
    pub slug: String,
    /// Lifecycle state.
    pub status: EngagementStatus,
    /// Version for optimistic concurrency; the store assigns it.
    pub version: u64,
    /// Canonical JSON of the engagement policy.
    pub policy_jcs: String,
    /// Hash of `policy_jcs`.
    pub policy_sha256: Digest32,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Archive time, once archived.
    pub archived_at: Option<UtcTimestamp>,
}

/// A scan run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRunRecord {
    /// Identifier.
    pub id: ScanRunId,
    /// Engagement.
    pub engagement: EngagementId,
    /// Ordinal within the engagement, starting at 1.
    pub ordinal: u64,
    /// Target description (canonical path or reference).
    pub target: String,
    /// State.
    pub status: ScanStatus,
    /// Admission time.
    pub admitted_at: UtcTimestamp,
    /// End time.
    pub finished_at: Option<UtcTimestamp>,
    /// Hash of the run manifest, once sealed.
    pub run_manifest_sha256: Option<Digest32>,
    /// Coverage, once known.
    pub coverage_status: Option<CoverageStatus>,
}

/// A producer manifest of a run; one per producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducerManifestRecord {
    /// Producer name.
    pub producer: String,
    /// Canonical JSON of the manifest.
    pub manifest_jcs: String,
    /// Hash of the manifest.
    pub sha256: Digest32,
}

/// An inventoried component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRecord {
    /// Canonical Package-URL with version.
    pub purl: Purl,
    /// Checksum from the lockfile, when consistent (INV-17).
    pub checksum: Option<String>,
    /// Dependency scope, when known.
    pub scope: Option<String>,
    /// Relative paths of the manifests that list the component.
    pub source_paths: Vec<String>,
}

/// A dependency edge between two components of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentEdge {
    /// Depending component.
    pub parent: Purl,
    /// Dependency.
    pub child: Purl,
}

/// One coverage statement of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageEntry {
    /// Coverage dimension, for example `sca`.
    pub dimension: String,
    /// What the entry is about, for example a relative path or an ecosystem.
    pub subject: String,
    /// Stable reason code, for example `missing-lockfile`.
    pub reason: String,
    /// Status of the entry, for example `gap` or `excluded-by-policy`.
    pub status: String,
}

/// A vulnerability match of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnMatch {
    /// Dedup key of the match.
    pub dedup_key: String,
    /// Winning advisory id of the alias group.
    pub winner_id: String,
    /// The other ids of the alias group.
    pub withheld_aliases: Vec<String>,
    /// Affected component.
    pub purl: Purl,
    /// Status.
    pub status: MatchStatus,
}

/// A finding to insert or update in place.
///
/// On rescan (conflict on `(boundary_id, engagement_id, dedup_key)`), the store
/// updates only `last_seen_run` and `priority_score`, preserving `id`, triage
/// status, remediation status, reopen count, assignee, confirmation fields, and
/// optimistic-concurrency `version` (INV-37).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingUpsert {
    /// Identifier, derived from the engagement and the dedup key.
    pub id: FindingId,
    /// Dedup key.
    pub dedup_key: String,
    /// Kind, `dependency` in P0.
    pub kind: String,
    /// Finding classification (defaults to actionable third-party).
    pub class: FindingClass,
    /// Optional proposing principal.
    pub proposed_by: Option<PrincipalId>,
    /// Whether a machine actor proposed this finding (forces proof bar in INV-39).
    pub proposed_by_machine: bool,
    /// Bounded priority score (`1..=100`).
    pub priority_score: u8,
}

impl FindingUpsert {
    /// Convenience constructor for dependency findings discovered by SCA.
    pub fn dependency(id: FindingId, dedup_key: String) -> Self {
        Self {
            id,
            dedup_key,
            kind: "dependency".to_owned(),
            class: FindingClass::ActionableThirdParty,
            proposed_by: None,
            proposed_by_machine: false,
            priority_score: 1,
        }
    }
}

/// A stored finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRecord {
    /// Identifier.
    pub id: FindingId,
    /// Engagement.
    pub engagement: EngagementId,
    /// Dedup key.
    pub dedup_key: String,
    /// Kind.
    pub kind: String,
    /// Triage status (`new`, `triaging`, `confirmed`, `remediated`, `accepted-not-a-problem`, `reopened`, `not-reproduced`).
    pub status: String,
    /// First run that found it.
    pub first_seen_run: ScanRunId,
    /// Last run that found it.
    pub last_seen_run: ScanRunId,
    /// Version for optimistic concurrency.
    pub version: u64,
    /// Classification controlling aggregate totals.
    pub class: FindingClass,
    /// Independent remediation lifecycle status (INV-64).
    pub remediation_status: RemediationStatus,
    /// Number of times this finding exited a terminal state via `reopened` (INV-38).
    pub reopen_count: u32,
    /// Currently assigned principal, if any.
    pub assignee: Option<PrincipalId>,
    /// Principal that proposed the finding, if recorded.
    pub proposed_by: Option<PrincipalId>,
    /// Whether the finding originated from a machine proposal.
    pub proposed_by_machine: bool,
    /// Human principal that confirmed the finding via the confirmation gate.
    pub confirmed_by: Option<PrincipalId>,
    /// Confidence basis points (`0..=10000`) recorded at confirmation.
    pub confirmed_confidence_bps: Option<u16>,
    /// Bounded priority score (`1..=100`).
    pub priority_score: u8,
    /// Last triage/assignment/remediation update timestamp.
    pub updated_at: Option<UtcTimestamp>,
}

/// An immutable history event on a finding (INV-38).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingHistoryRecord {
    /// Finding identifier.
    pub finding: FindingId,
    /// Monotonic per-finding sequence number starting at 1.
    pub seq: u64,
    /// Finding version after this event.
    pub version: u64,
    /// Actor that caused the event.
    pub actor: PrincipalId,
    /// Stable event kind (e.g. `triage.transition`, `remediation.set`, `assign`, `retest.record`).
    pub event_kind: String,
    /// Previous status, when applicable.
    pub from_status: Option<String>,
    /// New status, when applicable.
    pub to_status: Option<String>,
    /// Canonical JSON details.
    pub detail_jcs: String,
    /// Event timestamp.
    pub at: UtcTimestamp,
}

/// An append-only comment on a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingCommentRecord {
    /// Deterministic comment identifier.
    pub id: FindingCommentId,
    /// Finding identifier.
    pub finding: FindingId,
    /// Author principal.
    pub author: PrincipalId,
    /// Redacted comment body.
    pub body: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// An append-only re-test record on a finding (INV-40, R-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRetestRecord {
    /// Deterministic re-test identifier.
    pub id: FindingRetestId,
    /// Finding identifier.
    pub finding: FindingId,
    /// Principal recording the re-test.
    pub actor: PrincipalId,
    /// Outcome (`remediated`, `reproduced`, `not-reproduced`).
    pub outcome: RetestOutcome,
    /// Optional confidence basis points (`0..=10000`).
    pub confidence_bps: Option<u16>,
    /// Optional evidence link sequence number backing the re-test.
    pub evidence_seq: Option<u64>,
    /// Optional redacted note.
    pub note: Option<String>,
    /// Timestamp when the re-test was recorded.
    pub recorded_at: UtcTimestamp,
}

/// An append-only assignment record on a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingAssignmentRecord {
    /// Finding identifier.
    pub finding: FindingId,
    /// Monotonic sequence number per finding.
    pub seq: u64,
    /// Assigned principal (`None` for unassign).
    pub assignee: Option<PrincipalId>,
    /// Principal who performed the assignment.
    pub assigned_by: PrincipalId,
    /// Assignment timestamp.
    pub assigned_at: UtcTimestamp,
}

/// One ranked finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankingItem {
    /// Finding.
    pub finding: FindingId,
    /// Position, starting at 1.
    pub position: u32,
    /// Tier number.
    pub tier: u8,
    /// Canonical JSON of the rank explanation.
    pub explanation_jcs: String,
}

/// The ranking of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankingRecord {
    /// Scan run.
    pub scan_run: ScanRunId,
    /// Policy identifier.
    pub policy_id: String,
    /// Policy version.
    pub policy_version: u32,
    /// Hash of the policy descriptor.
    pub policy_sha256: Digest32,
    /// Canonical JSON of the ordering coverage.
    pub ordering_coverage_jcs: String,
    /// Items, by position.
    pub items: Vec<RankingItem>,
}

/// An advisory source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorySourceRecord {
    /// Identifier, for example `osv-npm`.
    pub id: String,
    /// Kind.
    pub kind: AdvisorySourceKind,
    /// Ecosystem, for OSV sources.
    pub ecosystem: Option<String>,
    /// State.
    pub state: SourceState,
}

/// An advisory import or sync run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRunRecord {
    /// Identifier.
    pub id: SyncRunId,
    /// Source.
    pub source_id: String,
    /// SHA-256 of the imported input.
    pub input_sha256: Digest32,
    /// Outcome.
    pub status: SyncStatus,
    /// Records processed.
    pub processed: u64,
    /// Records skipped (older or identical revisions).
    pub skipped: u64,
    /// Records quarantined (invalid).
    pub quarantined: u64,
    /// Records that matched no known ecosystem.
    pub unattached: u64,
    /// Start time.
    pub started_at: UtcTimestamp,
    /// End time.
    pub finished_at: Option<UtcTimestamp>,
}

/// One affected package of an advisory revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryAffected {
    /// Ecosystem name as written by the source.
    pub ecosystem: String,
    /// Package name.
    pub package: String,
    /// Canonical JSON of the ranges.
    pub ranges_jcs: String,
    /// Canonical JSON of the explicit versions.
    pub versions_jcs: String,
}

/// One revision of an advisory document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryRevisionRecord {
    /// Advisory identifier.
    pub advisory_id: String,
    /// The document's modification time.
    pub modified: UtcTimestamp,
    /// Source.
    pub source_id: String,
    /// SHA-256 of `doc_jcs`.
    pub doc_sha256: Digest32,
    /// Canonical JSON of the document.
    pub doc_jcs: String,
    /// Run that imported it.
    pub sync_run: SyncRunId,
    /// Affected packages.
    pub affected: Vec<AdvisoryAffected>,
    /// Aliases.
    pub aliases: Vec<String>,
}

/// An affected package together with the revision it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedRevision {
    /// Advisory identifier.
    pub advisory_id: String,
    /// The revision's modification time.
    pub modified: UtcTimestamp,
    /// Source.
    pub source_id: String,
    /// Hash of the revision's document.
    pub doc_sha256: Digest32,
    /// The affected package.
    pub affected: AdvisoryAffected,
}

/// A KEV catalogue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevRecord {
    /// CVE identifier.
    pub cve_id: String,
    /// Date added to the catalogue.
    pub date_added: String,
    /// Catalogue version.
    pub catalog_version: String,
}

/// A stored KEV row with its listing history: rows stay readable after the
/// CVE leaves the catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevEntry {
    /// The entry as last listed.
    pub record: KevRecord,
    /// The catalogue version that no longer lists the CVE; `None` while listed.
    pub removed_in: Option<String>,
}

/// The newest stored revision of an advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionHead {
    /// Advisory identifier.
    pub advisory_id: String,
    /// The revision's modification time.
    pub modified: UtcTimestamp,
    /// SHA-256 of the revision's document.
    pub doc_sha256: Digest32,
}

/// The catalogue's own version of the KEV and EPSS data in the store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueVersions {
    /// The newest KEV `catalogVersion` stored (including one that removed every entry).
    pub kev_catalog_version: Option<String>,
    /// The newest EPSS score date stored.
    pub epss_score_date: Option<String>,
}

/// An EPSS score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpssRecord {
    /// CVE identifier.
    pub cve_id: String,
    /// Probability.
    pub score: EpssPcm,
    /// Percentile.
    pub percentile: EpssPcm,
    /// Score date.
    pub score_date: String,
    /// Model version.
    pub model_version: String,
}

/// An advisory source with its latest import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceStatus {
    /// The source.
    pub source: AdvisorySourceRecord,
    /// Its latest import or sync, by start time.
    pub latest_sync: Option<SyncRunRecord>,
}

/// A blob to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobWrite {
    /// BLAKE3 of `bytes` (the key).
    pub blake3: Blake3Digest,
    /// SHA-256 of `bytes`.
    pub sha256: Digest32,
    /// Content.
    pub bytes: Vec<u8>,
    /// Retention class.
    pub retention_class: RetentionClass,
    /// Write time; retention is counted from it.
    pub created_at: UtcTimestamp,
}

/// A stored blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// BLAKE3 of the content.
    pub blake3: Blake3Digest,
    /// SHA-256 of the content.
    pub sha256: Digest32,
    /// Content length.
    pub size: u64,
    /// Content; `None` once purged by retention.
    pub content: Option<Vec<u8>>,
    /// Retention class: the longest-lived class the content was written with.
    pub retention_class: RetentionClass,
    /// Latest write time; retention is counted from it.
    pub created_at: UtcTimestamp,
    /// Purge time, once purged.
    pub purged_at: Option<UtcTimestamp>,
}

/// A signed evidence checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceCheckpoint {
    /// Engagement.
    pub engagement: EngagementId,
    /// Sequence number of the checkpointed link.
    pub seq: u64,
    /// Hash of that link.
    pub link_hash: Digest32,
    /// Fingerprint of the signing key.
    pub signer_fp: String,
    /// Signature bytes.
    pub signature: Vec<u8>,
    /// Signing time.
    pub created_at: UtcTimestamp,
}

/// A job to enqueue (idempotent by id, INV-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    /// Deterministic identifier.
    pub id: JobId,
    /// Kind.
    pub kind: JobKind,
    /// Canonical JSON of the idempotency key.
    pub idempotency_key: String,
    /// Canonical JSON of the payload.
    pub payload_jcs: String,
    /// Earliest start time.
    pub not_before: UtcTimestamp,
}

/// A stored job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    /// Identifier.
    pub id: JobId,
    /// Kind.
    pub kind: JobKind,
    /// Canonical JSON of the idempotency key.
    pub idempotency_key: String,
    /// State.
    pub state: JobState,
    /// Canonical JSON of the payload.
    pub payload_jcs: String,
    /// Current lease owner.
    pub lease_owner: Option<String>,
    /// Lease expiry.
    pub lease_expires_at: Option<UtcTimestamp>,
    /// Fencing token; incremented by every claim.
    pub fencing_token: u64,
    /// Number of claims.
    pub attempts: u32,
    /// Earliest start time.
    pub not_before: UtcTimestamp,
    /// Canonical JSON of the result, once finished.
    pub result_jcs: Option<String>,
}

/// A job claimed by a worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedJob {
    /// Boundary of the job.
    pub boundary: corro_model::BoundaryId,
    /// Identifier.
    pub id: JobId,
    /// Kind.
    pub kind: JobKind,
    /// Canonical JSON of the payload.
    pub payload_jcs: String,
    /// Token that terminal writes must present.
    pub fencing_token: u64,
    /// Number of claims, including this one.
    pub attempts: u32,
    /// Lease expiry.
    pub lease_expires_at: UtcTimestamp,
}

/// How a claimed job ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    /// Finished successfully.
    Succeeded {
        /// Canonical JSON of the result.
        result_jcs: String,
    },
    /// Finished with an error.
    Failed {
        /// Canonical JSON describing the error.
        result_jcs: String,
    },
    /// Put back in the queue.
    Retry {
        /// Earliest next start.
        not_before: UtcTimestamp,
    },
}

/// A worker identity for job leases.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkerId(pub String);

/// A loaded retention policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPolicyRecord {
    /// Identifier.
    pub id: String,
    /// Canonical JSON of the policy.
    pub policy_jcs: String,
    /// Hash of the policy.
    pub sha256: Digest32,
    /// Signature over the policy.
    pub signature: Vec<u8>,
    /// Approving principal.
    pub approved_by: PrincipalId,
    /// Load time.
    pub loaded_at: UtcTimestamp,
}

/// A legal hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHoldRecord {
    /// Identifier.
    pub id: String,
    /// Kind of held subject, for example `engagement`.
    pub subject_kind: String,
    /// Held subject.
    pub subject_id: String,
    /// Principal that placed it.
    pub placed_by: PrincipalId,
    /// Reason.
    pub reason: String,
    /// Placement time.
    pub placed_at: UtcTimestamp,
    /// Release time, once released.
    pub released_at: Option<UtcTimestamp>,
}

/// An admin-linked OIDC `(issuer, subject)` bound to a principal (INV-90, P1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcLinkRecord {
    /// Identifier (`oidc-…`).
    pub id: OidcLinkId,
    /// Exact OIDC issuer string.
    pub issuer: String,
    /// Exact OIDC subject (`sub`) claim.
    pub subject: String,
    /// Bound principal in the boundary.
    pub principal: PrincipalId,
    /// Administrator principal who created the link.
    pub linked_by: PrincipalId,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Revocation time, once unlinked.
    pub revoked_at: Option<UtcTimestamp>,
}

/// Membership record in a team boundary (P1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryMembershipRecord {
    /// Member principal.
    pub principal: PrincipalId,
    /// Membership status (`active` or `removed`).
    pub status: MembershipStatus,
    /// Administrator principal who added the member.
    pub added_by: PrincipalId,
    /// Addition time.
    pub created_at: UtcTimestamp,
    /// Removal time, when removed.
    pub removed_at: Option<UtcTimestamp>,
}

/// Signed append-only synchronization event envelope (P1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncEventRecord {
    /// Strictly contiguous 1-based sequence number in the boundary.
    pub seq: u64,
    /// Deterministic event identifier (`sev-…`).
    pub event_id: SyncEventId,
    /// Hash of the predecessor event (or genesis).
    pub prev_hash: Digest32,
    /// Canonical framed SHA-256 hash of this event.
    pub event_hash: Digest32,
    /// Event payload schema version.
    pub schema_version: u32,
    /// Event kind name.
    pub kind: String,
    /// Canonical JSON payload.
    pub payload_jcs: String,
    /// SHA-256 fingerprint of the Ed25519 signer public key.
    pub signer_fp: String,
    /// Detached Ed25519 signature over `event_hash`.
    pub signature: Vec<u8>,
    /// Event timestamp.
    pub created_at: UtcTimestamp,
    /// Optional DER-encoded RFC 3161 timestamp token.
    pub tsa_token_der: Option<Vec<u8>>,
}

/// Synchronization cursor for a peer in a boundary (P1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCursorRecord {
    /// Peer identifier.
    pub peer_id: String,
    /// Last contiguous applied sequence number.
    pub last_seq: u64,
    /// Event hash at `last_seq`.
    pub last_event_hash: Digest32,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Long-lived project independent of any engagement (P1.5, INV-33).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRecord {
    /// Deterministic project identifier (`prj-…`).
    pub id: ProjectId,
    /// Unique lowercase kebab-case slug within the boundary.
    pub slug: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Optional credential-free HTTPS Git URL (INV-34).
    pub repo_url: Option<String>,
    /// Default tracked branch.
    pub default_branch: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
    /// Archive timestamp, if archived.
    pub archived_at: Option<UtcTimestamp>,
}

/// Quality profile defining ruleset thresholds (P1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityProfileRecord {
    /// Profile identifier (`qpr-…`).
    pub id: QualityProfileId,
    /// Unique profile name within boundary.
    pub name: String,
    /// Canonical JSON rule definitions.
    pub rules_jcs: String,
    /// SHA-256 hash of `rules_jcs`.
    pub rules_sha256: Digest32,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Immutable branch-scoped project snapshot (P1.5, C5-C7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSnapshotRecord {
    /// Snapshot identifier (`snp-…`).
    pub id: ProjectSnapshotId,
    /// Owning project.
    pub project: ProjectId,
    /// Branch name.
    pub branch: String,
    /// Commit SHA or deterministic tree digest string.
    pub commit_sha: String,
    /// `full-baseline` or `changed-lines` (`changed-lines` never replaces baseline).
    pub kind: String,
    /// Optional quality profile used.
    pub quality_profile: Option<QualityProfileId>,
    /// Deterministic quality rating (`A`..`E`).
    pub rating: QualityRating,
    /// Informational SBOM quality score (`0..=100`, never blocks CI gate).
    pub sbom_quality_score: u8,
    /// Coverage status (`complete` or `partial`).
    pub coverage_status: CoverageStatus,
    /// Canonical JSON summary.
    pub summary_jcs: String,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Quality metric row attached to a snapshot (P1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityMeasureRecord {
    /// Snapshot identifier.
    pub snapshot: ProjectSnapshotId,
    /// Metric key (e.g. `sast.high`, `secrets.count`, `coverage.gaps`).
    pub metric_key: String,
    /// Integer metric value.
    pub metric_value: i64,
    /// Optional rating letter (`A`..`E`).
    pub rating: Option<String>,
}

/// Redacted secret detection fingerprint (INV-31, never stores plaintext secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFingerprintRecord {
    /// Row identifier.
    pub id: String,
    /// Optional project ID.
    pub project: Option<ProjectId>,
    /// Optional engagement ID.
    pub engagement: Option<EngagementId>,
    /// Detection rule ID.
    pub rule_id: String,
    /// Domain-separated SHA-256 fingerprint of the secret.
    pub fingerprint_sha256: Digest32,
    /// Relative POSIX path.
    pub rel_path: String,
    /// 1-indexed line number.
    pub line_no: u32,
    /// Masked redacted preview.
    pub redacted_preview: String,
    /// Detection timestamp.
    pub detected_at: UtcTimestamp,
}

/// SPDX licence risk finding for an inventoried component (P1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenceFindingRecord {
    /// Row identifier.
    pub id: String,
    /// Associated scan run identifier.
    pub scan_run: ScanRunId,
    /// Component PURL string.
    pub purl: String,
    /// SPDX licence identifier or expression.
    pub spdx_licence: String,
    /// Risk category (`permissive`, `weak-copyleft`, `strong-copyleft`, `unknown`).
    pub risk_category: String,
    /// Source manifest path.
    pub source_path: String,
}

/// External SBOM import provenance row (P1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomImportRecord {
    /// Row identifier.
    pub id: String,
    /// Optional associated project.
    pub project: Option<ProjectId>,
    /// Format (`cyclonedx`, `spdx23`, `spdx301`).
    pub format: String,
    /// Spec version string.
    pub spec_version: String,
    /// SHA-256 digest of imported document bytes.
    pub doc_sha256: Digest32,
    /// Number of imported components.
    pub component_count: u64,
    /// Informational SBOM quality score (`0..=100`).
    pub sbom_quality_score: u8,
    /// Import timestamp.
    pub imported_at: UtcTimestamp,
}

/// Keep-and-flag finding suppression (INV-32: exempts CI gate exit 4 only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingSuppressionRecord {
    /// Suppression identifier (`sup-…`).
    pub id: SuppressionId,
    /// Target finding.
    pub finding: FindingId,
    /// Human-readable justification.
    pub reason: String,
    /// Principal creating suppression.
    pub created_by: PrincipalId,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
    /// Optional expiry timestamp.
    pub expires_at: Option<UtcTimestamp>,
    /// Optional revocation timestamp.
    pub revoked_at: Option<UtcTimestamp>,
}

/// Append-only reachability verdict with supersession/withdrawal (P1.6, INV-24..29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachabilityVerdictRecord {
    /// Verdict identifier (`rch-…`).
    pub id: ReachabilityVerdictId,
    /// Target finding.
    pub finding: FindingId,
    /// Package PURL string.
    pub purl: String,
    /// Verdict status (`reachable`, `not-reachable`, `undecided`, `withdrawn`).
    pub status: ReachabilityVerdictStatus,
    /// Optional machine-readable undecided reason.
    pub undecided_reason: Option<UndecidedReason>,
    /// Optional supporting evidence SHA-256.
    pub evidence_sha256: Option<Digest32>,
    /// Complete cache key SHA-256.
    pub cache_key_sha256: Digest32,
    /// Previous verdict superseded by this record, if any (INV-26).
    pub supersedes_id: Option<ReachabilityVerdictId>,
    /// Withdrawal reason, when status is `withdrawn` (INV-27).
    pub withdrawn_reason: Option<String>,
    /// Actor recording or withdrawing the verdict.
    pub recorded_by: PrincipalId,
    /// Timestamp.
    pub recorded_at: UtcTimestamp,
}

/// Cached reachability analysis result keyed by complete input digest (P1.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachabilityCacheRecord {
    /// Complete canonical cache key digest.
    pub cache_key_sha256: Digest32,
    /// Verdict status (`reachable`, `not-reachable`, `undecided`).
    pub status: ReachabilityVerdictStatus,
    /// Optional undecided reason.
    pub undecided_reason: Option<UndecidedReason>,
    /// Canonical JSON explanation details.
    pub detail_jcs: String,
    /// Analyzer engine version string.
    pub engine_version: String,
    /// Computation timestamp.
    pub computed_at: UtcTimestamp,
}

/// Bounded typed claim record (P1.7, INV-42..45).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRecord {
    /// Claim identifier (`clm-…`).
    pub id: ClaimId,
    /// Pinned engagement identifier.
    pub engagement: EngagementId,
    /// Closed claim kind name.
    pub kind: String,
    /// Claim confidence class (`standard`, `proof`, `deterministic-proof`).
    pub claim_class: ClaimClass,
    /// Canonical JSON payload (`ClaimPayload`).
    pub payload_jcs: String,
    /// Proposing principal.
    pub proposer: PrincipalId,
    /// Whether the proposer was a machine/AI actor.
    pub proposer_is_machine: bool,
    /// Lifecycle status (`proposed`, `verified`, `rejected`, `confirmed`).
    pub status: ClaimStatus,
    /// Creation timestamp.
    pub created_at: UtcTimestamp,
}

/// Append-only claim verdict record stamping the applied threshold (INV-43..44).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimVerdictRecord {
    /// Claim identifier.
    pub claim: ClaimId,
    /// 1-based sequence number per claim.
    pub seq: u64,
    /// Distinct verifier/confirmer principal.
    pub verifier: PrincipalId,
    /// Decision (`verified`, `rejected`, `confirmed`).
    pub decision: ClaimStatus,
    /// Confidence in basis points (`0..=10000`).
    pub confidence_bps: u16,
    /// Applied threshold bar at decision time (`0..=9900`, non-retroactive).
    pub applied_threshold_bps: u16,
    /// Verification rationale.
    pub rationale: String,
    /// Decision timestamp.
    pub decided_at: UtcTimestamp,
}

/// Audited change to deployment confidence bars (INV-44).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidenceBarAuditRecord {
    /// 1-based sequence number per boundary.
    pub seq: u64,
    /// Standard bar (`7500..=9900`).
    pub standard_bps: u16,
    /// Proof bar (`9500..=9900`).
    pub proof_bps: u16,
    /// Deterministic proof bar (`9900`).
    pub deterministic_bps: u16,
    /// Administrator making the change.
    pub changed_by: PrincipalId,
    /// Reason for raising bars.
    pub reason: String,
    /// Timestamp.
    pub changed_at: UtcTimestamp,
}

/// Deterministic anchored SLA state for a finding (P1.8, INV-61..63).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaStateRecord {
    /// Finding identifier.
    pub finding: FindingId,
    /// Bounded deterministic SLA score (`0..=100`).
    pub score: u8,
    /// Fixed tier mapped from score or escalated override.
    pub tier: SlaTier,
    /// Original detection timestamp anchor (never moves later).
    pub anchor_detected_at: UtcTimestamp,
    /// Effective deadline (escalation-only).
    pub deadline_at: UtcTimestamp,
    /// Principal who escalated the tier, if overridden.
    pub overridden_by: Option<PrincipalId>,
    /// Override reason, if overridden.
    pub override_reason: Option<String>,
    /// Last update timestamp.
    pub updated_at: UtcTimestamp,
}

/// Governed self-expiring accepted risk record (P1.8, INV-64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAcceptanceRecord {
    /// Identifier (`rac-…`).
    pub id: RiskAcceptanceId,
    /// Finding identifier.
    pub finding: FindingId,
    /// Human owner principal accepting the risk.
    pub owner: PrincipalId,
    /// Justification.
    pub reason: String,
    /// Compensating control description.
    pub compensating_control: String,
    /// Acceptance timestamp.
    pub accepted_at: UtcTimestamp,
    /// Strictly future expiry timestamp.
    pub expires_at: UtcTimestamp,
    /// Set automatically once expired and reopened.
    pub expired_at: Option<UtcTimestamp>,
}

/// Deterministic rendered report metadata record (P1.8, INV-53..54).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedReportRecord {
    /// Identifier (`rpt-…`).
    pub id: ReportId,
    /// Source engagement.
    pub engagement: EngagementId,
    /// Format (`html`, `md`, `json`).
    pub format: String,
    /// Locale tag (e.g. `en-US`, `vi-VN`).
    pub locale: String,
    /// Fixed UTC offset (e.g. `+00:00`, `+07:00`).
    pub tz_offset: String,
    /// SHA-256 digest of rendered report bytes.
    pub content_sha256: Digest32,
    /// Publishable finding count included.
    pub finding_count: u64,
    /// Verified local-sealed exhibit count included.
    pub exhibit_count: u64,
    /// Principal rendering the report.
    pub rendered_by: PrincipalId,
    /// Render timestamp.
    pub rendered_at: UtcTimestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_names_round_trip() {
        fn check<T: Copy + PartialEq + std::fmt::Debug>(
            all: &[T],
            as_str: fn(T) -> &'static str,
            parse: fn(&str) -> Option<T>,
        ) {
            for value in all {
                assert_eq!(parse(as_str(*value)), Some(*value));
            }
            assert_eq!(parse("no-such-name"), None);
        }
        check(
            PrincipalKind::ALL,
            PrincipalKind::as_str,
            PrincipalKind::parse,
        );
        check(
            CredentialKind::ALL,
            CredentialKind::as_str,
            CredentialKind::parse,
        );
        check(Role::ALL, Role::as_str, Role::parse);
        check(ScanStatus::ALL, ScanStatus::as_str, ScanStatus::parse);
        check(
            CoverageStatus::ALL,
            CoverageStatus::as_str,
            CoverageStatus::parse,
        );
        check(MatchStatus::ALL, MatchStatus::as_str, MatchStatus::parse);
        check(
            AdvisorySourceKind::ALL,
            AdvisorySourceKind::as_str,
            AdvisorySourceKind::parse,
        );
        check(SourceState::ALL, SourceState::as_str, SourceState::parse);
        check(SyncStatus::ALL, SyncStatus::as_str, SyncStatus::parse);
        check(JobKind::ALL, JobKind::as_str, JobKind::parse);
        check(JobState::ALL, JobState::as_str, JobState::parse);
    }
}
