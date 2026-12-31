//! Stored records of the P0 data model (plan §3.1). Every record belongs to
//! exactly one boundary; the boundary is passed separately to every store call.

use corro_model::{
    Blake3Digest, Digest32, EngagementId, EngagementStatus, EpssPcm, FindingId, JobId, PrincipalId,
    Purl, RetentionClass, ScanRunId, SyncRunId, UtcTimestamp,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingUpsert {
    /// Identifier, derived from the engagement and the dedup key.
    pub id: FindingId,
    /// Dedup key.
    pub dedup_key: String,
    /// Kind, `dependency` in P0.
    pub kind: String,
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
    /// Triage status; `new` in P0.
    pub status: String,
    /// First run that found it.
    pub first_seen_run: ScanRunId,
    /// Last run that found it.
    pub last_seen_run: ScanRunId,
    /// Version for optimistic concurrency.
    pub version: u64,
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
