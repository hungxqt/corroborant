//! Deterministic, typed identifiers.
//!
//! An identifier is `<prefix>-<32 lowercase hex>`: the first 128 bits of the
//! framed SHA-256 of the canonical JSON of its natural key (INV-99, INV-105).

use std::fmt;

use serde::Serialize;

use crate::canon::{CanonError, to_canonical_bytes};
use crate::hash::{HashDomain, domains, framed_sha256};

/// Errors raised when deriving or parsing identifiers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The natural key could not be canonicalised.
    #[error("natural key is not canonical JSON: {0}")]
    Canon(#[from] CanonError),
    /// The text is not `<prefix>-<32 lowercase hex>`.
    #[error("malformed identifier {text:?}, expected prefix {prefix:?}")]
    Malformed {
        /// The rejected text.
        text: String,
        /// The expected prefix.
        prefix: &'static str,
    },
}

fn format_id(prefix: &str, domain: HashDomain, canonical: &[u8]) -> String {
    let hex = framed_sha256(domain, canonical).to_hex();
    format!("{prefix}-{}", &hex[..32])
}

fn is_well_formed(prefix: &str, text: &str) -> bool {
    match text
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
    {
        Some(hex) => {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

macro_rules! typed_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, $domain:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Text prefix of this identifier kind.
            pub const PREFIX: &'static str = $prefix;

            /// Derives the identifier from its natural key.
            pub fn derive<K: Serialize + ?Sized>(natural_key: &K) -> Result<Self, IdError> {
                let canonical = to_canonical_bytes(natural_key)?;
                Ok(Self(format_id($prefix, $domain, &canonical)))
            }

            /// Parses and validates the text form.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                if is_well_formed($prefix, text) {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(IdError::Malformed {
                        text: text.to_owned(),
                        prefix: $prefix,
                    })
                }
            }

            /// The text form.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

typed_id!(
    /// Identifier of an isolation boundary (`bnd-…`).
    BoundaryId,
    "bnd",
    domains::ID_BOUNDARY
);

typed_id!(
    /// Identifier of a principal (`prn-…`).
    PrincipalId,
    "prn",
    domains::ID_PRINCIPAL
);

typed_id!(
    /// Identifier of an engagement (`eng-…`).
    EngagementId,
    "eng",
    domains::ID_ENGAGEMENT
);

typed_id!(
    /// Identifier of a scan run (`run-…`), keyed by `{"engagement","ordinal"}`.
    ScanRunId,
    "run",
    domains::ID_SCAN_RUN
);

typed_id!(
    /// Identifier of a job (`job-…`), keyed by `{"boundary","kind","idempotency_key"}`.
    JobId,
    "job",
    domains::ID_JOB
);

typed_id!(
    /// Identifier of an advisory sync run (`syn-…`), keyed by `{"boundary","source","input_sha256"}`.
    SyncRunId,
    "syn",
    domains::ID_SYNC_RUN
);

typed_id!(
    /// Identifier of a finding (`fnd-…`), keyed by `{"engagement","dedup_key"}`.
    FindingId,
    "fnd",
    domains::ID_FINDING
);

typed_id!(
    /// Identifier of a finding comment (`cmt-…`).
    FindingCommentId,
    "cmt",
    domains::ID_FINDING_COMMENT
);

typed_id!(
    /// Identifier of a finding re-test record (`rts-…`).
    FindingRetestId,
    "rts",
    domains::ID_FINDING_RETEST
);

typed_id!(
    /// Identifier of a claim (`clm-…`).
    ClaimId,
    "clm",
    domains::ID_CLAIM
);

typed_id!(
    /// Identifier of an admin-linked OIDC subject (`oidc-…`).
    OidcLinkId,
    "oidc",
    domains::ID_OIDC_LINK
);

typed_id!(
    /// Identifier of a signed sync event (`sev-…`).
    SyncEventId,
    "sev",
    domains::ID_SYNC_EVENT
);

typed_id!(
    /// Identifier of a long-lived project (`prj-…`, P1.5, INV-33).
    ProjectId,
    "prj",
    domains::ID_PROJECT
);

typed_id!(
    /// Identifier of an immutable project snapshot (`snp-…`, P1.5).
    ProjectSnapshotId,
    "snp",
    domains::ID_PROJECT_SNAPSHOT
);

typed_id!(
    /// Identifier of a quality profile (`qpr-…`, P1.5).
    QualityProfileId,
    "qpr",
    domains::ID_QUALITY_PROFILE
);

typed_id!(
    /// Identifier of a finding suppression (`sup-…`, P1.5, INV-32).
    SuppressionId,
    "sup",
    domains::ID_SUPPRESSION
);

typed_id!(
    /// Identifier of a reachability verdict (`rch-…`, P1.6).
    ReachabilityVerdictId,
    "rch",
    domains::ID_REACHABILITY_VERDICT
);

typed_id!(
    /// Identifier of a rendered deterministic report (`rpt-…`, P1.8).
    ReportId,
    "rpt",
    domains::ID_REPORT
);

typed_id!(
    /// Identifier of a governed risk acceptance (`rac-…`, P1.8, INV-64).
    RiskAcceptanceId,
    "rac",
    domains::ID_RISK_ACCEPTANCE
);

typed_id!(
    /// Identifier of a signed advisory retraction (`art-…`, P2.1, INV-19).
    AdvisoryRetractionId,
    "art",
    domains::ID_ADVISORY_RETRACTION
);

typed_id!(
    /// Identifier of an advisory hit (`hit-…`, P2.1, C4).
    AdvisoryHitId,
    "hit",
    domains::ID_ADVISORY_HIT
);

typed_id!(
    /// Identifier of a re-test campaign (`cmp-…`, P2.2, C13).
    CampaignId,
    "cmp",
    domains::ID_CAMPAIGN
);

typed_id!(
    /// Identifier of a sealed campaign snapshot (`csp-…`, P2.2, INV-56).
    CampaignSnapshotId,
    "csp",
    domains::ID_CAMPAIGN_SNAPSHOT
);

typed_id!(
    /// Identifier of a campaign delta (`cdl-…`, P2.2, INV-57).
    CampaignDeltaId,
    "cdl",
    domains::ID_CAMPAIGN_DELTA
);

typed_id!(
    /// Identifier of a campaign sign-off (`csg-…`, P2.2, INV-58).
    CampaignSignoffId,
    "csg",
    domains::ID_CAMPAIGN_SIGNOFF
);

typed_id!(
    /// Identifier of a bounded human finding mention (`mnt-…`, P2.3, INV-41).
    FindingMentionId,
    "mnt",
    domains::ID_MENTION
);

typed_id!(
    /// Identifier of a transactional outbox event (`obx-…`, P2.3, INV-85).
    OutboxEventId,
    "obx",
    domains::ID_OUTBOX_EVENT
);

typed_id!(
    /// Identifier of an outbound publish destination (`dst-…`, P2.3, INV-88).
    PublishDestinationId,
    "dst",
    domains::ID_PUBLISH_DEST
);

typed_id!(
    /// Identifier of a durable remote-write journal entry (`rwj-…`, P2.3, INV-87).
    RemoteWriteId,
    "rwj",
    domains::ID_REMOTE_WRITE
);

typed_id!(
    /// Identifier of an abstract defensive governance policy entry (`gpl-…`, P3.1).
    GovPolicyId,
    "gpl",
    domains::ID_GOV_POLICY
);

typed_id!(
    /// Identifier of a versioned legal template (`ltp-…`, P3.1, INV-71).
    LegalTemplateId,
    "ltp",
    domains::ID_LEGAL_TEMPLATE
);

typed_id!(
    /// Identifier of a legal sign-off record (`lsg-…`, P3.1, INV-71).
    LegalSignoffId,
    "lsg",
    domains::ID_LEGAL_SIGNOFF
);

typed_id!(
    /// Identifier of a clearance record (`clr-…`, P3.1).
    ClearanceId,
    "clr",
    domains::ID_CLEARANCE
);

typed_id!(
    /// Identifier of a governance proposal (`gpr-…`, P3.1).
    GovProposalId,
    "gpr",
    domains::ID_GOV_PROPOSAL
);

typed_id!(
    /// Identifier of a single-use human governance approval (`gap-…`, P3.1, INV-67).
    GovApprovalId,
    "gap",
    domains::ID_GOV_APPROVAL
);

typed_id!(
    /// Identifier of a kill-switch halt event (`hlt-…`, P3.1, R-7).
    HaltEventId,
    "hlt",
    domains::ID_HALT_EVENT
);

typed_id!(
    /// Identifier of a governed monotonic resume authorization (`rsm-…`, P3.1, R-7).
    ResumeAuthId,
    "rsm",
    domains::ID_RESUME_AUTH
);

typed_id!(
    /// Identifier of an offline synthetic simulation run (`sim-…`, P3.2, R-18).
    SimulationRunId,
    "sim",
    domains::ID_SIM_RUN
);

typed_id!(
    /// Identifier of an offline synthetic simulation event (`sev-…`, P3.2, R-18).
    SimulationEventId,
    "sev",
    domains::ID_SIM_EVENT
);

typed_id!(
    /// Identifier of an enrolled fleet agent (`agt-…`, P4.1, INV-75).
    AgentId,
    "agt",
    domains::ID_AGENT
);

typed_id!(
    /// Identifier of a one-time agent enrollment token (`etk-…`, P4.1, INV-75).
    EnrollTokenId,
    "etk",
    domains::ID_ENROLL_TOKEN
);

typed_id!(
    /// Identifier of an agent certificate revocation (`crv-…`, P4.1, INV-75).
    CertRevocationId,
    "crv",
    domains::ID_CERT_REVOCATION
);

typed_id!(
    /// Identifier of a signed agent telemetry envelope (`tel-…`, P4.1, INV-76).
    AgentTelemetryId,
    "tel",
    domains::ID_AGENT_TELEMETRY
);

typed_id!(
    /// Identifier of a signed update manifest (`umf-…`, P4.1, INV-77).
    UpdateManifestId,
    "umf",
    domains::ID_UPDATE_MANIFEST
);

typed_id!(
    /// Identifier of a staged canary rollout plan (`rol-…`, P4.1, INV-77).
    RolloutPlanId,
    "rol",
    domains::ID_ROLLOUT_PLAN
);

typed_id!(
    /// Identifier of a custody-sealed runtime detection (`det-…`, P4.2, INV-78).
    DetectionId,
    "det",
    domains::ID_DETECTION
);

typed_id!(
    /// Identifier of an event-sourced incident (`inc-…`, P4.2, C18).
    IncidentId,
    "inc",
    domains::ID_INCIDENT
);

typed_id!(
    /// Identifier of an incident lifecycle event (`iev-…`, P4.2, C18).
    IncidentEventId,
    "iev",
    domains::ID_INCIDENT_EVENT
);

typed_id!(
    /// Identifier of a governed defensive response operation (`rop-…`, P4.3, C19).
    ResponseOpId,
    "rop",
    domains::ID_RESPONSE_OP
);

typed_id!(
    /// Identifier of a response journal step (`rjn-…`, P4.3, INV-82).
    ResponseJournalId,
    "rjn",
    domains::ID_RESPONSE_JOURNAL
);

typed_id!(
    /// Identifier of a response halt fence epoch (`rhf-…`, P4.3, INV-83).
    ResponseHaltId,
    "rhf",
    domains::ID_RESPONSE_HALT
);

typed_id!(
    /// Identifier of a cloud posture snapshot (`csn-…`, P4.4, C20).
    CloudSnapshotId,
    "csn",
    domains::ID_CLOUD_SNAPSHOT
);

typed_id!(
    /// Identifier of a cloud posture evaluation result (`cpr-…`, P4.4, INV-84).
    CloudPostureId,
    "cpr",
    domains::ID_CLOUD_POSTURE
);

typed_id!(
    /// Identifier of a projection-only erasure record (`ers-…`, P4.5, INV-92).
    ErasureId,
    "ers",
    domains::ID_ERASURE
);

typed_id!(
    /// Identifier of a governed data export job (`dex-…`, P4.5, C24).
    DataExportId,
    "dex",
    domains::ID_DATA_EXPORT
);

typed_id!(
    /// Identifier of a signed whole-chain expiry tombstone (`ctb-…`, P4.5, INV-104).
    ChainTombstoneId,
    "ctb",
    domains::ID_CHAIN_TOMBSTONE
);

typed_id!(
    /// Identifier of a signed expiry checkpoint (`exc-…`, P4.5, INV-104).
    ExpiryCheckpointId,
    "exc",
    domains::ID_EXPIRY_CHECKPOINT
);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn engagement_id_matches_the_golden_vector() {
        let key = json!({
            "boundary": "bnd-00000000000000000000000000000000",
            "slug": "local-quickstart"
        });
        let id = EngagementId::derive(&key).unwrap();
        assert_eq!(id.as_str(), "eng-817aa4dbc2006a8f80e8250252e818e8");
    }

    #[test]
    fn derivation_ignores_member_order() {
        let a = BoundaryId::derive(&json!({"x": 1, "y": 2})).unwrap();
        let b = BoundaryId::derive(&json!({"y": 2, "x": 1})).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn parse_accepts_only_the_canonical_text_form() {
        assert!(BoundaryId::parse("bnd-00000000000000000000000000000000").is_ok());
        assert!(BoundaryId::parse("bnd-0000000000000000000000000000000A").is_err());
        assert!(BoundaryId::parse("eng-00000000000000000000000000000000").is_err());
        assert!(BoundaryId::parse("bnd-000").is_err());
    }
}
