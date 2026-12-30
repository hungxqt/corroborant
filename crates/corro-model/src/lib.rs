//! Corroborant domain model and product-owned canonical encodings.
//!
//! Everything that is hashed, compared, de-duplicated or shown to a client is
//! encoded through this crate, so results do not depend on host, platform,
//! locale or run order (INV-99, R-16).

pub mod canon;
pub mod chain;
pub mod duration;
pub mod ecosystem;
pub mod engagement;
pub mod hash;
pub mod id;
pub mod purl;
pub mod redact;
pub mod retention;
pub mod risk;
pub mod risk_order;
pub mod time;

pub use canon::{
    CanonError, from_slice_strict, to_canonical_bytes, to_canonical_value_bytes,
    value_from_slice_strict,
};
pub use chain::{
    AuditDraft, AuditLink, AuditOutcome, ChainError, ChainHead, EvidenceDraft, EvidenceLink,
};
pub use duration::{CanonDuration, DurationError};
pub use ecosystem::Ecosystem;
pub use engagement::EngagementStatus;
pub use hash::{
    Blake3Digest, Digest32, DigestParseError, HashDomain, HashDomainError, framed_sha256, sha256,
};
pub use id::{
    BoundaryId, EngagementId, FindingId, IdError, JobId, PrincipalId, ScanRunId, SyncRunId,
};
pub use purl::{Purl, PurlError};
pub use redact::{Redacted, redact_url};
pub use retention::RetentionClass;
pub use risk::{Criticality, CvssScore, EpssPcm, Exposure, Reachability, RiskError, Severity};
pub use time::{Clock, SystemClock, TimeError, UtcTimestamp};
