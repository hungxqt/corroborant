//! Corroborant domain model and product-owned canonical encodings.
//!
//! Everything that is hashed, compared, de-duplicated or shown to a client is
//! encoded through this crate, so results do not depend on host, platform,
//! locale or run order (INV-99, R-16).

pub mod canon;
pub mod ecosystem;
pub mod engagement;
pub mod hash;
pub mod id;
pub mod time;

pub use canon::{CanonError, to_canonical_bytes, to_canonical_value_bytes};
pub use ecosystem::Ecosystem;
pub use engagement::EngagementStatus;
pub use hash::{Digest32, HashDomain, HashDomainError, framed_sha256, sha256};
pub use id::{BoundaryId, EngagementId, IdError, PrincipalId};
pub use time::{Clock, SystemClock, TimeError, UtcTimestamp};
