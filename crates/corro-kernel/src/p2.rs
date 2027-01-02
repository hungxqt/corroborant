//! Thin re-export façade for Phase P2 governed services, split by domain into
//! [`crate::advisory_intel`], [`crate::campaign`], [`crate::notifications`],
//! [`crate::publishing`], and [`crate::scheduler`].
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_store::StoreError;

use crate::authz::{Authorized, Operation};

/// Errors from Phase P2 governance services.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum P2Error {
    /// Wrong authorization operation presented.
    #[error("operation {found} is not authorized for {expected}")]
    WrongOperation {
        /// Expected op.
        expected: &'static str,
        /// Actual op.
        found: &'static str,
    },
    /// Referenced entity not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Invariant refused the operation.
    #[error("governance refused: {0}")]
    Refused(&'static str),
    /// Store failure.
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub(crate) fn require_op(auth: &Authorized, expected: Operation) -> Result<(), P2Error> {
    if auth.operation() != expected {
        return Err(P2Error::WrongOperation {
            expected: expected.name(),
            found: auth.operation().name(),
        });
    }
    Ok(())
}

pub use crate::advisory_intel::{
    SignedRetractionInput, apply_signed_retraction, record_advisory_hit, retraction_digest,
    upsert_sync_schedule,
};
pub use crate::campaign::{
    attach_retest_engagement, compute_and_store_delta, create_campaign, seal_campaign_snapshot,
    signoff_campaign,
};
pub use crate::notifications::{
    OutboxDeliveryUpdate, add_comment_with_mentions, emit_mandatory_custody_alert,
    record_outbox_delivery, set_notification_rule,
};
pub use crate::publishing::{
    queue_remote_write, register_publish_destination, transition_remote_write,
};
pub use crate::scheduler::{LeaderFence, advance_scheduler_cursor_fenced, select_fairest_boundary};
