//! Leader-fenced fair boundary scheduling (`P2.4`, `R-9`, `INV-105`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::{AuditOutcome, BoundaryId, UtcTimestamp};
use corro_store::{SchedulerCursorRecord, Store, UnitOfWork, Write};

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p2::{P2Error, require_op};

/// Fenced leader identity checked atomically inside a store transaction (`INV-105`).
#[derive(Debug, Clone, Copy)]
pub struct LeaderFence<'a> {
    /// Logical lease name.
    pub lease_name: &'a str,
    /// Lease holder identifier.
    pub holder_id: &'a str,
    /// Expected monotonic fencing token.
    pub fencing_token: u64,
}

/// Advances the boundary's fair-scheduling cursor atomically under a leader lease fence (`R-9`, `INV-105`).
pub async fn advance_scheduler_cursor_fenced<S: Store>(
    store: &S,
    auth: &Authorized,
    fence: LeaderFence<'_>,
    now: UtcTimestamp,
) -> Result<SchedulerCursorRecord, P2Error> {
    require_op(auth, Operation::CredentialsManage)?;
    let next_count = store
        .scheduler_cursor(auth.boundary())
        .await?
        .map_or(1, |c| c.dispatch_count.saturating_add(1));
    let cursor = SchedulerCursorRecord {
        last_dispatched: now,
        dispatch_count: next_count,
    };
    let audit = AuditBuilder::new(
        auth.principal(),
        "scheduler.dispatch",
        auth.boundary().as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .detail("dispatch_count", next_count)
    .detail("fencing_token", fence.fencing_token)
    .build();
    store
        .commit(
            auth.boundary(),
            UnitOfWork::new()
                .with(Write::RequireLeaderFence {
                    lease_name: fence.lease_name.to_owned(),
                    holder_id: fence.holder_id.to_owned(),
                    fencing_token: fence.fencing_token,
                    now,
                })
                .with(Write::UpsertSchedulerCursor(cursor.clone())),
            audit,
        )
        .await?;
    Ok(cursor)
}

/// Selects the next boundary to dispatch fairly, independent of boundary ID order (`R-9`).
/// Always chooses the boundary with the lowest `(dispatch_count, last_dispatched)`.
pub fn select_fairest_boundary(
    candidates: &[(BoundaryId, Option<SchedulerCursorRecord>)],
) -> Option<&BoundaryId> {
    candidates
        .iter()
        .min_by(|a, b| {
            let ca = a.1.as_ref().map_or((0_u64, UtcTimestamp::EPOCH), |c| {
                (c.dispatch_count, c.last_dispatched)
            });
            let cb = b.1.as_ref().map_or((0_u64, UtcTimestamp::EPOCH), |c| {
                (c.dispatch_count, c.last_dispatched)
            });
            ca.cmp(&cb)
        })
        .map(|(id, _)| id)
}
