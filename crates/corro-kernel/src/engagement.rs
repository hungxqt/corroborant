//! Engagement lifecycle rules (INV-4).

use corro_model::EngagementStatus;

/// Only draft and active engagements may execute tools (INV-4).
pub const fn can_execute(status: EngagementStatus) -> bool {
    matches!(status, EngagementStatus::Draft | EngagementStatus::Active)
}

/// Result of a requested status change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The status changes.
    Changed {
        /// Previous status.
        from: EngagementStatus,
        /// New status.
        to: EngagementStatus,
    },
    /// The engagement already has that status; nothing changes and nothing is audited.
    Unchanged,
}

/// A status change outside the lifecycle graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("engagement cannot move from {from:?} to {to:?}")]
pub struct TransitionError {
    /// Current status.
    pub from: EngagementStatus,
    /// Requested status.
    pub to: EngagementStatus,
}

/// draft -> active -> completed -> archived, with direct moves to archived; archived is terminal.
pub fn transition(
    from: EngagementStatus,
    to: EngagementStatus,
) -> Result<Transition, TransitionError> {
    use EngagementStatus::{Active, Archived, Completed, Draft};
    if from == to {
        return Ok(Transition::Unchanged);
    }
    let allowed = matches!(
        (from, to),
        (Draft, Active) | (Active, Completed) | (Draft | Active | Completed, Archived)
    );
    if allowed {
        Ok(Transition::Changed { from, to })
    } else {
        Err(TransitionError { from, to })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_graph_matches_inv_4() {
        use EngagementStatus::{Active, Archived, Completed, Draft};
        let allowed = [
            (Draft, Active),
            (Active, Completed),
            (Draft, Archived),
            (Active, Archived),
            (Completed, Archived),
        ];
        for from in EngagementStatus::ALL {
            for to in EngagementStatus::ALL {
                let result = transition(from, to);
                if from == to {
                    assert_eq!(result, Ok(Transition::Unchanged));
                } else if allowed.contains(&(from, to)) {
                    assert_eq!(result, Ok(Transition::Changed { from, to }));
                } else {
                    assert_eq!(result, Err(TransitionError { from, to }));
                }
            }
        }
        assert!(can_execute(Draft) && can_execute(Active));
        assert!(!can_execute(Completed) && !can_execute(Archived));
    }
}
