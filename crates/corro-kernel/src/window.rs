//! The single authorisation-window rule shared by every gate (INV-6, R-1).

use corro_model::UtcTimestamp;

use crate::refusal::RefusalReason;

/// Largest skew tolerance a deployment may configure, in seconds.
pub const MAX_SKEW_SECONDS: u32 = 300;

/// Clock-skew tolerance applied at bounded window edges and blackout edges; default 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct SkewTolerance(u32);

/// Invalid skew configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkewError {
    /// Above [`MAX_SKEW_SECONDS`].
    #[error("skew of {seconds}s exceeds the 300s cap")]
    AboveCap {
        /// The rejected value.
        seconds: u32,
    },
}

impl SkewTolerance {
    /// Validates a tolerance in seconds.
    pub fn new(seconds: u32) -> Result<Self, SkewError> {
        if seconds > MAX_SKEW_SECONDS {
            Err(SkewError::AboveCap { seconds })
        } else {
            Ok(Self(seconds))
        }
    }

    /// The tolerance in seconds.
    pub const fn seconds(self) -> u32 {
        self.0
    }
}

/// One edge of an authorisation window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowBound {
    /// A fixed instant.
    At(UtcTimestamp),
    /// Deliberately open; the policy must say `"open"` explicitly.
    Open,
}

/// Start (inclusive) and end (exclusive) of authorised execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationWindow {
    /// First authorised instant.
    pub start: WindowBound,
    /// First instant no longer authorised.
    pub end: WindowBound,
}

impl AuthorizationWindow {
    /// The one window rule: `start - skew <= now < end + skew`.
    pub fn check(&self, now: UtcTimestamp, skew: SkewTolerance) -> Result<(), RefusalReason> {
        let skew_seconds = i64::from(skew.seconds());
        if let WindowBound::At(start) = self.start {
            let earliest = start.checked_add_seconds(-skew_seconds).unwrap_or(start);
            if now < earliest {
                return Err(RefusalReason::WindowNotStarted);
            }
        }
        if let WindowBound::At(end) = self.end {
            let latest = end.checked_add_seconds(skew_seconds).unwrap_or(end);
            if now >= latest {
                return Err(RefusalReason::WindowEnded);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use corro_testkit::at_seconds as ts;

    use super::*;

    #[test]
    fn skew_widens_bounded_edges_and_open_edges_stay_open() {
        let skew = SkewTolerance::new(30).unwrap();
        let open_end = AuthorizationWindow {
            start: WindowBound::At(ts(1_000)),
            end: WindowBound::Open,
        };
        assert_eq!(
            open_end.check(ts(969), skew),
            Err(RefusalReason::WindowNotStarted)
        );
        assert_eq!(open_end.check(ts(970), skew), Ok(()));
        assert_eq!(open_end.check(ts(9_999_999), skew), Ok(()));

        let open_start = AuthorizationWindow {
            start: WindowBound::Open,
            end: WindowBound::At(ts(1_000)),
        };
        let none = SkewTolerance::default();
        assert_eq!(open_start.check(ts(999), none), Ok(()));
        assert_eq!(
            open_start.check(ts(1_000), none),
            Err(RefusalReason::WindowEnded)
        );
        assert_eq!(open_start.check(ts(1_029), skew), Ok(()));
        assert_eq!(
            open_start.check(ts(1_030), skew),
            Err(RefusalReason::WindowEnded)
        );
    }

    #[test]
    fn skew_above_the_cap_is_rejected() {
        assert_eq!(
            SkewTolerance::new(301),
            Err(SkewError::AboveCap { seconds: 301 })
        );
        assert_eq!(SkewTolerance::new(300).map(SkewTolerance::seconds), Ok(300));
    }
}
