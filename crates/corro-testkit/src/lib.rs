//! Shared test helpers: timestamps and a settable clock. Only ever a dev-dependency.

use std::sync::atomic::{AtomicI64, Ordering};

use corro_model::{Clock, TimeError, UtcTimestamp};

/// The timestamp `seconds` after the Unix epoch. Panics outside the supported range (tests only).
pub fn at_seconds(seconds: i64) -> UtcTimestamp {
    match seconds
        .checked_mul(1_000_000)
        .map(UtcTimestamp::from_unix_micros)
    {
        Some(Ok(timestamp)) => timestamp,
        _ => panic!("test timestamp {seconds}s is out of range"),
    }
}

/// A clock that returns a settable instant.
#[derive(Debug)]
pub struct FixedClock {
    micros: AtomicI64,
}

impl FixedClock {
    /// A clock stopped at `seconds` after the Unix epoch.
    pub fn at_seconds(seconds: i64) -> Self {
        Self {
            micros: AtomicI64::new(at_seconds(seconds).unix_micros()),
        }
    }

    /// Moves the clock forward (or backward when negative).
    pub fn advance_seconds(&self, seconds: i64) {
        self.micros.fetch_add(seconds * 1_000_000, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Result<UtcTimestamp, TimeError> {
        UtcTimestamp::from_unix_micros(self.micros.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_advances_only_when_told() {
        let clock = FixedClock::at_seconds(10);
        assert_eq!(clock.now(), Ok(at_seconds(10)));
        clock.advance_seconds(5);
        assert_eq!(clock.now(), Ok(at_seconds(15)));
    }
}
