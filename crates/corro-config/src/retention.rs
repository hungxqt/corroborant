//! Retention per data class (`[retention]`).
//!
//! Each class has a floor, which is also its default. A configured duration at
//! or above the floor is always accepted. A shorter one takes effect only when
//! a signed retention policy (M8, domain `corro.retention-policy.v1`) allows
//! it; otherwise it is a fatal configuration error (exit code 2). The policy
//! lives in the store, so the check runs after the store is open: the
//! durations in force are only reachable through [`RetentionSettings::approve`].

use std::collections::BTreeMap;

use corro_model::{CanonDuration, RetentionClass};

use crate::ConfigError;

/// Classes with a configurable duration in P0, with their `[retention]` keys.
pub const CONFIGURABLE: [(RetentionClass, &str); 4] = [
    (RetentionClass::RawOutput, "raw_output"),
    (RetentionClass::FindingHistory, "finding_history"),
    (RetentionClass::Custody, "custody"),
    (RetentionClass::OperationalLog, "operational_log"),
];

/// The floor (and default) of a class; `None` for classes without a duration in P0.
///
/// `finding-history` counts from the archiving of the engagement.
pub const fn floor(class: RetentionClass) -> Option<CanonDuration> {
    match class {
        RetentionClass::RawOutput | RetentionClass::OperationalLog => {
            Some(CanonDuration::from_days(30))
        }
        RetentionClass::FindingHistory => Some(CanonDuration::from_days(730)),
        RetentionClass::Custody => Some(CanonDuration::from_days(7 * 365)),
        RetentionClass::SecretFingerprint | RetentionClass::OffensiveCapture => None,
    }
}

/// The `[retention]` key of a configurable class.
pub fn key(class: RetentionClass) -> Option<&'static str> {
    CONFIGURABLE
        .iter()
        .find(|(candidate, _)| *candidate == class)
        .map(|(_, key)| *key)
}

/// A configured duration shorter than its class floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortening {
    /// The class.
    pub class: RetentionClass,
    /// The configured duration.
    pub configured: CanonDuration,
    /// The class floor.
    pub floor: CanonDuration,
}

/// Retention as configured, before shortenings are approved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionSettings {
    configured: BTreeMap<RetentionClass, CanonDuration>,
}

impl RetentionSettings {
    pub(crate) fn from_raw(configured: BTreeMap<RetentionClass, CanonDuration>) -> Self {
        Self { configured }
    }

    /// The duration written in the file for `class`, if any.
    pub fn configured(&self, class: RetentionClass) -> Option<CanonDuration> {
        self.configured.get(&class).copied()
    }

    /// Every configured duration below its floor, in class order.
    pub fn shortenings(&self) -> Vec<Shortening> {
        self.configured
            .iter()
            .filter_map(|(class, configured)| {
                floor(*class)
                    .filter(|floor| configured.seconds() < floor.seconds())
                    .map(|floor| Shortening {
                        class: *class,
                        configured: *configured,
                        floor,
                    })
            })
            .collect()
    }

    /// The durations in force, once every shortening is allowed by `policy_allows`, which
    /// answers from the verified signed retention policy (M8). The first shortening it does
    /// not allow is a fatal error.
    pub fn approve(
        &self,
        policy_allows: impl Fn(&Shortening) -> bool,
    ) -> Result<Retention, ConfigError> {
        if let Some(refused) = self.shortenings().into_iter().find(|s| !policy_allows(s)) {
            return Err(ConfigError::RetentionBelowFloor {
                key: key(refused.class).unwrap_or("?"),
                class: refused.class,
                configured: refused.configured,
                floor: refused.floor,
            });
        }
        Ok(Retention {
            configured: self.configured.clone(),
        })
    }
}

/// Retention in force: floors, lengthened or (with a signed policy) shortened by the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    configured: BTreeMap<RetentionClass, CanonDuration>,
}

impl Retention {
    /// The duration in force for `class`; `None` for classes without a duration in P0.
    pub fn duration(&self, class: RetentionClass) -> Option<CanonDuration> {
        self.configured
            .get(&class)
            .copied()
            .or_else(|| floor(class))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(entries: &[(RetentionClass, u32)]) -> RetentionSettings {
        RetentionSettings::from_raw(
            entries
                .iter()
                .map(|(class, days)| (*class, CanonDuration::from_days(*days)))
                .collect(),
        )
    }

    #[test]
    fn floors_are_the_defaults() {
        let retention = settings(&[]).approve(|_| false).unwrap();
        assert_eq!(
            retention.duration(RetentionClass::RawOutput),
            Some(CanonDuration::from_days(30))
        );
        assert_eq!(
            retention.duration(RetentionClass::Custody),
            Some(CanonDuration::from_days(2555))
        );
        assert_eq!(retention.duration(RetentionClass::SecretFingerprint), None);
    }

    #[test]
    fn longer_than_the_floor_is_always_accepted() {
        let retention = settings(&[(RetentionClass::RawOutput, 90)])
            .approve(|_| false)
            .unwrap();
        assert_eq!(
            retention.duration(RetentionClass::RawOutput),
            Some(CanonDuration::from_days(90))
        );
    }

    #[test]
    fn shorter_than_the_floor_needs_the_signed_policy() {
        let shortened = settings(&[(RetentionClass::RawOutput, 7)]);
        assert_eq!(
            shortened.approve(|_| false),
            Err(ConfigError::RetentionBelowFloor {
                key: "raw_output",
                class: RetentionClass::RawOutput,
                configured: CanonDuration::from_days(7),
                floor: CanonDuration::from_days(30),
            })
        );
        let retention = shortened
            .approve(|s| s.class == RetentionClass::RawOutput)
            .unwrap();
        assert_eq!(
            retention.duration(RetentionClass::RawOutput),
            Some(CanonDuration::from_days(7))
        );
    }
}
