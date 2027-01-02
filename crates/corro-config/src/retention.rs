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

/// Extra P1.10 retention keys governed by [`RetentionClass::RawOutput`] signed policies.
pub const EXTRA_CONFIGURABLE: [(&str, u32); 3] = [
    ("tool_log", 30),
    ("raw_output_server", 90),
    ("tool_log_server", 90),
];

/// Returns the default floor for a P1.10 retention key.
pub const fn extra_floor(key: &str) -> Option<CanonDuration> {
    match key.as_bytes() {
        b"tool_log" => Some(CanonDuration::from_days(30)),
        b"raw_output_server" | b"tool_log_server" => Some(CanonDuration::from_days(90)),
        _ => None,
    }
}

/// Retention as configured, before shortenings are approved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionSettings {
    configured: BTreeMap<RetentionClass, CanonDuration>,
    extra: BTreeMap<&'static str, CanonDuration>,
}

impl RetentionSettings {
    pub(crate) fn from_raw_with_extra(
        configured: BTreeMap<RetentionClass, CanonDuration>,
        extra: BTreeMap<&'static str, CanonDuration>,
    ) -> Self {
        Self { configured, extra }
    }

    /// The duration written in the file for `class`, if any.
    pub fn configured(&self, class: RetentionClass) -> Option<CanonDuration> {
        self.configured.get(&class).copied()
    }

    /// The duration written in the file for a P1.10 key (`tool_log`, `raw_output_server`, `tool_log_server`).
    pub fn configured_extra(&self, key: &str) -> Option<CanonDuration> {
        self.extra.get(key).copied()
    }

    fn extra_shortenings(&self) -> Vec<(&'static str, Shortening)> {
        self.extra
            .iter()
            .filter_map(|(name, configured)| {
                extra_floor(name)
                    .filter(|floor| configured.seconds() < floor.seconds())
                    .map(|floor| {
                        (
                            *name,
                            Shortening {
                                class: RetentionClass::RawOutput,
                                configured: *configured,
                                floor,
                            },
                        )
                    })
            })
            .collect()
    }

    /// Every configured duration below its floor, in class order (including P1.10 keys).
    pub fn shortenings(&self) -> Vec<Shortening> {
        let mut out: Vec<Shortening> = self
            .configured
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
            .collect();
        out.extend(self.extra_shortenings().into_iter().map(|(_, s)| s));
        out
    }

    /// The durations in force, once every shortening is allowed by `policy_allows`, which
    /// answers from the verified signed retention policy (M8). The first shortening it does
    /// not allow is a fatal error.
    pub fn approve(
        &self,
        policy_allows: impl Fn(&Shortening) -> bool,
    ) -> Result<Retention, ConfigError> {
        for (class_shortening_key, s) in self
            .configured
            .iter()
            .filter_map(|(class, configured)| {
                floor(*class)
                    .filter(|floor| configured.seconds() < floor.seconds())
                    .map(|floor| {
                        (
                            key(*class).unwrap_or("?"),
                            Shortening {
                                class: *class,
                                configured: *configured,
                                floor,
                            },
                        )
                    })
            })
            .chain(self.extra_shortenings())
        {
            if !policy_allows(&s) {
                return Err(ConfigError::RetentionBelowFloor {
                    key: class_shortening_key,
                    class: s.class,
                    configured: s.configured,
                    floor: s.floor,
                });
            }
        }
        Ok(Retention {
            configured: self.configured.clone(),
            extra: self.extra.clone(),
        })
    }
}

/// Retention in force: floors, lengthened or (with a signed policy) shortened by the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    configured: BTreeMap<RetentionClass, CanonDuration>,
    extra: BTreeMap<&'static str, CanonDuration>,
}

impl Retention {
    /// The duration in force for `class`; `None` for classes without a duration in P0.
    pub fn duration(&self, class: RetentionClass) -> Option<CanonDuration> {
        self.configured
            .get(&class)
            .copied()
            .or_else(|| floor(class))
    }

    /// Effective local tool log retention (default floor `P30D`).
    pub fn tool_log(&self) -> CanonDuration {
        self.extra
            .get("tool_log")
            .copied()
            .unwrap_or(CanonDuration::from_days(30))
    }

    /// Effective server raw scan output retention (default floor `P90D`).
    pub fn raw_output_server(&self) -> CanonDuration {
        self.extra
            .get("raw_output_server")
            .copied()
            .unwrap_or(CanonDuration::from_days(90))
    }

    /// Effective server tool log retention (default floor `P90D`).
    pub fn tool_log_server(&self) -> CanonDuration {
        self.extra
            .get("tool_log_server")
            .copied()
            .unwrap_or(CanonDuration::from_days(90))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(entries: &[(RetentionClass, u32)]) -> RetentionSettings {
        RetentionSettings::from_raw_with_extra(
            entries
                .iter()
                .map(|(class, days)| (*class, CanonDuration::from_days(*days)))
                .collect(),
            BTreeMap::new(),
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
