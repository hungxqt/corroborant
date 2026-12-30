//! The admission token. Only the gate can construct it (INV-96).

use std::marker::PhantomData;

use corro_model::{EngagementId, UtcTimestamp};

use crate::action::Action;
use crate::scope::Target;

/// Proof that action `A` passed every gate step, including the audit of the allow.
///
/// Fields are private, the constructor is crate-private, and there is no
/// `Clone`, `Copy`, `Default` or `Deserialize`. A runner takes the permit by
/// value, so one permit authorises one run.
///
/// The public accessors compile:
///
/// ```
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn engagement_of(permit: &Permit<ScaAnalyze>) -> &corro_model::EngagementId {
///     permit.engagement()
/// }
/// fn target_of(permit: &Permit<ScaAnalyze>) -> &corro_kernel::scope::Target {
///     permit.target()
/// }
/// ```
///
/// A struct literal outside the kernel does not compile:
///
/// ```compile_fail
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn forge(
///     engagement: corro_model::EngagementId,
///     target: corro_kernel::scope::Target,
///     admitted_at: corro_model::UtcTimestamp,
/// ) -> Permit<ScaAnalyze> {
///     Permit { engagement, target, admitted_at, audit_seq: 0, _action: std::marker::PhantomData }
/// }
/// ```
///
/// The constructor is not reachable outside the kernel:
///
/// ```compile_fail
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn forge(
///     engagement: corro_model::EngagementId,
///     target: corro_kernel::scope::Target,
///     admitted_at: corro_model::UtcTimestamp,
/// ) -> Permit<ScaAnalyze> {
///     Permit::new(engagement, target, admitted_at, 0)
/// }
/// ```
///
/// A permit cannot be duplicated:
///
/// ```compile_fail
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn duplicate(permit: &Permit<ScaAnalyze>) -> Permit<ScaAnalyze> {
///     permit.clone()
/// }
/// ```
#[must_use = "a permit authorises exactly one run; pass it to the runner"]
#[derive(Debug)]
pub struct Permit<A: Action> {
    engagement: EngagementId,
    target: Target,
    admitted_at: UtcTimestamp,
    audit_seq: u64,
    _action: PhantomData<fn() -> A>,
}

impl<A: Action> Permit<A> {
    /// Only `gate.rs` calls this (arch-lint from M3).
    pub(crate) fn new(
        engagement: EngagementId,
        target: Target,
        admitted_at: UtcTimestamp,
        audit_seq: u64,
    ) -> Self {
        Self {
            engagement,
            target,
            admitted_at,
            audit_seq,
            _action: PhantomData,
        }
    }

    /// Engagement under which the action was admitted.
    pub fn engagement(&self) -> &EngagementId {
        &self.engagement
    }

    /// The admitted target.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Decision time.
    pub fn admitted_at(&self) -> UtcTimestamp {
        self.admitted_at
    }

    /// Sequence number of the audit record of the allow.
    pub fn audit_seq(&self) -> u64 {
        self.audit_seq
    }

    /// The admitted action's name.
    pub fn action_name(&self) -> &'static str {
        A::NAME
    }
}
