//! Refusals carry a stable, machine-readable reason (INV-9, INV-96).

use std::fmt;

/// The ordered steps of the execution gate (INV-9, INV-10, INV-12, INV-13).
/// Declaration order is evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateStep {
    /// 1. Engagement lifecycle allows execution.
    Lifecycle,
    /// 2. The authorisation window contains the decision time.
    Window,
    /// 3. The target is in scope (skipped for artifact-backed requests).
    Scope,
    /// 4a. Rules of engagement permit the tool family.
    ToolFamily,
    /// 4b. No blackout is active.
    Blackout,
    /// 5. The sandbox and its resource limits can be established.
    Sandbox,
    /// 6. The allow decision is durably audited.
    Audit,
}

impl GateStep {
    /// Every step in evaluation order.
    pub const ORDER: [Self; 7] = [
        Self::Lifecycle,
        Self::Window,
        Self::Scope,
        Self::ToolFamily,
        Self::Blackout,
        Self::Sandbox,
        Self::Audit,
    ];
}

/// Why an action was refused. Codes are a stable public contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RefusalReason {
    /// The engagement is completed or archived.
    EngagementNotExecutable,
    /// The window has not started.
    WindowNotStarted,
    /// The window has ended.
    WindowEnded,
    /// A deny entry matched (a malformed deny entry matches everything).
    ScopeDenied,
    /// No allow entry matched.
    ScopeNotAllowed,
    /// The tool family is not permitted by the rules of engagement.
    ToolFamilyNotPermitted,
    /// A blackout is active.
    BlackoutActive,
    /// The sandbox cannot be established.
    SandboxUnavailable,
    /// Resource limits cannot be enforced.
    ResourceLimitsUnavailable,
    /// The allow decision could not be audited.
    AuditUnavailable,
}

impl RefusalReason {
    /// Every reason, for documentation and uniqueness tests.
    pub const ALL: [Self; 10] = [
        Self::EngagementNotExecutable,
        Self::WindowNotStarted,
        Self::WindowEnded,
        Self::ScopeDenied,
        Self::ScopeNotAllowed,
        Self::ToolFamilyNotPermitted,
        Self::BlackoutActive,
        Self::SandboxUnavailable,
        Self::ResourceLimitsUnavailable,
        Self::AuditUnavailable,
    ];

    /// Stable kebab-case code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EngagementNotExecutable => "engagement-not-executable",
            Self::WindowNotStarted => "window-not-started",
            Self::WindowEnded => "window-ended",
            Self::ScopeDenied => "scope-denied",
            Self::ScopeNotAllowed => "scope-not-allowed",
            Self::ToolFamilyNotPermitted => "tool-family-not-permitted",
            Self::BlackoutActive => "blackout-active",
            Self::SandboxUnavailable => "sandbox-unavailable",
            Self::ResourceLimitsUnavailable => "resource-limits-unavailable",
            Self::AuditUnavailable => "audit-unavailable",
        }
    }

    /// The gate step that produces this reason.
    pub const fn step(self) -> GateStep {
        match self {
            Self::EngagementNotExecutable => GateStep::Lifecycle,
            Self::WindowNotStarted | Self::WindowEnded => GateStep::Window,
            Self::ScopeDenied | Self::ScopeNotAllowed => GateStep::Scope,
            Self::ToolFamilyNotPermitted => GateStep::ToolFamily,
            Self::BlackoutActive => GateStep::Blackout,
            Self::SandboxUnavailable | Self::ResourceLimitsUnavailable => GateStep::Sandbox,
            Self::AuditUnavailable => GateStep::Audit,
        }
    }
}

/// A refusal: an error value, never mistakable for permission (INV-96).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    reason: RefusalReason,
}

impl Refusal {
    /// Wraps a reason.
    pub const fn new(reason: RefusalReason) -> Self {
        Self { reason }
    }

    /// The reason.
    pub const fn reason(&self) -> RefusalReason {
        self.reason
    }

    /// The gate step that refused.
    pub const fn step(&self) -> GateStep {
        self.reason.step()
    }

    /// The stable code.
    pub const fn code(&self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.code())
    }
}

impl std::error::Error for Refusal {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn refusal_codes_are_unique_kebab_case() {
        let mut seen = BTreeSet::new();
        for reason in RefusalReason::ALL {
            let code = reason.code();
            assert!(seen.insert(code), "duplicate code {code}");
            assert!(
                code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{code}"
            );
        }
    }

    #[test]
    fn declaration_order_is_evaluation_order() {
        let mut sorted = GateStep::ORDER;
        sorted.sort();
        assert_eq!(sorted, GateStep::ORDER);
        for reason in RefusalReason::ALL {
            assert!(GateStep::ORDER.contains(&reason.step()));
        }
    }
}
