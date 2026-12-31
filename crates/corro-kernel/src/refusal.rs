//! Refusals carry a stable, machine-readable reason (INV-9, INV-96).
//!
//! The codes are a public contract: `docs/reference/refusal-codes.md` is
//! generated from [`RefusalReason::ALL`] by [`reference_table`] and a doc-sync
//! test keeps the two equal.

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

/// The ordered steps of an authorisation decision (INV-89). Each step can
/// only remove permissions. Declaration order is evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthzStep {
    /// The local key loads and matches an enrolled, unrevoked credential.
    Authenticated,
    /// The credential kind is known.
    KnownCredentialKind,
    /// A bootstrap credential belongs to the deployment operator only.
    BootstrapOnlyForDeploymentOperator,
    /// Single sign-on is satisfied (local: not required, recorded in the trace).
    SsoSatisfied,
    /// Boundary membership is present when required.
    MembershipIfRequired,
    /// A recovery credential is only used for its closed allowlist.
    RecoveryCredentialAllowlist,
    /// Platform-only operations need the bootstrap credential.
    PlatformOnlyRequiresBootstrap,
    /// A role of the principal holds the permission (Cedar).
    RoleHoldsPermission,
}

impl AuthzStep {
    /// Every step in evaluation order.
    pub const ORDER: [Self; 8] = [
        Self::Authenticated,
        Self::KnownCredentialKind,
        Self::BootstrapOnlyForDeploymentOperator,
        Self::SsoSatisfied,
        Self::MembershipIfRequired,
        Self::RecoveryCredentialAllowlist,
        Self::PlatformOnlyRequiresBootstrap,
        Self::RoleHoldsPermission,
    ];

    /// Stable name, as written in decision traces.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authenticated => "authenticated",
            Self::KnownCredentialKind => "known-credential-kind",
            Self::BootstrapOnlyForDeploymentOperator => "bootstrap-only-for-deployment-operator",
            Self::SsoSatisfied => "sso-satisfied",
            Self::MembershipIfRequired => "membership-if-required",
            Self::RecoveryCredentialAllowlist => "recovery-credential-allowlist",
            Self::PlatformOnlyRequiresBootstrap => "platform-only-requires-bootstrap",
            Self::RoleHoldsPermission => "role-holds-permission",
        }
    }
}

/// Where a refusal comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalStep {
    /// A step of the authorisation decision.
    Authz(AuthzStep),
    /// The acceptable-use check.
    AcceptableUse,
    /// An engagement lifecycle rule.
    Engagement,
    /// A step of the execution gate.
    Gate(GateStep),
    /// Plugin verification.
    Plugin,
    /// Retention policy validation.
    Retention,
}

impl RefusalStep {
    /// Stable group name used in the reference table.
    pub const fn group(self) -> &'static str {
        match self {
            Self::Authz(_) => "authz",
            Self::AcceptableUse => "acceptable-use",
            Self::Engagement => "engagement",
            Self::Gate(_) => "gate",
            Self::Plugin => "plugin",
            Self::Retention => "retention",
        }
    }
}

macro_rules! reasons {
    ($($(#[$doc:meta])* $variant:ident => $code:literal, $step:expr, $meaning:literal;)+) => {
        /// Why an action was refused. Codes are a stable public contract.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum RefusalReason {
            $($(#[$doc])* $variant,)+
        }

        impl RefusalReason {
            /// Every reason, in reference-table order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Stable kebab-case code.
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// The step that produces this reason.
            pub const fn step(self) -> RefusalStep {
                match self {
                    $(Self::$variant => $step,)+
                }
            }

            /// One-line meaning, for the reference table.
            pub const fn meaning(self) -> &'static str {
                match self {
                    $(Self::$variant => $meaning,)+
                }
            }
        }
    };
}

use AuthzStep as A;
use GateStep as G;

reasons! {
    /// No enrolled, unrevoked credential matches the local key.
    Unauthenticated => "unauthenticated", RefusalStep::Authz(A::Authenticated),
        "No enrolled, unrevoked credential matches the local key.";
    /// The credential kind is not known.
    UnknownCredentialKind => "unknown-credential-kind", RefusalStep::Authz(A::KnownCredentialKind),
        "The credential kind is not one this version knows.";
    /// A bootstrap credential is used by a principal other than the deployment operator.
    BootstrapRequiresDeploymentOperator => "bootstrap-requires-deployment-operator",
        RefusalStep::Authz(A::BootstrapOnlyForDeploymentOperator),
        "A bootstrap credential belongs to the deployment operator only.";
    /// Single sign-on is required and not satisfied.
    SsoRequired => "sso-required", RefusalStep::Authz(A::SsoSatisfied),
        "Single sign-on is required and was not satisfied.";
    /// The principal is not a member of the boundary.
    MembershipRequired => "membership-required", RefusalStep::Authz(A::MembershipIfRequired),
        "The principal is not a member of the boundary.";
    /// A recovery credential was used outside its allowlist.
    RecoveryCredentialNotAllowed => "recovery-credential-not-allowed",
        RefusalStep::Authz(A::RecoveryCredentialAllowlist),
        "A recovery credential was used for an operation outside its allowlist.";
    /// A platform-only operation without the bootstrap credential.
    PlatformOnlyRequiresBootstrap => "platform-only-requires-bootstrap",
        RefusalStep::Authz(A::PlatformOnlyRequiresBootstrap),
        "A platform-only operation needs the bootstrap credential.";
    /// No role of the principal holds the permission.
    PermissionDenied => "permission-denied", RefusalStep::Authz(A::RoleHoldsPermission),
        "No role of the principal holds the permission.";
    /// The current acceptable-use text has not been accepted by this operator in this boundary.
    AcceptableUseNotAccepted => "acceptable-use-not-accepted", RefusalStep::AcceptableUse,
        "The operator has not accepted the current acceptable-use text in this boundary.";
    /// A re-test lacks a bounded window or tool families (INV-5).
    RetestAuthorisationIncomplete => "retest-authorisation-incomplete", RefusalStep::Engagement,
        "A re-test engagement needs a bounded window and explicit tool families to be created, activated or run.";
    /// The requested lifecycle change is not in the lifecycle graph.
    EngagementTransitionInvalid => "engagement-transition-invalid", RefusalStep::Engagement,
        "The requested status change is not allowed by the engagement lifecycle.";
    /// The engagement is completed or archived, or not in the authorised boundary.
    EngagementNotExecutable => "engagement-not-executable", RefusalStep::Gate(G::Lifecycle),
        "The engagement is completed or archived, or is not an engagement of the authorised boundary.";
    /// The window has not started.
    WindowNotStarted => "window-not-started", RefusalStep::Gate(G::Window),
        "The authorisation window has not started.";
    /// The window has ended.
    WindowEnded => "window-ended", RefusalStep::Gate(G::Window),
        "The authorisation window has ended.";
    /// A deny entry matched (a malformed deny entry matches everything).
    ScopeDenied => "scope-denied", RefusalStep::Gate(G::Scope),
        "A deny entry matched the target (a malformed deny entry matches every target).";
    /// No allow entry matched.
    ScopeNotAllowed => "scope-not-allowed", RefusalStep::Gate(G::Scope),
        "No allow entry matched the target.";
    /// The tool family is not permitted by the rules of engagement.
    ToolFamilyNotPermitted => "tool-family-not-permitted", RefusalStep::Gate(G::ToolFamily),
        "The rules of engagement do not permit the tool family.";
    /// A blackout is active.
    BlackoutActive => "blackout-active", RefusalStep::Gate(G::Blackout),
        "A blackout of the rules of engagement is active.";
    /// The sandbox cannot be established.
    SandboxUnavailable => "sandbox-unavailable", RefusalStep::Gate(G::Sandbox),
        "The analyzer sandbox cannot be established.";
    /// Resource limits cannot be enforced.
    ResourceLimitsUnavailable => "resource-limits-unavailable", RefusalStep::Gate(G::Sandbox),
        "The sandbox resource limits cannot be enforced.";
    /// The allow decision could not be audited.
    AuditUnavailable => "audit-unavailable", RefusalStep::Gate(G::Audit),
        "The allow decision could not be written to the audit chain.";
    /// A plugin manifest signature or hash does not verify.
    PluginSignatureInvalid => "plugin-signature-invalid", RefusalStep::Plugin,
        "A plugin bundle's signature or component hash does not verify against a trusted key.";
    /// A plugin implements another contract.
    PluginContractMismatch => "plugin-contract-mismatch", RefusalStep::Plugin,
        "A plugin bundle declares a contract this version does not run.";
    /// A shortened retention lacks a signed policy.
    RetentionPolicyUnsigned => "retention-policy-unsigned", RefusalStep::Retention,
        "A retention period below the default needs a signed retention policy.";
    /// A retention below the floor.
    RetentionBelowFloor => "retention-below-floor", RefusalStep::Retention,
        "A retention period is below the floor of its class.";
}

impl RefusalReason {
    /// Parses a stable code.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|reason| reason.code() == code)
    }
}

/// The reference table `docs/reference/refusal-codes.md`, generated from the code.
pub fn reference_table() -> String {
    let mut out = String::from(
        "# Refusal codes\n\n\
         Generated from `corro_kernel::refusal::RefusalReason`; do not edit by hand.\n\
         A refused command exits with code 5 (`refused`) and reports one of these codes.\n\n\
         | Code | Step | Meaning |\n| --- | --- | --- |\n",
    );
    for reason in RefusalReason::ALL {
        out.push_str(&format!(
            "| `{}` | {} | {} |\n",
            reason.code(),
            reason.step().group(),
            reason.meaning()
        ));
    }
    out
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

    /// The step that refused.
    pub const fn step(&self) -> RefusalStep {
        self.reason.step()
    }

    /// The stable code.
    pub const fn code(&self) -> &'static str {
        self.reason.code()
    }
}

impl From<RefusalReason> for Refusal {
    fn from(reason: RefusalReason) -> Self {
        Self::new(reason)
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
            assert_eq!(RefusalReason::from_code(code), Some(*reason));
        }
        assert_eq!(RefusalReason::ALL.len(), 25);
    }

    #[test]
    fn declaration_order_is_evaluation_order() {
        let mut sorted = GateStep::ORDER;
        sorted.sort();
        assert_eq!(sorted, GateStep::ORDER);
        let mut authz = AuthzStep::ORDER;
        authz.sort();
        assert_eq!(authz, AuthzStep::ORDER);
        let gate_reasons: Vec<GateStep> = RefusalReason::ALL
            .iter()
            .filter_map(|reason| match reason.step() {
                RefusalStep::Gate(step) => Some(step),
                _ => None,
            })
            .collect();
        let mut ordered = gate_reasons.clone();
        ordered.sort();
        assert_eq!(
            gate_reasons, ordered,
            "gate reasons are listed in step order"
        );
    }
}
