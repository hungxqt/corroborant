//! Corroborant governance kernel: engagements and their policy, scope, the
//! ordered authorisation and execution gate with its admission token,
//! acceptable use, local identity and the audit service.
//!
//! Every governance input is read by the kernel itself: identities through
//! [`authn::authenticate`], acceptances through [`aup::accept_for`], and the
//! engagement inside [`ExecutionGate::admit`], always in the boundary of the
//! authorisation being checked.

pub mod action;
pub mod audit;
pub mod aup;
pub mod authn;
pub mod authz;
pub mod engagement;
pub mod evidence;
pub mod gate;
pub mod identity;
pub mod permit;
pub mod policy;
pub mod refusal;
pub mod roe;
pub mod scope;
pub mod window;

pub use action::{Action, ScaAnalyze};
pub use authn::{Authenticated, authenticate};
pub use authz::{Authorization, Authorized, Authorizer, Operation, ResourceRef, Scheduled};
pub use gate::{EngagementSnapshot, ExecutionGate, SandboxProbe, SandboxReady, TargetBinding};
pub use permit::Permit;
pub use policy::{EngagementPolicy, PolicyError};
pub use refusal::{AuthzStep, GateStep, Refusal, RefusalReason, RefusalStep};

/// Errors of kernel services.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KernelError {
    /// Governance refused the action.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] corro_store::StoreError),
    /// A stored or submitted policy is invalid.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// An identifier could not be derived.
    #[error(transparent)]
    Id(#[from] corro_model::IdError),
    /// A key could not be used.
    #[error("identity: {0}")]
    Identity(String),
    /// An acceptable-use version other than the current one was accepted.
    #[error("acceptable-use version {requested:?} is not the current version {current:?}")]
    AupVersion {
        /// The version given.
        requested: String,
        /// The current version.
        current: &'static str,
    },
}
