//! Corroborant governance kernel: engagements and their policy, scope, the
//! ordered authorisation and execution gate with its admission token,
//! acceptable use, local identity and the audit service.
//!
//! Every governance input is read by the kernel itself: identities through
//! [`authn::authenticate`], acceptances through [`aup::accept_for`], and the
//! engagement inside [`ExecutionGate::admit`], always in the boundary of the
//! authorisation being checked.

pub mod action;
pub mod advisory_intel;
pub mod audit;
pub mod aup;
pub mod authn;
pub mod authz;
pub mod campaign;
pub mod claim;
pub mod cloud_posture;
pub mod data_governance;
pub mod engagement;
pub mod evidence;
pub mod finding;
pub mod fleet;
pub mod gate;
pub mod governance;
pub mod identity;
pub mod incident;
pub mod notifications;
pub mod p2;
pub mod p4;
pub mod permit;
pub mod policy;
pub mod project;
pub mod publishing;
pub mod reachability;
pub mod refusal;
pub mod report;
pub mod response;
pub mod roe;
pub mod scheduler;
pub mod scope;
pub mod sla;
pub mod sync;
pub mod tsa;
pub mod window;

pub use action::{Action, ReachabilityAnalyze, ScaAnalyze, StaticAnalyze};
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
