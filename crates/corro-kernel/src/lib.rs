//! Corroborant governance kernel: the single ordered gate and its admission token.
//!
//! P0 scaffold: synchronous gate over in-memory inputs. Milestone M3 moves the
//! audit port onto `corro-store` and adds authorisation, acceptable use,
//! evidence and audit services.

pub mod action;
pub mod engagement;
pub mod gate;
pub mod permit;
pub mod refusal;
pub mod roe;
pub mod scope;
pub mod window;

pub use action::{Action, ScaAnalyze};
pub use gate::{ExecutionGate, GateAudit, SandboxProbe};
pub use permit::Permit;
pub use refusal::{GateStep, Refusal, RefusalReason};
