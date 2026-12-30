//! One storage abstraction for local and server backends (R-13).
//!
//! Every mutation goes through [`Store::commit`], which applies a
//! [`UnitOfWork`] and appends its audit entry as the last statement of the same
//! transaction (INV-52). M2 adds the full P0 write set, reads and `WorkQueue`.
//! `Future` comes from the Rust 2024 prelude.

use corro_model::{
    BoundaryId, Digest32, EngagementId, EngagementStatus, PrincipalId, UtcTimestamp,
};

/// Outcome recorded in an audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The action was allowed and committed.
    Allowed,
    /// The action was refused.
    Refused,
    /// A fact was recorded; no decision was involved.
    Recorded,
}

/// An audit entry to append; the store assigns its sequence and chain hash (INV-51).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDraft {
    /// The acting principal.
    pub actor: PrincipalId,
    /// Stable action name, for example `engagement.activate`.
    pub action: String,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Stable refusal code, when refused.
    pub reason: Option<&'static str>,
    /// Decision time.
    pub at: UtcTimestamp,
}

/// One state change inside a unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    /// Stores a content-addressed blob (idempotent by digest).
    PutBlob {
        /// SHA-256 of `bytes`.
        sha256: Digest32,
        /// Content.
        bytes: Vec<u8>,
    },
    /// Sets an engagement's status if its version still matches (optimistic concurrency).
    SetEngagementStatus {
        /// Engagement.
        engagement: EngagementId,
        /// Version the caller read.
        expected_version: u64,
        /// New status.
        status: EngagementStatus,
    },
}

/// A statement in commit order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// A domain write.
    Write(Write),
    /// The audit append that closes the transaction.
    AppendAudit(AuditDraft),
}

/// Ordered writes applied atomically by [`Store::commit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitOfWork {
    writes: Vec<Write>,
}

impl UnitOfWork {
    /// An empty unit of work.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a write; writes apply in insertion order.
    pub fn push(&mut self, write: Write) -> &mut Self {
        self.writes.push(write);
        self
    }

    /// The writes in application order.
    pub fn writes(&self) -> &[Write] {
        &self.writes
    }

    /// The statements a backend executes: every write, then the audit append (INV-52).
    pub fn into_statements(self, audit: AuditDraft) -> Vec<Statement> {
        let mut statements: Vec<Statement> =
            self.writes.into_iter().map(Statement::Write).collect();
        statements.push(Statement::AppendAudit(audit));
        statements
    }
}

/// Storage errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Optimistic-concurrency conflict.
    #[error("version conflict on {entity}: expected {expected}, found {found}")]
    Conflict {
        /// Entity description.
        entity: String,
        /// Version the caller read.
        expected: u64,
        /// Version found.
        found: u64,
    },
    /// A terminal write carried a stale fencing token.
    #[error("stale fencing token")]
    Fenced,
    /// The entity does not exist in this boundary.
    #[error("not found: {0}")]
    NotFound(String),
    /// The backend is unavailable.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// Stored data failed an integrity check.
    #[error("integrity violation: {0}")]
    Integrity(String),
}

/// Receipt of a committed unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReceipt {
    /// Sequence number of the audit link appended by the commit.
    pub audit_seq: u64,
    /// Hash of that audit link.
    pub audit_hash: Digest32,
}

/// The storage contract shared by every backend.
pub trait Store: Send + Sync {
    /// Applies `work`, then appends `audit` last, atomically (INV-52).
    fn commit(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send;

    /// Appends an audit entry on its own; used for refusals, where audit is best-effort (INV-10).
    fn append_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit() -> AuditDraft {
        AuditDraft {
            actor: PrincipalId::parse("prn-00000000000000000000000000000000").unwrap(),
            action: "engagement.activate".to_owned(),
            outcome: AuditOutcome::Allowed,
            reason: None,
            at: UtcTimestamp::from_unix_micros(0).unwrap(),
        }
    }

    #[test]
    fn audit_is_the_last_statement_of_a_unit_of_work() {
        let mut work = UnitOfWork::new();
        work.push(Write::PutBlob {
            sha256: corro_model::sha256(b"blob"),
            bytes: b"blob".to_vec(),
        });
        let statements = work.into_statements(audit());
        assert_eq!(statements.len(), 2);
        assert!(matches!(statements.last(), Some(Statement::AppendAudit(_))));
    }

    #[test]
    fn an_empty_unit_of_work_still_appends_its_audit() {
        let statements = UnitOfWork::new().into_statements(audit());
        assert_eq!(statements, vec![Statement::AppendAudit(audit())]);
    }
}
