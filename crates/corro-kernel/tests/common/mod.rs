//! Shared fixtures for kernel integration tests.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use corro_kernel::authz::{Authorizer, Credential, Principal, ResourceRef};
use corro_kernel::identity::{OperatorKey, init_plan, presented_credential};
use corro_kernel::{Authorization, Authorized, Operation, ScaAnalyze, aup};
use corro_model::{AuditDraft, AuditOutcome, BoundaryId, PrincipalId, UtcTimestamp};
use corro_store::{AupAcceptance, PrincipalKind, Role, Store, UnitOfWork, Write};
use corro_store_sqlite::SqliteStore;
use corro_testkit::at_seconds;

pub struct World {
    pub _dir: tempfile::TempDir,
    pub store: SqliteStore,
    pub boundary: BoundaryId,
    pub operator: PrincipalId,
    pub operator_key: OperatorKey,
    pub authorizer: Authorizer,
}

pub async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("store.sqlite"), at_seconds(0))
        .await
        .unwrap();
    let install = OperatorKey::from_secret(&[1; 32]);
    let operator_key = OperatorKey::from_secret(&[2; 32]);
    let plan = init_plan(&install, &operator_key, "Alice", at_seconds(1)).unwrap();
    let audit = AuditDraft::new(
        plan.deployment_operator.clone(),
        "boundary.init",
        plan.boundary.as_str(),
        AuditOutcome::Allowed,
        at_seconds(1),
    );
    store
        .commit(&plan.boundary, plan.work, audit)
        .await
        .unwrap();
    World {
        _dir: dir,
        store,
        boundary: plan.boundary,
        operator: plan.operator,
        operator_key,
        authorizer: Authorizer::built_in().unwrap(),
    }
}

impl World {
    pub async fn principal(&self) -> Principal {
        let roles = self
            .store
            .role_bindings(&self.boundary, &self.operator)
            .await
            .unwrap();
        Principal {
            id: self.operator.clone(),
            kind: PrincipalKind::Human,
            roles,
            member: true,
        }
    }

    pub async fn credential(&self) -> Credential {
        let enrolled = self
            .store
            .credential(&self.boundary, &self.operator_key.fingerprint())
            .await
            .unwrap();
        presented_credential(&self.operator_key, enrolled)
    }

    pub fn resource(&self) -> ResourceRef {
        ResourceRef {
            boundary: self.boundary.clone(),
        }
    }

    pub async fn authorized(&self, operation: Operation) -> Authorized {
        self.authorizer
            .decide_operation(
                &self.principal().await,
                &self.credential().await,
                operation,
                &self.resource(),
            )
            .unwrap()
    }

    pub async fn accept_aup(&self) {
        let current = aup::current();
        let acceptance = AupAcceptance {
            principal: self.operator.clone(),
            aup_version: current.version.to_owned(),
            aup_sha256: current.sha256,
            accepted_at: at_seconds(2),
        };
        let audit = AuditDraft::new(
            self.operator.clone(),
            "aup.accept",
            current.version,
            AuditOutcome::Allowed,
            at_seconds(2),
        );
        self.store
            .commit(
                &self.boundary,
                UnitOfWork::new().with(Write::PutAupAcceptance(acceptance)),
                audit,
            )
            .await
            .unwrap();
    }

    pub async fn sca_authorization(&self) -> Authorization<ScaAnalyze> {
        let authorization = self
            .authorizer
            .decide::<ScaAnalyze>(
                &self.principal().await,
                &self.credential().await,
                &self.resource(),
            )
            .unwrap();
        let acceptances = self
            .store
            .aup_acceptances(&self.boundary, &self.operator)
            .await
            .unwrap();
        aup::accept_for(authorization, &acceptances, &aup::current()).unwrap()
    }

    pub async fn audit_seq(&self) -> u64 {
        self.store
            .audit_head(&self.boundary)
            .await
            .unwrap()
            .map_or(0, |head| head.seq)
    }
}

pub fn ts(seconds: i64) -> UtcTimestamp {
    at_seconds(seconds)
}

pub fn admin_roles() -> Vec<Role> {
    vec![Role::Administrator]
}
