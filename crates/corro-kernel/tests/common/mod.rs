//! Shared fixtures for kernel integration tests.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod hooked;

use corro_kernel::authn::{Authenticated, authenticate, initialise};
use corro_kernel::authz::{Authorizer, ResourceRef};
use corro_kernel::identity::OperatorKey;
use corro_kernel::{Authorization, Authorized, Operation, ScaAnalyze, aup};
use corro_model::{BoundaryId, PrincipalId, UtcTimestamp};
use corro_store::{Role, Store};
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
    let initialised = initialise(&store, &install, &operator_key, "Alice", at_seconds(1))
        .await
        .unwrap();
    World {
        _dir: dir,
        store,
        boundary: initialised.boundary,
        operator: initialised.operator,
        operator_key,
        authorizer: Authorizer::built_in().unwrap(),
    }
}

impl World {
    /// The operator's identity, loaded by the kernel.
    pub async fn who(&self) -> Authenticated {
        self.who_at(at_seconds(2)).await
    }

    pub async fn who_at(&self, now: UtcTimestamp) -> Authenticated {
        authenticate(&self.store, &self.boundary, &self.operator_key, now)
            .await
            .unwrap()
    }

    pub fn resource(&self) -> ResourceRef {
        ResourceRef {
            boundary: self.boundary.clone(),
        }
    }

    pub async fn authorized(&self, operation: Operation) -> Authorized {
        self.authorizer
            .decide_operation(
                &self.who().await,
                operation,
                &self.resource(),
                at_seconds(2),
            )
            .unwrap()
    }

    pub async fn accept_aup(&self) {
        let authorized = self.authorized(Operation::AupAccept).await;
        aup::record_acceptance(
            &self.store,
            &authorized,
            aup::current().version,
            at_seconds(2),
        )
        .await
        .unwrap();
    }

    /// A gated authorisation decided at `now`, after the acceptable-use check.
    pub async fn sca_authorization_at(&self, now: UtcTimestamp) -> Authorization<ScaAnalyze> {
        let authorization = self
            .authorizer
            .decide::<ScaAnalyze>(&self.who_at(now).await, &self.resource(), now)
            .unwrap();
        aup::accept_for(&self.store, authorization, now)
            .await
            .unwrap()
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
