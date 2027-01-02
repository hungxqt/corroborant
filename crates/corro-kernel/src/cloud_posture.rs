//! Read-only allowlisted cloud posture evaluation with shared credential screening
//! and conservative coverage disclosure (`P4.4`, `C20`, `INV-84`, `INV-100`).
//!
//! `READY FOR TWO-MAINTAINER REVIEW` (`crates/corro-kernel/`).

use corro_model::redact::is_sensitive_field;
use corro_model::{
    AuditOutcome, CloudCheckStatus, CloudCoverageStatus, CloudPostureId, CloudSnapshotId,
    EngagementId, SignalSeverity, UtcTimestamp, is_read_only_cloud_operation, sha256,
};
use corro_store::{CloudPostureResultRecord, CloudSnapshotRecord, Store, UnitOfWork, Write};
use serde_json::{Value, json};

use crate::audit::AuditBuilder;
use crate::authz::{Authorized, Operation};
use crate::p4::{EvidenceSealSpec, P4Error, canonical_str, require_op, seal_evidence_in_uow};

fn contains_credential_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            let lk = k.to_ascii_lowercase();
            is_sensitive_field(&lk)
                || lk == "access_key"
                || lk == "secret_access_key"
                || contains_credential_key(v)
        }),
        Value::Array(arr) => arr.iter().any(contains_credential_key),
        _ => false,
    }
}

/// Typed input for [`evaluate_cloud_posture_snapshot`].
#[derive(Debug, Clone)]
pub struct CloudPostureInput<'a> {
    /// Engagement owning the snapshot and evidence link.
    pub engagement_id: &'a EngagementId,
    /// Provider label (e.g. `"aws-fixture"`).
    pub provider: &'a str,
    /// Allowlisted read-only operation name.
    pub operation_name: &'a str,
    /// Read-only snapshot JSON payload (rejected if any sensitive field is present).
    pub snapshot: &'a Value,
    /// Timestamp when the snapshot was captured.
    pub captured_at: UtcTimestamp,
}

/// Evaluates a read-only allowlisted cloud posture snapshot deterministically (`INV-84`, `INV-100`, `P5-F22`).
/// Downgrades claimed `Complete` coverage to `Partial` whenever any check resolves to `Unknown`.
pub async fn evaluate_cloud_posture_snapshot<S: Store>(
    store: &S,
    auth: &Authorized,
    input: CloudPostureInput<'_>,
    now: UtcTimestamp,
) -> Result<(CloudSnapshotRecord, Vec<CloudPostureResultRecord>), P4Error> {
    require_op(auth, Operation::EngagementCreate)?;
    if !is_read_only_cloud_operation(input.operation_name) {
        return Err(P4Error::Refused("cloud-operation-not-allowlisted"));
    }
    if contains_credential_key(input.snapshot) {
        return Err(P4Error::Refused("cloud-credential-in-snapshot"));
    }
    let snap_jcs = canonical_str(input.snapshot)?;
    let snap_sha = sha256(snap_jcs.as_bytes());
    let snap_id = CloudSnapshotId::derive(&json!({
        "boundary": auth.boundary(),
        "engagement": input.engagement_id,
        "operation": input.operation_name,
        "snapshot_sha256": snap_sha,
    }))
    .map_err(|e| P4Error::InvalidInput(e.to_string()))?;

    let resources = input
        .snapshot
        .get("resources")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut coverage = match input.snapshot.get("coverage").and_then(Value::as_str) {
        Some("complete") if !resources.is_empty() => CloudCoverageStatus::Complete,
        Some("partial") => CloudCoverageStatus::Partial,
        _ => CloudCoverageStatus::Unknown,
    };

    let mut results = Vec::new();
    for res in &resources {
        let resource_ref = res
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("unknown-resource")
            .to_owned();
        let (rule_id, status, severity, detail) = match input.operation_name {
            "read_iam_policies" => match res.get("mfa_enabled").and_then(Value::as_bool) {
                Some(true) => (
                    "iam.mfa-required",
                    CloudCheckStatus::Pass,
                    SignalSeverity::Info,
                    json!({"mfa_enabled": true}),
                ),
                Some(false) => (
                    "iam.mfa-required",
                    CloudCheckStatus::Fail,
                    SignalSeverity::High,
                    json!({"mfa_enabled": false}),
                ),
                None => (
                    "iam.mfa-required",
                    CloudCheckStatus::Unknown,
                    SignalSeverity::Medium,
                    json!({"reason": "missing-mfa-field"}),
                ),
            },
            "read_storage_encryption" => match res.get("encrypted").and_then(Value::as_bool) {
                Some(true) => (
                    "storage.encryption-at-rest",
                    CloudCheckStatus::Pass,
                    SignalSeverity::Info,
                    json!({"encrypted": true}),
                ),
                Some(false) => (
                    "storage.encryption-at-rest",
                    CloudCheckStatus::Fail,
                    SignalSeverity::High,
                    json!({"encrypted": false}),
                ),
                None => (
                    "storage.encryption-at-rest",
                    CloudCheckStatus::Unknown,
                    SignalSeverity::Medium,
                    json!({"reason": "missing-encryption-field"}),
                ),
            },
            "read_network_exposure" => {
                match res.get("public_admin_port").and_then(Value::as_bool) {
                    Some(false) => (
                        "network.no-public-admin-port",
                        CloudCheckStatus::Pass,
                        SignalSeverity::Info,
                        json!({"public_admin_port": false}),
                    ),
                    Some(true) => (
                        "network.no-public-admin-port",
                        CloudCheckStatus::Fail,
                        SignalSeverity::Critical,
                        json!({"public_admin_port": true}),
                    ),
                    None => (
                        "network.no-public-admin-port",
                        CloudCheckStatus::Unknown,
                        SignalSeverity::Medium,
                        json!({"reason": "missing-exposure-field"}),
                    ),
                }
            }
            _ => match res.get("audit_logging_enabled").and_then(Value::as_bool) {
                Some(true) => (
                    "logging.audit-trail-enabled",
                    CloudCheckStatus::Pass,
                    SignalSeverity::Info,
                    json!({"audit_logging_enabled": true}),
                ),
                Some(false) => (
                    "logging.audit-trail-enabled",
                    CloudCheckStatus::Fail,
                    SignalSeverity::High,
                    json!({"audit_logging_enabled": false}),
                ),
                None => (
                    "logging.audit-trail-enabled",
                    CloudCheckStatus::Unknown,
                    SignalSeverity::Medium,
                    json!({"reason": "missing-logging-field"}),
                ),
            },
        };
        let r_id = CloudPostureId::derive(&json!({
            "snapshot": snap_id,
            "rule_id": rule_id,
            "resource_ref": resource_ref,
        }))
        .map_err(|e| P4Error::InvalidInput(e.to_string()))?;
        results.push(CloudPostureResultRecord {
            id: r_id,
            snapshot_id: snap_id.clone(),
            engagement_id: input.engagement_id.clone(),
            rule_id: rule_id.to_owned(),
            resource_ref,
            status,
            severity,
            detail_jcs: canonical_str(&detail)?,
            recorded_at: now,
        });
    }
    if coverage == CloudCoverageStatus::Complete
        && results
            .iter()
            .any(|r| r.status == CloudCheckStatus::Unknown)
    {
        coverage = CloudCoverageStatus::Partial;
    }
    results.sort_by(|a, b| (&a.rule_id, &a.resource_ref).cmp(&(&b.rule_id, &b.resource_ref)));

    let snap_rec = CloudSnapshotRecord {
        id: snap_id.clone(),
        engagement_id: input.engagement_id.clone(),
        provider: input.provider.to_owned(),
        operation_name: input.operation_name.to_owned(),
        snapshot_sha256: snap_sha,
        coverage_status: coverage,
        captured_at: input.captured_at,
        imported_by: auth.principal().clone(),
        created_at: now,
    };

    let mut uow = UnitOfWork::new();
    let _ev_seq = seal_evidence_in_uow(
        store,
        &mut uow,
        EvidenceSealSpec {
            boundary: auth.boundary(),
            engagement: input.engagement_id,
            producer: "corro-cloud-posture/1",
            idempotency_key: &format!("cloud:{snap_id}"),
            canonical_payload: snap_jcs.as_bytes(),
            captured_at: now,
        },
    )
    .await?;
    uow.push(Write::PutCloudSnapshot(snap_rec.clone()));
    for r in &results {
        uow.push(Write::PutCloudPostureResult(r.clone()));
    }
    let audit = AuditBuilder::new(
        auth.principal(),
        "cloud.posture.evaluate",
        snap_rec.id.as_str(),
        AuditOutcome::Recorded,
        now,
    )
    .build();
    store.commit(auth.boundary(), uow, audit).await?;
    Ok((snap_rec, results))
}
