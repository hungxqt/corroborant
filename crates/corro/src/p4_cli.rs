//! Phase P4 defensive CLI handlers (`corro fleet`, `corro incident`, `corro response`,
//! `corro cloud posture`, and P4 data-governance subcommands under `corro governance`).
//!
//! Strictly defensive: zero shell/arbitrary command execution (`INV-11`), read-only cloud
//! posture allowlist (`INV-84`), projection-only erasure (`INV-92`), and 7-year floor on
//! whole-chain expiry via signed tombstones + checkpoints (`INV-104`).

use std::fs;

use corro_kernel::p4::{
    self as kp4, CloudPostureInput, IncidentTransition, IngestDetectionInput, P4Error,
    ProposeResponseInput, ResponseVerificationOutcome,
};
use corro_kernel::{Operation, ResourceRef};
use corro_model::{
    AgentId, ChainKind, IncidentId, IncidentState, ResponseActionKind, ResponseBlastRadius,
    ResponseOpId, ResponseReversibility, RolloutPlanId, SignalSeverity, UtcTimestamp, redact_text,
};
use corro_store::Store;

use crate::cli::{
    CloudCommand, FleetCommand, FleetRolloutCommand, GovernanceCommand, IncidentCommand,
    ResponseCommand,
};
use crate::context::{
    load_identity, now_utc, open_store, refused, resolve_data_dir, resolve_engagement, write_output,
};
use crate::exit::Exit;

fn map_p4_error(err: P4Error) -> Exit {
    match err {
        P4Error::Refused(code) => refused(code),
        P4Error::WrongOperation { expected, found } => {
            eprintln!("error: operation {found} is not authorized for {expected}");
            Exit::Refused
        }
        P4Error::NotFound(msg) | P4Error::InvalidInput(msg) => {
            eprintln!("error: {}", redact_text(&msg));
            Exit::Usage
        }
        P4Error::Store(err) => {
            eprintln!("error: {}", redact_text(&err.to_string()));
            Exit::Runtime
        }
    }
}

pub(crate) async fn cmd_fleet(config: &corro_config::Config, cmd: FleetCommand) -> Exit {
    let now = match now_utc() {
        Ok(t) => t,
        Err(e) => return e,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(s) => s,
        Err(e) => return e,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(i) => i,
        Err(e) => return e,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        FleetCommand::Token { group, ttl_seconds } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::issue_enrollment_token(&store, &auth, &group, ttl_seconds, now).await {
                Ok((rec, secret)) => {
                    println!(
                        "{}\t{}\t{}\t{}",
                        rec.id, rec.agent_group, rec.expires_at, secret
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        FleetCommand::Agents => {
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.agents(&identity.boundary).await {
                Ok(agents) => {
                    for a in agents {
                        println!(
                            "{}\t{}\t{}\t{}\thealthy={}",
                            a.id,
                            a.agent_group,
                            a.version,
                            a.status.as_str(),
                            a.healthy
                        );
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    Exit::Runtime
                }
            }
        }
        FleetCommand::Revoke { agent_id, reason } => {
            let Ok(aid) = AgentId::parse(&agent_id) else {
                eprintln!("error: invalid agent id {agent_id:?}");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::revoke_agent_certificate(&store, &auth, &aid, &reason, now).await {
                Ok(rev) => {
                    println!("{}\t{}", rev.id, rev.agent_id);
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        FleetCommand::Rollout(sub) => match sub {
            FleetRolloutCommand::Create {
                current,
                target,
                floor,
                canary_groups,
            } => {
                let auth = match identity
                    .authorizer
                    .decide_operation_audited(
                        &store,
                        &identity.authenticated,
                        Operation::CredentialsManage,
                        &resource,
                        now,
                    )
                    .await
                {
                    Ok(a) => a,
                    Err(r) => return refused(r.code()),
                };
                match kp4::create_rollout_plan(
                    &store,
                    &auth,
                    &current,
                    &target,
                    &floor,
                    &canary_groups,
                    now,
                )
                .await
                {
                    Ok(plan) => {
                        println!(
                            "{}\t{}\tfloor={}\t{}",
                            plan.id,
                            plan.target_version,
                            plan.version_floor,
                            plan.state.as_str()
                        );
                        Exit::Success
                    }
                    Err(e) => map_p4_error(e),
                }
            }
            FleetRolloutCommand::List => {
                if let Err(r) = identity
                    .authorizer
                    .decide_operation_audited(
                        &store,
                        &identity.authenticated,
                        Operation::EngagementRead,
                        &resource,
                        now,
                    )
                    .await
                {
                    return refused(r.code());
                }
                match store.rollout_plans(&identity.boundary).await {
                    Ok(plans) => {
                        for p in plans {
                            println!(
                                "{}\t{}\tfloor={}\t{}\t{}",
                                p.id,
                                p.target_version,
                                p.version_floor,
                                p.state.as_str(),
                                p.halt_reason.as_deref().unwrap_or("-")
                            );
                        }
                        Exit::Success
                    }
                    Err(e) => {
                        eprintln!("error: {}", redact_text(&e.to_string()));
                        Exit::Runtime
                    }
                }
            }
            FleetRolloutCommand::Promote { id } => {
                let Ok(plan_id) = RolloutPlanId::parse(&id) else {
                    eprintln!("error: invalid rollout plan id {id:?}");
                    return Exit::Usage;
                };
                let auth = match identity
                    .authorizer
                    .decide_operation_audited(
                        &store,
                        &identity.authenticated,
                        Operation::CredentialsManage,
                        &resource,
                        now,
                    )
                    .await
                {
                    Ok(a) => a,
                    Err(r) => return refused(r.code()),
                };
                match kp4::promote_rollout(&store, &auth, &plan_id, now).await {
                    Ok(p) => {
                        println!("{}\t{}", p.id, p.state.as_str());
                        Exit::Success
                    }
                    Err(e) => map_p4_error(e),
                }
            }
        },
    }
}

pub(crate) async fn cmd_incident(config: &corro_config::Config, cmd: IncidentCommand) -> Exit {
    let now = match now_utc() {
        Ok(t) => t,
        Err(e) => return e,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(s) => s,
        Err(e) => return e,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(i) => i,
        Err(e) => return e,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        IncidentCommand::Ingest {
            engagement,
            source_event_id,
            kind,
            severity,
            payload_file,
        } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let Some(sev) = SignalSeverity::parse(&severity) else {
                eprintln!("error: invalid severity {severity:?}");
                return Exit::Usage;
            };
            let raw = match fs::read(&payload_file) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: cannot read {}: {e}", payload_file.display());
                    return Exit::Usage;
                }
            };
            let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                eprintln!("error: invalid detection payload JSON");
                return Exit::Usage;
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementCreate,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match kp4::ingest_detection(
                &store,
                &identity.boundary,
                identity.actor(),
                IngestDetectionInput {
                    engagement_id: &eng,
                    agent_id: None,
                    source_event_id: &source_event_id,
                    event_kind: &kind,
                    severity: sev,
                    payload,
                    occurred_at: now,
                },
                now,
            )
            .await
            {
                Ok(det) => {
                    println!("{}\tevidence_seq={}", det.id, det.evidence_seq);
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        IncidentCommand::Correlate {
            engagement,
            storm_limit,
        } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementCreate,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match kp4::correlate_detections(
                &store,
                &identity.boundary,
                &eng,
                identity.actor(),
                storm_limit,
                now,
            )
            .await
            {
                Ok(summary) => {
                    println!(
                        "processed={}\tdead_lettered={}\tdeferred_storm={}",
                        summary.processed, summary.dead_lettered, summary.deferred_storm
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        IncidentCommand::List { engagement } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.incidents(&identity.boundary, &eng).await {
                Ok(items) => {
                    for i in items {
                        println!(
                            "{}\t{}\t{}\t{}\tcount={}\treopens={}",
                            i.id,
                            i.correlation_key,
                            i.state.as_str(),
                            i.risk.as_str(),
                            i.detection_count,
                            i.reopen_count
                        );
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    Exit::Runtime
                }
            }
        }
        IncidentCommand::Show { id, engagement } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let Ok(iid) = IncidentId::parse(&id) else {
                eprintln!("error: invalid incident id {id:?}");
                return Exit::Usage;
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            let list = match store.incidents(&identity.boundary, &eng).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Runtime;
                }
            };
            let Some(inc) = list.into_iter().find(|i| i.id == iid) else {
                eprintln!("error: incident {iid} not found");
                return Exit::Usage;
            };
            let events = match store.incident_events(&identity.boundary, &iid).await {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Runtime;
                }
            };
            println!(
                "{}\t{}\t{}\tdisposition={}\trisk={}\tcount={}\treopens={}",
                inc.id,
                inc.correlation_key,
                inc.state.as_str(),
                inc.disposition,
                inc.risk.as_str(),
                inc.detection_count,
                inc.reopen_count
            );
            for ev in events {
                println!(
                    "event\t{}\t{}\t{}->{}\t{}",
                    ev.seq,
                    ev.event_kind,
                    ev.from_state.map_or("-", IncidentState::as_str),
                    ev.to_state.as_str(),
                    ev.occurred_at
                );
            }
            Exit::Success
        }
        IncidentCommand::Transition {
            id,
            engagement,
            state,
            disposition,
            note,
        } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let Ok(iid) = IncidentId::parse(&id) else {
                eprintln!("error: invalid incident id {id:?}");
                return Exit::Usage;
            };
            let Some(next) = IncidentState::parse(&state) else {
                eprintln!("error: invalid incident state {state:?}");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::FindingsTriage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::transition_incident(
                &store,
                &auth,
                IncidentTransition {
                    engagement_id: &eng,
                    incident_id: &iid,
                    next_state: next,
                    disposition: disposition.as_deref(),
                    note: &note,
                },
                now,
            )
            .await
            {
                Ok(inc) => {
                    println!(
                        "{}\t{}\treopens={}",
                        inc.id,
                        inc.state.as_str(),
                        inc.reopen_count
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
    }
}

pub(crate) async fn cmd_response(config: &corro_config::Config, cmd: ResponseCommand) -> Exit {
    let now = match now_utc() {
        Ok(t) => t,
        Err(e) => return e,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(s) => s,
        Err(e) => return e,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(i) => i,
        Err(e) => return e,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        ResponseCommand::List => {
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.response_operations(&identity.boundary).await {
                Ok(ops) => {
                    for o in ops {
                        println!(
                            "{}\t{}\t{}\t{}\tverified={}",
                            o.id,
                            o.action_kind.as_str(),
                            o.reversal_kind.as_str(),
                            o.state.as_str(),
                            o.verified_at.is_some()
                        );
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    Exit::Runtime
                }
            }
        }
        ResponseCommand::Propose {
            engagement,
            incident,
            action,
            target,
            reversal_params,
            blast_radius,
            reversibility,
            idempotency_key,
        } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let inc = match incident.as_deref().map(IncidentId::parse).transpose() {
                Ok(i) => i,
                Err(_) => {
                    eprintln!("error: invalid incident id");
                    return Exit::Usage;
                }
            };
            let Some(action_kind) = ResponseActionKind::parse(&action) else {
                eprintln!("error: invalid defensive response action {action:?}");
                return Exit::Usage;
            };
            let Some(br) = ResponseBlastRadius::parse(&blast_radius) else {
                eprintln!("error: invalid blast radius {blast_radius:?}");
                return Exit::Usage;
            };
            let Some(rev) = ResponseReversibility::parse(&reversibility) else {
                eprintln!("error: invalid reversibility {reversibility:?}");
                return Exit::Usage;
            };
            let Ok(rev_val) = serde_json::from_str::<serde_json::Value>(&reversal_params) else {
                eprintln!("error: invalid reversal params JSON");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementCreate,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::propose_response(
                &store,
                &auth,
                ProposeResponseInput {
                    engagement_id: &eng,
                    incident_id: inc.as_ref(),
                    action_kind,
                    target_ref: &target,
                    reversal_params: rev_val,
                    blast_radius: br,
                    reversibility: rev,
                    idempotency_key: &idempotency_key,
                },
                now,
            )
            .await
            {
                Ok(op) => {
                    println!(
                        "{}\t{}\treversal={}\t{}",
                        op.id,
                        op.action_kind.as_str(),
                        op.reversal_kind.as_str(),
                        op.state.as_str()
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        ResponseCommand::Approve { id } => {
            let Ok(oid) = ResponseOpId::parse(&id) else {
                eprintln!("error: invalid response id {id:?}");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::FindingsConfirm,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::approve_response(&store, &auth, &oid, now).await {
                Ok(op) => {
                    println!(
                        "{}\t{}\tepoch={}",
                        op.id,
                        op.state.as_str(),
                        op.halt_epoch_at_approve
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        ResponseCommand::Apply { id } => {
            let Ok(oid) = ResponseOpId::parse(&id) else {
                eprintln!("error: invalid response id {id:?}");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::apply_response_fixture(&store, &auth, &oid, now).await {
                Ok(op) => {
                    println!("{}\t{}\tverified=false", op.id, op.state.as_str());
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        ResponseCommand::Verify {
            id,
            outcome,
            auto_rollback,
            detail,
        } => {
            let Ok(oid) = ResponseOpId::parse(&id) else {
                eprintln!("error: invalid response id {id:?}");
                return Exit::Usage;
            };
            let out = match outcome.as_str() {
                "confirmed" => ResponseVerificationOutcome::Confirmed,
                "ambiguous" => ResponseVerificationOutcome::Ambiguous { auto_rollback },
                "failed" => ResponseVerificationOutcome::Failed,
                other => {
                    eprintln!("error: invalid verification outcome {other:?}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::FindingsConfirm,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::verify_response_outcome(&store, &auth, &oid, out, &detail, now).await {
                Ok(op) => {
                    println!("{}\t{}", op.id, op.state.as_str());
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        ResponseCommand::Rollback { id, reason } => {
            let Ok(oid) = ResponseOpId::parse(&id) else {
                eprintln!("error: invalid response id {id:?}");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::rollback_response(&store, &auth, &oid, &reason, now).await {
                Ok(op) => {
                    println!("{}\t{}", op.id, op.state.as_str());
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        ResponseCommand::Halt { resume, reason } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::advance_response_halt_fence(&store, &auth, !resume, &reason, now).await {
                Ok(f) => {
                    println!("{}\tepoch={}\thalted={}", f.id, f.epoch, f.halted);
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
    }
}

pub(crate) async fn cmd_cloud(config: &corro_config::Config, cmd: CloudCommand) -> Exit {
    match cmd {
        CloudCommand::Posture {
            engagement,
            provider,
            operation,
            snapshot,
        } => {
            let now = match now_utc() {
                Ok(t) => t,
                Err(e) => return e,
            };
            let raw = match fs::read(&snapshot) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: cannot read snapshot {}: {e}", snapshot.display());
                    return Exit::Usage;
                }
            };
            let Ok(snap_json) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                eprintln!("error: invalid cloud snapshot JSON");
                return Exit::Usage;
            };
            let data_dir = match resolve_data_dir(config, None) {
                Ok(d) => d,
                Err(e) => return e,
            };
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let store = match open_store(&data_dir, false, now).await {
                Ok(s) => s,
                Err(e) => return e,
            };
            let identity = match load_identity(&store, &data_dir, now).await {
                Ok(i) => i,
                Err(e) => return e,
            };
            let resource = ResourceRef {
                boundary: identity.boundary.clone(),
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EngagementCreate,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::evaluate_cloud_posture_snapshot(
                &store,
                &auth,
                CloudPostureInput {
                    engagement_id: &eng,
                    provider: &provider,
                    operation_name: &operation,
                    snapshot: &snap_json,
                    captured_at: now,
                },
                now,
            )
            .await
            {
                Ok((snap, results)) => {
                    println!(
                        "{}\t{}\t{}\tcoverage={}",
                        snap.id,
                        snap.provider,
                        snap.operation_name,
                        snap.coverage_status.as_str()
                    );
                    for r in results {
                        println!(
                            "{}\t{}\t{}\t{}",
                            r.rule_id,
                            r.resource_ref,
                            r.status.as_str(),
                            r.severity.as_str()
                        );
                    }
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
    }
}

pub(crate) async fn handle_p4_governance(
    store: &corro_store_sqlite::SqliteStore,
    identity: &crate::context::Identity,
    resource: &ResourceRef,
    cmd: GovernanceCommand,
    now: UtcTimestamp,
) -> Exit {
    match cmd {
        GovernanceCommand::Hold {
            subject_kind,
            subject_id,
            reason,
        } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::place_legal_hold(store, &auth, &subject_kind, &subject_id, &reason, now)
                .await
            {
                Ok(h) => {
                    println!("{}\t{}\t{}", h.id, h.subject_kind, h.subject_id);
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        GovernanceCommand::ReleaseHold { id } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::release_legal_hold(store, &auth, &id, now).await {
                Ok(h) => {
                    println!(
                        "{}\treleased_at={}",
                        h.id,
                        h.released_at.map_or_else(String::new, |t| t.to_string())
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        GovernanceCommand::Export {
            subject_kind,
            subject_id,
            out,
        } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    store,
                    &identity.authenticated,
                    Operation::ReportRender,
                    resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::export_subject_data(store, &auth, &subject_kind, &subject_id, now).await {
                Ok((job, body)) => {
                    if let Err(exit) = write_output(out.as_deref(), body.as_bytes()) {
                        return exit;
                    }
                    if out.is_some() {
                        println!("{}\t{}\trows={}", job.id, job.export_sha256, job.row_count);
                    }
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        GovernanceCommand::Erase {
            subject_kind,
            subject_id,
        } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::execute_projection_erasure(
                store,
                &auth,
                &subject_kind,
                &subject_id,
                kp4::active_hold_matches,
                now,
            )
            .await
            {
                Ok(rec) => {
                    println!(
                        "{}\t{}\tattempts={}",
                        rec.id,
                        rec.state.as_str(),
                        rec.attempts
                    );
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        GovernanceCommand::ExpireChain {
            chain_kind,
            engagement,
            cutoff,
        } => {
            let Some(kind) = ChainKind::parse(&chain_kind) else {
                eprintln!("error: invalid chain kind {chain_kind:?}; expected evidence or audit");
                return Exit::Usage;
            };
            let eng = match engagement
                .as_deref()
                .map(corro_model::EngagementId::parse)
                .transpose()
            {
                Ok(e) => e,
                Err(_) => {
                    eprintln!("error: invalid engagement id");
                    return Exit::Usage;
                }
            };
            let Ok(cutoff_at) = UtcTimestamp::parse_canonical(&cutoff) else {
                eprintln!("error: invalid canonical RFC 3339 cutoff timestamp");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    store,
                    &identity.authenticated,
                    Operation::CredentialsManage,
                    resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match kp4::expire_chain_after_seven_years(
                store,
                &auth,
                &identity.operator_key,
                kind,
                eng.as_ref(),
                cutoff_at,
                now,
            )
            .await
            {
                Ok((tb, cp)) => {
                    println!("{}\t{}\tseq={}", tb.id, cp.id, tb.expired_through_seq);
                    Exit::Success
                }
                Err(e) => map_p4_error(e),
            }
        }
        _ => Exit::Usage,
    }
}
