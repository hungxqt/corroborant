//! Phase P3 defensive CLI handlers (`corro governance`, `corro simulate`).
//!
//! Strictly defensive: zero offensive execution paths. `corro simulate run`
//! prints a prominent `SIMULATED` banner and refuses `--export-real` with exit 5 (`R-18`).

use std::fs;
use std::path::Path;

use corro_kernel::governance::{self as kg, GovernanceMode, PolicyEntryInput, ProposalInput};
use corro_kernel::{Operation, ResourceRef};
use corro_model::{
    AuditDraft, AuditOutcome, ClearanceLevel, DisruptionLevel, GovPolicyId, GovProposalId,
    HaltEventId, UtcTimestamp, sha256, to_canonical_value_bytes,
};
use corro_pipeline::simulation::{SyntheticEvent, run_simulation};
use corro_store::{SimulationEventRecord, SimulationRunRecord, Store, UnitOfWork, Write};
use serde_json::json;

use crate::cli::{ClearanceLevelArg, DisruptionArg, GovernanceCommand, SimulateCommand};
use crate::context::{
    load_identity, now_utc, open_store, refused, resolve_data_dir, resolve_engagement,
};
use crate::exit::Exit;

pub(crate) async fn cmd_governance(config: &corro_config::Config, cmd: GovernanceCommand) -> Exit {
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
        GovernanceCommand::PolicyAdd {
            code,
            description,
            read_only,
            disruption,
            reversible,
            prohibited,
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
            let d = match disruption {
                DisruptionArg::None => DisruptionLevel::None,
                DisruptionArg::Low => DisruptionLevel::Low,
                DisruptionArg::Medium => DisruptionLevel::Medium,
                DisruptionArg::High => DisruptionLevel::High,
            };
            match kg::register_policy_entry(
                &store,
                &auth,
                PolicyEntryInput {
                    code: &code,
                    description: &description,
                    read_only,
                    disruption: d,
                    reversible,
                    prohibited,
                },
                now,
            )
            .await
            {
                Ok(e) => {
                    println!("{}\t{}\t{}", e.id, e.code, e.risk_class.as_str());
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        GovernanceCommand::Propose {
            policy,
            target,
            clearance,
            window_start,
            window_end,
            roe_complete,
            engagement,
        } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let Ok(pol) = GovPolicyId::parse(&policy) else {
                eprintln!("error: invalid policy id {policy:?}");
                return Exit::Usage;
            };
            let (Ok(ws), Ok(we)) = (
                UtcTimestamp::parse_canonical(&window_start),
                UtcTimestamp::parse_canonical(&window_end),
            ) else {
                eprintln!("error: invalid canonical RFC 3339 window timestamps");
                return Exit::Usage;
            };
            let level = match clearance {
                ClearanceLevelArg::Lab => ClearanceLevel::Lab,
                ClearanceLevelArg::OwnedProduction => ClearanceLevel::OwnedProduction,
                ClearanceLevelArg::ThirdPartyOrCloud => ClearanceLevel::ThirdPartyOrCloud,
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
            match kg::submit_proposal(
                &store,
                &auth,
                ProposalInput {
                    engagement_id: &eng,
                    policy_entry_id: &pol,
                    target_ref: &target,
                    clearance_level: level,
                    window_start: ws,
                    window_end: we,
                    roe_complete,
                },
                now,
            )
            .await
            {
                Ok(p) => {
                    println!(
                        "SIMULATED\t{}\t{}\t{}",
                        p.id,
                        p.status.as_str(),
                        p.risk_class.as_str()
                    );
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
        GovernanceCommand::Evaluate { proposal } => {
            let Ok(prop_id) = GovProposalId::parse(&proposal) else {
                eprintln!("error: invalid proposal id {proposal:?}");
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
            // Local CLI always evaluates under GovernanceMode::Local (`production-requires-team-server`).
            match kg::evaluate_proposal(&store, &auth, &prop_id, GovernanceMode::Local, now).await {
                Ok(p) => {
                    println!(
                        "SIMULATED\t{}\t{}\t{}",
                        p.id,
                        p.status.as_str(),
                        p.refusal_code.as_deref().unwrap_or("-")
                    );
                    if p.refusal_code.is_some() {
                        Exit::Refused
                    } else {
                        Exit::Success
                    }
                }
                Err(e) => {
                    eprintln!("error: {}", corro_model::redact_text(&e.to_string()));
                    Exit::Runtime
                }
            }
        }
        GovernanceCommand::Halt { reason } => {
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
            match kg::trigger_halt(&store, &auth, &reason, now).await {
                Ok(h) => {
                    println!("{}\tepoch={}", h.id, h.epoch);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
        GovernanceCommand::Resume { halt_id, reason } => {
            let Ok(hid) = HaltEventId::parse(&halt_id) else {
                eprintln!("error: invalid halt event id {halt_id:?}");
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
            match kg::authorize_resume(&store, &auth, &hid, &reason, now).await {
                Ok(r) => {
                    println!("{}\tresume_epoch={}", r.id, r.resume_epoch);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
        GovernanceCommand::PurgeSynthetic => {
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
            match kg::purge_expired_synthetic_captures(&store, &auth, now).await {
                Ok(n) => {
                    println!("purged_synthetic_captures={n}");
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
        other => {
            crate::p4_cli::handle_p4_governance(&store, &identity, &resource, other, now).await
        }
    }
}

pub(crate) async fn cmd_simulate(config: &corro_config::Config, cmd: SimulateCommand) -> Exit {
    match cmd {
        SimulateCommand::Run {
            fixture,
            seed,
            engagement,
            export_real,
        } => {
            if export_real {
                eprintln!(
                    "error: simulated results cannot be exported as real evidence or client reports (R-18)"
                );
                return Exit::Refused;
            }
            let now = match now_utc() {
                Ok(t) => t,
                Err(e) => return e,
            };
            let events = match load_events(&fixture) {
                Ok(e) => e,
                Err(x) => return x,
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
            let report = match run_simulation(seed, &events, None) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Runtime;
                }
            };
            let Ok(run_id) = kg::derive_simulation_run_id(&identity.boundary, &eng, seed, now)
            else {
                return Exit::Runtime;
            };
            let Ok(summary_bytes) = to_canonical_value_bytes(&json!({
                "is_simulated": true,
                "banner": "SIMULATED",
                "seed": report.seed,
                "halted": report.halted,
                "replays_rejected": report.replays_rejected,
                "late_events": report.late_events,
                "summary_sha256": report.summary_sha256,
            })) else {
                return Exit::Runtime;
            };
            let Ok(summary_jcs) = String::from_utf8(summary_bytes) else {
                return Exit::Runtime;
            };
            let capture =
                serde_json::to_string(&report.outcomes).unwrap_or_else(|_| "[]".to_owned());
            let mut uow = UnitOfWork::new().with(Write::PutSimulationRun(SimulationRunRecord {
                id: run_id.clone(),
                engagement_id: eng,
                seed,
                is_simulated: true,
                event_count: u64::try_from(report.outcomes.len()).unwrap_or(u64::MAX),
                halted: report.halted,
                completed_at: Some(now),
                capture_sha256: Some(sha256(capture.as_bytes())),
                capture_content: Some(capture),
                capture_purged_at: None,
                summary_jcs,
                created_at: now,
            }));
            for out in &report.outcomes {
                let Ok(ev_id) = corro_model::SimulationEventId::derive(&json!({
                    "run": run_id.as_str(),
                    "seq": out.seq,
                })) else {
                    return Exit::Runtime;
                };
                let Ok(pb) = to_canonical_value_bytes(&json!({
                    "is_simulated": true,
                    "event_id": out.event_id,
                    "outcome": out.outcome,
                })) else {
                    return Exit::Runtime;
                };
                let Ok(payload_jcs) = String::from_utf8(pb) else {
                    return Exit::Runtime;
                };
                uow.push(Write::PutSimulationEvent(SimulationEventRecord {
                    id: ev_id,
                    simulation_run_id: run_id.clone(),
                    seq: out.seq,
                    event_kind: out.kind.clone(),
                    outcome: out.outcome.clone(),
                    refusal_code: out.refusal_code.clone(),
                    is_simulated: true,
                    payload_jcs,
                    occurred_at: out.occurred_at,
                }));
            }
            let audit = AuditDraft::new(
                identity.actor().clone(),
                "simulation.run",
                run_id.as_str(),
                AuditOutcome::Recorded,
                now,
            );
            if let Err(e) = store.commit(&identity.boundary, uow, audit).await {
                eprintln!("error: {e}");
                return Exit::Runtime;
            }
            println!("=== SIMULATED (R-18: not real evidence or findings) ===");
            println!(
                "run={run_id} events={} replays_rejected={} late_events={} halted={}",
                report.outcomes.len(),
                report.replays_rejected,
                report.late_events,
                report.halted
            );
            for alert in &report.soc_sink_alerts {
                println!("sink: {alert}");
            }
            Exit::Success
        }
    }
}

fn load_events(path: &Path) -> Result<Vec<SyntheticEvent>, Exit> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: cannot read fixture {}: {e}", path.display());
            return Err(Exit::Usage);
        }
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        eprintln!("error: invalid synthetic fixture JSON: {e}");
        Exit::Usage
    })
}
