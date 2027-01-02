//! Phase P2 CLI command handlers (`P2.1`–`P2.3`):
//! `corro vuln hits`, `corro vuln import-csaf`, `corro vex export`,
//! `corro campaign`, `corro outbox status`, `corro publish`.

use corro_export::openvex::{VexStatement, VexStatus, export_openvex};
use corro_kernel::p2::{self as kernel_p2};
use corro_kernel::{Operation, ResourceRef};
use corro_model::{
    AdvisoryHitStatus, CampaignId, EngagementId, PublishDestinationId, RemoteWriteId,
    RemoteWriteState, ScanRunId, redact_text,
};
use corro_store::Store;

use crate::cli::{
    CampaignCommand, OutboxCommand, PublishCommand, PublishStateArg, VexCommand, VexFormat,
};
use crate::context::{
    load_identity, now_utc, open_store, refused, resolve_data_dir, resolve_engagement, write_output,
};
use crate::exit::Exit;

pub(crate) async fn cmd_vex(config: &corro_config::Config, cmd: VexCommand) -> Exit {
    match cmd {
        VexCommand::Export { format, out } => {
            let VexFormat::Openvex = format;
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
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::VulnRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            let hits = match store.advisory_hits(&identity.boundary).await {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Runtime;
                }
            };
            // INV-100: conservative statuses only; never emits `not_affected` without
            // verified justification.
            let statements: Vec<VexStatement> = hits
                .into_iter()
                .map(|h| {
                    let (status, justification) = match h.status {
                        AdvisoryHitStatus::Present => (VexStatus::UnderInvestigation, None),
                        AdvisoryHitStatus::Absent => (VexStatus::UnderInvestigation, None),
                        AdvisoryHitStatus::Retracted => (
                            VexStatus::NotAffected,
                            Some("vulnerable_code_not_present".to_owned()),
                        ),
                    };
                    VexStatement {
                        vulnerability_id: h.advisory_id,
                        products: vec![h.purl],
                        status,
                        justification,
                        impact_statement: None,
                    }
                })
                .collect();
            let doc_id = format!("urn:corro:openvex:{}", identity.boundary.as_str());
            let bytes = match export_openvex(&doc_id, "corro", now, &statements) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Runtime;
                }
            };
            if let Err(e) = write_output(out.as_deref(), &bytes) {
                return e;
            }
            Exit::Success
        }
    }
}

pub(crate) async fn cmd_campaign(config: &corro_config::Config, cmd: CampaignCommand) -> Exit {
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
        CampaignCommand::New {
            slug,
            baseline_engagement,
        } => {
            let eng = match resolve_engagement(&data_dir, baseline_engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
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
            match kernel_p2::create_campaign(&store, &auth, &slug, &eng, now).await {
                Ok(c) => {
                    println!("{}\t{}\t{}", c.id, c.slug, c.status.as_str());
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        CampaignCommand::List => {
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
            match store.campaigns(&identity.boundary).await {
                Ok(items) => {
                    for c in items {
                        println!("{}\t{}\t{}", c.id, c.slug, c.status.as_str());
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    Exit::Runtime
                }
            }
        }
        CampaignCommand::AttachRetest {
            campaign,
            engagement,
        } => {
            let Ok(cmp) = CampaignId::parse(&campaign) else {
                eprintln!("error: invalid campaign id {campaign:?}");
                return Exit::Usage;
            };
            let Ok(eng) = EngagementId::parse(&engagement) else {
                eprintln!("error: invalid engagement id {engagement:?}");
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
            match kernel_p2::attach_retest_engagement(&store, &auth, &cmp, &eng, now).await {
                Ok(l) => {
                    println!("{}\t{}\t{}", l.campaign, l.engagement, l.role);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
        CampaignCommand::Snapshot {
            campaign,
            engagement,
            scan_run,
            scanner,
        } => {
            let Ok(cmp) = CampaignId::parse(&campaign) else {
                eprintln!("error: invalid campaign id {campaign:?}");
                return Exit::Usage;
            };
            let Ok(eng) = EngagementId::parse(&engagement) else {
                eprintln!("error: invalid engagement id {engagement:?}");
                return Exit::Usage;
            };
            let Ok(run) = ScanRunId::parse(&scan_run) else {
                eprintln!("error: invalid scan run id {scan_run:?}");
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
            match kernel_p2::seal_campaign_snapshot(&store, &auth, &cmp, &eng, &run, &scanner, now)
                .await
            {
                Ok(s) => {
                    println!(
                        "{}\t{}\t{}",
                        s.id,
                        s.coverage_status.as_str(),
                        s.content_sha256
                    );
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        CampaignCommand::Compare { campaign, from, to } => {
            let Ok(cmp) = CampaignId::parse(&campaign) else {
                eprintln!("error: invalid campaign id {campaign:?}");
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
            let snaps = match store.campaign_snapshots(&identity.boundary, &cmp).await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    return Exit::Runtime;
                }
            };
            let (Some(s_from), Some(s_to)) = (
                snaps.iter().find(|s| s.id.as_str() == from),
                snaps.iter().find(|s| s.id.as_str() == to),
            ) else {
                eprintln!("error: snapshot not found in campaign {cmp}");
                return Exit::Usage;
            };
            match kernel_p2::compute_and_store_delta(&store, &auth, &cmp, s_from, s_to, now).await {
                Ok(d) => {
                    println!(
                        "{}\tfixed={}\tremaining={}\tnew={}\tinconclusive={}",
                        d.id, d.fixed_count, d.remaining_count, d.new_count, d.inconclusive_count
                    );
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Runtime
                }
            }
        }
        CampaignCommand::Signoff {
            campaign,
            snapshot,
            override_reason,
        } => {
            let Ok(cmp) = CampaignId::parse(&campaign) else {
                eprintln!("error: invalid campaign id {campaign:?}");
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
            let snaps = match store.campaign_snapshots(&identity.boundary, &cmp).await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Runtime;
                }
            };
            let Some(snap) = snaps.iter().find(|s| s.id.as_str() == snapshot) else {
                eprintln!("error: snapshot not found: {snapshot}");
                return Exit::Usage;
            };
            match kernel_p2::signoff_campaign(
                &store,
                &auth,
                &cmp,
                snap,
                override_reason.as_deref(),
                now,
            )
            .await
            {
                Ok(so) => {
                    println!("{}\t{}", so.id, so.status.as_str());
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
    }
}

pub(crate) async fn cmd_outbox(config: &corro_config::Config, cmd: OutboxCommand) -> Exit {
    match cmd {
        OutboxCommand::Status => {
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
            if let Err(refusal) = identity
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
                return refused(refusal.code());
            }
            match store.outbox_events(&identity.boundary).await {
                Ok(events) => {
                    let pending = events
                        .iter()
                        .filter(|e| e.state == corro_model::OutboxState::Pending)
                        .count();
                    let delivered = events
                        .iter()
                        .filter(|e| e.state == corro_model::OutboxState::Delivered)
                        .count();
                    let failed = events
                        .iter()
                        .filter(|e| e.state == corro_model::OutboxState::Failed)
                        .count();
                    println!("pending={pending} delivered={delivered} failed={failed}");
                    for e in events {
                        println!(
                            "{}\t{}\t{}\tmandatory={}",
                            e.id,
                            e.event_kind,
                            e.state.as_str(),
                            e.mandatory_alert
                        );
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Runtime
                }
            }
        }
    }
}

pub(crate) async fn cmd_publish(config: &corro_config::Config, cmd: PublishCommand) -> Exit {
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
        PublishCommand::DestinationAdd { name, kind, url } => {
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
            match kernel_p2::register_publish_destination(
                &store, &auth, &name, &kind, &url, false, now,
            )
            .await
            {
                Ok(d) => {
                    println!("{}\t{}\t{}", d.id, d.name, d.endpoint_url);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        PublishCommand::Queue {
            destination,
            idempotency_key,
            payload_json,
        } => {
            let Ok(dst) = PublishDestinationId::parse(&destination) else {
                eprintln!("error: invalid destination id {destination:?}");
                return Exit::Usage;
            };
            let Ok(payload) = serde_json::from_str::<serde_json::Value>(&payload_json) else {
                eprintln!("error: invalid JSON payload");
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
            match kernel_p2::queue_remote_write(
                &store,
                &auth,
                &dst,
                &idempotency_key,
                &payload,
                now,
            )
            .await
            {
                Ok(w) => {
                    println!("{}\t{}\t{}", w.id, w.state.as_str(), w.idempotency_key);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    Exit::Usage
                }
            }
        }
        PublishCommand::List => {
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
            match store.remote_writes(&identity.boundary).await {
                Ok(items) => {
                    for w in items {
                        println!("{}\t{}\t{}", w.id, w.state.as_str(), w.idempotency_key);
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {}", redact_text(&e.to_string()));
                    Exit::Runtime
                }
            }
        }
        PublishCommand::Reconcile {
            id,
            state,
            remote_ref,
            error,
        } => {
            let Ok(rw_id) = RemoteWriteId::parse(&id) else {
                eprintln!("error: invalid remote write id {id:?}");
                return Exit::Usage;
            };
            let next = match state {
                PublishStateArg::Queued => RemoteWriteState::Queued,
                PublishStateArg::Confirmed => RemoteWriteState::Confirmed,
                PublishStateArg::Rejected => RemoteWriteState::Rejected,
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
            match kernel_p2::transition_remote_write(
                &store,
                &auth,
                &rw_id,
                next,
                remote_ref.as_deref(),
                error.as_deref(),
                now,
            )
            .await
            {
                Ok(w) => {
                    println!("{}\t{}", w.id, w.state.as_str());
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
    }
}
