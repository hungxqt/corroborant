//! Command handlers for every P0 CLI command (plan §2.8).

use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;

use corro_advisory::catalogue::{self, ImportContext, import_epss, import_kev, import_osv};
use corro_advisory::sync::{SyncClient, sync_epss, sync_kev, sync_osv};
use corro_config::retention::floor as retention_floor;
use corro_export::{Format, Tool, export_findings, export_sbom};
use corro_kernel::audit;
use corro_kernel::evidence::{self, CustodyError, VerifyOptions};
use corro_kernel::finding::{self as finding_service, FindingError};
use corro_kernel::identity::OperatorKey;
use corro_kernel::policy::EngagementPolicy;
use corro_kernel::scope::{ScopeDecision, Target, TargetKind as KernelTargetKind};
use corro_kernel::{Operation, ResourceRef, aup, authn, engagement};
use corro_model::{
    FindingId, PrincipalId, RemediationStatus, RetentionClass, RetestOutcome, TriageStatus,
};
use corro_pipeline::{
    LocalScheduler, Operator, PipelineSettings, ScanOutcome, ScanRequest, SchedulerError,
    load_report, next_ordinal, submit,
};
use corro_store::{CoverageStatus, Store};

use crate::cli::{
    AuditCommand, AupCommand, ClaimCommand, Cli, CliRemediationStatus, CliRetestOutcome,
    CliTriageStatus, Command, DocReportFormat, EngagementCommand, EngagementNewArgs,
    EvidenceCommand, FindingsCommand, GateCiArgs, GateCommand, IdeCommand, InitArgs, McpCommand,
    ProjectCommand, PushArgs, ReportCommand, ReportFormat, RetentionCommand, SbomCommand,
    SbomFormat, ScanArgs, ScopeCommand, SlaCommand, SourceKind, TargetKind, VulnCommand,
};
use crate::context::{
    INSTALL_KEY_FILE, KEYS_DIR, OPERATOR_KEY_FILE, STORE_FILE, TMP_DIR, build_runtime,
    check_retention, check_retention_floors_only, kernel_error, load_anchor, load_config,
    load_identity, now_utc, open_store, refused, resolve_data_dir, resolve_engagement,
    resolve_profile, resolve_report_format, resolve_run, threshold_to_severity,
    verify_evidence_or_exit6, warn_missing_catalogues, write_current_engagement, write_output,
};
use crate::exit::Exit;
use crate::gate::{GateCondition, evaluate_gate_with_suppressions, exit_for_outcome};
use crate::plugin::load_analyzer_and_probe;
use crate::table::render_findings;

/// Dispatches a parsed CLI invocation to its handler.
pub fn dispatch(cli: Cli) -> Exit {
    match cli.command {
        Command::ExitCodes => {
            for exit in Exit::ALL {
                println!("{}\t{}", exit.code(), exit.name());
            }
            Exit::Success
        }
        Command::Aup(AupCommand::Show) => {
            let current = aup::current();
            println!(
                "version: {}\nsha256: {}\n\n{}",
                current.version, current.sha256, current.text
            );
            Exit::Success
        }
        _ => {
            const CLI_STACK_BYTES: usize = 8 * 1024 * 1024;
            match std::thread::Builder::new()
                .name("corro-main".to_owned())
                .stack_size(CLI_STACK_BYTES)
                .spawn(move || {
                    let runtime = match build_runtime() {
                        Ok(rt) => rt,
                        Err(exit) => return exit,
                    };
                    runtime.block_on(dispatch_async(cli))
                }) {
                Ok(handle) => handle.join().unwrap_or(Exit::Runtime),
                Err(error) => {
                    eprintln!("error: cannot start CLI worker thread: {error}");
                    Exit::Runtime
                }
            }
        }
    }
}

async fn dispatch_async(cli: Cli) -> Exit {
    let config = match load_config(&cli) {
        Ok(config) => config,
        Err(exit) => return exit,
    };
    let quiet = cli.quiet;
    let profile = match resolve_profile(&config, &cli) {
        Ok(profile) => profile,
        Err(exit) => return exit,
    };
    let config_explicit = cli.config.is_some();
    match cli.command {
        Command::Init(args) => cmd_init(&config, config_explicit, args, quiet).await,
        Command::Aup(AupCommand::Accept { version }) => {
            cmd_aup_accept(&config, &version, quiet).await
        }
        Command::Aup(AupCommand::Show) | Command::ExitCodes => Exit::Success,
        Command::Engagement(cmd) => cmd_engagement(&config, cmd, quiet).await,
        Command::Scope(ScopeCommand::Test {
            target,
            kind,
            engagement,
        }) => cmd_scope_test(&config, &target, kind, engagement.as_deref()).await,
        Command::Scan(args) => cmd_scan(&config, &profile, args, quiet).await,
        Command::Sbom(SbomCommand::Export { run, format, out }) => {
            cmd_sbom_export(&config, run.as_deref(), format, out.as_deref()).await
        }
        Command::Findings(cmd) => cmd_findings(&config, &profile, cmd).await,
        Command::Gate(GateCommand::Ci(args)) => cmd_gate_ci(&config, &profile, args).await,
        Command::Vuln(cmd) => cmd_vuln(&config, cmd, quiet).await,
        Command::Evidence(cmd) => cmd_evidence(&config, cmd).await,
        Command::Audit(AuditCommand::Verify { full }) => cmd_audit_verify(&config, full).await,
        Command::Retention(cmd) => cmd_retention(&config, cmd).await,
        Command::Push(args) => cmd_push(&config, args).await,
        Command::Project(cmd) => cmd_project(&config, cmd).await,
        Command::Claim(cmd) => cmd_claim(&config, cmd).await,
        Command::Mcp(McpCommand::Serve { engagement }) => {
            cmd_mcp_serve(&config, engagement.as_deref()).await
        }
        Command::Report(ReportCommand::Render {
            engagement,
            format,
            locale,
            tz,
            out,
        }) => {
            cmd_report_render(
                &config,
                engagement.as_deref(),
                format,
                &locale,
                &tz,
                out.as_deref(),
            )
            .await
        }
        Command::Sla(cmd) => cmd_sla(&config, cmd).await,
        Command::Ide(IdeCommand::Serve {
            stdio,
            socket,
            engagement,
        }) => cmd_ide_serve(&config, stdio, socket.as_deref(), engagement.as_deref()).await,
        Command::Vex(cmd) => crate::p2_cli::cmd_vex(&config, cmd).await,
        Command::Campaign(cmd) => crate::p2_cli::cmd_campaign(&config, cmd).await,
        Command::Outbox(cmd) => crate::p2_cli::cmd_outbox(&config, cmd).await,
        Command::Publish(cmd) => crate::p2_cli::cmd_publish(&config, cmd).await,
        Command::Governance(cmd) => crate::p3_cli::cmd_governance(&config, cmd).await,
        Command::Simulate(cmd) => crate::p3_cli::cmd_simulate(&config, cmd).await,
        Command::Fleet(cmd) => crate::p4_cli::cmd_fleet(&config, cmd).await,
        Command::Incident(cmd) => crate::p4_cli::cmd_incident(&config, cmd).await,
        Command::Response(cmd) => crate::p4_cli::cmd_response(&config, cmd).await,
        Command::Cloud(cmd) => crate::p4_cli::cmd_cloud(&config, cmd).await,
        Command::Config(crate::cli::ConfigCommand::Check) => cmd_config_check(&config, quiet).await,
    }
}

fn tool_info() -> Tool {
    Tool {
        name: "corro".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

fn map_target_kind(kind: TargetKind) -> KernelTargetKind {
    match kind {
        TargetKind::Domain => KernelTargetKind::Domain,
        TargetKind::Ip => KernelTargetKind::Ip,
        TargetKind::Cidr => KernelTargetKind::Cidr,
        TargetKind::Url => KernelTargetKind::Url,
        TargetKind::Repository => KernelTargetKind::Repository,
        TargetKind::Image => KernelTargetKind::Image,
        TargetKind::CloudAccount => KernelTargetKind::CloudAccount,
        TargetKind::Process => KernelTargetKind::Process,
    }
}

async fn cmd_init(
    config: &corro_config::Config,
    config_explicit: bool,
    args: InitArgs,
    quiet: bool,
) -> Exit {
    let custom_data_dir = args.data_dir.is_some();
    let data_dir = match resolve_data_dir(config, args.data_dir.as_deref()) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let current = aup::current();
    let accepted_version = match args.accept_aup {
        Some(version) => {
            if version != current.version {
                eprintln!(
                    "error: acceptable-use version {version:?} is not the current version {:?}",
                    current.version
                );
                return Exit::Usage;
            }
            version
        }
        None if args.non_interactive => {
            eprintln!(
                "error: --non-interactive requires --accept-aup {}",
                current.version
            );
            return Exit::Usage;
        }
        None => {
            eprintln!("{}\n", current.text);
            eprint!(
                "Accept acceptable-use policy version {}? [y/N] ",
                current.version
            );
            let _ = io::stderr().flush();
            let mut answer = String::new();
            if io::stdin().read_line(&mut answer).is_err() {
                return refused("acceptable-use-not-accepted");
            }
            let answer = answer.trim().to_ascii_lowercase();
            if answer != "y" && answer != "yes" {
                return refused("acceptable-use-not-accepted");
            }
            current.version.to_owned()
        }
    };

    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let keys_dir = data_dir.join(KEYS_DIR);
    if let Err(error) = fs::create_dir_all(&keys_dir) {
        eprintln!("error: cannot create {}: {error}", keys_dir.display());
        return Exit::Runtime;
    }
    let install_path = keys_dir.join(INSTALL_KEY_FILE);
    let operator_path = keys_dir.join(OPERATOR_KEY_FILE);
    let load_or_create = |path: &PathBuf| -> Result<OperatorKey, Exit> {
        if path.exists() {
            OperatorKey::load(path).map_err(|error| {
                eprintln!("error: {error}");
                Exit::Runtime
            })
        } else {
            let key = OperatorKey::generate().map_err(|error| {
                eprintln!("error: {error}");
                Exit::Runtime
            })?;
            key.save(path).map_err(|error| {
                eprintln!("error: {error}");
                Exit::Runtime
            })?;
            Ok(key)
        }
    };
    let install_key = match load_or_create(&install_path) {
        Ok(key) => key,
        Err(exit) => return exit,
    };
    let operator_key = match load_or_create(&operator_path) {
        Ok(key) => key,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, true, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let init =
        match authn::initialise(&store, &install_key, &operator_key, "local-operator", now).await {
            Ok(init) => init,
            Err(error) => return kernel_error(error),
        };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::AupAccept,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    if let Err(error) = aup::record_acceptance(&store, &auth, &accepted_version, now).await {
        return kernel_error(error);
    }
    if custom_data_dir && !config_explicit {
        let cfg_path = data_dir.join("corro.toml");
        if !cfg_path.exists() {
            let canonical_dir = fs::canonicalize(&data_dir).unwrap_or_else(|_| data_dir.clone());
            let dir_text = canonical_dir.to_string_lossy().replace('\\', "/");
            let starter = format!("data_dir = \"{dir_text}\"\n");
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cfg_path)
                .and_then(|mut f| f.write_all(starter.as_bytes()))
            {
                Ok(()) => {
                    if !quiet {
                        eprintln!(
                            "wrote configuration {} (pass --config {})",
                            cfg_path.display(),
                            cfg_path.display()
                        );
                    }
                }
                Err(error) => {
                    eprintln!("error: cannot write {}: {error}", cfg_path.display());
                    return Exit::Runtime;
                }
            }
        }
    }
    if !quiet {
        eprintln!(
            "initialised boundary {} (created={}) in {}",
            init.boundary,
            init.created,
            data_dir.display()
        );
    }
    Exit::Success
}

async fn cmd_aup_accept(config: &corro_config::Config, version: &str, quiet: bool) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::AupAccept,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    if let Err(error) = aup::record_acceptance(&store, &auth, version, now).await {
        return kernel_error(error);
    }
    if !quiet {
        eprintln!("accepted acceptable-use policy version {version}");
    }
    Exit::Success
}

async fn cmd_engagement(
    config: &corro_config::Config,
    cmd: EngagementCommand,
    quiet: bool,
) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        EngagementCommand::New(args) => {
            cmd_engagement_new(&store, &data_dir, &identity, &resource, args, now, quiet).await
        }
        EngagementCommand::Activate { id } => {
            cmd_engagement_status(
                &store,
                &identity,
                &resource,
                &id,
                Operation::EngagementActivate,
                now,
            )
            .await
        }
        EngagementCommand::Complete { id } => {
            cmd_engagement_status(
                &store,
                &identity,
                &resource,
                &id,
                Operation::EngagementComplete,
                now,
            )
            .await
        }
        EngagementCommand::Archive { id } => {
            cmd_engagement_status(
                &store,
                &identity,
                &resource,
                &id,
                Operation::EngagementArchive,
                now,
            )
            .await
        }
        EngagementCommand::Use { id } => {
            let eng_id = match resolve_engagement(&data_dir, Some(&id)) {
                Ok(id) => id,
                Err(exit) => return exit,
            };
            match store.get_engagement(&identity.boundary, &eng_id).await {
                Ok(Some(_)) => match write_current_engagement(&data_dir, &eng_id) {
                    Ok(()) => {
                        if !quiet {
                            eprintln!("current engagement: {eng_id}");
                        }
                        Exit::Success
                    }
                    Err(exit) => exit,
                },
                Ok(None) => {
                    eprintln!("error: engagement {eng_id} not found");
                    Exit::Usage
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
        EngagementCommand::Show { id, policy } => {
            let auth = match identity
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
                Ok(auth) => auth,
                Err(refusal) => return refused(refusal.code()),
            };
            let _ = auth;
            let eng_id = match resolve_engagement(&data_dir, id.as_deref()) {
                Ok(id) => id,
                Err(exit) => return exit,
            };
            match store.get_engagement(&identity.boundary, &eng_id).await {
                Ok(Some(record)) => {
                    println!(
                        "id: {}\nslug: {}\nstatus: {}\nversion: {}\npolicy_sha256: {}\ncreated_at: {}\narchived_at: {}",
                        record.id,
                        record.slug,
                        record.status.as_str(),
                        record.version,
                        record.policy_sha256,
                        record.created_at,
                        record
                            .archived_at
                            .map_or_else(|| "-".to_owned(), |t| t.to_string()),
                    );
                    if policy {
                        println!("{}", record.policy_jcs);
                    }
                    Exit::Success
                }
                Ok(None) => {
                    eprintln!("error: engagement {eng_id} not found");
                    Exit::Usage
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
        EngagementCommand::List => {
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
            match store.list_engagements(&identity.boundary).await {
                Ok(records) => {
                    for record in records {
                        println!(
                            "{}\t{}\t{}\tv{}",
                            record.id,
                            record.slug,
                            record.status.as_str(),
                            record.version
                        );
                    }
                    Exit::Success
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
    }
}

async fn cmd_engagement_new(
    store: &corro_store_sqlite::SqliteStore,
    data_dir: &std::path::Path,
    identity: &crate::context::Identity,
    resource: &ResourceRef,
    args: EngagementNewArgs,
    now: corro_model::UtcTimestamp,
    quiet: bool,
) -> Exit {
    let policy = match (args.policy, args.local_quickstart) {
        (Some(path), false) => {
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) => {
                    eprintln!("error: cannot read policy {}: {error}", path.display());
                    return Exit::Usage;
                }
            };
            let policy = match EngagementPolicy::from_toml(&text) {
                Ok(policy) => policy,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Usage;
                }
            };
            for malformed in policy.scope.malformed() {
                eprintln!("warning: malformed scope entry kept (INV-2): {malformed:?}");
            }
            policy
        }
        (None, true) => {
            let target = args.target.unwrap_or_else(|| PathBuf::from("."));
            let canonical = match fs::canonicalize(&target) {
                Ok(path) => path,
                Err(error) => {
                    eprintln!(
                        "error: cannot canonicalize target {}: {error}",
                        target.display()
                    );
                    return Exit::Usage;
                }
            };
            let Some(canonical_text) = canonical.to_str() else {
                eprintln!("error: target path is not valid UTF-8");
                return Exit::Usage;
            };
            if !quiet {
                eprintln!(
                    "note: local-quickstart sets window.end = \"open\" deliberately for {}",
                    canonical_text
                );
            }
            let existing_slugs: std::collections::BTreeSet<String> =
                match store.list_engagements(&identity.boundary).await {
                    Ok(records) => records.into_iter().map(|r| r.slug).collect(),
                    Err(error) => {
                        eprintln!("error: {error}");
                        return Exit::Runtime;
                    }
                };
            let slug = if !existing_slugs.contains("local-quickstart") {
                "local-quickstart".to_owned()
            } else {
                let hash = corro_model::sha256(canonical_text.as_bytes()).to_hex();
                let base = format!("local-quickstart-{}", &hash[..8]);
                if !existing_slugs.contains(&base) {
                    base
                } else {
                    let mut chosen = None;
                    for n in 2_u32..1000 {
                        let candidate = format!("{base}-{n}");
                        if !existing_slugs.contains(&candidate) {
                            chosen = Some(candidate);
                            break;
                        }
                    }
                    match chosen {
                        Some(s) => s,
                        None => {
                            eprintln!("error: cannot allocate unique quickstart slug");
                            return Exit::Runtime;
                        }
                    }
                }
            };
            match EngagementPolicy::local_quickstart_with_slug(&slug, canonical_text, now) {
                Ok(policy) => policy,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Usage;
                }
            }
        }
        _ => {
            eprintln!("error: specify exactly one of --policy <FILE> or --local-quickstart");
            return Exit::Usage;
        }
    };

    let auth_create = match identity
        .authorizer
        .decide_operation_audited(
            store,
            &identity.authenticated,
            Operation::EngagementCreate,
            resource,
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    let record = match engagement::create(store, &auth_create, &policy, now).await {
        Ok(record) => record,
        Err(error) => return kernel_error(error),
    };
    if args.local_quickstart {
        let auth_activate = match identity
            .authorizer
            .decide_operation_audited(
                store,
                &identity.authenticated,
                Operation::EngagementActivate,
                resource,
                now,
            )
            .await
        {
            Ok(auth) => auth,
            Err(refusal) => return refused(refusal.code()),
        };
        if let Err(error) = engagement::change_status(store, &auth_activate, &record.id, now).await
        {
            return kernel_error(error);
        }
        if let Err(exit) = write_current_engagement(data_dir, &record.id) {
            return exit;
        }
    }
    println!("{}", record.id);
    Exit::Success
}

async fn cmd_engagement_status(
    store: &corro_store_sqlite::SqliteStore,
    identity: &crate::context::Identity,
    resource: &ResourceRef,
    id: &str,
    operation: Operation,
    now: corro_model::UtcTimestamp,
) -> Exit {
    let eng_id = match corro_model::EngagementId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid engagement id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(store, &identity.authenticated, operation, resource, now)
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    match engagement::change_status(store, &auth, &eng_id, now).await {
        Ok(record) => {
            println!("{}\t{}", record.id, record.status.as_str());
            Exit::Success
        }
        Err(error) => kernel_error(error),
    }
}

async fn cmd_scope_test(
    config: &corro_config::Config,
    raw_target: &str,
    kind: Option<TargetKind>,
    explicit_engagement: Option<&str>,
) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::ScopeTest,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    let eng_id = match resolve_engagement(&data_dir, explicit_engagement) {
        Ok(id) => id,
        Err(exit) => return exit,
    };
    let record = match store.get_engagement(&identity.boundary, &eng_id).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            eprintln!("error: engagement {eng_id} not found");
            return Exit::Usage;
        }
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    let policy = match EngagementPolicy::from_canonical_json(record.policy_jcs.as_bytes()) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    let target = match parse_cli_target(raw_target, kind) {
        Ok(target) => target,
        Err(message) => {
            eprintln!("error: {message}");
            return Exit::Usage;
        }
    };
    match policy.scope.decide(&target) {
        ScopeDecision::Allowed { allow_index } => {
            println!("allowed (allow #{allow_index}): {target}");
            Exit::Success
        }
        ScopeDecision::Denied { deny_index } => {
            eprintln!("scope-denied (deny #{deny_index}): {target}");
            Exit::Refused
        }
        ScopeDecision::NotAllowed => {
            eprintln!("scope-not-allowed: {target}");
            Exit::Refused
        }
    }
}

fn parse_cli_target(raw: &str, kind: Option<TargetKind>) -> Result<Target, String> {
    if let Some(kind) = kind {
        let kernel_kind = map_target_kind(kind);
        if kernel_kind == KernelTargetKind::Repository
            && !raw.contains("://")
            && let Ok(canonical) = fs::canonicalize(raw)
            && let Some(text) = canonical.to_str()
        {
            return Target::local_repository(text).map_err(|e| e.to_string());
        }
        return Target::parse(kernel_kind, raw).map_err(|e| e.to_string());
    }
    // Canonicalise local paths that exist (such as `./`) without doing any DNS resolution.
    if !raw.contains("://")
        && (raw == "."
            || raw == ".."
            || raw.starts_with("./")
            || raw.starts_with(".\\")
            || std::path::Path::new(raw).exists())
        && let Ok(canonical) = fs::canonicalize(raw)
        && let Some(text) = canonical.to_str()
    {
        return Target::local_repository(text).map_err(|e| e.to_string());
    }
    Target::infer(raw).map_err(|e| e.to_string())
}

pub(crate) async fn run_scan_pipeline(
    config: &corro_config::Config,
    store: &corro_store_sqlite::SqliteStore,
    data_dir: &std::path::Path,
    identity: &crate::context::Identity,
    eng_id: &corro_model::EngagementId,
    path: PathBuf,
    now: corro_model::UtcTimestamp,
) -> Result<corro_pipeline::ScanResult, Exit> {
    let retention = check_retention(config, store, &identity.boundary, now).await?;
    let (analyzer, probe) = match load_analyzer_and_probe(config, data_dir) {
        Ok(pair) => pair,
        Err((refusal, detail)) => {
            eprintln!("refused: {} ({detail})", refusal.code());
            return Err(Exit::Refused);
        }
    };
    let ordinal = match next_ordinal(store, &identity.boundary, eng_id).await {
        Ok(ordinal) => ordinal,
        Err(error) => {
            eprintln!("error: {error}");
            return Err(Exit::Runtime);
        }
    };
    let request = ScanRequest {
        engagement: eng_id.clone(),
        ordinal,
        target: path,
    };
    if let Err(error) = submit(store, &identity.boundary, identity.actor(), &request, now).await {
        eprintln!("error: {error}");
        return Err(Exit::Runtime);
    }
    let op_key =
        OperatorKey::load(&data_dir.join(KEYS_DIR).join(OPERATOR_KEY_FILE)).map_err(|error| {
            eprintln!("error: {error}");
            Exit::Runtime
        })?;
    let settings = PipelineSettings {
        skew: config.gate.skew,
        ..PipelineSettings::default()
    };
    let scheduler = LocalScheduler::new(
        store.clone(),
        analyzer,
        probe,
        Operator::new(op_key),
        identity.authorizer.clone(),
        settings,
    );
    let reports = match scheduler.run_until_idle(now).await {
        Ok(reports) => reports,
        Err(SchedulerError::Refused(refusal)) => return Err(refused(refusal.code())),
        Err(SchedulerError::Store(error)) => {
            eprintln!("error: {error}");
            return Err(Exit::Runtime);
        }
    };
    let Some(report) = reports.into_iter().last() else {
        eprintln!("error: scan job was not executed");
        return Err(Exit::Runtime);
    };
    match report.outcome {
        ScanOutcome::Completed(result) => {
            let log_dir = data_dir.join("logs");
            if let Err(error) = corro_config::run_retention(
                store,
                &identity.boundary,
                identity.actor(),
                &retention,
                Some(&log_dir),
                now,
            )
            .await
            {
                eprintln!("warning: post-scan retention purge deferred: {error}");
            }
            Ok(result)
        }
        ScanOutcome::Refused(refusal) => Err(refused(refusal.code())),
        ScanOutcome::Failed(message) => {
            eprintln!("error: scan failed: {message}");
            Err(Exit::Runtime)
        }
    }
}

async fn cmd_scan(
    config: &corro_config::Config,
    profile: &corro_config::Profile,
    args: ScanArgs,
    _quiet: bool,
) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let eng_id = match resolve_engagement(&data_dir, args.engagement.as_deref()) {
        Ok(id) => id,
        Err(exit) => return exit,
    };
    // Verify custody before running the scan so a broken chain exits 6 untouched.
    if let Err(exit) =
        verify_evidence_or_exit6(&store, &identity, &eng_id, &VerifyOptions::default(), now).await
    {
        return exit;
    }
    let result = match run_scan_pipeline(
        config, &store, &data_dir, &identity, &eng_id, args.path, now,
    )
    .await
    {
        Ok(result) => result,
        Err(exit) => return exit,
    };
    let report =
        match load_report(&store, &identity.boundary, &result.scan_run_id, tool_info()).await {
            Ok(report) => report,
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        };
    warn_missing_catalogues(&report);
    let bytes = match corro_export::json::scan(&report.summary) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    if let Err(exit) = write_output(None, &bytes) {
        return exit;
    }
    let strict = args.strict_coverage || profile.strict_coverage;
    let complete = result.coverage_status == CoverageStatus::Complete && result.review_items == 0;
    Exit::gate_outcome(false, complete, strict)
}

async fn cmd_sbom_export(
    config: &corro_config::Config,
    explicit_run: Option<&str>,
    format: Option<SbomFormat>,
    out: Option<&std::path::Path>,
) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::SbomExport,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    let run_id = match resolve_run(&store, &identity.boundary, &data_dir, explicit_run).await {
        Ok(id) => id,
        Err(exit) => return exit,
    };
    let report = match load_report(&store, &identity.boundary, &run_id, tool_info()).await {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    if let Err(exit) = verify_evidence_or_exit6(
        &store,
        &identity,
        &report.engagement,
        &VerifyOptions::default(),
        now,
    )
    .await
    {
        return exit;
    }
    let export_format = match format.unwrap_or(SbomFormat::Cyclonedx) {
        SbomFormat::Cyclonedx => Format::CycloneDx17,
        SbomFormat::Cyclonedx16 => Format::CycloneDx16,
        SbomFormat::Spdx => Format::Spdx23,
        SbomFormat::Spdx3 => Format::Spdx301,
    };
    let bytes = match export_sbom(export_format, &report.sbom) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    match write_output(out, &bytes) {
        Ok(()) => Exit::Success,
        Err(exit) => exit,
    }
}

fn map_cli_triage(status: CliTriageStatus) -> TriageStatus {
    match status {
        CliTriageStatus::Triaging => TriageStatus::Triaging,
        CliTriageStatus::Confirmed => TriageStatus::Confirmed,
        CliTriageStatus::Remediated => TriageStatus::Remediated,
        CliTriageStatus::AcceptedNotAProblem => TriageStatus::AcceptedNotAProblem,
        CliTriageStatus::Reopened => TriageStatus::Reopened,
        CliTriageStatus::NotReproduced => TriageStatus::NotReproduced,
    }
}

fn map_cli_remediation(status: CliRemediationStatus) -> RemediationStatus {
    match status {
        CliRemediationStatus::Open => RemediationStatus::Open,
        CliRemediationStatus::BeingFixed => RemediationStatus::BeingFixed,
        CliRemediationStatus::Fixed => RemediationStatus::Fixed,
        CliRemediationStatus::RiskAccepted => RemediationStatus::RiskAccepted,
    }
}

fn map_cli_retest(outcome: CliRetestOutcome) -> RetestOutcome {
    match outcome {
        CliRetestOutcome::Remediated => RetestOutcome::Remediated,
        CliRetestOutcome::Reproduced => RetestOutcome::Reproduced,
        CliRetestOutcome::NotReproduced => RetestOutcome::NotReproduced,
    }
}

fn map_finding_error(error: FindingError) -> Exit {
    match error {
        FindingError::ConfirmationRefused(code) => refused(code),
        FindingError::WrongOperation { .. } => refused("permission-denied"),
        FindingError::NotFound(_)
        | FindingError::UnknownPrincipal(_)
        | FindingError::InvalidTransition { .. }
        | FindingError::InvalidInput(_) => {
            eprintln!("error: {error}");
            Exit::Usage
        }
        FindingError::Encoding(_) | FindingError::Store(_) => {
            eprintln!("error: {error}");
            Exit::Runtime
        }
    }
}

async fn cmd_findings(
    config: &corro_config::Config,
    profile: &corro_config::Profile,
    cmd: FindingsCommand,
) -> Exit {
    match cmd {
        FindingsCommand::List { run, format, out } => {
            cmd_findings_list(config, profile, run.as_deref(), format, out.as_deref()).await
        }
        FindingsCommand::Show { id, json } => cmd_findings_show(config, &id, json).await,
        FindingsCommand::Triage {
            id,
            status,
            expected_version,
            confidence_bps,
            note,
        } => {
            cmd_findings_triage(
                config,
                &id,
                expected_version,
                map_cli_triage(status),
                confidence_bps,
                note.as_deref(),
            )
            .await
        }
        FindingsCommand::Remediate {
            id,
            status,
            expected_version,
            note,
        } => {
            cmd_findings_remediate(
                config,
                &id,
                expected_version,
                map_cli_remediation(status),
                note.as_deref(),
            )
            .await
        }
        FindingsCommand::Comment { id, body } => cmd_findings_comment(config, &id, &body).await,
        FindingsCommand::Assign {
            id,
            principal,
            expected_version,
        } => cmd_findings_assign(config, &id, expected_version, principal.as_deref()).await,
        FindingsCommand::Retest {
            id,
            outcome,
            expected_version,
            confidence_bps,
            evidence_seq,
            note,
        } => {
            cmd_findings_retest(
                config,
                &id,
                expected_version,
                map_cli_retest(outcome),
                confidence_bps,
                evidence_seq,
                note.as_deref(),
            )
            .await
        }
    }
}

async fn cmd_findings_show(config: &corro_config::Config, id: &str, as_json: bool) -> Exit {
    let finding_id = match FindingId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid finding id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::FindingsRead,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    let record = match store.finding(&identity.boundary, &finding_id).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            eprintln!("error: finding {finding_id} not found");
            return Exit::Usage;
        }
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    if let Err(exit) = verify_evidence_or_exit6(
        &store,
        &identity,
        &record.engagement,
        &VerifyOptions::default(),
        now,
    )
    .await
    {
        return exit;
    }
    let comments = match store
        .finding_comments(&identity.boundary, &finding_id)
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    let retests = match store.finding_retests(&identity.boundary, &finding_id).await {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    let history = match store.finding_history(&identity.boundary, &finding_id).await {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    let assignments = match store
        .finding_assignments(&identity.boundary, &finding_id)
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    if as_json {
        let payload = serde_json::json!({
            "id": record.id,
            "engagement": record.engagement,
            "dedup_key": record.dedup_key,
            "kind": record.kind,
            "class": record.class,
            "status": record.status,
            "remediation_status": record.remediation_status,
            "reopen_count": record.reopen_count,
            "version": record.version,
            "first_seen_run": record.first_seen_run,
            "last_seen_run": record.last_seen_run,
            "assignee": record.assignee,
            "proposed_by": record.proposed_by,
            "proposed_by_machine": record.proposed_by_machine,
            "confirmed_by": record.confirmed_by,
            "confirmed_confidence_bps": record.confirmed_confidence_bps,
            "priority_score": record.priority_score,
            "updated_at": record.updated_at,
            "comments": comments.iter().map(|c| serde_json::json!({
                "id": c.id, "author": c.author, "body": c.body, "created_at": c.created_at
            })).collect::<Vec<_>>(),
            "retests": retests.iter().map(|r| serde_json::json!({
                "id": r.id, "actor": r.actor, "outcome": r.outcome,
                "confidence_bps": r.confidence_bps, "evidence_seq": r.evidence_seq,
                "note": r.note, "recorded_at": r.recorded_at
            })).collect::<Vec<_>>(),
            "assignments": assignments.iter().map(|a| serde_json::json!({
                "seq": a.seq, "assignee": a.assignee, "assigned_by": a.assigned_by,
                "assigned_at": a.assigned_at
            })).collect::<Vec<_>>(),
            "history": history.iter().map(|h| serde_json::json!({
                "seq": h.seq, "version": h.version, "actor": h.actor,
                "event_kind": h.event_kind, "from_status": h.from_status,
                "to_status": h.to_status, "detail_jcs": h.detail_jcs, "at": h.at
            })).collect::<Vec<_>>(),
        });
        match corro_model::to_canonical_value_bytes(&payload) {
            Ok(bytes) => {
                let mut out = bytes;
                out.push(b'\n');
                return match write_output(None, &out) {
                    Ok(()) => Exit::Success,
                    Err(exit) => exit,
                };
            }
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        }
    }
    println!(
        "id: {}\nengagement: {}\ndedup_key: {}\nkind: {}\nclass: {}\nstatus: {}\nremediation_status: {}\nreopen_count: {}\nversion: {}\nfirst_seen_run: {}\nlast_seen_run: {}\nassignee: {}\nconfirmed_by: {}\nconfirmed_confidence_bps: {}\npriority_score: {}",
        record.id,
        record.engagement,
        record.dedup_key,
        record.kind,
        record.class,
        record.status,
        record.remediation_status,
        record.reopen_count,
        record.version,
        record.first_seen_run,
        record.last_seen_run,
        record.assignee.as_ref().map_or("-", PrincipalId::as_str),
        record
            .confirmed_by
            .as_ref()
            .map_or("-", PrincipalId::as_str),
        record
            .confirmed_confidence_bps
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        record.priority_score,
    );
    for c in comments {
        println!("comment\t{}\t{}\t{}", c.created_at, c.author, c.body);
    }
    for r in retests {
        println!(
            "retest\t{}\t{}\t{}\t{}",
            r.recorded_at,
            r.actor,
            r.outcome,
            r.note.as_deref().unwrap_or("-")
        );
    }
    for h in history {
        println!(
            "history\t#{}\tv{}\t{}\t{}\t{}->{}",
            h.seq,
            h.version,
            h.at,
            h.event_kind,
            h.from_status.as_deref().unwrap_or("-"),
            h.to_status.as_deref().unwrap_or("-"),
        );
    }
    Exit::Success
}

async fn cmd_findings_triage(
    config: &corro_config::Config,
    id: &str,
    expected_version: u64,
    status: TriageStatus,
    confidence_bps: Option<u16>,
    note: Option<&str>,
) -> Exit {
    let finding_id = match FindingId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid finding id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let op = if status == TriageStatus::Confirmed {
        Operation::FindingsConfirm
    } else {
        Operation::FindingsTriage
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            op,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    match finding_service::transition_triage(
        &store,
        &auth,
        &finding_id,
        expected_version,
        status,
        confidence_bps,
        note,
        now,
    )
    .await
    {
        Ok(updated) => {
            println!(
                "{}\t{}\tv{}\treopen={}",
                updated.id, updated.status, updated.version, updated.reopen_count
            );
            Exit::Success
        }
        Err(error) => map_finding_error(error),
    }
}

async fn cmd_findings_remediate(
    config: &corro_config::Config,
    id: &str,
    expected_version: u64,
    status: RemediationStatus,
    note: Option<&str>,
) -> Exit {
    let finding_id = match FindingId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid finding id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::FindingsRemediate,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    match finding_service::set_remediation(
        &store,
        &auth,
        &finding_id,
        expected_version,
        status,
        note,
        now,
    )
    .await
    {
        Ok(updated) => {
            println!(
                "{}\t{}\tv{}",
                updated.id, updated.remediation_status, updated.version
            );
            Exit::Success
        }
        Err(error) => map_finding_error(error),
    }
}

async fn cmd_findings_comment(config: &corro_config::Config, id: &str, body: &str) -> Exit {
    let finding_id = match FindingId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid finding id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::FindingsComment,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    match finding_service::add_comment(&store, &auth, &finding_id, body, now).await {
        Ok(comment) => {
            println!("{}\t{}", comment.id, comment.finding);
            Exit::Success
        }
        Err(error) => map_finding_error(error),
    }
}

async fn cmd_findings_assign(
    config: &corro_config::Config,
    id: &str,
    expected_version: u64,
    principal: Option<&str>,
) -> Exit {
    let finding_id = match FindingId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid finding id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let assignee = match principal {
        Some(text) => match PrincipalId::parse(text) {
            Ok(p) => Some(p),
            Err(error) => {
                eprintln!("error: invalid principal id {text:?}: {error}");
                return Exit::Usage;
            }
        },
        None => None,
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::FindingsAssign,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    match finding_service::assign(&store, &auth, &finding_id, expected_version, assignee, now).await
    {
        Ok(updated) => {
            println!(
                "{}\t{}\tv{}",
                updated.id,
                updated.assignee.as_ref().map_or("-", PrincipalId::as_str),
                updated.version
            );
            Exit::Success
        }
        Err(error) => map_finding_error(error),
    }
}

async fn cmd_findings_retest(
    config: &corro_config::Config,
    id: &str,
    expected_version: u64,
    outcome: RetestOutcome,
    confidence_bps: Option<u16>,
    evidence_seq: Option<u64>,
    note: Option<&str>,
) -> Exit {
    let finding_id = match FindingId::parse(id) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("error: invalid finding id {id:?}: {error}");
            return Exit::Usage;
        }
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let op = if outcome == RetestOutcome::Reproduced {
        Operation::FindingsConfirm
    } else {
        Operation::FindingsRetest
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            op,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => return refused(refusal.code()),
    };
    match finding_service::record_retest(
        &store,
        &auth,
        &finding_id,
        expected_version,
        outcome,
        confidence_bps,
        evidence_seq,
        note,
        now,
    )
    .await
    {
        Ok((retest, updated)) => {
            println!(
                "{}\t{}\t{}\tv{}\treopen={}",
                retest.id, updated.id, updated.status, updated.version, updated.reopen_count
            );
            Exit::Success
        }
        Err(error) => map_finding_error(error),
    }
}

async fn cmd_findings_list(
    config: &corro_config::Config,
    profile: &corro_config::Profile,
    explicit_run: Option<&str>,
    format: Option<ReportFormat>,
    out: Option<&std::path::Path>,
) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::FindingsRead,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    let run_id = match resolve_run(&store, &identity.boundary, &data_dir, explicit_run).await {
        Ok(id) => id,
        Err(exit) => return exit,
    };
    let report = match load_report(&store, &identity.boundary, &run_id, tool_info()).await {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {error}");
            return Exit::Runtime;
        }
    };
    if let Err(exit) = verify_evidence_or_exit6(
        &store,
        &identity,
        &report.engagement,
        &VerifyOptions::default(),
        now,
    )
    .await
    {
        return exit;
    }
    warn_missing_catalogues(&report);
    let format = resolve_report_format(format, profile.format, out.is_some());
    let bytes = match format {
        ReportFormat::Table => render_findings(&report, None).into_bytes(),
        ReportFormat::Json => match export_findings(Format::Json, &report.findings) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        },
        ReportFormat::Sarif => match export_findings(Format::Sarif210, &report.findings) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        },
    };
    match write_output(out, &bytes) {
        Ok(()) => Exit::Success,
        Err(exit) => exit,
    }
}

async fn cmd_gate_ci(
    config: &corro_config::Config,
    profile: &corro_config::Profile,
    args: GateCiArgs,
) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::GateCi,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    let eng_id = match resolve_engagement(&data_dir, args.engagement.as_deref()) {
        Ok(id) => id,
        Err(exit) => return exit,
    };
    // Verify custody before running the scan so a broken chain exits 6 untouched.
    if let Err(exit) =
        verify_evidence_or_exit6(&store, &identity, &eng_id, &VerifyOptions::default(), now).await
    {
        return exit;
    }
    let result = match run_scan_pipeline(
        config, &store, &data_dir, &identity, &eng_id, args.path, now,
    )
    .await
    {
        Ok(result) => result,
        Err(exit) => return exit,
    };
    let mut report =
        match load_report(&store, &identity.boundary, &result.scan_run_id, tool_info()).await {
            Ok(report) => report,
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        };
    let fail_at = args.fail_at.map_or(profile.fail_at, threshold_to_severity);
    let strict_coverage = args.strict_coverage || profile.strict_coverage;
    let condition = GateCondition {
        fail_at,
        strict_coverage,
        // P0 --fail-at reads severity bands only (decision 0002 §7).
        requires_kev: false,
        requires_epss: false,
    };
    let active_suppressed: std::collections::BTreeSet<FindingId> = store
        .active_suppressions(&identity.boundary, now)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.finding)
        .collect();
    let gate_result = evaluate_gate_with_suppressions(&condition, &report, &active_suppressed);
    report.summary.gate = Some(gate_result);
    warn_missing_catalogues(&report);
    let format = resolve_report_format(args.format, profile.format, args.out.is_some());
    let bytes = match format {
        ReportFormat::Table => render_findings(&report, Some(&gate_result)).into_bytes(),
        // Decision 0003 §9: gate ci JSON is corro.scan/v1 carrying `gate`.
        ReportFormat::Json => match corro_export::json::scan(&report.summary) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        },
        ReportFormat::Sarif => match export_findings(Format::Sarif210, &report.findings) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        },
    };
    if let Err(exit) = write_output(args.out.as_deref(), &bytes) {
        return exit;
    }
    exit_for_outcome(gate_result.outcome)
}

async fn cmd_vuln(config: &corro_config::Config, cmd: VulnCommand, quiet: bool) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    let ctx = ImportContext {
        store: &store,
        boundary: &identity.boundary,
        actor: identity.actor(),
        now,
    };
    match cmd {
        VulnCommand::Import { source, path } => {
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::VulnImport,
                    &resource,
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            let outcome = match source {
                SourceKind::Osv => import_osv(&ctx, None, &path).await,
                SourceKind::Kev => match fs::read(&path) {
                    Ok(bytes) => import_kev(&ctx, &bytes).await,
                    Err(error) => {
                        eprintln!("error: cannot read {}: {error}", path.display());
                        return Exit::Usage;
                    }
                },
                SourceKind::Epss => match fs::read(&path) {
                    Ok(bytes) => import_epss(&ctx, &bytes).await,
                    Err(error) => {
                        eprintln!("error: cannot read {}: {error}", path.display());
                        return Exit::Usage;
                    }
                },
            };
            match outcome {
                Ok(outcome) => {
                    if !quiet {
                        eprintln!(
                            "imported {}: status={} processed={} skipped={} quarantined={} unattached={} already_imported={}",
                            outcome.source_id,
                            outcome.sync_run.status.as_str(),
                            outcome.sync_run.processed,
                            outcome.sync_run.skipped,
                            outcome.sync_run.quarantined,
                            outcome.sync_run.unattached,
                            outcome.already_imported,
                        );
                    }
                    Exit::Success
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
        VulnCommand::Sync { source } => {
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::VulnSync,
                    &resource,
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            let client = match SyncClient::new() {
                Ok(client) => client,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Runtime;
                }
            };
            let sources = if source.is_empty() {
                vec![SourceKind::Osv, SourceKind::Kev, SourceKind::Epss]
            } else {
                source
            };
            let tmp_dir = data_dir.join(TMP_DIR);
            if let Err(error) = fs::create_dir_all(&tmp_dir) {
                eprintln!("error: cannot create {}: {error}", tmp_dir.display());
                return Exit::Runtime;
            }
            for kind in sources {
                match kind {
                    SourceKind::Osv => {
                        for ecosystem in &config.advisory.osv_ecosystems {
                            match sync_osv(
                                &ctx,
                                &client,
                                &config.advisory.osv_url,
                                *ecosystem,
                                &tmp_dir,
                            )
                            .await
                            {
                                Ok(outcome) if !quiet => {
                                    eprintln!(
                                        "synced {}: status={} processed={} skipped={} quarantined={}",
                                        outcome.source_id,
                                        outcome.sync_run.status.as_str(),
                                        outcome.sync_run.processed,
                                        outcome.sync_run.skipped,
                                        outcome.sync_run.quarantined,
                                    );
                                }
                                Ok(_) => {}
                                Err(error) => {
                                    eprintln!("error: {error}");
                                    return Exit::Runtime;
                                }
                            }
                        }
                    }
                    SourceKind::Kev => {
                        match sync_kev(&ctx, &client, &config.advisory.kev_url).await {
                            Ok(outcome) if !quiet => {
                                eprintln!(
                                    "synced {}: status={} processed={}",
                                    outcome.source_id,
                                    outcome.sync_run.status.as_str(),
                                    outcome.sync_run.processed,
                                );
                            }
                            Ok(_) => {}
                            Err(error) => {
                                eprintln!("error: {error}");
                                return Exit::Runtime;
                            }
                        }
                    }
                    SourceKind::Epss => {
                        match sync_epss(&ctx, &client, &config.advisory.epss_url).await {
                            Ok(outcome) if !quiet => {
                                eprintln!(
                                    "synced {}: status={} processed={}",
                                    outcome.source_id,
                                    outcome.sync_run.status.as_str(),
                                    outcome.sync_run.processed,
                                );
                            }
                            Ok(_) => {}
                            Err(error) => {
                                eprintln!("error: {error}");
                                return Exit::Runtime;
                            }
                        }
                    }
                }
            }
            Exit::Success
        }
        VulnCommand::Status => {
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
            let statuses = match store.catalogue_status(&identity.boundary).await {
                Ok(statuses) => statuses,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Runtime;
                }
            };
            let versions = match store.catalogue_versions(&identity.boundary).await {
                Ok(versions) => versions,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Runtime;
                }
            };
            let cov = match catalogue::coverage(&store, &identity.boundary).await {
                Ok(cov) => cov,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Runtime;
                }
            };
            if statuses.is_empty() {
                println!("no advisory catalogues imported");
            } else {
                for status in statuses {
                    let sync = status.latest_sync.map_or_else(
                        || "never".to_owned(),
                        |run| {
                            format!(
                                "{} (processed={}, finished={})",
                                run.status.as_str(),
                                run.processed,
                                run.finished_at
                                    .map_or_else(|| "-".to_owned(), |t| t.to_string())
                            )
                        },
                    );
                    println!(
                        "{}\t{}\t{}\t{}",
                        status.source.id,
                        status.source.kind.as_str(),
                        status.source.state.as_str(),
                        sync
                    );
                }
            }
            println!(
                "ecosystems: {}",
                cov.imported_ecosystems()
                    .into_iter()
                    .map(|e| e.purl_type())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            println!(
                "kev_catalog_version: {}",
                versions.kev_catalog_version.as_deref().unwrap_or("-")
            );
            println!(
                "epss_score_date: {}",
                versions.epss_score_date.as_deref().unwrap_or("-")
            );
            Exit::Success
        }
        VulnCommand::Hits => {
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
            match store.advisory_hits(&identity.boundary).await {
                Ok(hits) => {
                    if hits.is_empty() {
                        println!("no advisory hits");
                    } else {
                        for h in hits {
                            println!(
                                "{}\t{}\t{}\t{}\t{}",
                                h.id,
                                h.advisory_id,
                                h.purl,
                                h.asset_ref,
                                h.status.as_str()
                            );
                        }
                    }
                    Exit::Success
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
        VulnCommand::ImportCsaf { path, asset } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::VulnImport,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(refusal) => return refused(refusal.code()),
            };
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(error) => {
                    eprintln!("error: cannot read {}: {error}", path.display());
                    return Exit::Usage;
                }
            };
            let docs = match corro_advisory::csaf::parse_csaf_document(&bytes) {
                Ok(d) => d,
                Err(error) => {
                    eprintln!("error: invalid CSAF document: {error}");
                    return Exit::Usage;
                }
            };
            let mut recorded = 0_usize;
            for adv in docs {
                for purl in adv.affected_purls {
                    match corro_kernel::p2::record_advisory_hit(
                        &store,
                        &auth,
                        &adv.tracking_id,
                        &purl,
                        &asset,
                        corro_model::AdvisoryHitStatus::Present,
                        now,
                    )
                    .await
                    {
                        Ok(_) => recorded += 1,
                        Err(error) => {
                            eprintln!("error: {error}");
                            return Exit::Runtime;
                        }
                    }
                }
            }
            println!("recorded advisory hits: {recorded}");
            Exit::Success
        }
    }
}

async fn cmd_evidence(config: &corro_config::Config, cmd: EvidenceCommand) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        EvidenceCommand::Verify {
            engagement,
            full,
            anchor,
        } => {
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EvidenceVerify,
                    &resource,
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            let eng_id = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(id) => id,
                Err(exit) => return exit,
            };
            let loaded_anchor = match anchor {
                Some(path) => match load_anchor(&store, &identity.boundary, &path).await {
                    Ok(anchor) => Some(anchor),
                    Err(exit) => return exit,
                },
                None => None,
            };
            let check = match verify_evidence_or_exit6(
                &store,
                &identity,
                &eng_id,
                &VerifyOptions {
                    full,
                    anchor: loaded_anchor,
                },
                now,
            )
            .await
            {
                Ok(check) => check,
                Err(exit) => return exit,
            };
            let head = check.head.map_or_else(
                || "empty".to_owned(),
                |head| format!("{}@{}", head.seq, head.link_hash),
            );
            println!(
                "ok: {} link(s) checked, {} purged, start={:?}, head={head}",
                check.checked, check.purged, check.start
            );
            Exit::Success
        }
        EvidenceCommand::Anchor { engagement, out } => {
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::EvidenceAnchor,
                    &resource,
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            let eng_id = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(id) => id,
                Err(exit) => return exit,
            };
            match evidence::anchor(
                &store,
                &identity.boundary,
                identity.actor(),
                &eng_id,
                &identity.operator_key,
                now,
            )
            .await
            {
                Ok(anchor) => {
                    let bytes = match anchor.to_canonical_json() {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            eprintln!("error: {error}");
                            return Exit::Runtime;
                        }
                    };
                    match write_output(Some(&out), &bytes) {
                        Ok(()) => Exit::Success,
                        Err(exit) => exit,
                    }
                }
                Err(CustodyError::NotIntact { seq, kind }) => {
                    if let Ok(check) = evidence::verify(
                        &store,
                        &identity.boundary,
                        &eng_id,
                        &VerifyOptions::default(),
                    )
                    .await
                    {
                        let _best_effort = evidence::record_tamper(
                            &store,
                            &identity.boundary,
                            identity.actor(),
                            &eng_id,
                            &check,
                            now,
                        )
                        .await;
                    }
                    crate::context::critical_evidence_warning(&eng_id, seq, kind);
                    Exit::CustodyNotIntact
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
    }
}

async fn cmd_audit_verify(config: &corro_config::Config, _full: bool) -> Exit {
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(identity) => identity,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::AuditVerify,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    match audit::verify_chain(&store, &identity.boundary, None).await {
        Ok(check) if check.intact() => {
            println!("ok: {} audit link(s) checked", check.checked);
            Exit::Success
        }
        Ok(check) => {
            if let Some((seq, kind)) = check.broken {
                eprintln!(
                    "CRITICAL: audit chain for {} is NOT intact at seq {seq} ({})",
                    identity.boundary,
                    kind.as_str()
                );
            }
            Exit::CustodyNotIntact
        }
        Err(error) => {
            eprintln!("error: {error}");
            Exit::Runtime
        }
    }
}

async fn cmd_retention(config: &corro_config::Config, cmd: RetentionCommand) -> Exit {
    match cmd {
        RetentionCommand::Status => {
            let now = match now_utc() {
                Ok(now) => now,
                Err(exit) => return exit,
            };
            let data_dir = match resolve_data_dir(config, None) {
                Ok(dir) => dir,
                Err(exit) => return exit,
            };
            let store = match open_store(&data_dir, false, now).await {
                Ok(store) => store,
                Err(exit) => return exit,
            };
            let identity = match load_identity(&store, &data_dir, now).await {
                Ok(identity) => identity,
                Err(exit) => return exit,
            };
            let policies = match store.retention_policies(&identity.boundary).await {
                Ok(policies) => policies,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Exit::Runtime;
                }
            };
            let retention = match check_retention(config, &store, &identity.boundary, now).await {
                Ok(retention) => retention,
                Err(exit) => return exit,
            };
            for class in RetentionClass::ALL {
                let floor =
                    retention_floor(class).map_or_else(|| "-".to_owned(), |d| d.to_string());
                let configured = config
                    .retention
                    .configured(class)
                    .map_or_else(|| "-".to_owned(), |d| d.to_string());
                let effective = retention
                    .duration(class)
                    .map_or_else(|| "-".to_owned(), |d| d.to_string());
                println!("{class}\tfloor={floor}\tconfigured={configured}\teffective={effective}");
            }
            println!("loaded_policies: {}", policies.len());
            if let Some(effective) = retention.duration(RetentionClass::RawOutput)
                && let Ok(seconds) = i64::try_from(effective.seconds())
                && let Some(neg) = seconds.checked_neg()
                && let Ok(cutoff) = now.checked_add_seconds(neg)
                && let Ok(due) = store
                    .retention_due(&identity.boundary, RetentionClass::RawOutput, cutoff)
                    .await
            {
                println!("due_raw_output: {}", due.len());
            }
            Exit::Success
        }
        RetentionCommand::Run => {
            let now = match now_utc() {
                Ok(now) => now,
                Err(exit) => return exit,
            };
            let data_dir = match resolve_data_dir(config, None) {
                Ok(dir) => dir,
                Err(exit) => return exit,
            };
            let store = match open_store(&data_dir, false, now).await {
                Ok(store) => store,
                Err(exit) => return exit,
            };
            let identity = match load_identity(&store, &data_dir, now).await {
                Ok(identity) => identity,
                Err(exit) => return exit,
            };
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::RetentionRun,
                    &ResourceRef {
                        boundary: identity.boundary.clone(),
                    },
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            let retention = match check_retention(config, &store, &identity.boundary, now).await {
                Ok(retention) => retention,
                Err(exit) => return exit,
            };
            let log_dir = data_dir.join("logs");
            match corro_config::run_retention(
                &store,
                &identity.boundary,
                identity.actor(),
                &retention,
                Some(&log_dir),
                now,
            )
            .await
            {
                Ok(report) => {
                    println!(
                        "purged_blobs: {}\npurged_logs: {}\nskipped_held: {}\nskipped_protected: {}\ndeferred_checker_error: {}",
                        report.purged_blobs,
                        report.purged_logs,
                        report.skipped_held,
                        report.skipped_protected,
                        report.deferred_checker_error,
                    );
                    Exit::Success
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
            }
        }
        RetentionCommand::LoadPolicy { file } => {
            let now = match now_utc() {
                Ok(now) => now,
                Err(exit) => return exit,
            };
            let bytes = match std::fs::read(&file) {
                Ok(bytes) => bytes,
                Err(error) => {
                    eprintln!("error: cannot read {}: {error}", file.display());
                    return Exit::Usage;
                }
            };
            let data_dir = match resolve_data_dir(config, None) {
                Ok(dir) => dir,
                Err(exit) => return exit,
            };
            let store = match open_store(&data_dir, false, now).await {
                Ok(store) => store,
                Err(exit) => return exit,
            };
            let identity = match load_identity(&store, &data_dir, now).await {
                Ok(identity) => identity,
                Err(exit) => return exit,
            };
            if let Err(refusal) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::RetentionLoadPolicy,
                    &ResourceRef {
                        boundary: identity.boundary.clone(),
                    },
                    now,
                )
                .await
            {
                return refused(refusal.code());
            }
            match corro_config::load_retention_policy(
                &store,
                &identity.boundary,
                identity.actor(),
                &bytes,
                now,
            )
            .await
            {
                Ok(record) => {
                    println!(
                        "id: {}\nsha256: {}\napproved_by: {}",
                        record.id, record.sha256, record.approved_by
                    );
                    Exit::Success
                }
                Err(corro_config::PolicyLoadError::Store(error)) => {
                    eprintln!("error: {error}");
                    Exit::Runtime
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    Exit::Usage
                }
            }
        }
    }
}

async fn cmd_push(config: &corro_config::Config, args: PushArgs) -> Exit {
    let data_dir = match resolve_data_dir(config, None) {
        Ok(dir) => dir,
        Err(exit) => return exit,
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => return exit,
    };
    let store = match open_store(&data_dir, false, now).await {
        Ok(store) => store,
        Err(exit) => return exit,
    };
    let identity = match load_identity(&store, &data_dir, now).await {
        Ok(id) => id,
        Err(exit) => return exit,
    };
    if let Err(refusal) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::SyncPush,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(refusal.code());
    }
    let audit_check = match audit::verify_chain(&store, &identity.boundary, None).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return Exit::Runtime;
        }
    };
    if !audit_check.intact() {
        eprintln!("CRITICAL: local audit chain is not intact; refusing to push");
        return Exit::CustodyNotIntact;
    }
    let engs = match store.list_engagements(&identity.boundary).await {
        Ok(list) => list,
        Err(e) => {
            eprintln!("error: {}", corro_model::redact_text(&e.to_string()));
            return Exit::Runtime;
        }
    };
    for eng in engs {
        if let Err(exit) =
            verify_evidence_or_exit6(&store, &identity, &eng.id, &VerifyOptions::default(), now)
                .await
        {
            return exit;
        }
    }
    let tsa_pubkey = match args.tsa_pubkey.as_deref() {
        Some(hex) => match corro_model::hash::from_hex_32(hex) {
            Some(pk) => Some(pk),
            None => {
                eprintln!("error: invalid --tsa-pubkey; expected 64 hex characters");
                return Exit::Usage;
            }
        },
        None => None,
    };
    let effective_tsa_url = args.tsa_url.as_deref().or(config.server.tsa_url.as_deref());
    let key = match OperatorKey::load(&data_dir.join(KEYS_DIR).join(OPERATOR_KEY_FILE)) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("error: {e}");
            return Exit::Runtime;
        }
    };
    match crate::push::push_to_server(
        &store,
        &identity.boundary,
        &key,
        identity.actor(),
        crate::push::PushRequest {
            server_url: &args.server,
            peer_id: &args.peer_id,
            initial: args.initial,
            tsa_url: effective_tsa_url,
            tsa_pubkey: tsa_pubkey.as_ref(),
        },
        now,
    )
    .await
    {
        Ok(summary) => {
            println!(
                "pushed: applied={} skipped_duplicates={} last_seq={} tsa_anchored={}",
                summary.applied, summary.skipped_duplicates, summary.last_seq, summary.tsa_anchored
            );
            Exit::Success
        }
        Err(crate::push::PushError::Usage(msg)) => {
            eprintln!("error: {msg}");
            Exit::Usage
        }
        Err(crate::push::PushError::Refused(msg)) => refused(msg),
        Err(crate::push::PushError::Runtime(msg)) => {
            eprintln!("error: {msg}");
            Exit::Runtime
        }
    }
}

async fn cmd_config_check(config: &corro_config::Config, quiet: bool) -> Exit {
    // Open the store if it already exists so newer schemas are caught as exit 2
    // and stored signed retention policies are checked (M8.1).
    let approved = if let Ok(data_dir) = resolve_data_dir(config, None)
        && data_dir.join(STORE_FILE).exists()
    {
        let now = match now_utc() {
            Ok(now) => now,
            Err(exit) => return exit,
        };
        let store = match open_store(&data_dir, false, now).await {
            Ok(store) => store,
            Err(exit) => return exit,
        };
        match store.list_boundaries().await {
            Ok(boundaries) => {
                if let Some(boundary) = boundaries.first() {
                    check_retention(config, &store, &boundary.id, now).await
                } else {
                    check_retention_floors_only(config)
                }
            }
            Err(error) => {
                eprintln!("error: {error}");
                return Exit::Runtime;
            }
        }
    } else {
        check_retention_floors_only(config)
    };
    if let Err(exit) = approved {
        return exit;
    }
    if !quiet {
        println!("config ok");
    }
    Exit::Success
}

async fn cmd_project(config: &corro_config::Config, cmd: ProjectCommand) -> Exit {
    let now = match now_utc() {
        Ok(n) => n,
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
        Ok(id) => id,
        Err(e) => return e,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        ProjectCommand::New {
            slug,
            name,
            repo_url,
            branch,
        } => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ProjectCreate,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            let git = match repo_url {
                Some(url) => match corro_model::GitSourceBinding::new(&url, &branch) {
                    Ok(g) => Some(g),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return Exit::Usage;
                    }
                },
                None => None,
            };
            match corro_kernel::project::create_project(
                &store,
                &auth,
                &slug,
                &name,
                git.as_ref(),
                now,
            )
            .await
            {
                Ok(p) => {
                    println!("{}\t{}\t{}", p.id, p.slug, p.default_branch);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        ProjectCommand::List => {
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ProjectRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.projects(&identity.boundary).await {
                Ok(items) => {
                    for p in items {
                        println!("{}\t{}\t{}", p.id, p.slug, p.display_name);
                    }
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Runtime
                }
            }
        }
        ProjectCommand::Show { id } => {
            let prj = match corro_model::ProjectId::parse(&id) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ProjectRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.project(&identity.boundary, &prj).await {
                Ok(Some(p)) => {
                    println!(
                        "id: {}\nslug: {}\ndisplay_name: {}\ndefault_branch: {}\nrepo_url: {}",
                        p.id,
                        p.slug,
                        p.display_name,
                        p.default_branch,
                        p.repo_url.as_deref().unwrap_or("-")
                    );
                    Exit::Success
                }
                Ok(None) => {
                    eprintln!("error: project {prj} not found");
                    Exit::Usage
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Runtime
                }
            }
        }
        ProjectCommand::Scan {
            id,
            path,
            branch,
            commit,
            changed_lines,
            import_sbom,
        } => {
            let prj = match corro_model::ProjectId::parse(&id) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ProjectScan,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            let mut sbom_score: u8 = 0;
            let mut measures = vec![("path.exists".to_owned(), i64::from(path.exists()), None)];
            if let Some(sbom_path) = import_sbom {
                let bytes = match fs::read(&sbom_path) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("error: cannot read SBOM {}: {e}", sbom_path.display());
                        return Exit::Usage;
                    }
                };
                match corro_pipeline::inventory_ext::import_external_sbom(&bytes) {
                    Ok(summary) => {
                        sbom_score = summary.quality_score.total;
                        measures.push((
                            "sbom.components".to_owned(),
                            i64::try_from(summary.component_count).unwrap_or(i64::MAX),
                            None,
                        ));
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return Exit::Usage;
                    }
                }
            }
            let kind = if changed_lines {
                corro_model::ProjectSnapshotKind::ChangedLines
            } else {
                corro_model::ProjectSnapshotKind::FullBaseline
            };
            let snap = corro_kernel::project::SnapshotInput {
                project: prj,
                branch,
                commit_sha: commit,
                kind,
                rating: corro_model::QualityRating::A,
                sbom_quality_score: sbom_score,
                coverage_status: CoverageStatus::Complete,
                measures,
                secrets: Vec::new(),
            };
            match corro_kernel::project::record_snapshot(&store, &auth, snap, now).await {
                Ok(s) => {
                    println!(
                        "{}\t{}\t{}\tsbom_quality={}",
                        s.id,
                        s.kind,
                        s.rating.as_str(),
                        s.sbom_quality_score
                    );
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Runtime
                }
            }
        }
        ProjectCommand::History { id, branch } => {
            let prj = match corro_model::ProjectId::parse(&id) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ProjectRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store
                .project_snapshots(&identity.boundary, &prj, branch.as_deref())
                .await
            {
                Ok(snaps) => {
                    for s in snaps {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\tsbom_quality={}",
                            s.id,
                            s.branch,
                            s.commit_sha,
                            s.kind,
                            s.rating.as_str(),
                            s.sbom_quality_score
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
        ProjectCommand::Suppress {
            finding,
            reason,
            expires_at,
        } => {
            let fnd = match FindingId::parse(&finding) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let exp = match expires_at {
                Some(s) => match corro_model::UtcTimestamp::parse_canonical(&s) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return Exit::Usage;
                    }
                },
                None => None,
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::SuppressionManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::project::create_suppression(&store, &auth, &fnd, &reason, exp, now)
                .await
            {
                Ok(rec) => {
                    println!("{}\t{}\tkeep-and-flag", rec.id, rec.finding);
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        ProjectCommand::Unsuppress { id } => {
            let sup = match corro_model::SuppressionId::parse(&id) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::SuppressionManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::project::revoke_suppression(&store, &auth, &sup, now).await {
                Ok(()) => {
                    println!("revoked\t{sup}");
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

async fn cmd_claim(config: &corro_config::Config, cmd: ClaimCommand) -> Exit {
    let now = match now_utc() {
        Ok(n) => n,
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
        Ok(id) => id,
        Err(e) => return e,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        ClaimCommand::Propose {
            engagement,
            payload,
            machine,
        } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            let bytes = match fs::read(&payload) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: cannot read {}: {e}", payload.display());
                    return Exit::Usage;
                }
            };
            let parsed: corro_model::ClaimPayload = match serde_json::from_slice(&bytes) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: invalid claim payload: {e}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ClaimPropose,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::claim::propose_claim(&store, &auth, &eng, parsed, machine, now)
                .await
            {
                Ok(c) => {
                    println!("{}\t{}\t{}", c.id, c.kind, c.status.as_str());
                    Exit::Success
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Refused
                }
            }
        }
        ClaimCommand::Verify {
            id,
            confidence_bps,
            rationale,
        } => {
            let clm = match corro_model::ClaimId::parse(&id) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ClaimVerify,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::claim::verify_claim(
                &store,
                &auth,
                &clm,
                confidence_bps,
                config.confidence,
                &rationale,
                now,
            )
            .await
            {
                Ok(v) => {
                    println!(
                        "{}\t{}\tthreshold={}",
                        v.claim,
                        v.decision.as_str(),
                        v.applied_threshold_bps
                    );
                    Exit::Success
                }
                Err(corro_kernel::claim::ClaimError::Refused(code)) => refused(code),
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        ClaimCommand::Confirm { id, rationale } => {
            let clm = match corro_model::ClaimId::parse(&id) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::ClaimConfirm,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::claim::confirm_claim(&store, &auth, &clm, &rationale, now).await {
                Ok(v) => {
                    println!("{}\t{}", v.claim, v.decision.as_str());
                    Exit::Success
                }
                Err(corro_kernel::claim::ClaimError::Refused(code)) => refused(code),
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        ClaimCommand::List { engagement } => {
            let eng = match resolve_engagement(&data_dir, engagement.as_deref()) {
                Ok(e) => e,
                Err(x) => return x,
            };
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::FindingsRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.claims(&identity.boundary, &eng).await {
                Ok(items) => {
                    for c in items {
                        println!(
                            "{}\t{}\t{}\tmachine={}",
                            c.id,
                            c.kind,
                            c.status.as_str(),
                            c.proposer_is_machine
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

async fn cmd_mcp_serve(config: &corro_config::Config, explicit_engagement: Option<&str>) -> Exit {
    let now = match now_utc() {
        Ok(n) => n,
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
        Ok(id) => id,
        Err(e) => return e,
    };
    let eng = match resolve_engagement(&data_dir, explicit_engagement) {
        Ok(e) => e,
        Err(x) => return x,
    };
    if let Err(r) = identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::ClaimPropose,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        return refused(r.code());
    }
    let current_aup = aup::current();
    let accepted = match store
        .aup_acceptances(&identity.boundary, identity.actor())
        .await
    {
        Ok(rows) => rows
            .into_iter()
            .any(|a| a.aup_version == current_aup.version && a.aup_sha256 == current_aup.sha256),
        Err(e) => {
            eprintln!("error: {}", corro_model::redact_text(&e.to_string()));
            return Exit::Runtime;
        }
    };
    if !accepted {
        return refused("acceptable-use-not-accepted");
    }
    if let Err(exit) =
        verify_evidence_or_exit6(&store, &identity, &eng, &VerifyOptions::default(), now).await
    {
        return exit;
    }
    match crate::mcp::verify_session_start(&store, &identity.boundary, &eng).await {
        Ok(()) => {}
        Err(crate::mcp::McpStartError::EngagementNotFound) => {
            eprintln!("error: engagement {eng} not found");
            return Exit::Usage;
        }
        Err(crate::mcp::McpStartError::CustodyNotIntact { seq, kind }) => {
            crate::context::critical_evidence_warning(&eng, seq, kind);
            return Exit::CustodyNotIntact;
        }
        Err(crate::mcp::McpStartError::Runtime(msg)) => {
            eprintln!("error: {}", corro_model::redact_text(&msg));
            return Exit::Runtime;
        }
    }
    match crate::mcp::serve_stdio(&store, &identity.boundary, identity.actor(), &eng, || {
        corro_model::Clock::now(&corro_model::SystemClock)
            .map_err(|e| format!("system clock unavailable: {e}"))
    })
    .await
    {
        Ok(()) => Exit::Success,
        Err(msg) => {
            eprintln!("error: {}", corro_model::redact_text(&msg));
            Exit::Runtime
        }
    }
}

async fn cmd_report_render(
    config: &corro_config::Config,
    explicit_engagement: Option<&str>,
    format: DocReportFormat,
    locale: &str,
    tz: &str,
    out: Option<&std::path::Path>,
) -> Exit {
    let now = match now_utc() {
        Ok(n) => n,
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
        Ok(id) => id,
        Err(e) => return e,
    };
    let eng = match resolve_engagement(&data_dir, explicit_engagement) {
        Ok(e) => e,
        Err(x) => return x,
    };
    let auth = match identity
        .authorizer
        .decide_operation_audited(
            &store,
            &identity.authenticated,
            Operation::ReportRender,
            &ResourceRef {
                boundary: identity.boundary.clone(),
            },
            now,
        )
        .await
    {
        Ok(a) => a,
        Err(r) => return refused(r.code()),
    };
    if let Err(exit) =
        verify_evidence_or_exit6(&store, &identity, &eng, &VerifyOptions::default(), now).await
    {
        return exit;
    }
    let data = match corro_kernel::report::collect_verified_report_data(&store, &auth, &eng).await {
        Ok(d) => d,
        Err(corro_kernel::report::ReportServiceError::CustodyNotIntact(_)) => {
            crate::context::critical_evidence_warning(&eng, 0, "custody-not-intact");
            return Exit::CustodyNotIntact;
        }
        Err(e) => {
            eprintln!("error: {e}");
            return Exit::Runtime;
        }
    };
    let doc_fmt = match format {
        DocReportFormat::Html => corro_export::report::ReportDocFormat::Html,
        DocReportFormat::Md => corro_export::report::ReportDocFormat::Markdown,
        DocReportFormat::Json => corro_export::report::ReportDocFormat::Json,
    };
    let input = corro_export::report::RenderReportInput {
        engagement_id: eng.as_str().to_owned(),
        locale: locale.to_owned(),
        tz_offset: tz.to_owned(),
        generated_at: now,
        coverage_status: data.coverage_status,
        findings: data
            .findings
            .iter()
            .map(|f| corro_export::report::ReportFindingRow {
                id: f.id.as_str().to_owned(),
                dedup_key: f.dedup_key.clone(),
                kind: f.kind.clone(),
                status: f.status.clone(),
                priority_score: f.priority_score,
                confirmed_by: f
                    .confirmed_by
                    .as_ref()
                    .map(|p| p.as_str().to_owned())
                    .unwrap_or_default(),
            })
            .collect(),
        exhibits: data
            .exhibits
            .iter()
            .map(|e| corro_export::report::ReportExhibitRow {
                seq: e.seq,
                content_sha256: e.content_sha256.to_string(),
                content_type: e.content_type.clone(),
                producer: e.producer.clone(),
            })
            .collect(),
    };
    let bytes = match corro_export::report::render_report(doc_fmt, &input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return Exit::Runtime;
        }
    };
    if let Err(e) = corro_kernel::report::record_rendered_report(
        &store,
        &auth,
        &eng,
        doc_fmt.as_str(),
        locale,
        tz,
        &bytes,
        u64::try_from(data.findings.len()).unwrap_or(u64::MAX),
        u64::try_from(data.exhibits.len()).unwrap_or(u64::MAX),
        now,
    )
    .await
    {
        eprintln!("error: {e}");
        return Exit::Runtime;
    }
    match write_output(out, &bytes) {
        Ok(()) => Exit::Success,
        Err(e) => e,
    }
}

async fn cmd_sla(config: &corro_config::Config, cmd: SlaCommand) -> Exit {
    let now = match now_utc() {
        Ok(n) => n,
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
        Ok(id) => id,
        Err(e) => return e,
    };
    let resource = ResourceRef {
        boundary: identity.boundary.clone(),
    };
    match cmd {
        SlaCommand::Status => {
            if let Err(r) = identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::SlaRead,
                    &resource,
                    now,
                )
                .await
            {
                return refused(r.code());
            }
            match store.sla_states(&identity.boundary).await {
                Ok(items) => {
                    for s in items {
                        println!(
                            "{}\tscore={}\ttier={}\tdeadline={}",
                            s.finding,
                            s.score,
                            s.tier.as_str(),
                            s.deadline_at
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
        SlaCommand::Escalate {
            finding,
            tier,
            reason,
        } => {
            let fnd = match FindingId::parse(&finding) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let Some(sla_tier) = corro_model::SlaTier::parse(&tier) else {
                eprintln!("error: invalid tier {tier:?}");
                return Exit::Usage;
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::SlaManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::sla::escalate_sla(&store, &auth, &fnd, sla_tier, &reason, now).await
            {
                Ok(s) => {
                    println!(
                        "{}\t{}\tdeadline={}",
                        s.finding,
                        s.tier.as_str(),
                        s.deadline_at
                    );
                    Exit::Success
                }
                Err(corro_kernel::sla::SlaError::Refused(code)) => refused(code),
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        SlaCommand::AcceptRisk {
            finding,
            reason,
            control,
            expires_at,
        } => {
            let fnd = match FindingId::parse(&finding) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let exp = match corro_model::UtcTimestamp::parse_canonical(&expires_at) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Exit::Usage;
                }
            };
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::SlaManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::sla::accept_risk(&store, &auth, &fnd, &reason, &control, exp, now)
                .await
            {
                Ok(ra) => {
                    println!("{}\t{}\texpires={}", ra.id, ra.finding, ra.expires_at);
                    Exit::Success
                }
                Err(corro_kernel::sla::SlaError::Refused(code)) => refused(code),
                Err(e) => {
                    eprintln!("error: {e}");
                    Exit::Usage
                }
            }
        }
        SlaCommand::Reconcile => {
            let auth = match identity
                .authorizer
                .decide_operation_audited(
                    &store,
                    &identity.authenticated,
                    Operation::SlaManage,
                    &resource,
                    now,
                )
                .await
            {
                Ok(a) => a,
                Err(r) => return refused(r.code()),
            };
            match corro_kernel::sla::reconcile_expired_risk_acceptances(&store, &auth, now).await {
                Ok(n) => {
                    println!("reopened: {n}");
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

async fn cmd_ide_serve(
    config: &corro_config::Config,
    stdio: bool,
    socket: Option<&std::path::Path>,
    explicit_engagement: Option<&str>,
) -> Exit {
    if stdio && socket.is_some() {
        eprintln!("error: --stdio and --socket are mutually exclusive");
        return Exit::Usage;
    }
    let now = match now_utc() {
        Ok(n) => n,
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
        Ok(id) => id,
        Err(e) => return e,
    };
    let eng = match resolve_engagement(&data_dir, explicit_engagement) {
        Ok(e) => e,
        Err(x) => return x,
    };
    #[cfg(unix)]
    if let Some(sock) = socket
        && !stdio
    {
        return crate::ide::serve_unix_socket(sock, config, &store, &data_dir, &identity, &eng)
            .await;
    }
    #[cfg(not(unix))]
    if socket.is_some() && !stdio {
        eprintln!("error: --socket Unix domain sockets are only supported on Unix; use --stdio");
        return Exit::Usage;
    }
    let _ = stdio;
    crate::ide::serve_stdio(config, &store, &data_dir, &identity, &eng).await
}
