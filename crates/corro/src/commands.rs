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
use corro_kernel::identity::OperatorKey;
use corro_kernel::policy::EngagementPolicy;
use corro_kernel::scope::{ScopeDecision, Target, TargetKind as KernelTargetKind};
use corro_kernel::{Operation, ResourceRef, aup, authn, engagement};
use corro_model::RetentionClass;
use corro_pipeline::{
    LocalScheduler, Operator, PipelineSettings, ScanOutcome, ScanRequest, SchedulerError,
    load_report, next_ordinal, submit,
};
use corro_store::{CoverageStatus, Store};

use crate::cli::{
    AuditCommand, AupCommand, Cli, Command, EngagementCommand, EngagementNewArgs, EvidenceCommand,
    FindingsCommand, GateCiArgs, GateCommand, InitArgs, ReportFormat, RetentionCommand,
    SbomCommand, SbomFormat, ScanArgs, ScopeCommand, SourceKind, TargetKind, VulnCommand,
};
use crate::context::{
    INSTALL_KEY_FILE, KEYS_DIR, OPERATOR_KEY_FILE, STORE_FILE, TMP_DIR, build_runtime,
    check_retention, check_retention_floors_only, kernel_error, load_anchor, load_config,
    load_identity, now_utc, open_store, refused, resolve_data_dir, resolve_engagement,
    resolve_profile, resolve_report_format, resolve_run, threshold_to_severity,
    verify_evidence_or_exit6, warn_missing_catalogues, write_current_engagement, write_output,
};
use crate::exit::Exit;
use crate::gate::{GateCondition, evaluate_gate, exit_for_outcome};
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
    match cli.command {
        Command::Init(args) => cmd_init(&config, args, quiet).await,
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
        Command::Findings(FindingsCommand::List { run, format, out }) => {
            cmd_findings_list(&config, &profile, run.as_deref(), format, out.as_deref()).await
        }
        Command::Gate(GateCommand::Ci(args)) => cmd_gate_ci(&config, &profile, args).await,
        Command::Vuln(cmd) => cmd_vuln(&config, cmd, quiet).await,
        Command::Evidence(cmd) => cmd_evidence(&config, cmd).await,
        Command::Audit(AuditCommand::Verify { full }) => cmd_audit_verify(&config, full).await,
        Command::Retention(cmd) => cmd_retention(&config, cmd).await,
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

async fn cmd_init(config: &corro_config::Config, args: InitArgs, quiet: bool) -> Exit {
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
            match EngagementPolicy::local_quickstart(canonical_text, now) {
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

async fn run_scan_pipeline(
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
    let gate_result = evaluate_gate(&condition, &report);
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
            for class in RetentionClass::ALL {
                let floor =
                    retention_floor(class).map_or_else(|| "-".to_owned(), |d| d.to_string());
                let configured = config
                    .retention
                    .configured(class)
                    .map_or_else(|| "-".to_owned(), |d| d.to_string());
                println!("{class}\tfloor={floor}\tconfigured={configured}");
            }
            println!("loaded_policies: {}", policies.len());
            if let Some(floor) = retention_floor(RetentionClass::RawOutput)
                && let Ok(seconds) = i64::try_from(floor.seconds())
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
