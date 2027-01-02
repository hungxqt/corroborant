//! The `corro` command tree for P0 (§2.8 of the P0 plan). Handlers arrive in M7.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::exit::Exit;

/// Corroborant: governed, local-first security assessment.
#[derive(Debug, Parser)]
#[command(name = "corro", version, about)]
pub struct Cli {
    /// Configuration file; defaults to the per-user configuration directory.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Named profile, for example `ci-strict`.
    #[arg(long, global = true, value_name = "NAME")]
    pub profile: Option<String>,
    /// Suppress non-critical diagnostic messages (never suppresses custody-tamper warnings or refusals).
    #[arg(long, short, global = true)]
    pub quiet: bool,
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create the configuration, the operator key and the local store.
    Init(InitArgs),
    /// Show or accept the acceptable-use policy.
    #[command(subcommand)]
    Aup(AupCommand),
    /// Create engagements and move them through their lifecycle.
    #[command(subcommand)]
    Engagement(EngagementCommand),
    /// Dry-run scope decisions without resolving names.
    #[command(subcommand)]
    Scope(ScopeCommand),
    /// Run the software-composition pipeline on a directory.
    Scan(ScanArgs),
    /// Export software bills of materials.
    #[command(subcommand)]
    Sbom(SbomCommand),
    /// List findings in risk order.
    #[command(subcommand)]
    Findings(FindingsCommand),
    /// Gates with stable exit codes.
    #[command(subcommand)]
    Gate(GateCommand),
    /// Import, synchronise and inspect the advisory catalogue.
    #[command(subcommand)]
    Vuln(VulnCommand),
    /// Verify and anchor evidence chains.
    #[command(subcommand)]
    Evidence(EvidenceCommand),
    /// Verify the audit chain.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Inspect and run retention.
    #[command(subcommand)]
    Retention(RetentionCommand),
    /// Push signed local events to a self-hosted team server.
    Push(PushArgs),
    /// Manage long-lived projects, snapshots, and keep-and-flag suppressions.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Propose, independently verify, confirm, and list typed analytical claims.
    #[command(subcommand)]
    Claim(ClaimCommand),
    /// Run the engagement-pinned, executor-free MCP stdio server.
    #[command(subcommand)]
    Mcp(McpCommand),
    /// Render deterministic evidence-verified reports.
    #[command(subcommand)]
    Report(ReportCommand),
    /// Inspect SLA deadlines, escalate tiers, accept risk, and reconcile expiries.
    #[command(subcommand)]
    Sla(SlaCommand),
    /// Serve local IDE SARIF 2.1.0 analysis over stdio or Unix domain socket.
    #[command(subcommand)]
    Ide(IdeCommand),
    /// Export VEX documents in OpenVEX 0.2.0 format.
    #[command(subcommand)]
    Vex(VexCommand),
    /// Manage re-test campaigns, immutable snapshots, deltas, and sign-off.
    #[command(subcommand)]
    Campaign(CampaignCommand),
    /// Inspect transactional outbox delivery state.
    #[command(subcommand)]
    Outbox(OutboxCommand),
    /// Manage reviewed outbound destinations and remote-write journal entries.
    #[command(subcommand)]
    Publish(PublishCommand),
    /// Manage defensive governance policies, proposals, clearances, and halt/resume.
    #[command(subcommand)]
    Governance(GovernanceCommand),
    /// Run offline synthetic event simulations (`SIMULATED`, zero network/target I/O).
    #[command(subcommand)]
    Simulate(SimulateCommand),
    /// Manage defensive fleet agents, one-time tokens, revocations, and canary rollouts.
    #[command(subcommand)]
    Fleet(FleetCommand),
    /// Ingest runtime detections, run bounded correlation, and manage event-sourced incidents.
    #[command(subcommand)]
    Incident(IncidentCommand),
    /// Propose, approve, apply, verify, roll back, and halt predefined defensive responses.
    #[command(subcommand)]
    Response(ResponseCommand),
    /// Evaluate read-only allowlisted cloud posture snapshots without embedded credentials.
    #[command(subcommand)]
    Cloud(CloudCommand),
    /// Validate the configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Print the stable exit-code table.
    ExitCodes,
}

/// `corro project …`
#[derive(Debug, Subcommand)]
pub enum ProjectCommand {
    /// Create a long-lived project independent of any engagement.
    New {
        /// Lowercase kebab-case slug.
        slug: String,
        /// Human-readable display name.
        #[arg(long)]
        name: String,
        /// Optional credential-free HTTPS Git URL.
        #[arg(long)]
        repo_url: Option<String>,
        /// Default branch (default: main).
        #[arg(long, default_value = "main")]
        branch: String,
    },
    /// List projects in the local boundary.
    List,
    /// Show a single project.
    Show {
        /// Project identifier (`prj-…`).
        id: String,
    },
    /// Record an immutable branch-scoped snapshot for a project directory or archive.
    Scan {
        /// Project identifier (`prj-…`).
        id: String,
        /// Local directory path to inspect.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Branch name (default: main).
        #[arg(long, default_value = "main")]
        branch: String,
        /// Commit SHA or revision label.
        #[arg(long, default_value = "worktree")]
        commit: String,
        /// Record a changed-lines snapshot (never replaces full baseline).
        #[arg(long)]
        changed_lines: bool,
        /// Optional external SBOM JSON file to import and score.
        #[arg(long)]
        import_sbom: Option<PathBuf>,
    },
    /// Show immutable snapshot history for a project.
    History {
        /// Project identifier (`prj-…`).
        id: String,
        /// Optional branch filter.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Create a keep-and-flag suppression (exempts CI exit 4 only; finding remains stored).
    Suppress {
        /// Finding identifier (`fnd-…`).
        finding: String,
        /// Justification reason.
        #[arg(long)]
        reason: String,
        /// Optional RFC 3339 future expiry timestamp.
        #[arg(long)]
        expires_at: Option<String>,
    },
    /// Revoke an active keep-and-flag suppression.
    Unsuppress {
        /// Suppression identifier (`sup-…`).
        id: String,
    },
}

/// `corro claim …`
#[derive(Debug, Subcommand)]
pub enum ClaimCommand {
    /// Propose a closed 10-variant typed claim payload from JSON.
    Propose {
        /// Engagement identifier (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// JSON file containing a `ClaimPayload` object.
        #[arg(long)]
        payload: PathBuf,
        /// Mark the proposer as a machine actor.
        #[arg(long)]
        machine: bool,
    },
    /// Independently verify a proposed claim against configured basis-point bars.
    Verify {
        /// Claim identifier (`clm-…`).
        id: String,
        /// Confidence score in basis points (`0..=10000`).
        #[arg(long)]
        confidence_bps: u16,
        /// Verification rationale.
        #[arg(long)]
        rationale: String,
    },
    /// Confirm a verified claim (human actors only).
    Confirm {
        /// Claim identifier (`clm-…`).
        id: String,
        /// Confirmation rationale.
        #[arg(long)]
        rationale: String,
    },
    /// List claims and verdicts for an engagement.
    List {
        /// Engagement identifier (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
}

/// `corro mcp …`
#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Run the engagement-pinned, executor-free MCP JSON-RPC 2.0 stdio host.
    Serve {
        /// Pinned engagement identifier (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
}

/// `corro report …`
#[derive(Debug, Subcommand)]
pub enum ReportCommand {
    /// Render a deterministic report after verifying evidence custody.
    Render {
        /// Engagement identifier (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Output format (`html`, `md`, or `json`).
        #[arg(long, value_enum, default_value = "json")]
        format: DocReportFormat,
        /// Locale tag (e.g. `en-US`, `vi-VN`).
        #[arg(long, default_value = "en-US")]
        locale: String,
        /// Fixed UTC offset (e.g. `+00:00`, `+07:00`).
        #[arg(long, default_value = "+00:00")]
        tz: String,
        /// Output file path (default: stdout).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

/// Deterministic report document formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DocReportFormat {
    /// Escaped self-contained HTML.
    Html,
    /// Markdown.
    Md,
    /// Canonical JSON (`corro.report/v1`).
    Json,
}

/// `corro sla …`
#[derive(Debug, Subcommand)]
pub enum SlaCommand {
    /// List SLA states and active risk acceptances.
    Status,
    /// Escalate a finding's SLA tier strictly earlier than its anchored deadline.
    Escalate {
        /// Finding identifier (`fnd-…`).
        finding: String,
        /// Target tier (`critical`, `high`, `medium`, `low`).
        #[arg(long)]
        tier: String,
        /// Escalation reason.
        #[arg(long)]
        reason: String,
    },
    /// Record a governed human-owned accepted risk with strictly future expiry.
    AcceptRisk {
        /// Finding identifier (`fnd-…`).
        finding: String,
        /// Justification.
        #[arg(long)]
        reason: String,
        /// Compensating control description.
        #[arg(long)]
        control: String,
        /// Strictly future RFC 3339 expiry timestamp.
        #[arg(long)]
        expires_at: String,
    },
    /// Reopen any expired risk acceptances automatically.
    Reconcile,
}

/// `corro ide …`
#[derive(Debug, Subcommand)]
pub enum IdeCommand {
    /// Serve local SARIF 2.1.0 scan requests over stdio or Unix domain socket.
    Serve {
        /// Use newline-delimited JSON on stdin/stdout (default when `--socket` omitted).
        #[arg(long)]
        stdio: bool,
        /// Optional Unix domain socket path (Unix targets only).
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Engagement identifier (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
}

/// Arguments of `corro push`.
#[derive(Debug, Args)]
pub struct PushArgs {
    /// Team server base URL (`https://...` or loopback `http://127.0.0.1:...`).
    #[arg(long, value_name = "URL")]
    pub server: String,
    /// Perform an initial migration into an empty server boundary.
    #[arg(long)]
    pub initial: bool,
    /// Optional RFC 3161 TSA URL for anchoring the pushed batch head.
    #[arg(long, value_name = "URL")]
    pub tsa_url: Option<String>,
    /// Optional pinned Ed25519 TSA public key (64 hex chars) for verifying TSA responses.
    #[arg(long, value_name = "HEX")]
    pub tsa_pubkey: Option<String>,
    /// Logical peer identifier stored with the synchronization cursor.
    #[arg(long, default_value = "corro-cli")]
    pub peer_id: String,
}

/// Arguments of `corro init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Do not prompt; requires `--accept-aup`.
    #[arg(long)]
    pub non_interactive: bool,
    /// Accept this exact acceptable-use policy version.
    #[arg(long, value_name = "VERSION")]
    pub accept_aup: Option<String>,
    /// Data directory for the store, keys and plugin cache.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,
}

/// `corro aup …`
#[derive(Debug, Subcommand)]
pub enum AupCommand {
    /// Print the policy in force and its version.
    Show,
    /// Accept a version for the current operator.
    Accept {
        /// The exact version being accepted.
        version: String,
    },
}

/// `corro engagement …`
#[derive(Debug, Subcommand)]
pub enum EngagementCommand {
    /// Create an engagement from a policy file or the local quickstart.
    New(EngagementNewArgs),
    /// Move a draft engagement to active.
    Activate {
        /// Engagement identifier.
        id: String,
    },
    /// Move an active engagement to completed.
    Complete {
        /// Engagement identifier.
        id: String,
    },
    /// Archive an engagement (terminal).
    Archive {
        /// Engagement identifier.
        id: String,
    },
    /// Make an engagement the current one.
    Use {
        /// Engagement identifier.
        id: String,
    },
    /// Show an engagement.
    Show {
        /// Engagement identifier (default: the current engagement).
        id: Option<String>,
        /// Also print the engagement policy.
        #[arg(long)]
        policy: bool,
    },
    /// List engagements.
    List,
}

/// Arguments of `corro engagement new`.
#[derive(Debug, Args)]
pub struct EngagementNewArgs {
    /// Engagement policy file (TOML, schema `corro.engagement/v1`).
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Create and activate a local engagement scoped to `--target`.
    #[arg(long)]
    pub local_quickstart: bool,
    /// Directory the quickstart engagement covers (default: the current directory).
    #[arg(long, value_name = "PATH")]
    pub target: Option<PathBuf>,
}

/// `corro scope …`
#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// Show whether a target would be allowed or denied, and why.
    Test {
        /// The target, for example `./app`, `example.com` or `https://example.com/api`.
        target: String,
        /// Target kind; inferred when omitted.
        #[arg(long, value_enum)]
        kind: Option<TargetKind>,
        /// Engagement to test against (default: the current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
}

/// Scope target kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TargetKind {
    /// Domain name.
    Domain,
    /// IP address.
    Ip,
    /// CIDR range.
    Cidr,
    /// URL.
    Url,
    /// Repository (local path or HTTPS URL).
    Repository,
    /// Container image reference.
    Image,
    /// Cloud account.
    CloudAccount,
    /// Opaque process identifier.
    Process,
}

/// Arguments of `corro scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Engagement (default: the current engagement).
    #[arg(long)]
    pub engagement: Option<String>,
    /// Exit 3 when coverage is incomplete.
    #[arg(long)]
    pub strict_coverage: bool,
}

/// `corro sbom …`
#[derive(Debug, Subcommand)]
pub enum SbomCommand {
    /// Export the SBOM of a scan run.
    Export {
        /// Scan run (default: the latest run of the current engagement).
        #[arg(long)]
        run: Option<String>,
        /// Output format (default: cyclonedx).
        #[arg(long, value_enum)]
        format: Option<SbomFormat>,
        /// Output file (default: standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

/// SBOM formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SbomFormat {
    /// CycloneDX 1.7 JSON.
    Cyclonedx,
    /// CycloneDX 1.6 JSON.
    #[value(name = "cyclonedx-1.6")]
    Cyclonedx16,
    /// SPDX 2.3 JSON.
    Spdx,
    /// SPDX 3.0.1 JSON-LD.
    #[value(name = "spdx3")]
    Spdx3,
}

/// `corro findings …`
#[derive(Debug, Subcommand)]
pub enum FindingsCommand {
    /// List the findings of a scan run, in risk order.
    List {
        /// Scan run (default: the latest run of the current engagement).
        #[arg(long)]
        run: Option<String>,
        /// Output format (default: table on a terminal, json otherwise).
        #[arg(long, value_enum)]
        format: Option<ReportFormat>,
        /// Output file (default: standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Show a finding together with its comments, re-tests and immutable history.
    Show {
        /// Finding identifier (`fnd-…`).
        id: String,
        /// Emit canonical JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Transition a finding's triage status along the closed state graph.
    Triage {
        /// Finding identifier (`fnd-…`).
        id: String,
        /// Target triage status.
        #[arg(long, value_enum)]
        status: CliTriageStatus,
        /// Expected current version (optimistic concurrency).
        #[arg(long)]
        expected_version: u64,
        /// Optional confidence in basis points (0..=9900; >=9500 required for proof-class/machine proposals).
        #[arg(long)]
        confidence_bps: Option<u16>,
        /// Optional note (secrets are redacted before storage).
        #[arg(long)]
        note: Option<String>,
    },
    /// Update a finding's independent remediation status.
    Remediate {
        /// Finding identifier (`fnd-…`).
        id: String,
        /// Target remediation status.
        #[arg(long, value_enum)]
        status: CliRemediationStatus,
        /// Expected current version (optimistic concurrency).
        #[arg(long)]
        expected_version: u64,
        /// Optional note (secrets are redacted before storage).
        #[arg(long)]
        note: Option<String>,
    },
    /// Add an append-only comment to a finding (secrets are redacted before storage).
    Comment {
        /// Finding identifier (`fnd-…`).
        id: String,
        /// Comment text.
        #[arg(long)]
        body: String,
    },
    /// Assign (or unassign when `--principal` is omitted) a finding.
    Assign {
        /// Finding identifier (`fnd-…`).
        id: String,
        /// Principal identifier (`prn-…`) in the same boundary; omit to unassign.
        #[arg(long)]
        principal: Option<String>,
        /// Expected current version (optimistic concurrency).
        #[arg(long)]
        expected_version: u64,
    },
    /// Record an individual re-test outcome (reproduced passes the shared confirmation gate).
    Retest {
        /// Finding identifier (`fnd-…`).
        id: String,
        /// Re-test outcome (`remediated`, `reproduced`, or `not-reproduced`).
        #[arg(long, value_enum)]
        outcome: CliRetestOutcome,
        /// Expected current version (optimistic concurrency).
        #[arg(long)]
        expected_version: u64,
        /// Optional confidence in basis points (0..=9900).
        #[arg(long)]
        confidence_bps: Option<u16>,
        /// Optional evidence chain sequence number supporting this re-test.
        #[arg(long)]
        evidence_seq: Option<u64>,
        /// Optional note (secrets are redacted before storage).
        #[arg(long)]
        note: Option<String>,
    },
}

/// CLI triage statuses (proposal §11 #6, INV-38, R-3, R-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTriageStatus {
    /// Under active investigation.
    Triaging,
    /// Confirmed via the shared confirmation gate.
    Confirmed,
    /// Verified remediated (terminal until reopened).
    Remediated,
    /// Accepted as not a problem / false positive (terminal until reopened).
    AcceptedNotAProblem,
    /// Reopened after leaving a terminal state.
    Reopened,
    /// Not reproduced during re-test (distinct from `accepted-not-a-problem`).
    NotReproduced,
}

/// CLI remediation statuses (INV-64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRemediationStatus {
    /// Not yet fixed.
    Open,
    /// Remediation in progress.
    BeingFixed,
    /// Fixed.
    Fixed,
    /// Governed risk acceptance.
    RiskAccepted,
}

/// CLI re-test outcomes (INV-40, R-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRetestOutcome {
    /// Confirmed remediated.
    Remediated,
    /// Reproduced (passes shared confirmation gate).
    Reproduced,
    /// Not reproduced (distinct from `accepted-not-a-problem`).
    NotReproduced,
}

/// Finding output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Human-readable table.
    Table,
    /// Canonical JSON.
    Json,
    /// SARIF 2.1.0.
    Sarif,
}

/// `corro gate …`
#[derive(Debug, Subcommand)]
pub enum GateCommand {
    /// Scan, then gate on findings and coverage for CI.
    Ci(GateCiArgs),
}

/// Arguments of `corro gate ci`.
#[derive(Debug, Args)]
pub struct GateCiArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Engagement (default: the current engagement).
    #[arg(long)]
    pub engagement: Option<String>,
    /// Fail when a finding is at or above this severity.
    #[arg(long, value_enum)]
    pub fail_at: Option<Threshold>,
    /// Exit 3 when coverage is incomplete.
    #[arg(long)]
    pub strict_coverage: bool,
    /// Output format.
    #[arg(long, value_enum)]
    pub format: Option<ReportFormat>,
    /// Output file (default: standard output).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

/// Gate thresholds (the R-2 severity bands).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Threshold {
    /// Critical only.
    Critical,
    /// High and above.
    High,
    /// Medium and above.
    Medium,
    /// Low and above.
    Low,
}

/// `corro vuln …`
#[derive(Debug, Subcommand)]
pub enum VulnCommand {
    /// Import advisory data from a local file or directory (offline).
    Import {
        /// Source kind.
        #[arg(long, value_enum)]
        source: SourceKind,
        /// File or directory.
        path: PathBuf,
    },
    /// Download and import from the configured sources.
    Sync {
        /// Sources to synchronise (default: all configured).
        #[arg(long, value_enum)]
        source: Vec<SourceKind>,
    },
    /// Show catalogue coverage per ecosystem and source.
    Status,
    /// List recorded advisory hits (isolated from finding triage records).
    Hits,
    /// Import a local CSAF 2.0 advisory document and record advisory hits.
    ImportCsaf {
        /// Path to the CSAF 2.0 JSON document.
        path: PathBuf,
        /// Asset or project reference label.
        #[arg(long, default_value = "workspace")]
        asset: String,
    },
}

/// `corro vex …`
#[derive(Debug, Subcommand)]
pub enum VexCommand {
    /// Export conservative VEX statements derived from recorded advisory hits.
    Export {
        /// VEX output format.
        #[arg(long, value_enum, default_value_t = VexFormat::Openvex)]
        format: VexFormat,
        /// Output file (default: standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

/// Supported VEX export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VexFormat {
    /// OpenVEX 0.2.0 canonical JSON-LD.
    Openvex,
}

/// `corro campaign …`
#[derive(Debug, Subcommand)]
pub enum CampaignCommand {
    /// Create a new re-test campaign anchored to a baseline engagement.
    New {
        /// Lowercase kebab-case campaign slug.
        slug: String,
        /// Baseline engagement (default: current engagement).
        #[arg(long)]
        baseline_engagement: Option<String>,
    },
    /// List campaigns in the current boundary.
    List,
    /// Attach a distinct re-test engagement to a campaign.
    AttachRetest {
        /// Campaign identifier (`cmp-…`).
        campaign: String,
        /// Distinct re-test engagement identifier (`eng-…`).
        #[arg(long)]
        engagement: String,
    },
    /// Seal an immutable snapshot derived strictly from a stored scan run.
    Snapshot {
        /// Campaign identifier (`cmp-…`).
        campaign: String,
        /// Engagement owning the scan run (`eng-…`).
        #[arg(long)]
        engagement: String,
        /// Stored scan run identifier (`run-…`).
        #[arg(long)]
        scan_run: String,
        /// Scanner name contributing to coverage (repeatable).
        #[arg(long)]
        scanner: Vec<String>,
    },
    /// Compare two sealed snapshots under strict comparable-coverage rules.
    Compare {
        /// Campaign identifier (`cmp-…`).
        campaign: String,
        /// Baseline snapshot identifier (`csp-…`).
        #[arg(long)]
        from: String,
        /// Re-test snapshot identifier (`csp-…`).
        #[arg(long)]
        to: String,
    },
    /// Sign off a complete-coverage snapshot (supersedes prior in-force sign-off).
    Signoff {
        /// Campaign identifier (`cmp-…`).
        campaign: String,
        /// Snapshot identifier (`csp-…`).
        #[arg(long)]
        snapshot: String,
        /// Optional cohort override reason.
        #[arg(long)]
        override_reason: Option<String>,
    },
}

/// `corro outbox …`
#[derive(Debug, Subcommand)]
pub enum OutboxCommand {
    /// Print transactional outbox counts and event records.
    Status,
}

/// `corro publish …`
#[derive(Debug, Subcommand)]
pub enum PublishCommand {
    /// Register a reviewed canonical credential-free HTTPS destination.
    DestinationAdd {
        /// Unique destination name.
        name: String,
        /// Destination kind (e.g. `ticketing`, `docs`, `webhook`).
        #[arg(long, default_value = "webhook")]
        kind: String,
        /// Canonical HTTPS URL with no embedded credentials, query, or fragment.
        #[arg(long)]
        url: String,
    },
    /// Queue an idempotent outbound remote-write journal entry.
    Queue {
        /// Destination identifier (`dst-…`).
        #[arg(long)]
        destination: String,
        /// Idempotency key unique within boundary.
        #[arg(long)]
        idempotency_key: String,
        /// JSON payload string.
        #[arg(long)]
        payload_json: String,
    },
    /// List remote-write journal entries.
    List,
    /// Reconcile an `unknown` remote-write journal row explicitly.
    Reconcile {
        /// Remote-write identifier (`rwj-…`).
        id: String,
        /// Target reconciled state.
        #[arg(long, value_enum)]
        state: PublishStateArg,
        /// Optional remote reference once confirmed.
        #[arg(long)]
        remote_ref: Option<String>,
        /// Optional redacted error description.
        #[arg(long)]
        error: Option<String>,
    },
}

/// Explicit target states for `corro publish reconcile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PublishStateArg {
    /// Return to `queued` only after verifying absence on remote.
    Queued,
    /// Confirmed applied remotely.
    Confirmed,
    /// Confirmed rejected remotely.
    Rejected,
}

/// `corro governance …` (strictly defensive governance metadata & halt/resume).
#[derive(Debug, Subcommand)]
pub enum GovernanceCommand {
    /// Register an abstract defensive governance policy entry.
    PolicyAdd {
        /// Stable abstract policy code.
        code: String,
        /// Human-readable description.
        #[arg(long)]
        description: String,
        /// Read-only operation flag.
        #[arg(long)]
        read_only: bool,
        /// Disruption level.
        #[arg(long, value_enum, default_value_t = DisruptionArg::None)]
        disruption: DisruptionArg,
        /// Reversible operation flag.
        #[arg(long, default_value_t = true)]
        reversible: bool,
        /// Mark policy prohibited (unapprovable).
        #[arg(long)]
        prohibited: bool,
    },
    /// Submit a simulated governance proposal (bare IPs refused).
    Propose {
        /// Policy entry identifier (`gpl-…`).
        #[arg(long)]
        policy: String,
        /// Symbolic target label (never resolved).
        #[arg(long)]
        target: String,
        /// Requested clearance level.
        #[arg(long, value_enum, default_value_t = ClearanceLevelArg::Lab)]
        clearance: ClearanceLevelArg,
        /// Canonical RFC 3339 window start.
        #[arg(long)]
        window_start: String,
        /// Canonical RFC 3339 window end.
        #[arg(long)]
        window_end: String,
        /// Rules-of-engagement completeness flag.
        #[arg(long)]
        roe_complete: bool,
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
    /// Evaluate a proposal through the ordered defensive governance gate.
    Evaluate {
        /// Proposal identifier (`gpr-…`).
        proposal: String,
    },
    /// Trigger the monotonic kill-switch halt fence.
    Halt {
        /// Rationale for halting.
        #[arg(long)]
        reason: String,
    },
    /// Authorize governed monotonic resume for the latest halt epoch.
    Resume {
        /// Latest halt event identifier (`hlt-…`).
        #[arg(long)]
        halt_id: String,
        /// Rationale for resuming.
        #[arg(long)]
        reason: String,
    },
    /// Purge synthetic capture content older than 90 days post-completion while preserving hashes.
    PurgeSynthetic,
    /// Place a legal hold blocking retention purges, projection erasure, and chain expiry.
    Hold {
        /// Subject kind (`engagement`, `finding`, `evidence`, `audit`, or `all`).
        #[arg(long)]
        subject_kind: String,
        /// Subject identifier (or `*`).
        #[arg(long)]
        subject_id: String,
        /// Reason for legal hold.
        #[arg(long)]
        reason: String,
    },
    /// Release an active legal hold.
    ReleaseHold {
        /// Legal hold identifier (`hld-…`).
        id: String,
    },
    /// Export deterministic subject data JSON manifest.
    Export {
        /// Subject kind (`engagement` or `finding`).
        #[arg(long)]
        subject_kind: String,
        /// Subject identifier.
        #[arg(long)]
        subject_id: String,
        /// Optional output file path (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Erase derived projections only (never touches evidence or audit chains).
    Erase {
        /// Subject kind (`finding` or `engagement`; chains refused).
        #[arg(long)]
        subject_kind: String,
        /// Subject identifier.
        #[arg(long)]
        subject_id: String,
    },
    /// Expire a whole evidence or audit chain past its 7-year floor with signed tombstone and checkpoint.
    ExpireChain {
        /// Chain kind (`evidence` or `audit`).
        #[arg(long)]
        chain_kind: String,
        /// Engagement ID (required for `evidence`).
        #[arg(long)]
        engagement: Option<String>,
        /// Canonical RFC 3339 cutoff timestamp (must be at least 7 years in the past).
        #[arg(long)]
        cutoff: String,
    },
}

/// `corro fleet …` (defensive fleet agent enrollment, revocation, and canary rollouts).
#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Issue a one-time enrollment token for an agent group.
    Token {
        /// Rollout group name (e.g. `canary`, `prod`).
        #[arg(long)]
        group: String,
        /// Token validity window in seconds (default: 600).
        #[arg(long, default_value_t = 600)]
        ttl_seconds: i64,
    },
    /// List enrolled fleet agents in the local boundary.
    Agents,
    /// Revoke an enrolled agent certificate fail-closed.
    Revoke {
        /// Agent identifier (`agt-…`).
        agent_id: String,
        /// Reason for revocation.
        #[arg(long)]
        reason: String,
    },
    /// Create, list, and promote staged canary rollouts.
    #[command(subcommand)]
    Rollout(FleetRolloutCommand),
}

/// `corro fleet rollout …`
#[derive(Debug, Subcommand)]
pub enum FleetRolloutCommand {
    /// Create a canary rollout plan (downgrades and empty canary groups refused).
    Create {
        /// Current fleet SemVer version.
        #[arg(long)]
        current: String,
        /// Target SemVer version.
        #[arg(long)]
        target: String,
        /// Minimum allowed SemVer version floor.
        #[arg(long)]
        floor: String,
        /// Canary agent group (repeat for multiple groups).
        #[arg(long = "canary-group")]
        canary_groups: Vec<String>,
    },
    /// List rollout plans.
    List,
    /// Promote a healthy canary rollout plan.
    Promote {
        /// Rollout plan identifier (`rol-…`).
        id: String,
    },
}

/// `corro incident …` (runtime detection custody, deterministic correlation, and incidents).
#[derive(Debug, Subcommand)]
pub enum IncidentCommand {
    /// Ingest and seal a runtime detection JSON payload into the evidence chain.
    Ingest {
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Idempotent source event identifier.
        #[arg(long)]
        source_event_id: String,
        /// Detection event kind (e.g. `process.anomaly`).
        #[arg(long)]
        kind: String,
        /// Severity (`info`, `low`, `medium`, `high`, `critical`).
        #[arg(long, default_value = "medium")]
        severity: String,
        /// Path to JSON payload file.
        #[arg(long)]
        payload_file: PathBuf,
    },
    /// Run deterministic, replayable, storm-bounded correlation over pending detections.
    Correlate {
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Maximum detections processed in this pass.
        #[arg(long, default_value_t = corro_model::DEFAULT_CORRELATION_STORM_LIMIT)]
        storm_limit: usize,
    },
    /// List event-sourced incidents for an engagement.
    List {
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
    /// Show an incident and its append-only event timeline.
    Show {
        /// Incident identifier (`inc-…`).
        id: String,
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
    /// Transition an incident along its explicit lifecycle graph.
    Transition {
        /// Incident identifier (`inc-…`).
        id: String,
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Target state (`acknowledged`, `under-investigation`, `contained`, `eradicated`, `recovered`, `closed`).
        #[arg(long)]
        state: String,
        /// Optional disposition label.
        #[arg(long)]
        disposition: Option<String>,
        /// Optional transition note.
        #[arg(long, default_value = "")]
        note: String,
    },
}

/// `corro response …` (governed predefined reversible fixture responses + separate halt fence).
#[derive(Debug, Subcommand)]
pub enum ResponseCommand {
    /// List governed defensive response operations.
    List,
    /// Propose a predefined reversible defensive fixture response (no arbitrary commands).
    Propose {
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Optional linked incident identifier (`inc-…`).
        #[arg(long)]
        incident: Option<String>,
        /// Predefined action (`isolate-network-fixture`, `quarantine-artifact-fixture`, `stop-process-fixture`).
        #[arg(long)]
        action: String,
        /// Symbolic fixture target identifier.
        #[arg(long)]
        target: String,
        /// Canonical JSON reversal arguments.
        #[arg(long, default_value = "{}")]
        reversal_params: String,
        /// Blast radius (`single-fixture`, `service-group-fixture`).
        #[arg(long, default_value = "single-fixture")]
        blast_radius: String,
        /// Reversibility (`reversible`, `partially-reversible`).
        #[arg(long, default_value = "reversible")]
        reversibility: String,
        /// Unique idempotency key within the boundary.
        #[arg(long)]
        idempotency_key: String,
    },
    /// Approve a proposed response (independent human principal required).
    Approve {
        /// Response operation identifier (`rsp-…`).
        id: String,
    },
    /// Apply an approved response to a fixture (`applied != verified`).
    Apply {
        /// Response operation identifier (`rsp-…`).
        id: String,
    },
    /// Independently verify an applied response (`confirmed`, `ambiguous`, or `failed`).
    Verify {
        /// Response operation identifier (`rsp-…`).
        id: String,
        /// Verification outcome (`confirmed`, `ambiguous`, `failed`).
        #[arg(long)]
        outcome: String,
        /// Automatically trigger paired typed rollback when outcome is `ambiguous`.
        #[arg(long)]
        auto_rollback: bool,
        /// Verification detail note.
        #[arg(long, default_value = "")]
        detail: String,
    },
    /// Execute the paired typed reversal for a response operation.
    Rollback {
        /// Response operation identifier (`rsp-…`).
        id: String,
        /// Reason for rollback.
        #[arg(long)]
        reason: String,
    },
    /// Advance the separate monotonic response halt fence (default: halt; pass `--resume` to lift).
    Halt {
        /// Lift the halt fence by advancing to a new monotonic epoch.
        #[arg(long)]
        resume: bool,
        /// Rationale for halting or resuming.
        #[arg(long)]
        reason: String,
    },
}

/// `corro cloud …` (read-only allowlisted cloud posture evaluation).
#[derive(Debug, Subcommand)]
pub enum CloudCommand {
    /// Evaluate a local cloud posture snapshot JSON against the read-only operation allowlist.
    Posture {
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Cloud provider label (e.g. `aws`, `azure`, `gcp`).
        #[arg(long)]
        provider: String,
        /// Allowlisted read-only operation (`read_iam_policies`, `read_storage_encryption`, `read_network_exposure`, `read_logging_status`).
        #[arg(long)]
        operation: String,
        /// Path to local snapshot JSON file (must not contain credentials).
        #[arg(long)]
        snapshot: PathBuf,
    },
}

/// Disruption level choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DisruptionArg {
    /// None.
    None,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// Clearance level choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ClearanceLevelArg {
    /// Level 1 lab.
    Lab,
    /// Level 2 owned production (requires team server).
    OwnedProduction,
    /// Level 3 third-party/cloud (requires team server + counsel review).
    ThirdPartyOrCloud,
}

/// `corro simulate …` (pure in-memory synthetic event simulator).
#[derive(Debug, Subcommand)]
pub enum SimulateCommand {
    /// Run a deterministic offline synthetic simulation from a JSON fixture.
    Run {
        /// Path to a JSON array of synthetic events.
        #[arg(long)]
        fixture: PathBuf,
        /// Deterministic seed.
        #[arg(long, default_value_t = 1)]
        seed: i64,
        /// Engagement (default: current engagement).
        #[arg(long)]
        engagement: Option<String>,
        /// Always refused (exit 5): simulated results cannot become real evidence (`R-18`).
        #[arg(long)]
        export_real: bool,
    },
}

/// Advisory source kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceKind {
    /// OSV advisories.
    Osv,
    /// Known-exploited vulnerabilities catalogue.
    Kev,
    /// Exploit prediction scores.
    Epss,
}

/// `corro evidence …`
#[derive(Debug, Subcommand)]
pub enum EvidenceCommand {
    /// Verify an evidence chain (incremental from the last checkpoint unless `--full`).
    Verify {
        /// Engagement (default: the current engagement).
        engagement: Option<String>,
        /// Re-hash the whole chain.
        #[arg(long)]
        full: bool,
        /// Check that this exported anchor's head is still in the chain.
        #[arg(long, value_name = "FILE")]
        anchor: Option<PathBuf>,
    },
    /// Export a signed head anchor to keep outside this machine.
    Anchor {
        /// Engagement (default: the current engagement).
        engagement: Option<String>,
        /// Output file.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}

/// `corro audit …`
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Verify the boundary's audit chain.
    Verify {
        /// Re-hash the whole chain.
        #[arg(long)]
        full: bool,
    },
}

/// `corro retention …`
#[derive(Debug, Subcommand)]
pub enum RetentionCommand {
    /// Show retention classes, floors and due purges.
    Status,
    /// Run due purge jobs now.
    Run,
    /// Load a signed policy that shortens retention below a floor.
    LoadPolicy {
        /// Signed policy file.
        file: PathBuf,
    },
}

/// `corro config …`
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate the configuration and exit 0 or 2.
    Check,
}

/// Runs a parsed command.
pub fn run(cli: Cli) -> Exit {
    crate::commands::dispatch(cli)
}

/// Renders the deterministic Markdown CLI reference from the `clap` command tree (R-12, M9.4).
pub fn reference_markdown() -> String {
    use clap::CommandFactory;

    let mut out = String::from(
        "# CLI reference\n\n\
         Generated from `corro::cli::Cli`; do not edit by hand.\n",
    );
    let mut root = Cli::command();
    root.build();
    render_command(&root, &[], 2, &mut out);
    out
}

fn md_cell(text: &str) -> String {
    text.replace('\n', " ").replace('|', "\\|")
}

fn render_arg_name(arg: &clap::Arg) -> String {
    if arg.is_positional() {
        let name = arg
            .get_value_names()
            .and_then(|names| names.first())
            .map_or_else(
                || arg.get_id().as_str().to_ascii_uppercase(),
                |n| n.as_str().to_owned(),
            );
        return format!("`<{name}>`");
    }
    let mut parts = Vec::new();
    if let Some(short) = arg.get_short() {
        parts.push(format!("-{short}"));
    }
    if let Some(long) = arg.get_long() {
        parts.push(format!("--{long}"));
    }
    let takes_value = arg
        .get_num_args()
        .is_some_and(|range| range.max_values() > 0);
    let value = if takes_value {
        arg.get_value_names()
            .and_then(|names| names.first())
            .map(|name| format!(" <{}>", name.as_str()))
            .unwrap_or_default()
    } else {
        String::new()
    };
    format!("`{}{value}`", parts.join(", "))
}

fn render_command(cmd: &clap::Command, parents: &[&str], level: usize, out: &mut String) {
    let mut path = parents.to_vec();
    path.push(cmd.get_name());
    let heading = "#".repeat(level.min(6));
    out.push_str(&format!("\n{heading} `{}`\n", path.join(" ")));
    if let Some(about) = cmd.get_about() {
        let text = about.to_string();
        if !text.is_empty() {
            out.push_str(&format!("\n{text}\n"));
        }
    }

    let args: Vec<&clap::Arg> = cmd
        .get_arguments()
        .filter(|arg| {
            let id = arg.get_id().as_str();
            id != "help"
                && !(id == "version" && !arg.is_positional())
                && !(level > 2 && arg.is_global_set())
        })
        .collect();
    if !args.is_empty() {
        out.push_str(
            "\n| Argument | Kind | Required | Values / Default | Description |\n\
             | --- | --- | --- | --- | --- |\n",
        );
        for arg in args {
            let name = render_arg_name(arg);
            let kind = if arg.is_positional() {
                "positional"
            } else if arg.is_global_set() {
                "global option"
            } else {
                "option"
            };
            let required = if arg.is_required_set() { "yes" } else { "no" };
            let mut meta = Vec::new();
            let possible: Vec<String> = arg
                .get_possible_values()
                .into_iter()
                .filter(|v| !v.is_hide_set())
                .map(|v| format!("`{}`", v.get_name()))
                .collect();
            if !possible.is_empty() {
                meta.push(format!("values: {}", possible.join(", ")));
            }
            let defaults: Vec<String> = arg
                .get_default_values()
                .iter()
                .map(|v| format!("`{}`", v.to_string_lossy()))
                .collect();
            if !defaults.is_empty() {
                meta.push(format!("default: {}", defaults.join(", ")));
            }
            let meta_cell = if meta.is_empty() {
                "-".to_owned()
            } else {
                md_cell(&meta.join("; "))
            };
            let desc = arg
                .get_help()
                .map(|h| md_cell(&h.to_string()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            out.push_str(&format!(
                "| {name} | {kind} | {required} | {meta_cell} | {desc} |\n"
            ));
        }
    }

    let subs: Vec<&clap::Command> = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .collect();
    if !subs.is_empty() {
        out.push_str("\n| Subcommand | Summary |\n| --- | --- |\n");
        for sub in &subs {
            let summary = sub
                .get_about()
                .map(|a| md_cell(&a.to_string()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            out.push_str(&format!("| `{}` | {summary} |\n", sub.get_name()));
        }
        for sub in subs {
            render_command(sub, &path, level + 1, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_onboarding_and_ci_commands_parse() {
        let commands: [&[&str]; 5] = [
            &["corro", "init"],
            &["corro", "engagement", "new", "--local-quickstart"],
            &["corro", "scan", "./"],
            &["corro", "scope", "test", "./", "--kind", "repository"],
            &[
                "corro",
                "gate",
                "ci",
                "./",
                "--fail-at",
                "high",
                "--strict-coverage",
                "--format",
                "sarif",
                "--out",
                "results.sarif",
            ],
        ];
        for argv in commands {
            assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?}");
        }
    }

    #[test]
    fn usage_errors_exit_with_code_2() {
        let error = Cli::try_parse_from(["corro", "--no-such-flag"]).unwrap_err();
        assert_eq!(error.exit_code(), i32::from(Exit::Usage.code()));
    }
}
