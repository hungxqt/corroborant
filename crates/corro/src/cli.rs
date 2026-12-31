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
    /// Validate the configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Print the stable exit-code table.
    ExitCodes,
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
