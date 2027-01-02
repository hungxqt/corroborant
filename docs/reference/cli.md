# CLI reference

Generated from `corro::cli::Cli`; do not edit by hand.

## `corro`

The Corroborant command line.

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--config <PATH>` | global option | no | - | Configuration file; defaults to the per-user configuration directory |
| `--profile <NAME>` | global option | no | - | Named profile, for example `ci-strict` |
| `-q, --quiet` | global option | no | default: `false` | Suppress non-critical diagnostic messages (never suppresses custody-tamper warnings or refusals) |

| Subcommand | Summary |
| --- | --- |
| `init` | Create the configuration, the operator key and the local store |
| `aup` | Show or accept the acceptable-use policy |
| `engagement` | Create engagements and move them through their lifecycle |
| `scope` | Dry-run scope decisions without resolving names |
| `scan` | Run the software-composition pipeline on a directory |
| `sbom` | Export software bills of materials |
| `findings` | List findings in risk order |
| `gate` | Gates with stable exit codes |
| `vuln` | Import, synchronise and inspect the advisory catalogue |
| `evidence` | Verify and anchor evidence chains |
| `audit` | Verify the audit chain |
| `retention` | Inspect and run retention |
| `push` | Push signed local events to a self-hosted team server |
| `project` | Manage long-lived projects, snapshots, and keep-and-flag suppressions |
| `claim` | Propose, independently verify, confirm, and list typed analytical claims |
| `mcp` | Run the engagement-pinned, executor-free MCP stdio server |
| `report` | Render deterministic evidence-verified reports |
| `sla` | Inspect SLA deadlines, escalate tiers, accept risk, and reconcile expiries |
| `ide` | Serve local IDE SARIF 2.1.0 analysis over stdio or Unix domain socket |
| `vex` | Export VEX documents in OpenVEX 0.2.0 format |
| `campaign` | Manage re-test campaigns, immutable snapshots, deltas, and sign-off |
| `outbox` | Inspect transactional outbox delivery state |
| `publish` | Manage reviewed outbound destinations and remote-write journal entries |
| `governance` | Manage defensive governance policies, proposals, clearances, and halt/resume |
| `simulate` | Run offline synthetic event simulations (`SIMULATED`, zero network/target I/O) |
| `fleet` | Manage defensive fleet agents, one-time tokens, revocations, and canary rollouts |
| `incident` | Ingest runtime detections, run bounded correlation, and manage event-sourced incidents |
| `response` | Propose, approve, apply, verify, roll back, and halt predefined defensive responses |
| `cloud` | Evaluate read-only allowlisted cloud posture snapshots without embedded credentials |
| `config` | Validate the configuration |
| `exit-codes` | Print the stable exit-code table |

### `corro init`

Create the configuration, the operator key and the local store

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--non-interactive` | option | no | default: `false` | Do not prompt; requires `--accept-aup` |
| `--accept-aup <VERSION>` | option | no | - | Accept this exact acceptable-use policy version |
| `--data-dir <PATH>` | option | no | - | Data directory for the store, keys and plugin cache |

### `corro aup`

Show or accept the acceptable-use policy

| Subcommand | Summary |
| --- | --- |
| `show` | Print the policy in force and its version |
| `accept` | Accept a version for the current operator |

#### `corro aup show`

Print the policy in force and its version

#### `corro aup accept`

Accept a version for the current operator

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<VERSION>` | positional | yes | - | The exact version being accepted |

### `corro engagement`

Create engagements and move them through their lifecycle

| Subcommand | Summary |
| --- | --- |
| `new` | Create an engagement from a policy file or the local quickstart |
| `activate` | Move a draft engagement to active |
| `complete` | Move an active engagement to completed |
| `archive` | Archive an engagement (terminal) |
| `use` | Make an engagement the current one |
| `show` | Show an engagement |
| `list` | List engagements |

#### `corro engagement new`

Create an engagement from a policy file or the local quickstart

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--policy <FILE>` | option | no | - | Engagement policy file (TOML, schema `corro.engagement/v1`) |
| `--local-quickstart` | option | no | default: `false` | Create and activate a local engagement scoped to `--target` |
| `--target <PATH>` | option | no | - | Directory the quickstart engagement covers (default: the current directory) |

#### `corro engagement activate`

Move a draft engagement to active

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Engagement identifier |

#### `corro engagement complete`

Move an active engagement to completed

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Engagement identifier |

#### `corro engagement archive`

Archive an engagement (terminal)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Engagement identifier |

#### `corro engagement use`

Make an engagement the current one

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Engagement identifier |

#### `corro engagement show`

Show an engagement

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | no | - | Engagement identifier (default: the current engagement) |
| `--policy` | option | no | default: `false` | Also print the engagement policy |

#### `corro engagement list`

List engagements

### `corro scope`

Dry-run scope decisions without resolving names

| Subcommand | Summary |
| --- | --- |
| `test` | Show whether a target would be allowed or denied, and why |

#### `corro scope test`

Show whether a target would be allowed or denied, and why

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<TARGET>` | positional | yes | - | The target, for example `./app`, `example.com` or `https://example.com/api` |
| `--kind <KIND>` | option | no | values: `domain`, `ip`, `cidr`, `url`, `repository`, `image`, `cloud-account`, `process` | Target kind; inferred when omitted |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement to test against (default: the current engagement) |

### `corro scan`

Run the software-composition pipeline on a directory

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<PATH>` | positional | no | default: `.` | Directory to scan |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: the current engagement) |
| `--strict-coverage` | option | no | default: `false` | Exit 3 when coverage is incomplete |

### `corro sbom`

Export software bills of materials

| Subcommand | Summary |
| --- | --- |
| `export` | Export the SBOM of a scan run |

#### `corro sbom export`

Export the SBOM of a scan run

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--run <RUN>` | option | no | - | Scan run (default: the latest run of the current engagement) |
| `--format <FORMAT>` | option | no | values: `cyclonedx`, `cyclonedx-1.6`, `spdx`, `spdx3` | Output format (default: cyclonedx) |
| `--out <FILE>` | option | no | - | Output file (default: standard output) |

### `corro findings`

List findings in risk order

| Subcommand | Summary |
| --- | --- |
| `list` | List the findings of a scan run, in risk order |
| `show` | Show a finding together with its comments, re-tests and immutable history |
| `triage` | Transition a finding's triage status along the closed state graph |
| `remediate` | Update a finding's independent remediation status |
| `comment` | Add an append-only comment to a finding (secrets are redacted before storage) |
| `assign` | Assign (or unassign when `--principal` is omitted) a finding |
| `retest` | Record an individual re-test outcome (reproduced passes the shared confirmation gate) |

#### `corro findings list`

List the findings of a scan run, in risk order

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--run <RUN>` | option | no | - | Scan run (default: the latest run of the current engagement) |
| `--format <FORMAT>` | option | no | values: `table`, `json`, `sarif` | Output format (default: table on a terminal, json otherwise) |
| `--out <FILE>` | option | no | - | Output file (default: standard output) |

#### `corro findings show`

Show a finding together with its comments, re-tests and immutable history

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--json` | option | no | default: `false` | Emit canonical JSON instead of human-readable text |

#### `corro findings triage`

Transition a finding's triage status along the closed state graph

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--status <STATUS>` | option | yes | values: `triaging`, `confirmed`, `remediated`, `accepted-not-a-problem`, `reopened`, `not-reproduced` | Target triage status |
| `--expected-version <EXPECTED_VERSION>` | option | yes | - | Expected current version (optimistic concurrency) |
| `--confidence-bps <CONFIDENCE_BPS>` | option | no | - | Optional confidence in basis points (0..=9900; >=9500 required for proof-class/machine proposals) |
| `--note <NOTE>` | option | no | - | Optional note (secrets are redacted before storage) |

#### `corro findings remediate`

Update a finding's independent remediation status

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--status <STATUS>` | option | yes | values: `open`, `being-fixed`, `fixed`, `risk-accepted` | Target remediation status |
| `--expected-version <EXPECTED_VERSION>` | option | yes | - | Expected current version (optimistic concurrency) |
| `--note <NOTE>` | option | no | - | Optional note (secrets are redacted before storage) |

#### `corro findings comment`

Add an append-only comment to a finding (secrets are redacted before storage)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--body <BODY>` | option | yes | - | Comment text |

#### `corro findings assign`

Assign (or unassign when `--principal` is omitted) a finding

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--principal <PRINCIPAL>` | option | no | - | Principal identifier (`prn-…`) in the same boundary; omit to unassign |
| `--expected-version <EXPECTED_VERSION>` | option | yes | - | Expected current version (optimistic concurrency) |

#### `corro findings retest`

Record an individual re-test outcome (reproduced passes the shared confirmation gate)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--outcome <OUTCOME>` | option | yes | values: `remediated`, `reproduced`, `not-reproduced` | Re-test outcome (`remediated`, `reproduced`, or `not-reproduced`) |
| `--expected-version <EXPECTED_VERSION>` | option | yes | - | Expected current version (optimistic concurrency) |
| `--confidence-bps <CONFIDENCE_BPS>` | option | no | - | Optional confidence in basis points (0..=9900) |
| `--evidence-seq <EVIDENCE_SEQ>` | option | no | - | Optional evidence chain sequence number supporting this re-test |
| `--note <NOTE>` | option | no | - | Optional note (secrets are redacted before storage) |

### `corro gate`

Gates with stable exit codes

| Subcommand | Summary |
| --- | --- |
| `ci` | Scan, then gate on findings and coverage for CI |

#### `corro gate ci`

Scan, then gate on findings and coverage for CI

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<PATH>` | positional | no | default: `.` | Directory to scan |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: the current engagement) |
| `--fail-at <FAIL_AT>` | option | no | values: `critical`, `high`, `medium`, `low` | Fail when a finding is at or above this severity |
| `--strict-coverage` | option | no | default: `false` | Exit 3 when coverage is incomplete |
| `--format <FORMAT>` | option | no | values: `table`, `json`, `sarif` | Output format |
| `--out <FILE>` | option | no | - | Output file (default: standard output) |

### `corro vuln`

Import, synchronise and inspect the advisory catalogue

| Subcommand | Summary |
| --- | --- |
| `import` | Import advisory data from a local file or directory (offline) |
| `sync` | Download and import from the configured sources |
| `status` | Show catalogue coverage per ecosystem and source |
| `hits` | List recorded advisory hits (isolated from finding triage records) |
| `import-csaf` | Import a local CSAF 2.0 advisory document and record advisory hits |

#### `corro vuln import`

Import advisory data from a local file or directory (offline)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--source <SOURCE>` | option | yes | values: `osv`, `kev`, `epss` | Source kind |
| `<PATH>` | positional | yes | - | File or directory |

#### `corro vuln sync`

Download and import from the configured sources

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--source <SOURCE>` | option | no | values: `osv`, `kev`, `epss` | Sources to synchronise (default: all configured) |

#### `corro vuln status`

Show catalogue coverage per ecosystem and source

#### `corro vuln hits`

List recorded advisory hits (isolated from finding triage records)

#### `corro vuln import-csaf`

Import a local CSAF 2.0 advisory document and record advisory hits

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<PATH>` | positional | yes | - | Path to the CSAF 2.0 JSON document |
| `--asset <ASSET>` | option | no | default: `workspace` | Asset or project reference label |

### `corro evidence`

Verify and anchor evidence chains

| Subcommand | Summary |
| --- | --- |
| `verify` | Verify an evidence chain (incremental from the last checkpoint unless `--full`) |
| `anchor` | Export a signed head anchor to keep outside this machine |

#### `corro evidence verify`

Verify an evidence chain (incremental from the last checkpoint unless `--full`)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ENGAGEMENT>` | positional | no | - | Engagement (default: the current engagement) |
| `--full` | option | no | default: `false` | Re-hash the whole chain |
| `--anchor <FILE>` | option | no | - | Check that this exported anchor's head is still in the chain |

#### `corro evidence anchor`

Export a signed head anchor to keep outside this machine

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ENGAGEMENT>` | positional | no | - | Engagement (default: the current engagement) |
| `--out <FILE>` | option | yes | - | Output file |

### `corro audit`

Verify the audit chain

| Subcommand | Summary |
| --- | --- |
| `verify` | Verify the boundary's audit chain |

#### `corro audit verify`

Verify the boundary's audit chain

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--full` | option | no | default: `false` | Re-hash the whole chain |

### `corro retention`

Inspect and run retention

| Subcommand | Summary |
| --- | --- |
| `status` | Show retention classes, floors and due purges |
| `run` | Run due purge jobs now |
| `load-policy` | Load a signed policy that shortens retention below a floor |

#### `corro retention status`

Show retention classes, floors and due purges

#### `corro retention run`

Run due purge jobs now

#### `corro retention load-policy`

Load a signed policy that shortens retention below a floor

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<FILE>` | positional | yes | - | Signed policy file |

### `corro push`

Push signed local events to a self-hosted team server

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--server <URL>` | option | yes | - | Team server base URL (`https://...` or loopback `http://127.0.0.1:...`) |
| `--initial` | option | no | default: `false` | Perform an initial migration into an empty server boundary |
| `--tsa-url <URL>` | option | no | - | Optional RFC 3161 TSA URL for anchoring the pushed batch head |
| `--tsa-pubkey <HEX>` | option | no | - | Optional pinned Ed25519 TSA public key (64 hex chars) for verifying TSA responses |
| `--peer-id <PEER_ID>` | option | no | default: `corro-cli` | Logical peer identifier stored with the synchronization cursor |

### `corro project`

Manage long-lived projects, snapshots, and keep-and-flag suppressions

| Subcommand | Summary |
| --- | --- |
| `new` | Create a long-lived project independent of any engagement |
| `list` | List projects in the local boundary |
| `show` | Show a single project |
| `scan` | Record an immutable branch-scoped snapshot for a project directory or archive |
| `history` | Show immutable snapshot history for a project |
| `suppress` | Create a keep-and-flag suppression (exempts CI exit 4 only; finding remains stored) |
| `unsuppress` | Revoke an active keep-and-flag suppression |

#### `corro project new`

Create a long-lived project independent of any engagement

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<SLUG>` | positional | yes | - | Lowercase kebab-case slug |
| `--name <NAME>` | option | yes | - | Human-readable display name |
| `--repo-url <REPO_URL>` | option | no | - | Optional credential-free HTTPS Git URL |
| `--branch <BRANCH>` | option | no | default: `main` | Default branch (default: main) |

#### `corro project list`

List projects in the local boundary

#### `corro project show`

Show a single project

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Project identifier (`prj-…`) |

#### `corro project scan`

Record an immutable branch-scoped snapshot for a project directory or archive

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Project identifier (`prj-…`) |
| `<PATH>` | positional | no | default: `.` | Local directory path to inspect |
| `--branch <BRANCH>` | option | no | default: `main` | Branch name (default: main) |
| `--commit <COMMIT>` | option | no | default: `worktree` | Commit SHA or revision label |
| `--changed-lines` | option | no | default: `false` | Record a changed-lines snapshot (never replaces full baseline) |
| `--import-sbom <IMPORT_SBOM>` | option | no | - | Optional external SBOM JSON file to import and score |

#### `corro project history`

Show immutable snapshot history for a project

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Project identifier (`prj-…`) |
| `--branch <BRANCH>` | option | no | - | Optional branch filter |

#### `corro project suppress`

Create a keep-and-flag suppression (exempts CI exit 4 only; finding remains stored)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<FINDING>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--reason <REASON>` | option | yes | - | Justification reason |
| `--expires-at <EXPIRES_AT>` | option | no | - | Optional RFC 3339 future expiry timestamp |

#### `corro project unsuppress`

Revoke an active keep-and-flag suppression

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Suppression identifier (`sup-…`) |

### `corro claim`

Propose, independently verify, confirm, and list typed analytical claims

| Subcommand | Summary |
| --- | --- |
| `propose` | Propose a closed 10-variant typed claim payload from JSON |
| `verify` | Independently verify a proposed claim against configured basis-point bars |
| `confirm` | Confirm a verified claim (human actors only) |
| `list` | List claims and verdicts for an engagement |

#### `corro claim propose`

Propose a closed 10-variant typed claim payload from JSON

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement identifier (default: current engagement) |
| `--payload <PAYLOAD>` | option | yes | - | JSON file containing a `ClaimPayload` object |
| `--machine` | option | no | default: `false` | Mark the proposer as a machine actor |

#### `corro claim verify`

Independently verify a proposed claim against configured basis-point bars

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Claim identifier (`clm-…`) |
| `--confidence-bps <CONFIDENCE_BPS>` | option | yes | - | Confidence score in basis points (`0..=10000`) |
| `--rationale <RATIONALE>` | option | yes | - | Verification rationale |

#### `corro claim confirm`

Confirm a verified claim (human actors only)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Claim identifier (`clm-…`) |
| `--rationale <RATIONALE>` | option | yes | - | Confirmation rationale |

#### `corro claim list`

List claims and verdicts for an engagement

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement identifier (default: current engagement) |

### `corro mcp`

Run the engagement-pinned, executor-free MCP stdio server

| Subcommand | Summary |
| --- | --- |
| `serve` | Run the engagement-pinned, executor-free MCP JSON-RPC 2.0 stdio host |

#### `corro mcp serve`

Run the engagement-pinned, executor-free MCP JSON-RPC 2.0 stdio host

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Pinned engagement identifier (default: current engagement) |

### `corro report`

Render deterministic evidence-verified reports

| Subcommand | Summary |
| --- | --- |
| `render` | Render a deterministic report after verifying evidence custody |

#### `corro report render`

Render a deterministic report after verifying evidence custody

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement identifier (default: current engagement) |
| `--format <FORMAT>` | option | no | values: `html`, `md`, `json`; default: `json` | Output format (`html`, `md`, or `json`) |
| `--locale <LOCALE>` | option | no | default: `en-US` | Locale tag (e.g. `en-US`, `vi-VN`) |
| `--tz <TZ>` | option | no | default: `+00:00` | Fixed UTC offset (e.g. `+00:00`, `+07:00`) |
| `--out <FILE>` | option | no | - | Output file path (default: stdout) |

### `corro sla`

Inspect SLA deadlines, escalate tiers, accept risk, and reconcile expiries

| Subcommand | Summary |
| --- | --- |
| `status` | List SLA states and active risk acceptances |
| `escalate` | Escalate a finding's SLA tier strictly earlier than its anchored deadline |
| `accept-risk` | Record a governed human-owned accepted risk with strictly future expiry |
| `reconcile` | Reopen any expired risk acceptances automatically |

#### `corro sla status`

List SLA states and active risk acceptances

#### `corro sla escalate`

Escalate a finding's SLA tier strictly earlier than its anchored deadline

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<FINDING>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--tier <TIER>` | option | yes | - | Target tier (`critical`, `high`, `medium`, `low`) |
| `--reason <REASON>` | option | yes | - | Escalation reason |

#### `corro sla accept-risk`

Record a governed human-owned accepted risk with strictly future expiry

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<FINDING>` | positional | yes | - | Finding identifier (`fnd-…`) |
| `--reason <REASON>` | option | yes | - | Justification |
| `--control <CONTROL>` | option | yes | - | Compensating control description |
| `--expires-at <EXPIRES_AT>` | option | yes | - | Strictly future RFC 3339 expiry timestamp |

#### `corro sla reconcile`

Reopen any expired risk acceptances automatically

### `corro ide`

Serve local IDE SARIF 2.1.0 analysis over stdio or Unix domain socket

| Subcommand | Summary |
| --- | --- |
| `serve` | Serve local SARIF 2.1.0 scan requests over stdio or Unix domain socket |

#### `corro ide serve`

Serve local SARIF 2.1.0 scan requests over stdio or Unix domain socket

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--stdio` | option | no | default: `false` | Use newline-delimited JSON on stdin/stdout (default when `--socket` omitted) |
| `--socket <PATH>` | option | no | - | Optional Unix domain socket path (Unix targets only) |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement identifier (default: current engagement) |

### `corro vex`

Export VEX documents in OpenVEX 0.2.0 format

| Subcommand | Summary |
| --- | --- |
| `export` | Export conservative VEX statements derived from recorded advisory hits |

#### `corro vex export`

Export conservative VEX statements derived from recorded advisory hits

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--format <FORMAT>` | option | no | values: `openvex`; default: `openvex` | VEX output format |
| `--out <FILE>` | option | no | - | Output file (default: standard output) |

### `corro campaign`

Manage re-test campaigns, immutable snapshots, deltas, and sign-off

| Subcommand | Summary |
| --- | --- |
| `new` | Create a new re-test campaign anchored to a baseline engagement |
| `list` | List campaigns in the current boundary |
| `attach-retest` | Attach a distinct re-test engagement to a campaign |
| `snapshot` | Seal an immutable snapshot derived strictly from a stored scan run |
| `compare` | Compare two sealed snapshots under strict comparable-coverage rules |
| `signoff` | Sign off a complete-coverage snapshot (supersedes prior in-force sign-off) |

#### `corro campaign new`

Create a new re-test campaign anchored to a baseline engagement

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<SLUG>` | positional | yes | - | Lowercase kebab-case campaign slug |
| `--baseline-engagement <BASELINE_ENGAGEMENT>` | option | no | - | Baseline engagement (default: current engagement) |

#### `corro campaign list`

List campaigns in the current boundary

#### `corro campaign attach-retest`

Attach a distinct re-test engagement to a campaign

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<CAMPAIGN>` | positional | yes | - | Campaign identifier (`cmp-…`) |
| `--engagement <ENGAGEMENT>` | option | yes | - | Distinct re-test engagement identifier (`eng-…`) |

#### `corro campaign snapshot`

Seal an immutable snapshot derived strictly from a stored scan run

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<CAMPAIGN>` | positional | yes | - | Campaign identifier (`cmp-…`) |
| `--engagement <ENGAGEMENT>` | option | yes | - | Engagement owning the scan run (`eng-…`) |
| `--scan-run <SCAN_RUN>` | option | yes | - | Stored scan run identifier (`run-…`) |
| `--scanner <SCANNER>` | option | no | - | Scanner name contributing to coverage (repeatable) |

#### `corro campaign compare`

Compare two sealed snapshots under strict comparable-coverage rules

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<CAMPAIGN>` | positional | yes | - | Campaign identifier (`cmp-…`) |
| `--from <FROM>` | option | yes | - | Baseline snapshot identifier (`csp-…`) |
| `--to <TO>` | option | yes | - | Re-test snapshot identifier (`csp-…`) |

#### `corro campaign signoff`

Sign off a complete-coverage snapshot (supersedes prior in-force sign-off)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<CAMPAIGN>` | positional | yes | - | Campaign identifier (`cmp-…`) |
| `--snapshot <SNAPSHOT>` | option | yes | - | Snapshot identifier (`csp-…`) |
| `--override-reason <OVERRIDE_REASON>` | option | no | - | Optional cohort override reason |

### `corro outbox`

Inspect transactional outbox delivery state

| Subcommand | Summary |
| --- | --- |
| `status` | Print transactional outbox counts and event records |

#### `corro outbox status`

Print transactional outbox counts and event records

### `corro publish`

Manage reviewed outbound destinations and remote-write journal entries

| Subcommand | Summary |
| --- | --- |
| `destination-add` | Register a reviewed canonical credential-free HTTPS destination |
| `queue` | Queue an idempotent outbound remote-write journal entry |
| `list` | List remote-write journal entries |
| `reconcile` | Reconcile an `unknown` remote-write journal row explicitly |

#### `corro publish destination-add`

Register a reviewed canonical credential-free HTTPS destination

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<NAME>` | positional | yes | - | Unique destination name |
| `--kind <KIND>` | option | no | default: `webhook` | Destination kind (e.g. `ticketing`, `docs`, `webhook`) |
| `--url <URL>` | option | yes | - | Canonical HTTPS URL with no embedded credentials, query, or fragment |

#### `corro publish queue`

Queue an idempotent outbound remote-write journal entry

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--destination <DESTINATION>` | option | yes | - | Destination identifier (`dst-…`) |
| `--idempotency-key <IDEMPOTENCY_KEY>` | option | yes | - | Idempotency key unique within boundary |
| `--payload-json <PAYLOAD_JSON>` | option | yes | - | JSON payload string |

#### `corro publish list`

List remote-write journal entries

#### `corro publish reconcile`

Reconcile an `unknown` remote-write journal row explicitly

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Remote-write identifier (`rwj-…`) |
| `--state <STATE>` | option | yes | values: `queued`, `confirmed`, `rejected` | Target reconciled state |
| `--remote-ref <REMOTE_REF>` | option | no | - | Optional remote reference once confirmed |
| `--error <ERROR>` | option | no | - | Optional redacted error description |

### `corro governance`

Manage defensive governance policies, proposals, clearances, and halt/resume

| Subcommand | Summary |
| --- | --- |
| `policy-add` | Register an abstract defensive governance policy entry |
| `propose` | Submit a simulated governance proposal (bare IPs refused) |
| `evaluate` | Evaluate a proposal through the ordered defensive governance gate |
| `halt` | Trigger the monotonic kill-switch halt fence |
| `resume` | Authorize governed monotonic resume for the latest halt epoch |
| `purge-synthetic` | Purge synthetic capture content older than 90 days post-completion while preserving hashes |
| `hold` | Place a legal hold blocking retention purges, projection erasure, and chain expiry |
| `release-hold` | Release an active legal hold |
| `export` | Export deterministic subject data JSON manifest |
| `erase` | Erase derived projections only (never touches evidence or audit chains) |
| `expire-chain` | Expire a whole evidence or audit chain past its 7-year floor with signed tombstone and checkpoint |

#### `corro governance policy-add`

Register an abstract defensive governance policy entry

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<CODE>` | positional | yes | - | Stable abstract policy code |
| `--description <DESCRIPTION>` | option | yes | - | Human-readable description |
| `--read-only` | option | no | default: `false` | Read-only operation flag |
| `--disruption <DISRUPTION>` | option | no | values: `none`, `low`, `medium`, `high`; default: `none` | Disruption level |
| `--reversible` | option | no | default: `true` | Reversible operation flag |
| `--prohibited` | option | no | default: `false` | Mark policy prohibited (unapprovable) |

#### `corro governance propose`

Submit a simulated governance proposal (bare IPs refused)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--policy <POLICY>` | option | yes | - | Policy entry identifier (`gpl-…`) |
| `--target <TARGET>` | option | yes | - | Symbolic target label (never resolved) |
| `--clearance <CLEARANCE>` | option | no | values: `lab`, `owned-production`, `third-party-or-cloud`; default: `lab` | Requested clearance level |
| `--window-start <WINDOW_START>` | option | yes | - | Canonical RFC 3339 window start |
| `--window-end <WINDOW_END>` | option | yes | - | Canonical RFC 3339 window end |
| `--roe-complete` | option | no | default: `false` | Rules-of-engagement completeness flag |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |

#### `corro governance evaluate`

Evaluate a proposal through the ordered defensive governance gate

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<PROPOSAL>` | positional | yes | - | Proposal identifier (`gpr-…`) |

#### `corro governance halt`

Trigger the monotonic kill-switch halt fence

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--reason <REASON>` | option | yes | - | Rationale for halting |

#### `corro governance resume`

Authorize governed monotonic resume for the latest halt epoch

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--halt-id <HALT_ID>` | option | yes | - | Latest halt event identifier (`hlt-…`) |
| `--reason <REASON>` | option | yes | - | Rationale for resuming |

#### `corro governance purge-synthetic`

Purge synthetic capture content older than 90 days post-completion while preserving hashes

#### `corro governance hold`

Place a legal hold blocking retention purges, projection erasure, and chain expiry

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--subject-kind <SUBJECT_KIND>` | option | yes | - | Subject kind (`engagement`, `finding`, `evidence`, `audit`, or `all`) |
| `--subject-id <SUBJECT_ID>` | option | yes | - | Subject identifier (or `*`) |
| `--reason <REASON>` | option | yes | - | Reason for legal hold |

#### `corro governance release-hold`

Release an active legal hold

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Legal hold identifier (`hld-…`) |

#### `corro governance export`

Export deterministic subject data JSON manifest

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--subject-kind <SUBJECT_KIND>` | option | yes | - | Subject kind (`engagement` or `finding`) |
| `--subject-id <SUBJECT_ID>` | option | yes | - | Subject identifier |
| `--out <OUT>` | option | no | - | Optional output file path (defaults to stdout) |

#### `corro governance erase`

Erase derived projections only (never touches evidence or audit chains)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--subject-kind <SUBJECT_KIND>` | option | yes | - | Subject kind (`finding` or `engagement`; chains refused) |
| `--subject-id <SUBJECT_ID>` | option | yes | - | Subject identifier |

#### `corro governance expire-chain`

Expire a whole evidence or audit chain past its 7-year floor with signed tombstone and checkpoint

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--chain-kind <CHAIN_KIND>` | option | yes | - | Chain kind (`evidence` or `audit`) |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement ID (required for `evidence`) |
| `--cutoff <CUTOFF>` | option | yes | - | Canonical RFC 3339 cutoff timestamp (must be at least 7 years in the past) |

### `corro simulate`

Run offline synthetic event simulations (`SIMULATED`, zero network/target I/O)

| Subcommand | Summary |
| --- | --- |
| `run` | Run a deterministic offline synthetic simulation from a JSON fixture |

#### `corro simulate run`

Run a deterministic offline synthetic simulation from a JSON fixture

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--fixture <FIXTURE>` | option | yes | - | Path to a JSON array of synthetic events |
| `--seed <SEED>` | option | no | default: `1` | Deterministic seed |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |
| `--export-real` | option | no | default: `false` | Always refused (exit 5): simulated results cannot become real evidence (`R-18`) |

### `corro fleet`

Manage defensive fleet agents, one-time tokens, revocations, and canary rollouts

| Subcommand | Summary |
| --- | --- |
| `token` | Issue a one-time enrollment token for an agent group |
| `agents` | List enrolled fleet agents in the local boundary |
| `revoke` | Revoke an enrolled agent certificate fail-closed |
| `rollout` | Create, list, and promote staged canary rollouts |

#### `corro fleet token`

Issue a one-time enrollment token for an agent group

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--group <GROUP>` | option | yes | - | Rollout group name (e.g. `canary`, `prod`) |
| `--ttl-seconds <TTL_SECONDS>` | option | no | default: `600` | Token validity window in seconds (default: 600) |

#### `corro fleet agents`

List enrolled fleet agents in the local boundary

#### `corro fleet revoke`

Revoke an enrolled agent certificate fail-closed

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<AGENT_ID>` | positional | yes | - | Agent identifier (`agt-…`) |
| `--reason <REASON>` | option | yes | - | Reason for revocation |

#### `corro fleet rollout`

Create, list, and promote staged canary rollouts

| Subcommand | Summary |
| --- | --- |
| `create` | Create a canary rollout plan (downgrades and empty canary groups refused) |
| `list` | List rollout plans |
| `promote` | Promote a healthy canary rollout plan |

##### `corro fleet rollout create`

Create a canary rollout plan (downgrades and empty canary groups refused)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--current <CURRENT>` | option | yes | - | Current fleet SemVer version |
| `--target <TARGET>` | option | yes | - | Target SemVer version |
| `--floor <FLOOR>` | option | yes | - | Minimum allowed SemVer version floor |
| `--canary-group <CANARY_GROUPS>` | option | no | - | Canary agent group (repeat for multiple groups) |

##### `corro fleet rollout list`

List rollout plans

##### `corro fleet rollout promote`

Promote a healthy canary rollout plan

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Rollout plan identifier (`rol-…`) |

### `corro incident`

Ingest runtime detections, run bounded correlation, and manage event-sourced incidents

| Subcommand | Summary |
| --- | --- |
| `ingest` | Ingest and seal a runtime detection JSON payload into the evidence chain |
| `correlate` | Run deterministic, replayable, storm-bounded correlation over pending detections |
| `list` | List event-sourced incidents for an engagement |
| `show` | Show an incident and its append-only event timeline |
| `transition` | Transition an incident along its explicit lifecycle graph |

#### `corro incident ingest`

Ingest and seal a runtime detection JSON payload into the evidence chain

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |
| `--source-event-id <SOURCE_EVENT_ID>` | option | yes | - | Idempotent source event identifier |
| `--kind <KIND>` | option | yes | - | Detection event kind (e.g. `process.anomaly`) |
| `--severity <SEVERITY>` | option | no | default: `medium` | Severity (`info`, `low`, `medium`, `high`, `critical`) |
| `--payload-file <PAYLOAD_FILE>` | option | yes | - | Path to JSON payload file |

#### `corro incident correlate`

Run deterministic, replayable, storm-bounded correlation over pending detections

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |
| `--storm-limit <STORM_LIMIT>` | option | no | default: `500` | Maximum detections processed in this pass |

#### `corro incident list`

List event-sourced incidents for an engagement

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |

#### `corro incident show`

Show an incident and its append-only event timeline

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Incident identifier (`inc-…`) |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |

#### `corro incident transition`

Transition an incident along its explicit lifecycle graph

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Incident identifier (`inc-…`) |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |
| `--state <STATE>` | option | yes | - | Target state (`acknowledged`, `under-investigation`, `contained`, `eradicated`, `recovered`, `closed`) |
| `--disposition <DISPOSITION>` | option | no | - | Optional disposition label |
| `--note <NOTE>` | option | no | default: `` | Optional transition note |

### `corro response`

Propose, approve, apply, verify, roll back, and halt predefined defensive responses

| Subcommand | Summary |
| --- | --- |
| `list` | List governed defensive response operations |
| `propose` | Propose a predefined reversible defensive fixture response (no arbitrary commands) |
| `approve` | Approve a proposed response (independent human principal required) |
| `apply` | Apply an approved response to a fixture (`applied != verified`) |
| `verify` | Independently verify an applied response (`confirmed`, `ambiguous`, or `failed`) |
| `rollback` | Execute the paired typed reversal for a response operation |
| `halt` | Advance the separate monotonic response halt fence (default: halt; pass `--resume` to lift) |

#### `corro response list`

List governed defensive response operations

#### `corro response propose`

Propose a predefined reversible defensive fixture response (no arbitrary commands)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |
| `--incident <INCIDENT>` | option | no | - | Optional linked incident identifier (`inc-…`) |
| `--action <ACTION>` | option | yes | - | Predefined action (`isolate-network-fixture`, `quarantine-artifact-fixture`, `stop-process-fixture`) |
| `--target <TARGET>` | option | yes | - | Symbolic fixture target identifier |
| `--reversal-params <REVERSAL_PARAMS>` | option | no | default: `{}` | Canonical JSON reversal arguments |
| `--blast-radius <BLAST_RADIUS>` | option | no | default: `single-fixture` | Blast radius (`single-fixture`, `service-group-fixture`) |
| `--reversibility <REVERSIBILITY>` | option | no | default: `reversible` | Reversibility (`reversible`, `partially-reversible`) |
| `--idempotency-key <IDEMPOTENCY_KEY>` | option | yes | - | Unique idempotency key within the boundary |

#### `corro response approve`

Approve a proposed response (independent human principal required)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Response operation identifier (`rsp-…`) |

#### `corro response apply`

Apply an approved response to a fixture (`applied != verified`)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Response operation identifier (`rsp-…`) |

#### `corro response verify`

Independently verify an applied response (`confirmed`, `ambiguous`, or `failed`)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Response operation identifier (`rsp-…`) |
| `--outcome <OUTCOME>` | option | yes | - | Verification outcome (`confirmed`, `ambiguous`, `failed`) |
| `--auto-rollback` | option | no | default: `false` | Automatically trigger paired typed rollback when outcome is `ambiguous` |
| `--detail <DETAIL>` | option | no | default: `` | Verification detail note |

#### `corro response rollback`

Execute the paired typed reversal for a response operation

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `<ID>` | positional | yes | - | Response operation identifier (`rsp-…`) |
| `--reason <REASON>` | option | yes | - | Reason for rollback |

#### `corro response halt`

Advance the separate monotonic response halt fence (default: halt; pass `--resume` to lift)

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--resume` | option | no | default: `false` | Lift the halt fence by advancing to a new monotonic epoch |
| `--reason <REASON>` | option | yes | - | Rationale for halting or resuming |

### `corro cloud`

Evaluate read-only allowlisted cloud posture snapshots without embedded credentials

| Subcommand | Summary |
| --- | --- |
| `posture` | Evaluate a local cloud posture snapshot JSON against the read-only operation allowlist |

#### `corro cloud posture`

Evaluate a local cloud posture snapshot JSON against the read-only operation allowlist

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement <ENGAGEMENT>` | option | no | - | Engagement (default: current engagement) |
| `--provider <PROVIDER>` | option | yes | - | Cloud provider label (e.g. `aws`, `azure`, `gcp`) |
| `--operation <OPERATION>` | option | yes | - | Allowlisted read-only operation (`read_iam_policies`, `read_storage_encryption`, `read_network_exposure`, `read_logging_status`) |
| `--snapshot <SNAPSHOT>` | option | yes | - | Path to local snapshot JSON file (must not contain credentials) |

### `corro config`

Validate the configuration

| Subcommand | Summary |
| --- | --- |
| `check` | Validate the configuration and exit 0 or 2 |

#### `corro config check`

Validate the configuration and exit 0 or 2

### `corro exit-codes`

Print the stable exit-code table
