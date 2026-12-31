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
| `--format <FORMAT>` | option | no | values: `cyclonedx`, `cyclonedx-1.6`, `spdx` | Output format (default: cyclonedx) |
| `--out <FILE>` | option | no | - | Output file (default: standard output) |

### `corro findings`

List findings in risk order

| Subcommand | Summary |
| --- | --- |
| `list` | List the findings of a scan run, in risk order |

#### `corro findings list`

List the findings of a scan run, in risk order

| Argument | Kind | Required | Values / Default | Description |
| --- | --- | --- | --- | --- |
| `--run <RUN>` | option | no | - | Scan run (default: the latest run of the current engagement) |
| `--format <FORMAT>` | option | no | values: `table`, `json`, `sarif` | Output format (default: table on a terminal, json otherwise) |
| `--out <FILE>` | option | no | - | Output file (default: standard output) |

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

### `corro config`

Validate the configuration

| Subcommand | Summary |
| --- | --- |
| `check` | Validate the configuration and exit 0 or 2 |

#### `corro config check`

Validate the configuration and exit 0 or 2

### `corro exit-codes`

Print the stable exit-code table
