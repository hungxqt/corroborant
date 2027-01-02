# Corroborant Quickstart (English)

Corroborant provides a local governance kernel, a WebAssembly-sandboxed software-composition
analyzer (`crates.io`, `npm`, `Go`, `PyPI`), deterministic SBOM export (CycloneDX 1.7/1.6 and
SPDX 2.3), advisory matching (OSV, KEV, EPSS), risk ordering (`corro.risk-order` v1), and
tamper-evident evidence and audit chains.

## Prerequisites

- Rust toolchain pinned in `rust-toolchain.toml` (with `wasm32-wasip2` target for building the
  analyzer plugin).
- `wasm-tools` (`cargo install --locked wasm-tools --version 1.264.0`) to componentise the plugin.

## 1. Build the CLI and the dev plugin bundle

```sh
cargo build --locked -p corro -p corro-server -p corro-agent
cargo xtask build-plugins --dev-key
```

`build-plugins --dev-key` creates a local development signing key and trust root under
`target/dev-keys/` and installs both signed plugin bundles (`corro-engine-sca` and
`corro-engine-static`) under `target/plugins/`.

For production releases, build without `--dev-key` and sign the printed digest offline on your
hardware token (see [`release/README.md`](../release/README.md)).

## 2. Initialise the local store and accept the AUP

```sh
corro init
corro aup show
```

`corro init` generates your local Ed25519 operator key (with `0700`/`0600` permissions on Unix),
creates the SQLite store, records the local isolation boundary, displays the acceptable-use policy
(AUP), and asks you to accept it. No network access is required.

## 3. Create an engagement and test scope

```sh
cd /path/to/your-project
corro engagement new --local-quickstart
corro scope test ./       # exit 0: allowed
corro scope test /etc     # exit 5: scope-not-allowed
```

`scope test` dry-runs the scope matcher without resolving DNS names or executing any tool.

## 4. Import or sync advisory catalogues

Offline import:

```sh
corro vuln import --source osv ./osv-npm-all.zip
corro vuln import --source kev ./known_exploited_vulnerabilities.json
corro vuln import --source epss ./epss_scores-current.csv.gz
corro vuln status
```

Or online sync (HTTPS only):

```sh
corro vuln sync --source osv --source kev --source epss
```

Missing catalogues are always disclosed in coverage and ranking output; a CI gate that depends on
a missing catalogue never exits `0`.

## 5. Run a governed scan and export artifacts

```sh
corro scan ./
corro findings list
corro findings list --format json
corro sbom export --format cyclonedx --out sbom.cdx.json
corro sbom export --format spdx --out sbom.spdx.json
```

For CI pipelines:

```sh
corro gate ci ./ --fail-at high --strict-coverage --format sarif --out results.sarif
```

See [`docs/reference/exit-codes.md`](reference/exit-codes.md) for the stable exit codes (`0`–`6`),
[`docs/reference/refusal-codes.md`](reference/refusal-codes.md) for gate refusal codes, and
[`docs/reference/cli.md`](reference/cli.md) for the full command reference.

## 6. Verify evidence and audit custody

```sh
corro evidence verify
corro evidence anchor --out anchor.json
corro evidence verify --anchor anchor.json
corro audit verify
```

If an evidence or audit chain is modified, deleted, or truncated, Corroborant prints a `CRITICAL:`
warning to stderr (even with `--quiet`), records `evidence.tamper_detected`, and exits with code
`6`.

## 7. Manage retention

```sh
corro retention status
corro retention load-policy ./signed-retention-policy.json
corro retention run
```

Durations at or above each class floor are always accepted. Shortening below a floor requires a
policy signed by an enrolled Administrator credential under domain `corro.retention-policy.v1`.
Custody content is never purged by routine retention runs. Whole-chain expiry requires 7+ years
past every link via signed tombstones and checkpoints (`corro governance expire-chain`). For
ready-to-use configuration templates see `examples/config/*.toml`.
