# Corroborant

[![CI](https://github.com/hungxqt/corroborant/actions/workflows/ci.yml/badge.svg)](https://github.com/hungxqt/corroborant/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hungxqt/corroborant?include_prereleases&label=release)](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%7C%20MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)](rust-toolchain.toml)

Governed, local-first security assessment. Every result is meant to be proven, not only detected:
each claim rests on sealed, reproducible evidence inside an authorised scope and time window.

> **Status:** Phase P0 preview ([`v0.1.0-alpha.1`](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1) pre-release) — governance kernel and local
> software-composition analysis (SCA). Not ready for production use yet.
> **[Download pre-built binaries](#download-pre-built-binaries)**

[Tiếng Việt](README.vi.md)

## Download (Pre-built Binaries)

Download the latest preview (`v0.1.0-alpha.1`) from the [GitHub Release page](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1) or directly below:

| Platform | Target | Direct Download |
| --- | --- | --- |
| Windows x86_64 | `x86_64-pc-windows-msvc` | [corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip) |
| macOS Apple Silicon | `aarch64-apple-darwin` | [corroborant-0.1.0-alpha.1-aarch64-apple-darwin.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-aarch64-apple-darwin.tar.gz) |
| macOS Intel | `x86_64-apple-darwin` | [corroborant-0.1.0-alpha.1-x86_64-apple-darwin.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-x86_64-apple-darwin.tar.gz) |
| Linux x86_64 (static musl) | `x86_64-unknown-linux-musl` | [corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz) |
| Linux ARM64 (static musl) | `aarch64-unknown-linux-musl` | [corroborant-0.1.0-alpha.1-aarch64-unknown-linux-musl.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-aarch64-unknown-linux-musl.tar.gz) |

Each archive includes `bin/corro` (or `bin/corro.exe`), the signed WASM analyzer plugin (`lib/corroborant/plugins/corro-engine-sca/`), matching `trusted-keys.json`, and SBOMs (`sbom/`). Release integrity files: [SHA256SUMS](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/SHA256SUMS), Sigstore/cosign keyless signature bundles (`*.sigstore.json`), and SLSA v1 build provenance (all on the [v0.1.0-alpha.1 release page](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1)).

Verify checksums and signatures before use:

```sh
sha256sum -c SHA256SUMS
cosign verify-blob \
  --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/hungxqt/corroborant/.github/workflows/release.yml@refs/tags/v0.1.0-alpha.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  <archive>
```

## Key Capabilities (Phase P0)

- **Unforgeable Execution Gate**: Every scan passes one ordered gate (engagement lifecycle,
  authorisation window with skew tolerance, scope matching across 8 target kinds, rules of
  engagement and blackouts, sandbox probe, and audit append). The `Permit<A>` token cannot be
  forged outside `ExecutionGate::admit`.
- **Sandboxed Multi-Ecosystem SCA**: Runs `Cargo`, `npm`, `Go`, and `PyPI` manifest/lockfile
  analysis inside a WebAssembly (`wasm32-wasip2` / Wasmtime component-model) sandbox with no
  filesystem or network access, enforced resource limits, and deterministic outputs.
- **Advisory Matching & Explainable Risk Ordering**: Offline import (`corro vuln import`) and
  HTTPS-only sync (`corro vuln sync`) for OSV, CISA KEV, and EPSS catalogues with monotonic
  revision precedence, alias deduplication, and `corro.risk-order` v1 explanations. Missing
  catalogues and scan gaps are always disclosed honestly.
- **Deterministic SBOM & Report Exports**: CycloneDX 1.7 / 1.6, SPDX 2.3, SARIF 2.1.0,
  canonical JSON (`corro.scan/v1`, `corro.findings/v1`), and human-readable tables.
- **Tamper-Evident Evidence & Audit Chains**: Hash-linked per-engagement evidence chains with
  exported Ed25519 anchors (`corro evidence anchor` / `verify`) and per-boundary append-only
  audit chains (`corro audit verify`). Tamper detection emits a non-suppressible `CRITICAL:`
  warning and exits with code `6`.
- **Retention Governance**: Class-level retention floors, Administrator-signed overrides
  (`corro.retention-policy.v1`), and fail-closed legal-hold protection (custody content is never
  purged in P0).

## Quickstart

```sh
# 1. Initialise the local store, Ed25519 keys and accept the AUP
corro init
corro aup show

# 2. Create a local engagement scoped to your project and verify scope
cd /path/to/your-project
corro engagement new --local-quickstart
corro scope test ./       # exit 0: allowed
corro scope test /etc     # exit 5: scope-not-allowed

# 3. Import or sync advisory catalogues
corro vuln import --source osv ./osv-npm-all.zip
corro vuln import --source kev ./known_exploited_vulnerabilities.json
corro vuln import --source epss ./epss_scores-current.csv.gz
corro vuln status

# 4. Scan and export artifacts
corro scan ./
corro findings list
corro sbom export --format cyclonedx --out sbom.cdx.json
corro sbom export --format spdx --out sbom.spdx.json

# 5. Verify custody chains
corro evidence verify
corro evidence anchor --out anchor.json
corro evidence verify --anchor anchor.json
corro audit verify
```

### CI Gate

```sh
corro gate ci ./ --fail-at high --strict-coverage --format sarif --out results.sarif
```

Built-in profiles: `default` and `ci-strict` (`--profile ci-strict` sets `fail_at = "high"`,
`strict_coverage = true`, and `format = "sarif"`).

## Exit Codes

Run `corro exit-codes` for the tab-separated contract table (see
[docs/reference/exit-codes.md](docs/reference/exit-codes.md)).

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `success` | Finished; nothing at or above the threshold (and coverage complete under `--strict-coverage`). |
| `1` | `runtime-error` | Unexpected runtime error (including caught panics). |
| `2` | `usage-error` | Invalid arguments or configuration (including fatal config errors and newer database schemas). |
| `3` | `incomplete-coverage` | Coverage incomplete under `--strict-coverage` (or a review item or missing required catalogue); never a pass. |
| `4` | `findings-over-threshold` | Findings at or above the threshold (wins over incomplete coverage). |
| `5` | `refused` | Governance refused the action (gate, authorisation, acceptable use or plugin verification); `scope test` returns `5` on deny. |
| `6` | `custody-not-intact` | An evidence or audit chain is not intact. |

## Workspace Architecture

| Crate | Role |
| --- | --- |
| `corro` | Main CLI binary wiring handlers, config, store, pipeline and plugin host |
| `corro-kernel` | Authentication, Cedar authorisation, AUP, engagements, scope, windows, RoE, gate (`Permit<A>`), evidence & audit custody |
| `corro-engine-sca` | First-party `wasm32-wasip2` SCA analyzer (`Cargo`, `npm`, `Go`, `PyPI`) |
| `corro-plugin-host` | Wasmtime component-model sandbox, resource limits, plugin signature & contract verification |
| `corro-plugin-sdk` | WIT contract and SDK types shared with plugins |
| `corro-advisory` | OSV/KEV/EPSS parsers, HTTPS-only sync, version matching, alias dedup and risk ordering |
| `corro-pipeline` | Single execution path, acquisition, job queue and manifest provenance |
| `corro-export` | Deterministic CycloneDX 1.7/1.6, SPDX 2.3, SARIF 2.1.0 and canonical JSON writers |
| `corro-store` / `corro-store-sqlite` | Storage trait contract, conformance suite and forward-only SQLite backend |
| `corro-config` | Closed `corro.toml` schema, profiles, signed retention policies and purge runner |
| `corro-model` | Canonical JCS encoding, framed SHA-256, timestamps, durations, PURLs, risk vocabulary and redaction |
| `xtask` | Layering, source lint, schema validation, plugin builds and reproducible distribution tasks |

## Build from Source

Requires the Rust toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (with target
`wasm32-wasip2`) and `wasm-tools 1.264.0`:

```sh
cargo install --locked wasm-tools --version 1.264.0
cargo build --locked -p corro
cargo xtask build-plugins --dev-key
cargo test --workspace --locked
cargo xtask layering
cargo xtask lint-sources
cargo xtask schemas
```

`build-plugins --dev-key` generates a local development signing key and trust root under
`target/dev-keys/` and installs the signed plugin bundle under `target/plugins/`. Production
releases are signed offline on hardware tokens (see [`release/README.md`](release/README.md)).

## Documentation

- Quickstart: [English](docs/quickstart.en.md) · [Tiếng Việt](docs/quickstart.vi.md)
- Reference: [CLI](docs/reference/cli.md) · [Exit codes](docs/reference/exit-codes.md) · [Refusal codes](docs/reference/refusal-codes.md) · [Governance handbook](docs/reference/governance-handbook.md)
- Release & offline signing: [`release/README.md`](release/README.md)
- Design: [`docs/design/`](docs/design/)
- Architecture Decisions: [`docs/decisions/`](docs/decisions/)

## Security, Contributing & Licence

- Report vulnerabilities privately following [SECURITY.md](SECURITY.md).
- Contributions are accepted under the Developer Certificate of Origin (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- The core, server and binaries are licensed under [Apache-2.0](LICENSE). SDK and plugin crates are dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE), at your option.
- The Corroborant name is covered by [TRADEMARKS.md](TRADEMARKS.md).
