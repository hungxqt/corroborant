# Corroborant

Governed, local-first security assessment. Every result is meant to be proven, not only detected:
each claim rests on sealed, reproducible evidence inside an authorised scope and time window.

> Status: phase P0 under construction (governance kernel and local software-composition analysis).
> Nothing here is ready for production use yet.

[Tiếng Việt](README.vi.md)

## What P0 delivers

- `corro init`, `corro engagement new --local-quickstart`, `corro scan ./`: SBOM, risk-ordered findings and an honest coverage report, with no server and no network requirement beyond the advisory download.
- One ordered execution gate (lifecycle, window, scope, rules of engagement, sandbox, audit) whose permit type cannot be forged.
- A tamper-evident evidence chain per engagement and an audit chain per isolation boundary.
- Stable CI exit codes: `0` success, `1` runtime error, `2` usage error, `3` incomplete coverage, `4` findings over threshold, `5` refused, `6` custody not intact.

## Build from source

Requires the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it automatically).

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo xtask layering
```

## Documentation

- Quickstart: [English](docs/quickstart.en.md) · [Tiếng Việt](docs/quickstart.vi.md)
- Reference: [CLI](docs/reference/cli.md) · [Exit codes](docs/reference/exit-codes.md) · [Refusal codes](docs/reference/refusal-codes.md) · [Governance handbook](docs/reference/governance-handbook.md)
- Design: [`docs/design/`](docs/design/)
- Decisions: [`docs/decisions/`](docs/decisions/)

## Licence

The core, the server and the binaries are licensed under [Apache-2.0](LICENSE).
SDK and plugin crates are licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE), at your option.
Contributions are accepted under the Developer Certificate of Origin; see [CONTRIBUTING.md](CONTRIBUTING.md).
The name is covered by the [trademark policy](TRADEMARKS.md). Security reports: [SECURITY.md](SECURITY.md).
