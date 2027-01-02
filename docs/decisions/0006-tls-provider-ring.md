# 0006 — Retain `ring` as the sole `rustls` crypto provider

Status: accepted (2027-01-02). Addresses P0.4 TLS provider evaluation.

## Context

`Cargo.toml` currently selects `ring` as the sole cryptographic provider for
`rustls`:

- `reqwest` is configured with `default-features = false, features = ["rustls-no-provider", "http2"]`.
- `rustls` is configured with `default-features = false, features = ["ring", "std", "tls12"]`.
- `deny.toml` explicitly bans `openssl`, `openssl-sys`, `native-tls`, and `aws-lc-sys`.

The P0 pre-stable checklist asked whether `rustls` should migrate from `ring`
to `aws-lc-rs`.

## Evaluation

| Criterion | `ring` | `aws-lc-rs` |
| --- | --- | --- |
| Single active provider | Yes (`rustls-no-provider` + `ring`) | Would require removing `aws-lc-sys` ban and ensuring zero transitive `ring` conflict |
| MSRV `1.98` compatibility | Passes CI `msrv` job | Untested in workspace |
| Windows MSVC build prerequisites | Zero external tools (bundled C/asm compiled cleanly) | Requires CMake / NASM / C++ build environment alignment on contributor machines and CI |
| Reproducible Linux musl builds (`repro-check`) | Verified bit-for-bit on `x86_64` & `aarch64-unknown-linux-musl` in release run `53161318559` | Risk of CMake/compiler timestamp/path nondeterminism impacting `repro-check` |
| Dependency policy (`deny.toml`) | Allowed; passes `cargo deny` & `cargo audit` | Currently explicitly denied (`aws-lc-sys`) |
| Licensing | Permissive ISC/OpenSSL-style (`deny.toml` approved) | Apache-2.0 / ISC / OpenSSL |
| Performance & TLS 1.2/1.3 support | Sufficient for CLI advisory sync and planned HTTP/gRPC mTLS | Higher peak throughput on some AES-GCM/FIPS workloads |

## Decision

Retain `ring` as the **single** active `rustls` cryptographic provider for P0
and subsequent phases until a re-evaluation trigger fires. Never enable both
`ring` and `aws-lc-rs` ambiguously in the workspace dependency graph.

## Re-evaluation Triggers

Revisit this decision if any of the following occur:

1. A concrete FIPS 140-3 compliance requirement emerges for `corro-server` or `corro-agent`.
2. `aws-lc-rs` demonstrates zero extra Windows build dependencies and verified bit-for-bit reproducibility on both Linux musl targets in `release.yml`.
3. `ring` receives an unmitigated security advisory or ceases active maintenance.

## Verification

- `deny.toml` rejects `aws-lc-sys`, `openssl`, `openssl-sys`, and `native-tls`.
- `cargo deny --locked check`, `cargo audit --deny warnings`, and `cargo check --workspace --all-targets --locked` verify the single-provider configuration.
