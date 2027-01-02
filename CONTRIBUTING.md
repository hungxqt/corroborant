# Contributing to Corroborant

Thank you for helping. This file explains how changes are built, tested and accepted.

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by:` trailer with your real name and e-mail, certifying the DCO below.
Use `git commit -s`. CI rejects pull requests with unsigned commits. We do not use a CLA.

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## Licensing of contributions

Contributions to core, server and binary crates are licensed under Apache-2.0. Contributions to SDK and plugin
crates (`corro-plugin-sdk`, `corro-engine-*`) are licensed under MIT OR Apache-2.0.

## Before you open a pull request

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo xtask layering
python3 -m unittest discover -s scripts/ci -p "test_*.py" -v
python3 scripts/ci/check_docs.py
```

See [docs/ci-cd.md](docs/ci-cd.md) for dependency-aware CI filtering, previewing `ci-plan.json`
locally, scaling rules for new crates, and required-check conventions.

- Name the business rules (`INV-*`, `R-*`) your change touches and add the test kind the traceability appendix
  in `docs/design/` lists for them (unit, property, conformance, golden, tamper-injection, ...).
- Changes under `crates/corro-kernel/` need reviews from two maintainers.
- New internal dependencies must be allowed in `arch/layering.toml`; the layering test fails otherwise.
- Never commit secrets, real target data or customer data, including in test fixtures.
- Documentation must match behaviour. Generated references (exit codes, refusal codes) are checked by tests.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
