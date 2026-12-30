# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through the repository's private vulnerability reporting
("Report a vulnerability" on the Security tab). Do not open a public issue.
If you need to encrypt details, ask in the private report for the maintainers' current age or OpenPGP key.

Please include the affected version or commit, the impact, and steps to reproduce.

## What to expect

- Acknowledgement within 3 working days.
- An initial assessment within 10 working days.
- Coordinated disclosure: we agree a disclosure date with you, normally within 90 days of the report.
- Each fixed vulnerability gets an advisory and a VEX statement for the affected releases.

## Scope

The `corro`, `corro-server` and `corro-agent` binaries, all crates in this repository, release artifacts
and their signatures. Third-party services and advisory feeds are out of scope.

## Supported versions

Before 1.0, only the latest minor release receives security fixes.
