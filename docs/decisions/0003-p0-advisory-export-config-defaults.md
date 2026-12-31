# 0003 — P0 advisory, export and configuration defaults

Status: accepted for P0 (2026-12-30). Confirms the defaults chosen while building M6 (advisory catalogue)
and M7 7.2 and 7.3 (export and configuration), and answers the questions left open there.

## Configuration (M7 7.3)

1. The built-in `default` profile is `fail_at = high`, `strict_coverage = false`, and a format chosen by the
   terminal: a table on a TTY, JSON otherwise. `ci-strict` stays as the plan defines it.
2. A profile in `corro.toml` cannot redefine `default` or `ci-strict`.
3. Sandbox ceilings: fuel 10 times the default (1 000 000 000 000), memory 4 GiB, wall clock 1 hour,
   output 256 MiB. A zero limit is passed to the sandbox probe, which refuses it with
   `resource-limits-unavailable` (INV-13).
4. `plugins.trusted_keys` is the path to a `corro.trusted-keys/v1` list ([0002](0002-release-signing-and-missing-catalogues.md)),
   not a list of raw keys.
5. `advisory.osv.ecosystems` names ecosystems by Package-URL type: `cargo`, `npm`, `golang`, `pypi`.

## Advisory catalogue (M6)

6. An OSV import that names no ecosystem goes to the source `osv-<type>` when its documents name exactly one
   P0 ecosystem. Otherwise it goes to the mixed source `osv`, which counts as the catalogue of no ecosystem,
   so `advisory-coverage-missing` still applies.
7. OSV `GIT` ranges are not evaluated in P0. The advisory/component pair is `undecided`, with the gap
   `range-unevaluable`.
8. An undecided pair is a review item, never a confirmed finding: SARIF `kind: review`, unranked, and not
   counted against `--fail-at`. Under `--strict-coverage` a review item counts as incomplete evidence, so
   `gate ci` cannot exit 0 while one exists.

## Export (M7 7.2)

9. The JSON output of `gate ci` is a `corro.scan/v1` document whose `gate` member carries the gate result:
   the threshold, the strict-coverage flag, the number of findings at or above the threshold, the number of
   review items, the result (`pass`, `incomplete-coverage` or `findings-over-threshold`) and its exit code
   (0, 3 or 4). `corro scan` writes `"gate": null`.

## TLS provider (M6 6.2)

10. P0 keeps the rustls `ring` provider. The deprecated call `crypto::ring::default_provider` is allowed
    locally, with the reason next to it. Whether to move to `aws-lc-rs` is decided before the 0.1.0
    release (M9).
