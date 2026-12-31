# Exit codes

Generated from `corro::exit::Exit`; do not edit by hand.
Run `corro exit-codes` for the tab-separated contract table.

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `success` | Finished; nothing at or above the threshold (and coverage complete under `--strict-coverage`). |
| 1 | `runtime-error` | Unexpected runtime error (including panics caught by `catch_unwind`). |
| 2 | `usage-error` | Invalid arguments or configuration (including fatal config errors and newer database schemas). |
| 3 | `incomplete-coverage` | Coverage incomplete under `--strict-coverage` (or a review item or missing required catalogue); never a pass. |
| 4 | `findings-over-threshold` | Findings at or above the threshold (wins over incomplete coverage). |
| 5 | `refused` | Governance refused the action (gate, authorisation, acceptable use or plugin verification); `scope test` returns 5 on deny. |
| 6 | `custody-not-intact` | An evidence or audit chain is not intact. |
