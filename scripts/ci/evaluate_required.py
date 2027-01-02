#!/usr/bin/env python3
"""Fail-closed evaluator for the `ci-required` aggregator job.

Checks that `detect-changes` succeeded, `ci-plan.json` is valid, every job
scheduled by the plan succeeded (including `dco` on PRs), and no non-scheduled
job failed or was cancelled. Never allows unexpected skips or corrupt plans.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

REQUIRED_JOBS = {
    "dco": "dco",
    "docs_checks": "docs-checks",
    "workflow_lint": "workflow-lint",
    "fmt": "fmt",
    "checks": "checks",
    "clippy": "clippy",
    "test": "test",
    "postgres": "postgres",
    "browser_e2e": "browser-e2e",
    "web": "web",
    "msrv": "msrv",
    "supply_chain": "supply-chain",
    "plugins_and_dogfood": "plugins-and-dogfood",
    "release_dry_run": "release-dry-run",
}


def evaluate(
    *,
    plan: dict[str, Any] | None,
    event_name: str,
    detect_result: str,
    job_results: dict[str, str],
) -> tuple[bool, list[str], list[tuple[str, bool, str]]]:
    """Return (ok, errors, rows[(job_id, required, actual_result)])."""
    errors: list[str] = []
    rows: list[tuple[str, bool, str]] = [("detect-changes", True, detect_result)]

    if detect_result != "success":
        errors.append(f"detect-changes did not succeed (result={detect_result!r})")
    if not isinstance(plan, dict) or plan.get("schema") != "corro.ci-plan/v1":
        errors.append("missing or invalid ci-plan.json (schema must be corro.ci-plan/v1)")
        return False, errors, rows
    if plan.get("mode") not in ("selective", "full"):
        errors.append(f"invalid plan mode: {plan.get('mode')!r}")
        return False, errors, rows

    plan_jobs = plan.get("jobs")
    if not isinstance(plan_jobs, dict):
        errors.append("plan missing jobs object")
        return False, errors, rows

    for plan_key, gh_job_id in REQUIRED_JOBS.items():
        descriptor = plan_jobs.get(plan_key)
        if not isinstance(descriptor, dict) or not isinstance(descriptor.get("run"), bool):
            errors.append(f"plan missing valid boolean descriptor for job {plan_key!r}")
            continue
        expected_run = descriptor["run"]
        if plan_key == "dco" and event_name == "pull_request":
            expected_run = True
        actual = job_results.get(gh_job_id, "missing")
        rows.append((gh_job_id, expected_run, actual))
        if expected_run:
            if actual != "success":
                errors.append(f"required job '{gh_job_id}' had result '{actual}' (expected 'success')")
        else:
            if actual not in ("success", "skipped"):
                errors.append(
                    f"non-scheduled job '{gh_job_id}' had unexpected result '{actual}'"
                )

    return len(errors) == 0, errors, rows


def format_summary(ok: bool, errors: list[str], rows: list[tuple[str, bool, str]], mode: str) -> str:
    lines = [
        f"### Required CI Result (`ci-required`): {'PASS' if ok else 'FAIL'}",
        "",
        f"- **Plan mode:** `{mode}`",
        "",
        "| Job | Expected | Actual Result |",
        "| --- | --- | --- |",
    ]
    for jid, req, res in rows:
        lines.append(f"| `{jid}` | {'RUN' if req else 'SKIP/OK'} | `{res}` |")
    if errors:
        lines.append("")
        lines.append("**Failures:**")
        for err in errors:
            lines.append(f"- {err}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate ci-required against ci-plan.json")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    parser.add_argument("--detect-result", default=os.environ.get("DETECT_RESULT", "missing"))
    parser.add_argument("--summary-out", type=Path)
    args = parser.parse_args(argv)

    plan: dict[str, Any] | None = None
    mode = "unknown"
    if args.plan.is_file():
        try:
            loaded = json.loads(args.plan.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                plan = loaded
                mode = str(loaded.get("mode", "unknown"))
        except Exception as exc:
            print(f"::error::cannot parse {args.plan}: {exc}", file=sys.stderr)

    raw_needs = os.environ.get("JOB_RESULTS_JSON", "{}")
    try:
        parsed_needs = json.loads(raw_needs)
    except Exception as exc:
        print(f"::error::invalid JOB_RESULTS_JSON: {exc}", file=sys.stderr)
        return 1

    job_results: dict[str, str] = {}
    if isinstance(parsed_needs, dict):
        for k, v in parsed_needs.items():
            if isinstance(v, dict) and isinstance(v.get("result"), str):
                job_results[k] = v["result"]
            elif isinstance(v, str):
                job_results[k] = v

    ok, errors, rows = evaluate(
        plan=plan,
        event_name=args.event,
        detect_result=args.detect_result,
        job_results=job_results,
    )
    summary = format_summary(ok, errors, rows, mode)
    if args.summary_out:
        with args.summary_out.open("a", encoding="utf-8") as fh:
            fh.write(summary)
    print(summary, end="")
    for err in errors:
        print(f"::error::{err}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
