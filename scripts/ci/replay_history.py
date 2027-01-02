#!/usr/bin/env python3
"""Replay recent git commits through detect_changes.py to audit selectivity & savings."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detect_changes as dc  # noqa: E402

# Empirical baseline seconds per job from live GitHub Actions run 53175232353 (260e436).
JOB_EST_SECONDS = {
    "dco": 10,
    "docs_checks": 12,
    "workflow_lint": 35,
    "fmt": 19,
    "checks": 49,
    "clippy": 110,
    "test": 279 + 300 + 332,  # ubuntu + macos + windows
    "postgres": 140,
    "browser_e2e": 150,
    "web": 45,
    "msrv": 110,
    "supply_chain": 26,
    "plugins_and_dogfood": 357,
    "release_dry_run": 180,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay recent git commits against detect_changes.py")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    config = dc.load_ci_config(root)
    pkg_to_dir, _deps, rev_deps, _src = dc.load_workspace_graph(root, use_cargo_metadata=False)

    log = subprocess.run(
        ["git", "log", f"-n{args.limit}", "--pretty=format:%H %P|%s"],
        cwd=root,
        capture_output=True,
        check=True,
        timeout=30,
    ).stdout.decode("utf-8", errors="replace")

    results: list[dict[str, object]] = []
    full_total_sec = sum(v for k, v in JOB_EST_SECONDS.items() if k != "dco")
    sel_sum = 0
    full_sum = 0
    mode_counts = {"selective": 0, "full": 0}
    docs_only_count = 0

    for line in log.splitlines():
        hdr, subject = line.split("|", 1)
        shas = hdr.split()
        head = shas[0]
        if len(shas) < 2:
            continue
        base = shas[1]
        paths, _rb, _rs = dc.collect_diff_paths(root, "pull_request", base, head, head, allow_fetch=False)
        if paths is None:
            plan = dc.make_full_plan(
                event="pull_request",
                base_sha=base,
                head_sha=head,
                tested_sha=head,
                changed_file_count=0,
                reasons=_rs,
                pkg_to_dir=pkg_to_dir,
            )
        else:
            plan = dc.classify_paths(
                paths,
                config=config,
                pkg_to_dir=pkg_to_dir,
                rev_deps=rev_deps,
                event="pull_request",
                base_sha=base,
                head_sha=head,
                tested_sha=head,
            )
        est_sec = sum(JOB_EST_SECONDS[j] for j, info in plan["jobs"].items() if info["run"])
        sel_sum += est_sec
        full_sum += full_total_sec + JOB_EST_SECONDS["dco"]
        mode_counts[plan["mode"]] += 1
        if "docs-only" in plan["reasons"]:
            docs_only_count += 1
        results.append(
            {
                "commit": head[:7],
                "subject": subject[:64],
                "mode": plan["mode"],
                "files": plan["changed_file_count"],
                "impacted": len(plan["impacted_packages"]),
                "scope": plan["cargo_scope"],
                "est_runner_min": round(est_sec / 60.0, 2),
                "reasons": plan["reasons"],
            }
        )

    summary = {
        "commits_replayed": len(results),
        "modes": mode_counts,
        "docs_only": docs_only_count,
        "est_full_runner_min": round(full_sum / 60.0, 1),
        "est_selective_runner_min": round(sel_sum / 60.0, 1),
        "est_savings_pct": round((1.0 - (sel_sum / full_sum)) * 100.0, 1) if full_sum else 0.0,
        "rows": results,
    }
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
