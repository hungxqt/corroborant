#!/usr/bin/env python3
"""Release preflight verification: SemVer tag, Cargo.toml match, branch ancestry, and Full CI on exact SHA."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tomllib
from typing import Any, Callable

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from release_policy import ReleaseClassification, classify_release_tag  # noqa: E402

EXPECTED_CI_WORKFLOW_PATH = ".github/workflows/ci.yml"
MAX_API_PAGES = 20

DEFAULT_REQUIRED_FULL_CI_JOBS: tuple[str, ...] = (
    "ci-required",
    "docs-checks",
    "workflow-lint",
    "fmt",
    "checks",
    "clippy",
    "test (ubuntu-24.04)",
    "test (macos-15)",
    "test (windows-2025)",
    "postgres",
    "browser-e2e",
    "web",
    "msrv",
    "supply-chain",
    "plugins-and-dogfood",
    "release-dry-run",
)


def parse_semver_tag(tag: str) -> tuple[str, bool]:
    """Return `(version, is_prerelease)` using the canonical ADR 0009 classifier."""
    info = classify_release_tag(tag)
    return info.version, info.is_prerelease


def read_workspace_version(root: Path) -> str:
    cargo_toml = root / "Cargo.toml"
    if not cargo_toml.is_file():
        raise ValueError(f"missing {cargo_toml}")
    try:
        with cargo_toml.open("rb") as fh:
            data = tomllib.load(fh)
        version = data["workspace"]["package"]["version"]
    except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"cannot read workspace.package.version from {cargo_toml}: {exc}") from exc
    if not isinstance(version, str) or not version:
        raise ValueError("Cargo.toml workspace.package.version must be a non-empty string")
    return version


def default_gh_api(endpoint: str) -> tuple[int, str]:
    proc = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode == 0:
        return 200, proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    lower = stderr.lower()
    if "http 404" in lower or "not found" in lower:
        return 404, stderr
    if "http 429" in lower or "rate limit" in lower:
        return 429, stderr
    if "http 403" in lower:
        return 403, stderr
    if "http 401" in lower:
        return 401, stderr
    return proc.returncode, stderr


def verify_tag_and_version(root: Path, tag: str) -> tuple[str, bool]:
    info: ReleaseClassification = classify_release_tag(tag)
    ws_version = read_workspace_version(root)
    if info.version != ws_version:
        raise ValueError(f"tag version {info.version!r} does not match Cargo.toml version {ws_version!r}")
    return info.version, info.is_prerelease


def verify_branch_ancestry(root: Path, sha: str, allowed_branch: str = "main") -> None:
    proc = subprocess.run(
        ["git", "branch", "-r", "--contains", sha],
        cwd=root,
        capture_output=True,
        check=False,
        timeout=20,
    )
    if proc.returncode != 0:
        raise ValueError("cannot verify branch ancestry for release commit")
    branches = [ln.strip() for ln in proc.stdout.decode("utf-8", errors="replace").splitlines()]
    if not any(b == f"origin/{allowed_branch}" or b.endswith(f"/{allowed_branch}") for b in branches):
        raise ValueError(f"commit {sha} is not reachable from origin/{allowed_branch}: {branches}")


def _fetch_paginated(
    gh_api: Callable[[str], tuple[int, str]],
    base_endpoint: str,
    item_key: str,
    per_page: int = 100,
) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    sep = "&" if "?" in base_endpoint else "?"
    expected_total: int | None = None
    for page in range(1, MAX_API_PAGES + 1):
        code, body = gh_api(f"{base_endpoint}{sep}per_page={per_page}&page={page}")
        if code != 200:
            raise ValueError(f"cannot query GitHub API {base_endpoint} page {page} (status={code})")
        data = json.loads(body)
        if expected_total is None and isinstance(data.get("total_count"), int):
            expected_total = data["total_count"]
        items = data.get(item_key, [])
        if not isinstance(items, list):
            raise ValueError(f"unexpected GitHub API payload for {item_key}")
        collected.extend(items)
        if len(items) < per_page:
            break
        if expected_total is not None and len(collected) >= expected_total:
            break
    else:
        raise ValueError(f"GitHub API pagination exceeded {MAX_API_PAGES} pages for {base_endpoint}")
    if expected_total is not None and len(collected) < expected_total:
        raise ValueError(
            f"truncated GitHub API results for {item_key}: got {len(collected)} of {expected_total}"
        )
    return collected


def verify_full_ci_for_sha(
    *,
    repo: str,
    sha: str,
    gh_api: Callable[[str], tuple[int, str]] = default_gh_api,
    max_wait_sec: int = 0,
    poll_interval_sec: int = 15,
    require_full_ci_jobs: tuple[str, ...] = DEFAULT_REQUIRED_FULL_CI_JOBS,
) -> dict[str, Any]:
    """Confirm a completed green Full CI run exists for the exact tag SHA."""
    deadline = time.monotonic() + max(0, max_wait_sec)
    while True:
        runs = _fetch_paginated(
            gh_api,
            f"repos/{repo}/actions/workflows/ci.yml/runs?head_sha={sha}",
            "workflow_runs",
        )
        matching_in_progress = False
        last_reason = "no ci.yml run found for exact tag SHA"

        # Prefer newest run attempt and run ID first so passing reruns supersede earlier failures.
        ordered = sorted(
            runs,
            key=lambda r: (int(r.get("run_attempt") or 1), int(r.get("id") or 0)),
            reverse=True,
        )
        for run in ordered:
            if run.get("head_sha") != sha:
                continue
            wf_path = run.get("path")
            if wf_path is not None and wf_path != EXPECTED_CI_WORKFLOW_PATH:
                last_reason = f"run {run.get('id')} has unexpected workflow path {wf_path!r}"
                continue
            status = run.get("status")
            conclusion = run.get("conclusion")
            if status != "completed":
                matching_in_progress = True
                last_reason = f"ci run {run.get('id')} still {status}"
                continue
            if conclusion != "success":
                last_reason = f"ci run {run.get('id')} concluded '{conclusion}'"
                continue
            raw_jobs = _fetch_paginated(
                gh_api,
                f"repos/{repo}/actions/runs/{run['id']}/jobs",
                "jobs",
            )
            jobs = {j["name"]: j.get("conclusion") for j in raw_jobs}
            missing_or_failed = [j for j in require_full_ci_jobs if jobs.get(j) != "success"]
            if not missing_or_failed:
                return {
                    "run_id": run["id"],
                    "run_attempt": int(run.get("run_attempt") or 1),
                    "head_sha": sha,
                    "jobs_verified": list(require_full_ci_jobs),
                }
            last_reason = (
                f"ci run {run.get('id')} did not run full CI (missing/non-success: {missing_or_failed})"
            )

        if matching_in_progress and time.monotonic() < deadline:
            time.sleep(poll_interval_sec)
            continue
        raise ValueError(last_reason)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify release tag, version, ancestry, and Full CI")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--tag", required=True)
    parser.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--allowed-branch", default="main")
    parser.add_argument("--skip-branch-check", action="store_true")
    parser.add_argument("--skip-ci-check", action="store_true")
    parser.add_argument("--max-wait-sec", type=int, default=600)
    args = parser.parse_args(argv)

    try:
        version, is_prerelease = verify_tag_and_version(args.root.resolve(), args.tag)
        cls = classify_release_tag(args.tag)
        if not args.sha:
            raise ValueError("--sha or GITHUB_SHA is required")
        if not args.skip_branch_check:
            verify_branch_ancestry(args.root.resolve(), args.sha, args.allowed_branch)
        if not args.skip_ci_check:
            if not args.repo:
                raise ValueError("--repo or GITHUB_REPOSITORY is required for CI check")
            res = verify_full_ci_for_sha(
                repo=args.repo,
                sha=args.sha,
                max_wait_sec=args.max_wait_sec,
            )
            print(
                f"verify_release_ci: OK (version={version}, channel={cls.channel}, "
                f"prerelease={is_prerelease}, ci_run={res['run_id']})"
            )
        else:
            print(
                f"verify_release_ci: local checks OK (version={version}, channel={cls.channel}, "
                f"prerelease={is_prerelease}, ci_check=skipped)"
            )
        return 0
    except ValueError as exc:
        print(f"::error::verify_release_ci: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
