#!/usr/bin/env python3
"""Release preflight verification: SemVer tag, Cargo.toml match, branch ancestry, and Full CI on exact SHA."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
from typing import Any, Callable

SEMVER_TAG_RE = re.compile(
    r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def parse_semver_tag(tag: str) -> tuple[str, bool]:
    m = SEMVER_TAG_RE.match(tag)
    if not m:
        raise ValueError(f"invalid SemVer release tag: {tag!r}")
    version = tag[1:]
    is_prerelease = m.group(4) is not None
    return version, is_prerelease


def read_workspace_version(root: Path) -> str:
    with (root / "Cargo.toml").open("rb") as fh:
        return str(tomllib.load(fh)["workspace"]["package"]["version"])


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
    if "HTTP 404" in stderr or "Not Found" in stderr:
        return 404, stderr
    if "HTTP 403" in stderr:
        return 403, stderr
    if "HTTP 401" in stderr:
        return 401, stderr
    return proc.returncode, stderr


def verify_tag_and_version(root: Path, tag: str) -> tuple[str, bool]:
    version, is_prerelease = parse_semver_tag(tag)
    ws_version = read_workspace_version(root)
    if version != ws_version:
        raise ValueError(f"tag version {version!r} does not match Cargo.toml version {ws_version!r}")
    return version, is_prerelease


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


def verify_full_ci_for_sha(
    *,
    repo: str,
    sha: str,
    gh_api: Callable[[str], tuple[int, str]] = default_gh_api,
    max_wait_sec: int = 0,
    poll_interval_sec: int = 15,
    require_full_ci_jobs: tuple[str, ...] = (
        "ci-required",
        "fmt",
        "checks",
        "clippy",
        "test (ubuntu-24.04)",
        "test (macos-15)",
        "test (windows-2025)",
        "postgres",
        "web",
        "msrv",
        "supply-chain",
        "plugins-and-dogfood",
        "release-dry-run",
    ),
) -> dict[str, Any]:
    """Confirm a completed green Full CI run exists for the exact tag SHA."""
    deadline = time.monotonic() + max(0, max_wait_sec)
    while True:
        code, body = gh_api(f"repos/{repo}/actions/workflows/ci.yml/runs?head_sha={sha}&per_page=20")
        if code != 200:
            raise ValueError(f"cannot query GitHub Actions CI runs (status={code})")
        data = json.loads(body)
        runs = data.get("workflow_runs", [])
        matching_in_progress = False
        last_reason = "no ci.yml run found for exact tag SHA"

        for run in runs:
            if run.get("head_sha") != sha:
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
            jcode, jbody = gh_api(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")
            if jcode != 200:
                raise ValueError(f"cannot query jobs for CI run {run['id']} (status={jcode})")
            jobs = {j["name"]: j.get("conclusion") for j in json.loads(jbody).get("jobs", [])}
            missing_or_failed = [j for j in require_full_ci_jobs if jobs.get(j) != "success"]
            if not missing_or_failed:
                return {"run_id": run["id"], "head_sha": sha, "jobs_verified": list(require_full_ci_jobs)}
            last_reason = f"ci run {run['id']} did not run full CI (missing/non-success: {missing_or_failed})"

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
            print(f"verify_release_ci: OK (version={version}, prerelease={is_prerelease}, ci_run={res['run_id']})")
        else:
            print(f"verify_release_ci: local checks OK (version={version}, prerelease={is_prerelease}, ci_check=skipped)")
        return 0
    except ValueError as exc:
        print(f"::error::verify_release_ci: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
