#!/usr/bin/env python3
"""Fail-closed release resolver and idempotent remote tag helper for `release.yml`.

Supports both triggers:
- `push` (tag `v*`): validates the pushed tag and never creates a tag.
- `workflow_run` (completed green `ci` on `main`): reads `Cargo.toml` version
  `v<version>`; if that remote tag does not exist yet and exact-SHA Full CI
  passed, schedules an automatic release and creates the annotated tag only
  inside `sign-and-publish` after reproducibility, verification, provenance,
  and signing succeed. Normal pushes that do not bump `Cargo.toml` or run only
  selective CI exit cleanly with `should_release=false`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from publish_release import CmdResult, _classify_gh_error, default_runner  # noqa: E402
from release_policy import classify_release_tag  # noqa: E402
import verify_release_ci as vr  # noqa: E402

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def resolve_release(
    *,
    event_name: str,
    root: Path,
    repo: str,
    ref_name: str,
    sha: str,
    gh_api: Callable[[str], tuple[int, str]] = vr.default_gh_api,
    full_ci_checker: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return release decision `{should_release, tag, sha, create_tag, reason}`."""
    if not SHA40_RE.match(sha):
        raise ValueError(f"invalid 40-char commit SHA: {sha!r}")

    if event_name == "push":
        classify_release_tag(ref_name)
        return {
            "should_release": True,
            "tag": ref_name,
            "sha": sha,
            "create_tag": False,
            "reason": "tag-push",
        }

    if event_name != "workflow_run":
        raise ValueError(f"unsupported release trigger event: {event_name!r}")

    if not repo:
        raise ValueError("--repo or GITHUB_REPOSITORY is required for workflow_run")

    version = vr.read_workspace_version(root)
    tag = f"v{version}"
    classify_release_tag(tag)

    code, body = gh_api(f"repos/{repo}/git/ref/tags/{tag}")
    if code == 200:
        return {
            "should_release": False,
            "tag": tag,
            "sha": sha,
            "create_tag": False,
            "reason": "tag-already-exists",
        }
    if code != 404:
        raise RuntimeError(f"cannot check remote tag {tag} (status={code}): {body.strip()}")

    checker = full_ci_checker or vr.verify_full_ci_for_sha
    try:
        checker(repo=repo, sha=sha, max_wait_sec=0)
    except ValueError as exc:
        msg = str(exc)
        if "did not run full CI" in msg or "no ci.yml run found" in msg:
            return {
                "should_release": False,
                "tag": tag,
                "sha": sha,
                "create_tag": False,
                "reason": "selective-ci-only",
            }
        raise

    return {
        "should_release": True,
        "tag": tag,
        "sha": sha,
        "create_tag": True,
        "reason": "untagged-version-after-full-ci",
    }


def ensure_remote_tag(
    *,
    repo: str,
    tag: str,
    expected_sha: str,
    runner: Callable[[list[str]], CmdResult] = default_runner,
) -> dict[str, Any]:
    """Ensure annotated remote tag `tag` exists and points to `expected_sha`."""
    classify_release_tag(tag)
    if not SHA40_RE.match(expected_sha):
        raise ValueError(f"invalid 40-char commit SHA: {expected_sha!r}")

    existing = runner(["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"])
    if existing.returncode == 0:
        ref_obj = json.loads(existing.stdout).get("object", {})
        ref_sha = ref_obj.get("sha", "")
        if ref_obj.get("type") == "tag":
            annot = runner(["gh", "api", f"repos/{repo}/git/tags/{ref_sha}"])
            if annot.returncode != 0:
                kind = _classify_gh_error(annot.stderr)
                raise RuntimeError(
                    f"cannot resolve existing annotated tag {tag} ({kind}): {annot.stderr.strip()}"
                )
            ref_sha = json.loads(annot.stdout).get("object", {}).get("sha", "")
        if ref_sha != expected_sha:
            raise ValueError(f"remote tag {tag} already points to {ref_sha}, expected {expected_sha}")
        return {"action": "existing-tag-verified", "tag": tag, "sha": expected_sha}

    kind = _classify_gh_error(existing.stderr)
    if kind != "not_found":
        raise RuntimeError(f"cannot inspect remote tag {tag} ({kind}): {existing.stderr.strip()}")

    tag_obj = runner(
        [
            "gh",
            "api",
            "--method",
            "POST",
            f"repos/{repo}/git/tags",
            "-f",
            f"tag={tag}",
            "-f",
            f"message=Corroborant {tag}",
            "-f",
            f"object={expected_sha}",
            "-f",
            "type=commit",
        ]
    )
    if tag_obj.returncode != 0:
        tkind = _classify_gh_error(tag_obj.stderr)
        raise RuntimeError(f"failed creating tag object {tag} ({tkind}): {tag_obj.stderr.strip()}")
    tag_object_sha = json.loads(tag_obj.stdout).get("sha", "")
    if not SHA40_RE.match(tag_object_sha):
        raise ValueError(f"GitHub API returned invalid tag object SHA for {tag}: {tag_object_sha!r}")

    ref_res = runner(
        [
            "gh",
            "api",
            "--method",
            "POST",
            f"repos/{repo}/git/refs",
            "-f",
            f"ref=refs/tags/{tag}",
            "-f",
            f"sha={tag_object_sha}",
        ]
    )
    if ref_res.returncode != 0:
        rkind = _classify_gh_error(ref_res.stderr)
        raise RuntimeError(f"failed creating tag ref {tag} ({rkind}): {ref_res.stderr.strip()}")

    return {
        "action": "created-annotated-tag",
        "tag": tag,
        "sha": expected_sha,
        "tag_object_sha": tag_object_sha,
    }


def _write_github_output(path: Path, decision: dict[str, Any]) -> None:
    lines = [
        f"should_release={'true' if decision['should_release'] else 'false'}",
        f"tag={decision['tag']}",
        f"sha={decision['sha']}",
        f"create_tag={'true' if decision['create_tag'] else 'false'}",
        f"reason={decision['reason']}",
    ]
    with path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve auto-release eligibility and ensure tags")
    sub = parser.add_subparsers(dest="command", required=True)

    p_res = sub.add_parser("resolve", help="Decide whether this event should run a release")
    p_res.add_argument("--root", type=Path, default=Path.cwd())
    p_res.add_argument("--event", required=True)
    p_res.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    p_res.add_argument("--ref-name", default="")
    p_res.add_argument("--sha", required=True)
    p_res.add_argument("--github-output", type=Path)

    p_tag = sub.add_parser("ensure-tag", help="Idempotently ensure annotated tag exists on remote")
    p_tag.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    p_tag.add_argument("--tag", required=True)
    p_tag.add_argument("--expected-sha", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "resolve":
            out = resolve_release(
                event_name=args.event,
                root=args.root.resolve(),
                repo=args.repo,
                ref_name=args.ref_name,
                sha=args.sha,
            )
            if args.github_output is not None:
                _write_github_output(args.github_output, out)
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0

        if not args.repo:
            raise ValueError("--repo or GITHUB_REPOSITORY is required")
        out = ensure_remote_tag(
            repo=args.repo,
            tag=args.tag,
            expected_sha=args.expected_sha,
        )
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"::error::resolve_release: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
