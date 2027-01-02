#!/usr/bin/env python3
"""Safe idempotent GitHub Release publisher (draft -> upload -> verify -> publish).

Never uses `--clobber`. Distinguishes HTTP 404 (release absent) from 401/403/5xx
or network errors. Resumes incomplete drafts safely, skips identical assets,
and aborts immediately on any digest conflict or commit mismatch.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Callable


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class CmdResult:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def default_runner(args: list[str]) -> CmdResult:
    proc = subprocess.run(args, capture_output=True, check=False, timeout=120)
    return CmdResult(
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def _classify_gh_error(stderr: str) -> str:
    lower = stderr.lower()
    if "http 404" in lower or "not found" in lower:
        return "not_found"
    if "http 401" in lower or "http 403" in lower or "permission" in lower or "bad credentials" in lower:
        return "auth_or_permission"
    return "network_or_api"


def publish_release(
    *,
    repo: str,
    tag: str,
    expected_sha: str,
    dist_dir: Path,
    dry_run: bool = False,
    runner: Callable[[list[str]], CmdResult] = default_runner,
) -> dict[str, Any]:
    assets = sorted((p for p in dist_dir.iterdir() if p.is_file()), key=lambda p: p.name)
    if not assets:
        raise ValueError(f"dist directory {dist_dir} has no assets")
    local_digests = {p.name: sha256_file(p) for p in assets}
    is_prerelease = "-" in tag

    if dry_run:
        return {
            "action": "dry-run",
            "repo": repo,
            "tag": tag,
            "expected_sha": expected_sha,
            "prerelease": is_prerelease,
            "assets": local_digests,
        }

    # Verify tag points to expected commit SHA on remote before creating/touching release.
    tag_res = runner(["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"])
    if tag_res.returncode == 0:
        ref_obj = json.loads(tag_res.stdout).get("object", {})
        ref_sha = ref_obj.get("sha", "")
        if ref_obj.get("type") == "tag":
            annot = runner(["gh", "api", f"repos/{repo}/git/tags/{ref_sha}"])
            if annot.returncode != 0:
                raise RuntimeError(f"cannot resolve annotated tag {tag}: {annot.stderr.strip()}")
            ref_sha = json.loads(annot.stdout).get("object", {}).get("sha", "")
        if ref_sha != expected_sha:
            raise ValueError(f"tag {tag} points to {ref_sha}, expected {expected_sha}")
    else:
        kind = _classify_gh_error(tag_res.stderr)
        if kind != "not_found":
            raise RuntimeError(f"failed checking tag {tag} ({kind}): {tag_res.stderr.strip()}")

    rel_res = runner(["gh", "api", f"repos/{repo}/releases/tags/{tag}"])
    release_exists = False
    is_draft = False
    remote_assets: dict[str, dict[str, Any]] = {}

    if rel_res.returncode == 0:
        rel = json.loads(rel_res.stdout)
        release_exists = True
        is_draft = bool(rel.get("draft", False))
        for a in rel.get("assets", []):
            remote_assets[a["name"]] = a
    else:
        kind = _classify_gh_error(rel_res.stderr)
        if kind != "not_found":
            raise RuntimeError(f"cannot inspect release {tag} ({kind}): {rel_res.stderr.strip()}")

    if not release_exists:
        create_cmd = [
            "gh",
            "release",
            "create",
            tag,
            "--repo",
            repo,
            "--title",
            f"Corroborant {tag}",
            "--generate-notes",
            "--draft",
            "--target",
            expected_sha,
        ]
        if is_prerelease:
            create_cmd.append("--prerelease")
        cr = runner(create_cmd)
        if cr.returncode != 0:
            raise RuntimeError(f"failed creating draft release {tag}: {cr.stderr.strip()}")
        is_draft = True

    skipped: list[str] = []
    uploaded: list[str] = []

    with tempfile.TemporaryDirectory(prefix="corro-rel-verify-") as tmp:
        tmp_dir = Path(tmp)
        for asset in assets:
            name = asset.name
            expected_sum = local_digests[name]
            if name in remote_assets:
                dl_path = tmp_dir / name
                dl = runner(
                    ["gh", "release", "download", tag, "--repo", repo, "--pattern", name, "--dir", str(tmp_dir)]
                )
                if dl.returncode != 0 or not dl_path.is_file():
                    raise RuntimeError(f"failed downloading existing asset {name} for digest check")
                actual_sum = sha256_file(dl_path)
                if actual_sum != expected_sum:
                    raise ValueError(
                        f"digest conflict for existing asset {name}: remote={actual_sum} local={expected_sum}"
                    )
                skipped.append(name)
            else:
                if not is_draft:
                    raise ValueError(
                        f"release {tag} is already published and missing asset {name}; refusing mutation"
                    )
                up = runner(["gh", "release", "upload", tag, str(asset), "--repo", repo])
                if up.returncode != 0:
                    raise RuntimeError(f"failed uploading {name}: {up.stderr.strip()}")
                uploaded.append(name)

    if is_draft:
        # Finalize draft only after every asset matches expected SHA-256.
        pub = runner(["gh", "release", "edit", tag, "--repo", repo, "--draft=false"])
        if pub.returncode != 0:
            raise RuntimeError(f"failed publishing draft release {tag}: {pub.stderr.strip()}")
        action = "published-new-draft" if not release_exists else "resumed-and-published-draft"
    else:
        action = "verified-existing-published-release"

    return {"action": action, "tag": tag, "uploaded": uploaded, "skipped": skipped}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe draft->upload->verify->publish GitHub Release")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--expected-sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--dist-dir", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    if not args.dry_run and (not args.repo or not args.expected_sha):
        print("::error::--repo and --expected-sha are required outside --dry-run", file=sys.stderr)
        return 2
    try:
        result = publish_release(
            repo=args.repo or "local/dry-run",
            tag=args.tag,
            expected_sha=args.expected_sha or "0" * 40,
            dist_dir=args.dist_dir.resolve(),
            dry_run=args.dry_run,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"::error::publish_release: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
