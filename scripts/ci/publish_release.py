#!/usr/bin/env python3
"""Safe idempotent GitHub Release publisher (draft -> upload -> verify -> publish).

Enforces ADR 0009 SemVer channel classification via `release_policy.py`.
Never uses `--clobber`. Requires the remote tag to exist and resolve to the
expected commit SHA. Distinguishes HTTP 404 from 401/403 (auth), 429 (rate
limit), and 5xx/network errors. Rejects duplicate or unexpected remote assets,
handles non-deterministic Sigstore bundles safely on resume (reusing a remote
bundle only when `cosign verify-blob` confirms it against the local artifact),
and re-queries/verifies every asset's size and SHA-256 BEFORE `--draft=false`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Callable

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from release_policy import classify_release_tag  # noqa: E402

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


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
    proc = subprocess.run(args, capture_output=True, check=False, timeout=180)
    return CmdResult(
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def _classify_gh_error(stderr: str) -> str:
    lower = stderr.lower()
    if "http 404" in lower or "not found" in lower:
        return "not_found"
    if "http 429" in lower or "rate limit" in lower or "secondary rate" in lower:
        return "rate_limited"
    if "http 401" in lower or "http 403" in lower or "permission" in lower or "bad credentials" in lower:
        return "auth_or_permission"
    return "network_or_api"


def _parse_api_digest(asset_obj: dict[str, Any]) -> str | None:
    raw = asset_obj.get("digest")
    if isinstance(raw, str) and raw.startswith("sha256:"):
        hex_part = raw[len("sha256:") :].lower()
        if SHA256_RE.match(hex_part):
            return hex_part
    return None


def _index_remote_assets(rel: dict[str, Any]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for asset in rel.get("assets", []):
        name = asset.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("remote release contains asset with missing name")
        if name in indexed:
            raise ValueError(f"remote release contains duplicate asset name {name!r}")
        indexed[name] = asset
    return indexed


def _download_asset(
    runner: Callable[[list[str]], CmdResult],
    repo: str,
    tag: str,
    name: str,
    tmp_dir: Path,
) -> Path:
    dest = tmp_dir / name
    if dest.exists():
        dest.unlink()
    dl = runner(
        ["gh", "release", "download", tag, "--repo", repo, "--pattern", name, "--dir", str(tmp_dir)]
    )
    if dl.returncode != 0 or not dest.is_file():
        kind = _classify_gh_error(dl.stderr)
        raise RuntimeError(f"failed downloading remote asset {name} ({kind}): {dl.stderr.strip()}")
    return dest


def _verify_remote_asset(
    *,
    runner: Callable[[list[str]], CmdResult],
    repo: str,
    tag: str,
    name: str,
    remote_obj: dict[str, Any],
    expected_sha256: str,
    expected_size: int | None,
    tmp_dir: Path,
    prefer_download: bool = False,
) -> tuple[str, int]:
    remote_size = remote_obj.get("size")
    if expected_size is not None and isinstance(remote_size, int) and remote_size != expected_size:
        raise ValueError(
            f"size conflict for remote asset {name}: remote={remote_size} expected={expected_size}"
        )
    api_digest = None if prefer_download else _parse_api_digest(remote_obj)
    if api_digest is not None:
        if api_digest != expected_sha256:
            raise ValueError(
                f"digest conflict for remote asset {name}: remote={api_digest} expected={expected_sha256}"
            )
        return api_digest, remote_size if isinstance(remote_size, int) else (expected_size or 0)
    dl_path = _download_asset(runner, repo, tag, name, tmp_dir)
    actual_size = dl_path.stat().st_size
    if expected_size is not None and actual_size != expected_size:
        raise ValueError(
            f"size conflict for remote asset {name}: remote={actual_size} expected={expected_size}"
        )
    actual_sum = sha256_file(dl_path)
    if actual_sum != expected_sha256:
        raise ValueError(
            f"digest conflict for remote asset {name}: remote={actual_sum} expected={expected_sha256}"
        )
    return actual_sum, actual_size


def _verify_cosign_bundle(
    runner: Callable[[list[str]], CmdResult],
    bundle_path: Path,
    artifact_path: Path,
    identity: str,
    issuer: str,
) -> bool:
    res = runner(
        [
            "cosign",
            "verify-blob",
            "--bundle",
            str(bundle_path),
            "--certificate-identity",
            identity,
            "--certificate-oidc-issuer",
            issuer,
            str(artifact_path),
        ]
    )
    return res.returncode == 0


def _fetch_release(
    runner: Callable[[list[str]], CmdResult],
    repo: str,
    tag: str,
    *,
    release_id: int | str | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Fetch a published release or draft release safely.

    GitHub's `GET /releases/tags/{tag}` returns HTTP 404 for draft releases, so on
    404 we paginate `GET /releases?per_page=100&page={p}` and fail closed if more
    than one release/draft claims the same `tag_name`. When `release_id` is known,
    fetch `GET /releases/{release_id}` directly.
    """
    if release_id is not None:
        by_id = runner(["gh", "api", f"repos/{repo}/releases/{release_id}"])
        if by_id.returncode == 0:
            return True, json.loads(by_id.stdout)
        kind = _classify_gh_error(by_id.stderr)
        if kind == "not_found":
            return False, {}
        raise RuntimeError(f"cannot inspect release {tag} id={release_id} ({kind}): {by_id.stderr.strip()}")

    rel_res = runner(["gh", "api", f"repos/{repo}/releases/tags/{tag}"])
    if rel_res.returncode == 0:
        return True, json.loads(rel_res.stdout)
    kind = _classify_gh_error(rel_res.stderr)
    if kind != "not_found":
        raise RuntimeError(f"cannot inspect release {tag} ({kind}): {rel_res.stderr.strip()}")

    matches: list[dict[str, Any]] = []
    for page in range(1, 11):
        list_res = runner(["gh", "api", f"repos/{repo}/releases?per_page=100&page={page}"])
        if list_res.returncode != 0:
            lkind = _classify_gh_error(list_res.stderr)
            raise RuntimeError(f"cannot list releases for {tag} ({lkind}): {list_res.stderr.strip()}")
        items = json.loads(list_res.stdout)
        if not isinstance(items, list):
            raise ValueError("unexpected GitHub releases list payload")
        for item in items:
            if isinstance(item, dict) and item.get("tag_name") == tag:
                matches.append(item)
        if len(items) < 100:
            break
    if len(matches) > 1:
        ids = [m.get("id") for m in matches]
        raise ValueError(f"multiple releases/drafts found for tag {tag}: ids={ids}")
    if len(matches) == 1:
        return True, matches[0]
    return False, {}


def publish_release(
    *,
    repo: str,
    tag: str,
    expected_sha: str,
    dist_dir: Path,
    dry_run: bool = False,
    cosign_identity: str | None = None,
    cosign_issuer: str | None = None,
    notes_file: Path | None = None,
    runner: Callable[[list[str]], CmdResult] = default_runner,
) -> dict[str, Any]:
    cls = classify_release_tag(tag)
    if notes_file is not None:
        if not notes_file.is_file() or not notes_file.read_text(encoding="utf-8").strip():
            raise ValueError(f"release notes file {notes_file} is missing or empty")
    assets = sorted((p for p in dist_dir.iterdir() if p.is_file()), key=lambda p: p.name)
    if not assets:
        raise ValueError(f"dist directory {dist_dir} has no assets")
    local_digests = {p.name: sha256_file(p) for p in assets}
    local_sizes = {p.name: p.stat().st_size for p in assets}
    asset_map = {p.name: p for p in assets}

    if dry_run:
        return {
            "action": "dry-run",
            "repo": repo,
            "tag": tag,
            "version": cls.version,
            "channel": cls.channel,
            "expected_sha": expected_sha,
            "prerelease": cls.is_prerelease,
            "requires_production_signing": cls.requires_production_signing,
            "assets": local_digests,
            "sizes": local_sizes,
        }

    # Verify remote tag exists and resolves to the exact expected commit SHA.
    tag_res = runner(["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"])
    if tag_res.returncode != 0:
        kind = _classify_gh_error(tag_res.stderr)
        if kind == "not_found":
            raise ValueError(f"remote tag {tag} does not exist (refusing implicit tag creation)")
        raise RuntimeError(f"failed checking tag {tag} ({kind}): {tag_res.stderr.strip()}")

    ref_obj = json.loads(tag_res.stdout).get("object", {})
    ref_sha = ref_obj.get("sha", "")
    if ref_obj.get("type") == "tag":
        annot = runner(["gh", "api", f"repos/{repo}/git/tags/{ref_sha}"])
        if annot.returncode != 0:
            kind = _classify_gh_error(annot.stderr)
            raise RuntimeError(f"cannot resolve annotated tag {tag} ({kind}): {annot.stderr.strip()}")
        ref_sha = json.loads(annot.stdout).get("object", {}).get("sha", "")
    if ref_sha != expected_sha:
        raise ValueError(f"tag {tag} points to {ref_sha}, expected {expected_sha}")

    release_exists, rel = _fetch_release(runner, repo, tag)
    release_id: int | str | None = rel.get("id") if release_exists else None
    is_draft = False
    remote_assets: dict[str, dict[str, Any]] = {}

    if release_exists:
        is_draft = bool(rel.get("draft", False))
        target_commitish = rel.get("target_commitish")
        if (
            isinstance(target_commitish, str)
            and SHA40_RE.match(target_commitish)
            and target_commitish != expected_sha
        ):
            raise ValueError(
                f"release {tag} metadata target_commitish {target_commitish} != expected {expected_sha}"
            )
        remote_assets = _index_remote_assets(rel)
        unexpected = sorted(set(remote_assets.keys()) - set(asset_map.keys()))
        if unexpected:
            raise ValueError(f"release {tag} has unexpected remote asset(s): {unexpected}")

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
            "--draft",
            "--target",
            expected_sha,
        ]
        if notes_file is not None:
            create_cmd.extend(["--notes-file", str(notes_file)])
        else:
            create_cmd.append("--generate-notes")
        create_cmd.append("--prerelease=false")
        cr = runner(create_cmd)
        if cr.returncode != 0:
            kind = _classify_gh_error(cr.stderr)
            raise RuntimeError(f"failed creating draft release {tag} ({kind}): {cr.stderr.strip()}")
        is_draft = True

    skipped: list[str] = []
    uploaded: list[str] = []
    reused_bundles: list[str] = []
    expected_final: dict[str, tuple[str, int | None]] = {
        name: (local_digests[name], local_sizes[name]) for name in local_digests
    }

    with tempfile.TemporaryDirectory(prefix="corro-rel-verify-") as tmp:
        tmp_dir = Path(tmp)
        for asset in assets:
            name = asset.name
            expected_sum = local_digests[name]
            expected_size = local_sizes[name]
            if name in remote_assets:
                remote_obj = remote_assets[name]
                if name.endswith(".sigstore.json"):
                    # Sigstore bundles are non-deterministic across re-signing runs.
                    # Never overwrite an existing bundle; verify & reuse if valid.
                    dl_path = _download_asset(runner, repo, tag, name, tmp_dir)
                    remote_sum = sha256_file(dl_path)
                    remote_size = dl_path.stat().st_size
                    if remote_sum == expected_sum and remote_size == expected_size:
                        skipped.append(name)
                    else:
                        subject_name = name[: -len(".sigstore.json")]
                        subject_path = asset_map.get(subject_name)
                        if (
                            cosign_identity
                            and cosign_issuer
                            and subject_path is not None
                            and _verify_cosign_bundle(
                                runner, dl_path, subject_path, cosign_identity, cosign_issuer
                            )
                        ):
                            expected_final[name] = (remote_sum, remote_size)
                            reused_bundles.append(name)
                        else:
                            raise ValueError(
                                f"digest conflict for existing sigstore bundle {name}: "
                                f"remote={remote_sum} local={expected_sum}"
                            )
                else:
                    _verify_remote_asset(
                        runner=runner,
                        repo=repo,
                        tag=tag,
                        name=name,
                        remote_obj=remote_obj,
                        expected_sha256=expected_sum,
                        expected_size=expected_size,
                        tmp_dir=tmp_dir,
                    )
                    skipped.append(name)
            else:
                if not is_draft:
                    raise ValueError(
                        f"release {tag} is already published and missing asset {name}; refusing mutation"
                    )
                up = runner(["gh", "release", "upload", tag, str(asset), "--repo", repo])
                if up.returncode != 0:
                    kind = _classify_gh_error(up.stderr)
                    raise RuntimeError(f"failed uploading {name} ({kind}): {up.stderr.strip()}")
                uploaded.append(name)

        # Mandatory post-upload remote inventory and digest/size verification before publish.
        if is_draft:
            exists_after, rel_after = _fetch_release(runner, repo, tag, release_id=release_id)
            if not exists_after:
                raise RuntimeError(f"cannot re-query draft release {tag} before publishing")
            verified_remote = _index_remote_assets(rel_after)
            unexpected_after = sorted(set(verified_remote.keys()) - set(asset_map.keys()))
            if unexpected_after:
                raise ValueError(
                    f"draft release {tag} gained unexpected remote asset(s): {unexpected_after}"
                )
            missing_after = sorted(set(asset_map.keys()) - set(verified_remote.keys()))
            if missing_after:
                raise ValueError(
                    f"draft release {tag} is missing required remote asset(s) before publish: {missing_after}"
                )
            for name in sorted(asset_map.keys()):
                exp_sum, exp_size = expected_final[name]
                _verify_remote_asset(
                    runner=runner,
                    repo=repo,
                    tag=tag,
                    name=name,
                    remote_obj=verified_remote[name],
                    expected_sha256=exp_sum,
                    expected_size=exp_size,
                    tmp_dir=tmp_dir,
                )

            pub_cmd = [
                "gh",
                "release",
                "edit",
                tag,
                "--repo",
                repo,
                "--draft=false",
                "--prerelease=false",
            ]
            if notes_file is not None:
                pub_cmd.extend(["--notes-file", str(notes_file)])
            pub = runner(pub_cmd)
            if pub.returncode != 0:
                kind = _classify_gh_error(pub.stderr)
                raise RuntimeError(f"failed publishing draft release {tag} ({kind}): {pub.stderr.strip()}")
            action = "published-new-draft" if not release_exists else "resumed-and-published-draft"
        else:
            action = "verified-existing-published-release"

    return {
        "action": action,
        "tag": tag,
        "channel": cls.channel,
        "prerelease": cls.is_prerelease,
        "uploaded": uploaded,
        "skipped": skipped,
        "reused_bundles": reused_bundles,
        "verified_count": len(asset_map),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe draft->upload->verify->publish GitHub Release")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--expected-sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--dist-dir", type=Path, required=True)
    parser.add_argument("--cosign-identity", default=os.environ.get("COSIGN_CERT_IDENTITY"))
    parser.add_argument("--cosign-issuer", default=os.environ.get("COSIGN_CERT_ISSUER"))
    parser.add_argument("--notes-file", type=Path)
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
            cosign_identity=args.cosign_identity,
            cosign_issuer=args.cosign_issuer,
            notes_file=args.notes_file.resolve() if args.notes_file is not None else None,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"::error::publish_release: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
