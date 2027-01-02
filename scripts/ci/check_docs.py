#!/usr/bin/env python3
"""Fast zero-compile docs, toolchain-sync, CI-config, and SHA-pin checker."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tomllib

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
TOOLCHAIN_ENV_RE = re.compile(r'^\s*TOOLCHAIN:\s*"([^"]+)"', re.MULTILINE)
MSRV_ENV_RE = re.compile(r'^\s*MSRV:\s*"([^"]+)"', re.MULTILINE)
RUSTUP_TC_ENV_RE = re.compile(r'^\s*RUSTUP_TOOLCHAIN:\s*"([^"]+)"', re.MULTILINE)


def _strip_fenced_blocks(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def check_markdown_links(root: Path) -> list[str]:
    errors: list[str] = []
    md_files: list[Path] = []
    for name in ("README.md", "README.vi.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md"):
        p = root / name
        if p.is_file():
            md_files.append(p)
    rel_md = root / "release" / "README.md"
    if rel_md.is_file():
        md_files.append(rel_md)
    rel_notes = root / "release" / "notes"
    if rel_notes.is_dir():
        md_files.extend(sorted(rel_notes.glob("*.md")))
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        md_files.extend(sorted(docs_dir.rglob("*.md")))

    for md in md_files:
        text = _strip_fenced_blocks(md.read_text(encoding="utf-8", errors="replace"))
        for raw_target in LINK_RE.findall(text):
            target = raw_target.strip().split()[0]
            if target.startswith(("http://", "https://", "mailto:", "file://", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            resolved = (md.parent / path_part).resolve()
            if not resolved.exists():
                rel = md.relative_to(root).as_posix()
                errors.append(f"broken relative link in {rel}: {target}")
    return errors


def check_toolchain_sync(root: Path) -> list[str]:
    errors: list[str] = []
    with (root / "rust-toolchain.toml").open("rb") as fh:
        tc_channel = tomllib.load(fh)["toolchain"]["channel"]
    with (root / "Cargo.toml").open("rb") as fh:
        rust_ver = tomllib.load(fh)["workspace"]["package"]["rust-version"]
    expected_msrv = rust_ver if rust_ver.count(".") == 2 else f"{rust_ver}.0"

    wf_dir = root / ".github" / "workflows"
    for wf in sorted(wf_dir.glob("*.yml")):
        text = wf.read_text(encoding="utf-8")
        m_tc = TOOLCHAIN_ENV_RE.search(text)
        if m_tc and m_tc.group(1) != tc_channel:
            errors.append(
                f"{wf.relative_to(root).as_posix()}: TOOLCHAIN={m_tc.group(1)!r} != rust-toolchain.toml {tc_channel!r}"
            )
        if wf.name == "ci.yml":
            m_msrv = MSRV_ENV_RE.search(text)
            if not m_msrv or m_msrv.group(1) != expected_msrv:
                errors.append(
                    f"{wf.relative_to(root).as_posix()}: MSRV={m_msrv.group(1) if m_msrv else None!r} != {expected_msrv!r}"
                )
            for m_rt in RUSTUP_TC_ENV_RE.findall(text):
                if m_rt != expected_msrv:
                    errors.append(
                        f"{wf.relative_to(root).as_posix()}: RUSTUP_TOOLCHAIN={m_rt!r} != {expected_msrv!r}"
                    )
    return errors


def check_action_sha_pins(root: Path) -> list[str]:
    errors: list[str] = []
    yaml_files: list[Path] = []
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        yaml_files.extend(sorted(wf_dir.glob("*.yml")))
    act_dir = root / ".github" / "actions"
    if act_dir.is_dir():
        yaml_files.extend(sorted(act_dir.rglob("action.yml")))

    for yf in yaml_files:
        text = yf.read_text(encoding="utf-8")
        for ref in USES_RE.findall(text):
            if ref.startswith("./"):
                continue
            if "@" not in ref:
                errors.append(f"{yf.relative_to(root).as_posix()}: unpinned action {ref!r}")
                continue
            _, sha = ref.rsplit("@", 1)
            if not SHA40_RE.match(sha):
                errors.append(
                    f"{yf.relative_to(root).as_posix()}: action {ref!r} is not pinned to a 40-char commit SHA"
                )
    return errors


def check_ci_dependency_paths(root: Path) -> list[str]:
    errors: list[str] = []
    cfg_path = root / "arch" / "ci-dependencies.toml"
    with cfg_path.open("rb") as fh:
        cfg = tomllib.load(fh)
    all_patterns: list[str] = list(cfg.get("full_ci_paths", [])) + list(cfg.get("pure_doc_globs", []))
    for rule in cfg.get("external_rules", []):
        all_patterns.extend(rule.get("patterns", []))
    for pat in all_patterns:
        if any(ch in pat for ch in "*?[]"):
            continue
        if pat in ("rustfmt.toml", ".rustfmt.toml"):
            continue
        if not (root / pat).exists():
            errors.append(f"arch/ci-dependencies.toml references missing path: {pat}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check docs links, toolchain sync, and SHA pins")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    root = args.root.resolve()

    errors = (
        check_markdown_links(root)
        + check_toolchain_sync(root)
        + check_action_sha_pins(root)
        + check_ci_dependency_paths(root)
    )
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print("check_docs: markdown links, toolchain sync, action SHA pins, and ci-dependencies paths OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
