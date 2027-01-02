#!/usr/bin/env python3
"""Dependency-aware CI change detector and execution planner (corro.ci-plan/v1).

Pure Python 3.11+ stdlib (zero workspace compilation required). Reads
`arch/ci-dependencies.toml` for non-Cargo relationships and combines
`cargo metadata --format-version 1 --locked --no-deps` (when available) with
direct `tomllib` manifest parsing so target-specific (`cfg(windows)`,
`cfg(target_arch = "wasm32")`), renamed, optional, dev, build, and
workspace-inherited dependencies are all captured on every OS.
"""

from __future__ import annotations

import argparse
from collections import deque
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Any

ZERO_SHA = "0" * 40
PKG_NAME_RE = re.compile(r"^[a-z0-9_-]+$")
OS_MATRIX_FULL = ["ubuntu-24.04", "macos-15", "windows-2025"]
REQUIRED_JOB_KEYS = [
    "dco",
    "docs_checks",
    "workflow_lint",
    "fmt",
    "checks",
    "clippy",
    "test",
    "postgres",
    "browser_e2e",
    "web",
    "msrv",
    "supply_chain",
    "plugins_and_dogfood",
    "release_dry_run",
]
XTASK_CHECK_KEYS = [
    "layering",
    "migrations_frozen",
    "lint_sources",
    "schemas",
    "traceability",
]


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a repo-relative glob (`**`, `*`, `?`) without `*` crossing `/`."""
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def matches_any(path: str, patterns: list[str]) -> bool:
    return any(glob_to_regex(p).match(path) for p in patterns)


def _normalize_repo_path(path: str) -> str:
    s = path.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def load_ci_config(root: Path) -> dict[str, Any]:
    cfg_path = root / "arch" / "ci-dependencies.toml"
    with cfg_path.open("rb") as fh:
        data = tomllib.load(fh)
    if data.get("schema") != "corro.ci-dependencies/v1":
        raise ValueError(f"unexpected ci-dependencies schema: {data.get('schema')!r}")
    return data


def _collect_deps_from_table(table: Any, out: set[str]) -> None:
    if not isinstance(table, dict):
        return
    for key, val in table.items():
        if isinstance(val, dict) and isinstance(val.get("package"), str):
            out.add(val["package"])
        else:
            out.add(key)


def _expand_member_dirs(root: Path, root_manifest: dict[str, Any]) -> list[Path]:
    members = root_manifest.get("workspace", {}).get("members", [])
    dirs: list[Path] = []
    for member in members:
        if not isinstance(member, str):
            continue
        if member.endswith("/*"):
            parent = root / member[:-2]
            if not parent.is_dir():
                continue
            for child in sorted(parent.iterdir()):
                if (child / "Cargo.toml").is_file():
                    dirs.append(child)
        else:
            cand = root / member
            if (cand / "Cargo.toml").is_file():
                dirs.append(cand)
    return dirs


def load_workspace_graph_from_toml(root: Path) -> tuple[dict[str, str], dict[str, set[str]], dict[str, set[str]]]:
    """Parse all workspace Cargo.toml manifests directly (captures all cfg/targets/renames)."""
    root_toml_path = root / "Cargo.toml"
    with root_toml_path.open("rb") as fh:
        root_manifest = tomllib.load(fh)
    pkg_to_dir: dict[str, str] = {}
    deps_by_pkg: dict[str, set[str]] = {}
    raw_manifests: list[tuple[str, dict[str, Any]]] = []
    for member_dir in _expand_member_dirs(root, root_manifest):
        with (member_dir / "Cargo.toml").open("rb") as fh:
            manifest = tomllib.load(fh)
        pkg_name = manifest.get("package", {}).get("name")
        if not isinstance(pkg_name, str) or not pkg_name:
            raise ValueError(f"missing package.name in {member_dir / 'Cargo.toml'}")
        rel_dir = member_dir.relative_to(root).as_posix()
        pkg_to_dir[pkg_name] = rel_dir
        raw_manifests.append((pkg_name, manifest))
        deps_by_pkg.setdefault(pkg_name, set())

    ws_names = set(pkg_to_dir.keys())
    for pkg_name, manifest in raw_manifests:
        all_deps: set[str] = set()
        for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            _collect_deps_from_table(manifest.get(sec), all_deps)
        targets = manifest.get("target")
        if isinstance(targets, dict):
            for target_tbl in targets.values():
                if isinstance(target_tbl, dict):
                    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                        _collect_deps_from_table(target_tbl.get(sec), all_deps)
        deps_by_pkg[pkg_name].update(d for d in all_deps if d in ws_names)

    rev_deps: dict[str, set[str]] = {name: set() for name in ws_names}
    for pkg_name, deps in deps_by_pkg.items():
        for dep in deps:
            rev_deps.setdefault(dep, set()).add(pkg_name)
    return pkg_to_dir, deps_by_pkg, rev_deps


def load_workspace_graph(
    root: Path,
    *,
    use_cargo_metadata: bool = True,
) -> tuple[dict[str, str], dict[str, set[str]], dict[str, set[str]], str]:
    """Combine `cargo metadata --no-deps` with `tomllib` union for complete OS-agnostic coverage."""
    pkg_to_dir, deps_by_pkg, _ = load_workspace_graph_from_toml(root)
    source = "tomllib"
    if use_cargo_metadata:
        for env_override in (None, {"RUSTUP_TOOLCHAIN": "stable"}):
            env = os.environ.copy()
            if env_override:
                env.update(env_override)
            try:
                proc = subprocess.run(
                    ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    check=False,
                    timeout=30,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
            if proc.returncode != 0:
                continue
            meta = json.loads(proc.stdout.decode("utf-8"))
            pkgs = meta.get("packages", [])
            ws_members = set(meta.get("workspace_members", []))
            meta_names: set[str] = set()
            for p in pkgs:
                if not ws_members or p.get("id") in ws_members:
                    name = p.get("name")
                    manifest_path = Path(p.get("manifest_path", ""))
                    if isinstance(name, str) and manifest_path.is_file():
                        meta_names.add(name)
                        try:
                            rel = manifest_path.parent.resolve().relative_to(root.resolve()).as_posix()
                            pkg_to_dir[name] = rel
                        except ValueError:
                            pass
                        deps_by_pkg.setdefault(name, set())
            all_ws_names = set(pkg_to_dir.keys()) | meta_names
            for p in pkgs:
                name = p.get("name")
                if name not in all_ws_names:
                    continue
                for dep in p.get("dependencies", []):
                    dep_name = dep.get("name")
                    if dep_name in all_ws_names:
                        deps_by_pkg.setdefault(name, set()).add(dep_name)
            source = "cargo-metadata+tomllib"
            break

    rev_deps: dict[str, set[str]] = {name: set() for name in pkg_to_dir}
    for pkg_name, deps in deps_by_pkg.items():
        for dep in deps:
            rev_deps.setdefault(dep, set()).add(pkg_name)
    return pkg_to_dir, deps_by_pkg, rev_deps, source


def expand_reverse_deps(seeds: set[str], rev_deps: dict[str, set[str]]) -> set[str]:
    visited = {s for s in seeds if s in rev_deps}
    queue: deque[str] = deque(sorted(visited))
    while queue:
        cur = queue.popleft()
        for consumer in sorted(rev_deps.get(cur, set())):
            if consumer not in visited:
                visited.add(consumer)
                queue.append(consumer)
    return visited


def parse_nul_name_status(raw: bytes) -> list[str]:
    """Parse `git diff -z --name-status -M -C` returning BOTH old and new paths."""
    if not raw:
        return []
    tokens = raw.decode("utf-8", errors="surrogateescape").split("\0")
    if tokens and tokens[-1] == "":
        tokens.pop()
    paths: list[str] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        i += 1
        if not status:
            continue
        code = status[0]
        if code in ("R", "C"):
            if i + 1 >= len(tokens):
                raise ValueError("truncated rename/copy record in git diff -z output")
            paths.append(tokens[i])
            paths.append(tokens[i + 1])
            i += 2
        else:
            if i >= len(tokens):
                raise ValueError("truncated name-status record in git diff -z output")
            paths.append(tokens[i])
            i += 1
    return paths


def _run_git(root: Path, args: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        check=False,
        timeout=timeout,
    )


def _commit_exists(root: Path, sha: str) -> bool:
    if not sha or sha == ZERO_SHA:
        return False
    res = _run_git(root, ["cat-file", "-e", f"{sha}^{{commit}}"])
    return res.returncode == 0


def _try_fetch_sha(root: Path, sha: str, depth: int = 50) -> bool:
    if not sha or sha == ZERO_SHA:
        return False
    if _commit_exists(root, sha):
        return True
    _run_git(root, ["fetch", "--no-tags", f"--depth={depth}", "origin", sha], timeout=60)
    return _commit_exists(root, sha)


def _graph_signature_changed(root: Path, sha_a: str, sha_b: str) -> bool:
    """True when merge commit introduces Cargo.toml/Cargo.lock/ci-dependencies changes vs PR head."""
    if not sha_a or not sha_b or sha_a == sha_b:
        return False
    res = _run_git(
        root,
        [
            "diff",
            "-z",
            "--name-only",
            sha_a,
            sha_b,
            "--",
            "Cargo.toml",
            "Cargo.lock",
            "crates/*/Cargo.toml",
            "xtask/Cargo.toml",
            "arch/ci-dependencies.toml",
            "arch/layering.toml",
        ],
    )
    if res.returncode != 0:
        return True
    return bool(res.stdout)


def _dependency_edges_changed_in_diff(
    root: Path,
    base_sha: str,
    head_sha: str,
    changed_manifests: list[str],
) -> bool:
    if not changed_manifests:
        return False
    if not base_sha or not head_sha:
        return True
    for rel in changed_manifests:
        res = _run_git(root, ["diff", base_sha, head_sha, "--", rel])
        if res.returncode != 0:
            return True
        text = res.stdout.decode("utf-8", errors="replace")
        for line in text.splitlines():
            if line.startswith(("+++", "---", "@@")):
                continue
            if line.startswith(("+", "-")):
                body = line[1:].strip()
                if not body or body.startswith("#"):
                    continue
                return True
    return False


def collect_diff_paths(
    root: Path,
    event: str,
    base_sha: str,
    head_sha: str,
    tested_sha: str,
    *,
    allow_fetch: bool = True,
) -> tuple[list[str] | None, str, list[str]]:
    """Collect changed paths safely; returns (paths_or_None_for_full, resolved_base, reasons)."""
    if event == "schedule":
        return None, base_sha, ["scheduled-full-ci"]
    if event == "workflow_dispatch":
        if not base_sha or not head_sha:
            return None, base_sha, ["workflow-dispatch-full-ci"]
    if not base_sha or base_sha == ZERO_SHA:
        return None, base_sha, ["missing-or-zero-base-sha"]
    if not head_sha or head_sha == ZERO_SHA:
        return None, base_sha, ["missing-or-zero-head-sha"]

    if allow_fetch:
        if not _commit_exists(root, base_sha):
            _try_fetch_sha(root, base_sha)
        if not _commit_exists(root, head_sha):
            _try_fetch_sha(root, head_sha)

    if not _commit_exists(root, base_sha) or not _commit_exists(root, head_sha):
        return None, base_sha, ["commit-history-unavailable"]

    diff_base = base_sha
    extra_reasons: list[str] = []
    if event == "pull_request":
        mb = _run_git(root, ["merge-base", base_sha, head_sha])
        if mb.returncode != 0:
            return None, base_sha, ["merge-base-unavailable"]
        diff_base = mb.stdout.decode("utf-8").strip()
        if not diff_base:
            return None, base_sha, ["merge-base-empty"]
        if tested_sha and tested_sha != head_sha and _commit_exists(root, tested_sha):
            if _graph_signature_changed(root, head_sha, tested_sha):
                return None, diff_base, ["merge-commit-changed-dependency-graph"]

    res = _run_git(root, ["diff", "-z", "--name-status", "-M", "-C", diff_base, head_sha])
    if res.returncode != 0:
        return None, diff_base, ["git-diff-failed"]
    try:
        paths = parse_nul_name_status(res.stdout)
    except ValueError:
        return None, diff_base, ["git-diff-parse-error"]
    if not paths:
        return None, diff_base, ["empty-diff-fail-safe"]
    return paths, diff_base, extra_reasons


def _job(run: bool, reason: str) -> dict[str, Any]:
    return {"run": bool(run), "reason": reason}


def make_full_plan(
    *,
    event: str,
    base_sha: str,
    head_sha: str,
    tested_sha: str,
    changed_file_count: int,
    reasons: list[str],
    pkg_to_dir: dict[str, str],
) -> dict[str, Any]:
    is_pr = event == "pull_request"
    impacted = sorted(pkg_to_dir.keys())
    plan = {
        "schema": "corro.ci-plan/v1",
        "mode": "full",
        "event": event,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "tested_sha": tested_sha or head_sha,
        "changed_file_count": max(0, changed_file_count),
        "categories": ["full_ci"],
        "direct_packages": impacted,
        "impacted_packages": impacted,
        "cargo_scope": "workspace",
        "cargo_pkg_args": [],
        "test_os_matrix": list(OS_MATRIX_FULL),
        "jobs": {
            "dco": _job(is_pr, "PR commit DCO check" if is_pr else "PR-only check"),
            "docs_checks": _job(True, "Full CI"),
            "workflow_lint": _job(True, "Full CI"),
            "fmt": _job(True, "Full CI"),
            "checks": _job(True, "Full CI"),
            "clippy": _job(True, "Full CI"),
            "test": _job(True, "Full CI"),
            "postgres": _job(True, "Full CI"),
            "browser_e2e": _job(True, "Full CI"),
            "web": _job(True, "Full CI"),
            "msrv": _job(True, "Full CI"),
            "supply_chain": _job(True, "Full CI"),
            "plugins_and_dogfood": _job(True, "Full CI"),
            "release_dry_run": _job(True, "Full CI"),
        },
        "xtask_checks": {k: True for k in XTASK_CHECK_KEYS},
        "reasons": sorted(set(reasons or ["full-ci"])),
    }
    validate_plan(plan)
    return plan


def classify_paths(
    paths: list[str],
    *,
    config: dict[str, Any],
    pkg_to_dir: dict[str, str],
    rev_deps: dict[str, set[str]],
    event: str = "pull_request",
    base_sha: str = "",
    head_sha: str = "",
    tested_sha: str = "",
    dependency_graph_changed: bool = False,
) -> dict[str, Any]:
    if not paths:
        return make_full_plan(
            event=event,
            base_sha=base_sha,
            head_sha=head_sha,
            tested_sha=tested_sha,
            changed_file_count=0,
            reasons=["empty-file-list"],
            pkg_to_dir=pkg_to_dir,
        )

    dir_to_pkg = {v.rstrip("/"): k for k, v in pkg_to_dir.items()}
    full_ci_patterns: list[str] = list(config.get("full_ci_paths", []))
    pure_doc_patterns: list[str] = list(config.get("pure_doc_globs", []))
    external_rules: list[dict[str, Any]] = list(config.get("external_rules", []))
    selectors: dict[str, Any] = dict(config.get("job_selectors", {}))

    categories: set[str] = set()
    flags: set[str] = set()
    direct_pkgs: set[str] = set()
    seed_pkgs: set[str] = set()
    reasons: set[str] = set()
    crate_manifest_changed = False
    rs_changed = False
    unknown_paths = False
    full_ci = dependency_graph_changed
    if dependency_graph_changed:
        reasons.add("cargo-manifest-edges-changed")

    unique_paths = sorted(
        {
            _normalize_repo_path(p)
            for p in paths
            if p and p.strip()
        }
    )
    if not unique_paths:
        return make_full_plan(
            event=event,
            base_sha=base_sha,
            head_sha=head_sha,
            tested_sha=tested_sha,
            changed_file_count=0,
            reasons=["empty-normalized-paths"],
            pkg_to_dir=pkg_to_dir,
        )

    for path in unique_paths:
        matched_any = False

        if matches_any(path, full_ci_patterns):
            full_ci = True
            categories.add("full_ci_trigger")
            reasons.add("full-ci-path-matched")
            matched_any = True

        for rule in external_rules:
            if matches_any(path, rule.get("patterns", [])):
                matched_any = True
                categories.add(rule["id"])
                for sp in rule.get("seed_packages", []):
                    seed_pkgs.add(sp)
                for fl in rule.get("flags", []):
                    flags.add(fl)
                if "full_ci" in rule.get("flags", []):
                    full_ci = True
                    reasons.add(f"rule:{rule['id']}")

        # Match workspace crate directories dynamically (supports P1-P4+ crates automatically).
        for rel_dir, pkg_name in dir_to_pkg.items():
            if path == rel_dir or path.startswith(rel_dir + "/"):
                matched_any = True
                direct_pkgs.add(pkg_name)
                seed_pkgs.add(pkg_name)
                categories.add(f"crate:{pkg_name}")
                rel_inside = path[len(rel_dir) + 1 :] if path.startswith(rel_dir + "/") else ""
                if rel_inside == "Cargo.toml" or rel_inside == "build.rs":
                    crate_manifest_changed = True
                    flags.add("supply_chain")
                    flags.add("xtask_layering")
                    flags.add("msrv")
                if path.endswith(".rs"):
                    rs_changed = True
                    flags.add("fmt")
                    flags.add("xtask_lint_sources")
                break

        if path.startswith("crates/") and not any(
            path == rel_dir or path.startswith(rel_dir + "/") for rel_dir in dir_to_pkg
        ):
            # Added or deleted crate not present in current manifest map -> Full CI.
            full_ci = True
            unknown_paths = True
            reasons.add("unregistered-or-removed-crate-dir")
            matched_any = True

        if matches_any(path, pure_doc_patterns):
            matched_any = True
            categories.add("docs")
            flags.add("docs_checks")

        if not matched_any:
            full_ci = True
            unknown_paths = True
            categories.add("unknown")
            reasons.add("unclassified-path")

    if full_ci:
        return make_full_plan(
            event=event,
            base_sha=base_sha,
            head_sha=head_sha,
            tested_sha=tested_sha,
            changed_file_count=len(unique_paths),
            reasons=sorted(reasons) or ["full-ci"],
            pkg_to_dir=pkg_to_dir,
        )

    impacted = expand_reverse_deps(seed_pkgs, rev_deps)
    # xtask is standalone tooling, not part of product compile/test matrices unless directly seeded.
    product_impacted = {p for p in impacted if p != "xtask"}
    xtask_impacted = "xtask" in impacted

    postgres_pkgs = set(selectors.get("postgres_packages", []))
    web_pkgs = set(selectors.get("web_packages", []))
    plugin_pkgs = set(selectors.get("plugin_packages", []))
    ws_threshold = int(selectors.get("workspace_escalation_count", 10))

    has_rust_impact = bool(product_impacted)
    has_any_rust = has_rust_impact or xtask_impacted

    if has_any_rust:
        if crate_manifest_changed or len(product_impacted) >= ws_threshold or not product_impacted:
            if not product_impacted and xtask_impacted:
                cargo_scope = "packages"
                cargo_pkg_args = ["-p", "xtask"]
            else:
                cargo_scope = "workspace"
                cargo_pkg_args = []
        else:
            cargo_scope = "packages"
            cargo_pkg_args = []
            for p in sorted(product_impacted | ({"xtask"} if xtask_impacted else set())):
                cargo_pkg_args.extend(["-p", p])
    else:
        cargo_scope = "none"
        cargo_pkg_args = []

    need_layering = "xtask_layering" in flags or crate_manifest_changed
    need_migrations = "xtask_migrations" in flags
    need_lint_sources = "xtask_lint_sources" in flags or rs_changed
    need_schemas = "xtask_schemas" in flags
    need_traceability = "xtask_traceability" in flags
    xtask_checks = {
        "layering": need_layering,
        "migrations_frozen": need_migrations,
        "lint_sources": need_lint_sources,
        "schemas": need_schemas,
        "traceability": need_traceability,
    }
    any_checks = any(xtask_checks.values())

    run_dco = event == "pull_request"
    run_docs = "docs_checks" in flags
    run_workflow_lint = "workflow_lint" in flags
    run_fmt = "fmt" in flags or rs_changed
    run_clippy = has_any_rust
    run_test = has_any_rust
    run_postgres = "postgres" in flags or bool(product_impacted & postgres_pkgs)
    run_web = "web" in flags or bool(product_impacted & web_pkgs)
    run_browser_e2e = "browser_e2e" in flags or run_web
    run_msrv = has_any_rust or "msrv" in flags
    run_supply = "supply_chain" in flags or crate_manifest_changed
    run_plugins = "plugins" in flags or bool(product_impacted & plugin_pkgs)
    run_release_dry = "release_dry_run" in flags

    if not reasons:
        if "docs" in categories and len(categories) == 1:
            reasons.add("docs-only")
        else:
            reasons.add("selective-dependency-closure")
    if unknown_paths:
        reasons.add("unknown-path-escalated")

    plan = {
        "schema": "corro.ci-plan/v1",
        "mode": "selective",
        "event": event,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "tested_sha": tested_sha or head_sha,
        "changed_file_count": len(unique_paths),
        "categories": sorted(categories),
        "direct_packages": sorted(direct_pkgs),
        "impacted_packages": sorted(impacted),
        "cargo_scope": cargo_scope,
        "cargo_pkg_args": cargo_pkg_args,
        "test_os_matrix": list(OS_MATRIX_FULL) if run_test else [],
        "jobs": {
            "dco": _job(run_dco, "PR commit DCO check" if run_dco else "PR-only check"),
            "docs_checks": _job(run_docs, "Docs/reference/config check" if run_docs else "No doc inputs changed"),
            "workflow_lint": _job(run_workflow_lint, "Workflow/script lint & tests" if run_workflow_lint else "No workflow/script changed"),
            "fmt": _job(run_fmt, "Rust formatting inputs changed" if run_fmt else "No Rust formatting inputs changed"),
            "checks": _job(any_checks, "xtask governance checks required" if any_checks else "No xtask check inputs changed"),
            "clippy": _job(run_clippy, f"Clippy ({cargo_scope})" if run_clippy else "No impacted Rust crates"),
            "test": _job(run_test, f"Tests ({cargo_scope}, 3 OS)" if run_test else "No impacted Rust crates"),
            "postgres": _job(run_postgres, "Store/PG/server impacted" if run_postgres else "No PG/server impact"),
            "browser_e2e": _job(run_browser_e2e, "Web UI, E2E, bench, or server impacted" if run_browser_e2e else "No Web UI/E2E impact"),
            "web": _job(run_web, "Web UI or server impacted" if run_web else "No Web UI impact"),
            "msrv": _job(run_msrv, f"MSRV check ({cargo_scope})" if run_msrv else "No impacted Rust crates"),
            "supply_chain": _job(run_supply, "Manifest/lockfile/policy changed" if run_supply else "No dependency policy input changed"),
            "plugins_and_dogfood": _job(run_plugins, "Plugin/WASM/CLI/pipeline/release input impacted" if run_plugins else "No plugin/CLI impact"),
            "release_dry_run": _job(run_release_dry, "Release/packaging/legal input changed" if run_release_dry else "No release packaging input changed"),
        },
        "xtask_checks": xtask_checks,
        "reasons": sorted(reasons),
    }
    validate_plan(plan)
    return plan


def validate_plan(plan: dict[str, Any]) -> None:
    """Validate structural and security invariants of a `corro.ci-plan/v1` document."""
    if plan.get("schema") != "corro.ci-plan/v1":
        raise ValueError("invalid plan schema")
    if plan.get("mode") not in ("selective", "full"):
        raise ValueError("invalid plan mode")
    if plan.get("cargo_scope") not in ("none", "packages", "workspace"):
        raise ValueError("invalid cargo_scope")
    for key in ("direct_packages", "impacted_packages"):
        for pkg in plan.get(key, []):
            if not isinstance(pkg, str) or not PKG_NAME_RE.match(pkg):
                raise ValueError(f"unsafe package name in {key}: {pkg!r}")
    for arg in plan.get("cargo_pkg_args", []):
        if arg != "-p" and not PKG_NAME_RE.match(arg):
            raise ValueError(f"unsafe cargo_pkg_arg: {arg!r}")
    jobs = plan.get("jobs", {})
    if set(jobs.keys()) != set(REQUIRED_JOB_KEYS):
        raise ValueError(f"job keys mismatch: {sorted(jobs.keys())}")
    for jname, jval in jobs.items():
        if not isinstance(jval.get("run"), bool) or not isinstance(jval.get("reason"), str) or not jval["reason"]:
            raise ValueError(f"invalid job descriptor for {jname}")
    xc = plan.get("xtask_checks", {})
    if set(xc.keys()) != set(XTASK_CHECK_KEYS) or not all(isinstance(v, bool) for v in xc.values()):
        raise ValueError("invalid xtask_checks")
    for os_name in plan.get("test_os_matrix", []):
        if os_name not in OS_MATRIX_FULL:
            raise ValueError(f"unexpected OS in matrix: {os_name!r}")
    if plan["jobs"]["test"]["run"] and not plan["test_os_matrix"]:
        raise ValueError("test job enabled with empty OS matrix")
    if not plan["jobs"]["test"]["run"] and plan["test_os_matrix"]:
        raise ValueError("non-empty OS matrix while test job is disabled")


def format_github_outputs(plan: dict[str, Any]) -> str:
    jobs = plan["jobs"]
    xc = plan["xtask_checks"]
    lines = [
        f"mode={plan['mode']}",
        f"full_ci={str(plan['mode'] == 'full').lower()}",
        f"cargo_scope={plan['cargo_scope']}",
        f"cargo_pkg_args={' '.join(plan['cargo_pkg_args'])}",
        f"test_os_matrix={json.dumps(plan['test_os_matrix'], separators=(',', ':'))}",
    ]
    for k in REQUIRED_JOB_KEYS:
        lines.append(f"run_{k}={str(jobs[k]['run']).lower()}")
    for k in XTASK_CHECK_KEYS:
        lines.append(f"xtask_{k}={str(xc[k]).lower()}")
    return "\n".join(lines) + "\n"


def format_summary_markdown(plan: dict[str, Any], graph_source: str) -> str:
    lines = [
        "### CI Change Detection Plan (`corro.ci-plan/v1`)",
        "",
        f"- **Mode:** `{plan['mode']}` (graph source: `{graph_source}`)",
        f"- **Event:** `{plan['event']}` | **Files changed:** `{plan['changed_file_count']}`",
        f"- **Base:** `{plan['base_sha'] or 'n/a'}` | **Head:** `{plan['head_sha'] or 'n/a'}` | **Tested:** `{plan['tested_sha'] or 'n/a'}`",
        f"- **Cargo scope:** `{plan['cargo_scope']}` | **Direct packages:** `{len(plan['direct_packages'])}` | **Impacted (incl. reverse deps):** `{len(plan['impacted_packages'])}`",
        f"- **Reasons:** {', '.join(f'`{r}`' for r in plan['reasons'])}",
        f"- **Categories:** {', '.join(f'`{c}`' for c in plan['categories'])}",
        "",
        "| Job | Run | Reason |",
        "| --- | --- | --- |",
    ]
    for jname in REQUIRED_JOB_KEYS:
        j = plan["jobs"][jname]
        state = "RUN" if j["run"] else "SKIP"
        lines.append(f"| `{jname}` | {state} | {j['reason']} |")
    xc = [k for k, v in plan["xtask_checks"].items() if v]
    lines.append("")
    lines.append(f"- **xtask checks:** {', '.join(f'`{k}`' for k in xc) if xc else 'none'}")
    if plan["impacted_packages"]:
        lines.append(f"- **Impacted packages:** {', '.join(f'`{p}`' for p in plan['impacted_packages'])}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dependency-aware CI change detector")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", "local"))
    parser.add_argument("--base", default=os.environ.get("BASE_SHA", ""))
    parser.add_argument("--head", default=os.environ.get("HEAD_SHA", ""))
    parser.add_argument("--tested-sha", default=os.environ.get("TESTED_SHA", ""))
    parser.add_argument("--force-full-ci", action="store_true")
    parser.add_argument("--files-file", type=Path)
    parser.add_argument("--files-nul-file", type=Path)
    parser.add_argument("--no-cargo-metadata", action="store_true")
    parser.add_argument("--no-fetch", action="store_true")
    parser.add_argument("--plan-out", type=Path)
    parser.add_argument("--github-output", type=Path)
    parser.add_argument("--summary-out", type=Path)
    args = parser.parse_args(argv)

    root = args.root.resolve()
    try:
        config = load_ci_config(root)
        pkg_to_dir, _deps, rev_deps, graph_source = load_workspace_graph(
            root, use_cargo_metadata=not args.no_cargo_metadata
        )
    except Exception as exc:  # fail safe to full plan if graph/config cannot be trusted
        print(f"detect_changes: warning: falling back to full CI ({exc})", file=sys.stderr)
        plan = make_full_plan(
            event=args.event,
            base_sha=args.base,
            head_sha=args.head,
            tested_sha=args.tested_sha,
            changed_file_count=0,
            reasons=["metadata-or-config-error"],
            pkg_to_dir={},
        )
        graph_source = "fallback-error"
    else:
        if args.force_full_ci or os.environ.get("FORCE_FULL_CI", "").lower() == "true":
            plan = make_full_plan(
                event=args.event,
                base_sha=args.base,
                head_sha=args.head,
                tested_sha=args.tested_sha,
                changed_file_count=0,
                reasons=["forced-full-ci"],
                pkg_to_dir=pkg_to_dir,
            )
        elif args.files_nul_file is not None:
            raw = args.files_nul_file.read_bytes()
            paths = parse_nul_name_status(raw)
            plan = classify_paths(
                paths,
                config=config,
                pkg_to_dir=pkg_to_dir,
                rev_deps=rev_deps,
                event=args.event,
                base_sha=args.base,
                head_sha=args.head,
                tested_sha=args.tested_sha,
            )
        elif args.files_file is not None:
            lines = [
                ln.strip()
                for ln in args.files_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            plan = classify_paths(
                lines,
                config=config,
                pkg_to_dir=pkg_to_dir,
                rev_deps=rev_deps,
                event=args.event,
                base_sha=args.base,
                head_sha=args.head,
                tested_sha=args.tested_sha,
            )
        else:
            paths, resolved_base, diff_reasons = collect_diff_paths(
                root,
                args.event,
                args.base,
                args.head,
                args.tested_sha,
                allow_fetch=not args.no_fetch,
            )
            if paths is None:
                plan = make_full_plan(
                    event=args.event,
                    base_sha=resolved_base,
                    head_sha=args.head,
                    tested_sha=args.tested_sha,
                    changed_file_count=0,
                    reasons=diff_reasons,
                    pkg_to_dir=pkg_to_dir,
                )
            else:
                changed_manifests = [
                    p for p in paths if p.endswith("/Cargo.toml") and p.startswith("crates/")
                ]
                graph_changed = _dependency_edges_changed_in_diff(
                    root, resolved_base, args.head, changed_manifests
                )
                plan = classify_paths(
                    paths,
                    config=config,
                    pkg_to_dir=pkg_to_dir,
                    rev_deps=rev_deps,
                    event=args.event,
                    base_sha=resolved_base,
                    head_sha=args.head,
                    tested_sha=args.tested_sha,
                    dependency_graph_changed=graph_changed,
                )

    plan_json = json.dumps(plan, indent=2, sort_keys=True) + "\n"
    if args.plan_out:
        args.plan_out.parent.mkdir(parents=True, exist_ok=True)
        args.plan_out.write_text(plan_json, encoding="utf-8")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(format_github_outputs(plan))
    if args.summary_out:
        with args.summary_out.open("a", encoding="utf-8") as fh:
            fh.write(format_summary_markdown(plan, graph_source))
    print(plan_json, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
