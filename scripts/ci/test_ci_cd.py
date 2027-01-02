#!/usr/bin/env python3
"""Automated unit & integration tests for Corroborant CI/CD scripts and rules.

Covers:
- Dependency-aware path filtering and transitive reverse-dependency closure
- Non-Cargo relationships (WIT, WASM runtime boundary, schemas, golden files,
  doc-sync tests, SQL migrations, fixtures, legal/release metadata, Web UI, xtask)
- Rename/copy/delete/add/move/spaces handling via NUL-delimited `git diff -z`
- Target-specific (`cfg(windows)`, `cfg(wasm32)`), dev, build, optional, and
  renamed Cargo dependencies
- Fail-safe escalation to Full CI on unknown paths, graph changes, missing SHAs,
  zero SHAs, merge-commit graph drift, `merge_group`, `schedule`, and errors
- Fail-closed `evaluate_required.py` (`ci-required`) matrix evaluation
- Exact-SHA release CI gate (`verify_release_ci.py`)
- Safe idempotent draft -> upload -> verify -> publish (`publish_release.py`)
- Docs/toolchain/SHA-pin validator (`check_docs.py`)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import check_docs  # noqa: E402
import detect_changes as dc  # noqa: E402
import evaluate_required as er  # noqa: E402
import publish_release as pr  # noqa: E402
import release_policy as rp  # noqa: E402
import resolve_release as rr  # noqa: E402
import verify_release_ci as vr  # noqa: E402


def _make_plan_for_fixture(
    *,
    mode: str = "selective",
    event: str = "pull_request",
    enabled: set[str] | None = None,
) -> dict:
    enabled = enabled or set()
    return {
        "schema": "corro.ci-plan/v1",
        "mode": mode,
        "event": event,
        "jobs": {
            k: {"run": k in enabled, "reason": "test"}
            for k in dc.REQUIRED_JOB_KEYS
        },
    }


def _all_jobs_map(result: str = "success") -> dict[str, str]:
    return {gh_id: result for gh_id in er.REQUIRED_JOBS.values()}


class RealRepoChangeDetectionTests(unittest.TestCase):
    """Tests executed directly against the real repository config and manifests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.config = dc.load_ci_config(REPO_ROOT)
        cls.pkg_to_dir, cls.deps_by_pkg, cls.rev_deps, cls.graph_source = dc.load_workspace_graph(
            REPO_ROOT, use_cargo_metadata=True
        )

    def _plan(
        self,
        paths: list[str],
        *,
        event: str = "pull_request",
        dependency_graph_changed: bool = False,
    ) -> dict:
        return dc.classify_paths(
            paths,
            config=self.config,
            pkg_to_dir=self.pkg_to_dir,
            rev_deps=self.rev_deps,
            event=event,
            base_sha="a" * 40,
            head_sha="b" * 40,
            tested_sha="b" * 40,
            dependency_graph_changed=dependency_graph_changed,
        )

    def test_workspace_graph_discovers_all_expected_crates_and_cfg_edges(self) -> None:
        # Ensure dynamic discovery found the real workspace crates without YAML hardcoding.
        for pkg in (
            "corro",
            "corro-model",
            "corro-config",
            "corro-kernel",
            "corro-pipeline",
            "corro-advisory",
            "corro-export",
            "corro-store",
            "corro-store-sqlite",
            "corro-store-postgres",
            "corro-store-conformance",
            "corro-plugin-sdk",
            "corro-plugin-host",
            "corro-engine-sca",
            "corro-engine-static",
            "corro-server",
            "corro-agent",
            "corro-testkit",
            "xtask",
        ):
            self.assertIn(pkg, self.pkg_to_dir)
        # Verify cfg(target_arch = "wasm32") dependency edge is captured even on Windows/Linux.
        self.assertIn("corro-plugin-sdk", self.deps_by_pkg["corro-engine-sca"])
        self.assertIn("corro-plugin-sdk", self.deps_by_pkg["corro-engine-static"])

    def test_pure_docs_only_skips_rust_but_keeps_dco_on_pr(self) -> None:
        plan = self._plan(["README.md", "docs/plans/p1-plan.md"])
        self.assertEqual(plan["mode"], "selective")
        self.assertEqual(plan["cargo_scope"], "none")
        self.assertEqual(plan["test_os_matrix"], [])
        self.assertTrue(plan["jobs"]["dco"]["run"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])
        for skipped in (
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
            "workflow_lint",
        ):
            self.assertFalse(plan["jobs"][skipped]["run"], f"{skipped} should be skipped")

    def test_pure_docs_on_push_skips_dco(self) -> None:
        plan = self._plan(["README.vi.md"], event="push")
        self.assertFalse(plan["jobs"]["dco"]["run"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])

    def test_doc_exit_codes_triggers_corro_doc_sync_test(self) -> None:
        plan = self._plan(["docs/reference/exit-codes.md"])
        self.assertEqual(plan["mode"], "selective")
        self.assertIn("corro", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])
        self.assertTrue(plan["jobs"]["test"]["run"])
        self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])
        self.assertEqual(plan["test_os_matrix"], dc.OS_MATRIX_FULL)

    def test_doc_cli_reference_triggers_corro(self) -> None:
        plan = self._plan(["docs/reference/cli.md"])
        self.assertIn("corro", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])
        self.assertTrue(plan["jobs"]["test"]["run"])

    def test_doc_refusal_codes_triggers_kernel_and_consumers(self) -> None:
        plan = self._plan(["docs/reference/refusal-codes.md"])
        self.assertIn("corro-kernel", plan["impacted_packages"])
        self.assertIn("corro", plan["impacted_packages"])
        self.assertIn("corro-server", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])
        self.assertTrue(plan["jobs"]["postgres"]["run"])
        self.assertTrue(plan["jobs"]["web"]["run"])

    def test_doc_traceability_triggers_xtask_traceability(self) -> None:
        plan = self._plan(["docs/reports/traceability.md"])
        self.assertTrue(plan["jobs"]["checks"]["run"])
        self.assertTrue(plan["xtask_checks"]["traceability"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])
        self.assertFalse(plan["jobs"]["test"]["run"])

    def test_export_schemas_and_golden_trigger_schema_check_and_consumers(self) -> None:
        for path in (
            "crates/corro-export/schemas/corro.scan.v1.schema.json",
            "crates/corro-export/tests/golden/sample.json",
        ):
            plan = self._plan([path])
            self.assertTrue(plan["jobs"]["checks"]["run"])
            self.assertTrue(plan["xtask_checks"]["schemas"])
            self.assertIn("corro-export", plan["impacted_packages"])
            self.assertIn("corro", plan["impacted_packages"])

    def test_leaf_crate_corro_agent_stays_selective(self) -> None:
        plan = self._plan(["crates/corro-agent/src/main.rs"])
        self.assertEqual(plan["mode"], "selective")
        self.assertEqual(plan["direct_packages"], ["corro-agent"])
        self.assertEqual(plan["impacted_packages"], ["corro-agent"])
        self.assertEqual(plan["cargo_scope"], "packages")
        self.assertEqual(plan["cargo_pkg_args"], ["-p", "corro-agent"])
        self.assertTrue(plan["jobs"]["fmt"]["run"])
        self.assertTrue(plan["jobs"]["clippy"]["run"])
        self.assertTrue(plan["jobs"]["test"]["run"])
        self.assertTrue(plan["jobs"]["msrv"]["run"])
        self.assertTrue(plan["xtask_checks"]["lint_sources"])
        self.assertFalse(plan["jobs"]["postgres"]["run"])
        self.assertFalse(plan["jobs"]["web"]["run"])
        self.assertFalse(plan["jobs"]["plugins_and_dogfood"]["run"])
        self.assertFalse(plan["jobs"]["supply_chain"]["run"])
        self.assertFalse(plan["jobs"]["release_dry_run"]["run"])

    def test_shared_crate_corro_model_escalates_via_transitive_closure(self) -> None:
        plan = self._plan(["crates/corro-model/src/lib.rs"])
        # Almost every product crate depends directly or transitively on corro-model.
        self.assertGreaterEqual(len(plan["impacted_packages"]), 10)
        self.assertEqual(plan["cargo_scope"], "workspace")
        self.assertTrue(plan["jobs"]["postgres"]["run"])
        self.assertTrue(plan["jobs"]["web"]["run"])
        self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])

    def test_corro_kernel_impacts_cli_server_agent_and_pipeline(self) -> None:
        plan = self._plan(["crates/corro-kernel/src/lib.rs"])
        for consumer in ("corro-kernel", "corro-pipeline", "corro", "corro-server"):
            self.assertIn(consumer, plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])
        self.assertTrue(plan["jobs"]["postgres"]["run"])
        self.assertTrue(plan["jobs"]["web"]["run"])

    def test_wit_contract_bridges_sdk_engines_host_cli_and_xtask(self) -> None:
        for wit in (
            "crates/corro-plugin-sdk/wit/world.wit",
            "crates/corro-plugin-sdk/wit-static/world.wit",
        ):
            plan = self._plan([wit])
            for pkg in (
                "corro-plugin-sdk",
                "corro-engine-sca",
                "corro-engine-static",
                "corro-plugin-host",
                "corro",
                "xtask",
            ):
                self.assertIn(pkg, plan["impacted_packages"])
            self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])

    def test_wasm_engine_change_bridges_runtime_host_and_cli(self) -> None:
        plan = self._plan(["crates/corro-engine-sca/src/lib.rs"])
        self.assertIn("corro-engine-sca", plan["impacted_packages"])
        self.assertIn("corro-plugin-host", plan["impacted_packages"])
        self.assertIn("corro", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])

    def test_sca_fixture_triggers_plugin_host_and_plugins_job(self) -> None:
        plan = self._plan(["crates/corro-engine-sca/tests/fixtures/npm/package-lock.json"])
        self.assertIn("corro-plugin-host", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])

    def test_sql_migration_triggers_store_postgres_and_migrations_frozen(self) -> None:
        plan = self._plan(["crates/corro-store-sqlite/migrations/0005_p4.sql"])
        self.assertTrue(plan["jobs"]["checks"]["run"])
        self.assertTrue(plan["xtask_checks"]["migrations_frozen"])
        self.assertTrue(plan["jobs"]["postgres"]["run"])
        self.assertIn("corro-store-sqlite", plan["impacted_packages"])
        self.assertIn("corro-store-conformance", plan["impacted_packages"])

    def test_testkit_change_reaches_consumers(self) -> None:
        plan = self._plan(["crates/corro-testkit/src/lib.rs"])
        self.assertIn("corro-testkit", plan["impacted_packages"])
        self.assertGreater(len(plan["impacted_packages"]), 1)

    def test_web_frontend_seeds_corro_server_and_web_job(self) -> None:
        plan = self._plan(["web/src/App.tsx"])
        self.assertEqual(plan["mode"], "selective")
        self.assertTrue(plan["jobs"]["web"]["run"])
        self.assertIn("corro-server", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["test"]["run"])
        self.assertTrue(plan["jobs"]["postgres"]["run"])

    def test_layering_and_workspace_configs_escalate_to_full_ci(self) -> None:
        for path in (
            "arch/layering.toml",
            "arch/ci-dependencies.toml",
            "arch/ci-plan.schema.json",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "deny.toml",
            "clippy.toml",
            ".cargo/config.toml",
            ".github/workflows/ci.yml",
            ".github/actions/setup-rust/action.yml",
            "scripts/ci/detect_changes.py",
            "scripts/ci/evaluate_required.py",
        ):
            plan = self._plan([path])
            self.assertEqual(plan["mode"], "full", f"{path} must trigger Full CI")
            self.assertEqual(plan["cargo_scope"], "workspace")
            self.assertEqual(plan["test_os_matrix"], dc.OS_MATRIX_FULL)

    def test_crate_manifest_change_escalates_cargo_scope_and_supply_chain(self) -> None:
        plan = self._plan(["crates/corro-agent/Cargo.toml"])
        self.assertEqual(plan["mode"], "selective")
        self.assertEqual(plan["cargo_scope"], "workspace")
        self.assertTrue(plan["jobs"]["supply_chain"]["run"])
        self.assertTrue(plan["jobs"]["msrv"]["run"])
        self.assertTrue(plan["xtask_checks"]["layering"])

    def test_dependency_edges_changed_flag_triggers_full_ci(self) -> None:
        plan = self._plan(["crates/corro-agent/Cargo.toml"], dependency_graph_changed=True)
        self.assertEqual(plan["mode"], "full")
        self.assertIn("cargo-manifest-edges-changed", plan["reasons"])

    def test_xtask_checks_module_vs_release_module(self) -> None:
        chk = self._plan(["xtask/src/layering.rs"])
        self.assertEqual(chk["mode"], "selective")
        self.assertEqual(chk["cargo_scope"], "packages")
        self.assertEqual(chk["cargo_pkg_args"], ["-p", "xtask"])
        self.assertTrue(all(chk["xtask_checks"].values()))
        self.assertFalse(chk["jobs"]["release_dry_run"]["run"])

        rel = self._plan(["xtask/src/package.rs"])
        self.assertEqual(rel["mode"], "selective")
        self.assertEqual(rel["cargo_pkg_args"], ["-p", "xtask"])
        self.assertTrue(rel["jobs"]["release_dry_run"]["run"])
        self.assertTrue(rel["jobs"]["plugins_and_dogfood"]["run"])

    def test_workflow_only_and_release_workflow(self) -> None:
        wf = self._plan([".github/workflows/fuzz-nightly.yml"])
        self.assertEqual(wf["mode"], "selective")
        self.assertTrue(wf["jobs"]["workflow_lint"]["run"])
        self.assertFalse(wf["jobs"]["test"]["run"])
        self.assertFalse(wf["jobs"]["release_dry_run"]["run"])

        rel = self._plan([".github/workflows/release.yml"])
        self.assertEqual(rel["mode"], "selective")
        self.assertTrue(rel["jobs"]["workflow_lint"]["run"])
        self.assertTrue(rel["jobs"]["release_dry_run"]["run"])
        self.assertFalse(rel["jobs"]["test"]["run"])

    def test_legal_and_release_files_trigger_release_dry_run_and_plugins(self) -> None:
        for path in ("LICENSE", "NOTICE", "release/trusted-keys.json"):
            plan = self._plan([path])
            self.assertEqual(plan["mode"], "selective")
            self.assertTrue(plan["jobs"]["release_dry_run"]["run"])
            self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])
            self.assertTrue(plan["jobs"]["docs_checks"]["run"])

    def test_unknown_path_and_unregistered_crate_escalate_to_full_ci(self) -> None:
        for path in ("mystery-root-file.xyz", "crates/corro-future-p6/src/lib.rs"):
            plan = self._plan([path])
            self.assertEqual(plan["mode"], "full", f"{path} must fail safe to Full CI")

    def test_multi_category_union_never_drops_required_jobs(self) -> None:
        plan = self._plan(["README.md", "crates/corro-agent/src/main.rs", "LICENSE"])
        self.assertTrue(plan["jobs"]["docs_checks"]["run"])
        self.assertTrue(plan["jobs"]["fmt"]["run"])
        self.assertTrue(plan["jobs"]["test"]["run"])
        self.assertTrue(plan["jobs"]["release_dry_run"]["run"])
        self.assertTrue(plan["jobs"]["plugins_and_dogfood"]["run"])

    def test_crate_readme_is_not_treated_as_docs_only(self) -> None:
        plan = self._plan(["crates/corro-agent/README.md"])
        self.assertIn("corro-agent", plan["impacted_packages"])
        self.assertTrue(plan["jobs"]["test"]["run"])

    def test_empty_paths_fail_safe_to_full_ci(self) -> None:
        plan = self._plan([])
        self.assertEqual(plan["mode"], "full")


class SyntheticGraphAndGitDiffTests(unittest.TestCase):
    """Verify tricky Cargo dependency shapes and real git diff edge cases."""

    def test_dev_build_optional_renamed_and_target_specific_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8"
            )
            for name, body in (
                ("leaf-a", '[package]\nname = "leaf-a"\nversion = "0.1.0"\n'),
                (
                    "mid-b",
                    '[package]\nname = "mid-b"\nversion = "0.1.0"\n'
                    '[dependencies]\naliased = { package = "leaf-a", path = "../leaf-a", optional = true }\n',
                ),
                (
                    "win-c",
                    '[package]\nname = "win-c"\nversion = "0.1.0"\n'
                    '[target.\'cfg(windows)\'.dependencies]\nmid-b = { path = "../mid-b" }\n',
                ),
                (
                    "dev-d",
                    '[package]\nname = "dev-d"\nversion = "0.1.0"\n'
                    '[dev-dependencies]\nwin-c = { path = "../win-c" }\n',
                ),
                (
                    "build-e",
                    '[package]\nname = "build-e"\nversion = "0.1.0"\n'
                    '[build-dependencies]\nmid-b = { path = "../mid-b" }\n',
                ),
            ):
                p = root / "crates" / name
                p.mkdir(parents=True)
                (p / "Cargo.toml").write_text(body, encoding="utf-8")

            _p2d, deps, rev = dc.load_workspace_graph_from_toml(root)
            self.assertIn("leaf-a", deps["mid-b"])
            self.assertIn("mid-b", deps["win-c"])
            self.assertIn("win-c", deps["dev-d"])
            self.assertIn("mid-b", deps["build-e"])
            closure = dc.expand_reverse_deps({"leaf-a"}, rev)
            self.assertEqual(closure, {"leaf-a", "mid-b", "win-c", "dev-d", "build-e"})

    def test_parse_nul_name_status_handles_all_change_types_and_spaces(self) -> None:
        raw = (
            b"A\0docs/new file.md\0"
            b"M\0crates/a/src/lib.rs\0"
            b"D\0crates/old/src/main.rs\0"
            b"R100\0crates/a/old name.rs\0crates/b/new name.rs\0"
            b"C095\0examples/src.toml\0examples/dst.toml\0"
            b"T\0scripts/link.sh\0"
        )
        paths = dc.parse_nul_name_status(raw)
        self.assertEqual(
            paths,
            [
                "docs/new file.md",
                "crates/a/src/lib.rs",
                "crates/old/src/main.rs",
                "crates/a/old name.rs",
                "crates/b/new name.rs",
                "examples/src.toml",
                "examples/dst.toml",
                "scripts/link.sh",
            ],
        )

    def test_parse_nul_name_status_rejects_truncated_records(self) -> None:
        with self.assertRaises(ValueError):
            dc.parse_nul_name_status(b"R100\0only-one-path\0")
        with self.assertRaises(ValueError):
            dc.parse_nul_name_status(b"M\0")

    def test_collect_diff_paths_fail_safe_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths, _b, reasons = dc.collect_diff_paths(
                root, "schedule", "a" * 40, "b" * 40, "b" * 40, allow_fetch=False
            )
            self.assertIsNone(paths)
            self.assertIn("scheduled-full-ci", reasons)

            paths, _b, reasons = dc.collect_diff_paths(
                root, "push", dc.ZERO_SHA, "b" * 40, "b" * 40, allow_fetch=False
            )
            self.assertIsNone(paths)
            self.assertIn("missing-or-zero-base-sha", reasons)

            paths, _b, reasons = dc.collect_diff_paths(
                root, "workflow_dispatch", "", "", "", allow_fetch=False
            )
            self.assertIsNone(paths)
            self.assertIn("workflow-dispatch-full-ci", reasons)

            paths, _b, reasons = dc.collect_diff_paths(
                root, "pull_request", "a" * 40, "b" * 40, "b" * 40, allow_fetch=False
            )
            self.assertIsNone(paths)
            self.assertIn("commit-history-unavailable", reasons)

    def test_collect_diff_paths_real_temp_git_repo_merge_graph_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args: str) -> str:
                p = subprocess.run(["git", *args], cwd=root, capture_output=True, check=True)
                return p.stdout.decode("utf-8").strip()

            git("init", "-b", "main")
            git("config", "user.email", "ci@example.com")
            git("config", "user.name", "CI Test")
            (root / "README.md").write_text("base\n", encoding="utf-8")
            (root / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            git("checkout", "-b", "feat")
            (root / "README.md").write_text("feat\n", encoding="utf-8")
            git("add", "README.md")
            git("commit", "-m", "feat doc edit")
            head_sha = git("rev-parse", "HEAD")

            # Normal PR diff resolves strictly to README.md.
            paths, _mb, reasons = dc.collect_diff_paths(
                root, "pull_request", base_sha, head_sha, head_sha, allow_fetch=False
            )
            self.assertEqual(paths, ["README.md"])
            self.assertEqual(reasons, [])

            # Advance main with a Cargo.toml change and create merge commit `tested_sha`.
            git("checkout", "main")
            (root / "Cargo.toml").write_text('[workspace]\nmembers = []\n# drift\n', encoding="utf-8")
            git("add", "Cargo.toml")
            git("commit", "-m", "advance main graph")
            git("merge", "--no-ff", "feat", "-m", "merge feat")
            tested_sha = git("rev-parse", "HEAD")

            paths, _mb, reasons = dc.collect_diff_paths(
                root, "pull_request", base_sha, head_sha, tested_sha, allow_fetch=False
            )
            self.assertIsNone(paths)
            self.assertIn("merge-commit-changed-dependency-graph", reasons)

    def test_validate_plan_rejects_unsafe_pkg_and_empty_matrix(self) -> None:
        bad = _make_plan_for_fixture(enabled={"test"})
        bad["cargo_scope"] = "packages"
        bad["direct_packages"] = ["foo; rm -rf /"]
        bad["impacted_packages"] = []
        bad["cargo_pkg_args"] = []
        bad["test_os_matrix"] = ["ubuntu-24.04"]
        bad["xtask_checks"] = {k: False for k in dc.XTASK_CHECK_KEYS}
        with self.assertRaises(ValueError):
            dc.validate_plan(bad)

        bad2 = _make_plan_for_fixture(enabled={"test"})
        bad2["cargo_scope"] = "workspace"
        bad2["direct_packages"] = []
        bad2["impacted_packages"] = []
        bad2["cargo_pkg_args"] = []
        bad2["test_os_matrix"] = []
        bad2["xtask_checks"] = {k: False for k in dc.XTASK_CHECK_KEYS}
        with self.assertRaises(ValueError):
            dc.validate_plan(bad2)


class EvaluateRequiredTests(unittest.TestCase):
    def test_docs_only_pr_passes_with_dco_and_docs_checks(self) -> None:
        plan = _make_plan_for_fixture(enabled={"dco", "docs_checks"})
        res = _all_jobs_map("skipped")
        res["dco"] = "success"
        res["docs-checks"] = "success"
        ok, errors, _rows = er.evaluate(
            plan=plan, event_name="pull_request", detect_result="success", job_results=res
        )
        self.assertTrue(ok, errors)

    def test_pr_fails_if_dco_skipped_even_when_plan_forgot_it(self) -> None:
        plan = _make_plan_for_fixture(enabled={"docs_checks"})
        res = _all_jobs_map("skipped")
        res["docs-checks"] = "success"
        ok, errors, _rows = er.evaluate(
            plan=plan, event_name="pull_request", detect_result="success", job_results=res
        )
        self.assertFalse(ok)
        self.assertTrue(any("dco" in e for e in errors))

    def test_fails_when_detector_failed_or_plan_corrupt(self) -> None:
        plan = _make_plan_for_fixture(enabled={"docs_checks"})
        res = _all_jobs_map("skipped")
        res["docs-checks"] = "success"
        ok, _e, _r = er.evaluate(
            plan=plan, event_name="push", detect_result="failure", job_results=res
        )
        self.assertFalse(ok)

        ok, _e, _r = er.evaluate(
            plan={"schema": "wrong"}, event_name="push", detect_result="success", job_results=res
        )
        self.assertFalse(ok)

        ok, _e, _r = er.evaluate(
            plan=None, event_name="push", detect_result="success", job_results=res
        )
        self.assertFalse(ok)

    def test_fails_on_unexpected_skip_cancelled_or_failure(self) -> None:
        plan = _make_plan_for_fixture(enabled={"test", "supply_chain"})
        for bad_state in ("skipped", "cancelled", "failure", "missing"):
            res = _all_jobs_map("skipped")
            res["test"] = "success"
            res["supply-chain"] = bad_state
            if bad_state == "missing":
                del res["supply-chain"]
            ok, errors, _r = er.evaluate(
                plan=plan, event_name="push", detect_result="success", job_results=res
            )
            self.assertFalse(ok, f"state={bad_state} must fail")
            self.assertTrue(any("supply-chain" in e for e in errors))

    def test_non_scheduled_job_failure_still_fails(self) -> None:
        plan = _make_plan_for_fixture(enabled={"docs_checks"})
        res = _all_jobs_map("skipped")
        res["docs-checks"] = "success"
        res["web"] = "failure"
        ok, _e, _r = er.evaluate(
            plan=plan, event_name="push", detect_result="success", job_results=res
        )
        self.assertFalse(ok)


class VerifyReleaseCiTests(unittest.TestCase):
    FULL_JOBS = vr.DEFAULT_REQUIRED_FULL_CI_JOBS

    def test_semver_tag_parsing(self) -> None:
        self.assertEqual(vr.parse_semver_tag("v0.1.0"), ("0.1.0", False))
        self.assertEqual(vr.parse_semver_tag("v0.1.0-alpha.1"), ("0.1.0-alpha.1", True))
        self.assertEqual(vr.parse_semver_tag("v0.1.0+build-1"), ("0.1.0+build-1", False))
        self.assertEqual(rp.classify_release_tag("v0.1.0-rc.1").requires_production_signing, True)
        self.assertEqual(rp.classify_release_tag("v0.1.0-rc.1").allows_preview_signing, False)
        for bad in ("0.1.0", "v01.0.0", "v1.0", "v1.0.0 beta", "", "v0.1.0-foo.1", "v0.1.0-rc"):
            with self.assertRaises(ValueError):
                vr.parse_semver_tag(bad)

    def test_shared_release_channel_vectors_match_python(self) -> None:
        doc = json.loads((REPO_ROOT / "arch" / "release-channel-vectors.json").read_text(encoding="utf-8"))
        for vec in doc["vectors"]:
            tag = vec["tag"]
            if vec["valid"]:
                cls = rp.classify_release_tag(tag)
                self.assertEqual(cls.version, vec["version"], tag)
                self.assertEqual(cls.channel, vec["channel"], tag)
                self.assertEqual(cls.is_prerelease, vec["is_prerelease"], tag)
                self.assertEqual(cls.allows_preview_signing, vec["allows_preview_signing"], tag)
                self.assertEqual(cls.requires_production_signing, vec["requires_production_signing"], tag)
            else:
                with self.assertRaises(ValueError, msg=f"expected invalid for {tag!r}"):
                    rp.classify_release_tag(tag)

    def test_browser_e2e_bench_and_release_vectors_routing(self) -> None:
        config = dc.load_ci_config(REPO_ROOT)
        p2d, _deps, rev, _src = dc.load_workspace_graph(REPO_ROOT, use_cargo_metadata=False)
        for path, expected_jobs in (
            ("scripts/e2e/run-pg-stack.mjs", ("web", "browser_e2e", "postgres", "workflow_lint")),
            ("web/e2e/console.spec.ts", ("web", "browser_e2e", "postgres", "workflow_lint")),
            ("scripts/bench/k6-local.js", ("workflow_lint", "browser_e2e")),
            ("arch/release-channel-vectors.json", ("workflow_lint", "release_dry_run")),
        ):
            plan = dc.classify_paths([path], config=config, pkg_to_dir=p2d, rev_deps=rev)
            self.assertEqual(plan["mode"], "selective", path)
            for j in expected_jobs:
                self.assertTrue(plan["jobs"][j]["run"], f"{path} should trigger {j}")

    def test_verify_full_ci_paginates_filters_path_and_prefers_passing_rerun(self) -> None:
        sha = "f" * 40
        def fake_api(endpoint: str) -> tuple[int, str]:
            if "/runs?" in endpoint and "&page=1" in endpoint:
                filler = [{"id": i, "head_sha": "0" * 40, "status": "completed", "conclusion": "success"} for i in range(100)]
                return 200, json.dumps({"total_count": 102, "workflow_runs": filler})
            if "/runs?" in endpoint and "&page=2" in endpoint:
                return 200, json.dumps({
                    "total_count": 102,
                    "workflow_runs": [
                        {"id": 200, "run_attempt": 1, "head_sha": sha, "path": ".github/workflows/other.yml", "status": "completed", "conclusion": "success"},
                        {"id": 201, "run_attempt": 1, "head_sha": sha, "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "failure"},
                        {"id": 201, "run_attempt": 2, "head_sha": sha, "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "success"},
                    ],
                })
            if "/jobs?" in endpoint and "&page=1" in endpoint:
                first_half = [{"name": j, "conclusion": "success"} for j in self.FULL_JOBS[:8]] + [
                    {"name": f"extra-{i}", "conclusion": "success"} for i in range(92)
                ]
                return 200, json.dumps({"total_count": 108, "jobs": first_half})
            if "/jobs?" in endpoint and "&page=2" in endpoint:
                rest = [{"name": j, "conclusion": "success"} for j in self.FULL_JOBS[8:]]
                return 200, json.dumps({"total_count": 108, "jobs": rest})
            raise AssertionError(f"unexpected endpoint {endpoint}")

        out = vr.verify_full_ci_for_sha(repo="hungxqt/corroborant", sha=sha, gh_api=fake_api)
        self.assertEqual(out["run_id"], 201)
        self.assertEqual(out["run_attempt"], 2)

    def test_verify_full_ci_accepts_exact_sha_full_run(self) -> None:
        sha = "c" * 40

        def fake_api(endpoint: str) -> tuple[int, str]:
            if "/runs?" in endpoint:
                return 200, json.dumps(
                    {
                        "workflow_runs": [
                            {"id": 42, "head_sha": sha, "status": "completed", "conclusion": "success"}
                        ]
                    }
                )
            return 200, json.dumps(
                {"jobs": [{"name": j, "conclusion": "success"} for j in self.FULL_JOBS]}
            )

        out = vr.verify_full_ci_for_sha(repo="hungxqt/corroborant", sha=sha, gh_api=fake_api)
        self.assertEqual(out["run_id"], 42)

    def test_verify_full_ci_rejects_selective_wrong_sha_and_failed_runs(self) -> None:
        sha = "d" * 40

        def selective_api(endpoint: str) -> tuple[int, str]:
            if "/runs?" in endpoint:
                return 200, json.dumps(
                    {
                        "workflow_runs": [
                            {"id": 9, "head_sha": sha, "status": "completed", "conclusion": "success"}
                        ]
                    }
                )
            return 200, json.dumps(
                {
                    "jobs": [
                        {"name": "ci-required", "conclusion": "success"},
                        {"name": "plugins-and-dogfood", "conclusion": "skipped"},
                    ]
                }
            )

        with self.assertRaisesRegex(ValueError, "did not run full CI"):
            vr.verify_full_ci_for_sha(repo="hungxqt/corroborant", sha=sha, gh_api=selective_api)

        def wrong_sha_api(endpoint: str) -> tuple[int, str]:
            return 200, json.dumps(
                {
                    "workflow_runs": [
                        {"id": 10, "head_sha": "e" * 40, "status": "completed", "conclusion": "success"}
                    ]
                }
            )

        with self.assertRaisesRegex(ValueError, "no ci.yml run"):
            vr.verify_full_ci_for_sha(repo="hungxqt/corroborant", sha=sha, gh_api=wrong_sha_api)

        def failed_api(endpoint: str) -> tuple[int, str]:
            return 200, json.dumps(
                {
                    "workflow_runs": [
                        {"id": 11, "head_sha": sha, "status": "completed", "conclusion": "failure"}
                    ]
                }
            )

        with self.assertRaisesRegex(ValueError, "concluded 'failure'"):
            vr.verify_full_ci_for_sha(repo="hungxqt/corroborant", sha=sha, gh_api=failed_api)

        def in_progress_api(endpoint: str) -> tuple[int, str]:
            return 200, json.dumps(
                {
                    "workflow_runs": [
                        {"id": 12, "head_sha": sha, "status": "in_progress", "conclusion": None}
                    ]
                }
            )

        with self.assertRaisesRegex(ValueError, "still in_progress"):
            vr.verify_full_ci_for_sha(
                repo="hungxqt/corroborant", sha=sha, gh_api=in_progress_api, max_wait_sec=0
            )


class PublishReleaseTests(unittest.TestCase):
    def _make_dist(self, tmp: Path) -> Path:
        dist = tmp / "dist"
        dist.mkdir()
        (dist / "pkg.tar.gz").write_bytes(b"archive-bytes")
        (dist / "SHA256SUMS").write_text(
            f"{hashlib.sha256(b'archive-bytes').hexdigest()}  pkg.tar.gz\n", encoding="utf-8"
        )
        return dist

    def test_fresh_draft_upload_publish_never_uses_clobber(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._make_dist(Path(tmp))
            calls: list[list[str]] = []
            sha = "1" * 40
            uploaded_assets: list[dict] = []

            def fake_runner(args: list[str]) -> pr.CmdResult:
                calls.append(args)
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    # Real GitHub API returns 404 for draft releases.
                    return pr.CmdResult(1, "", "HTTP 404: Not Found")
                if args[:2] == ["gh", "api"] and "releases?per_page=100" in args[2]:
                    if not uploaded_assets:
                        return pr.CmdResult(0, json.dumps([]))
                    return pr.CmdResult(
                        0,
                        json.dumps([{"id": 77, "tag_name": "v0.1.0-alpha.1", "draft": True, "assets": uploaded_assets}]),
                    )
                if args[:3] == ["gh", "release", "upload"]:
                    p = Path(args[4])
                    uploaded_assets.append(
                        {"name": p.name, "size": p.stat().st_size, "digest": f"sha256:{pr.sha256_file(p)}"}
                    )
                    return pr.CmdResult(0, "")
                return pr.CmdResult(0, "")

            out = pr.publish_release(
                repo="hungxqt/corroborant",
                tag="v0.1.0-alpha.1",
                expected_sha=sha,
                dist_dir=dist,
                runner=fake_runner,
            )
            self.assertEqual(out["action"], "published-new-draft")
            self.assertEqual(sorted(out["uploaded"]), ["SHA256SUMS", "pkg.tar.gz"])
            self.assertEqual(out["verified_count"], 2)
            self.assertFalse(any("--clobber" in c for c in calls))
            self.assertTrue(any("--draft" in c for c in calls))
            self.assertFalse(any("--prerelease" in c for c in calls))
            create_call = next(c for c in calls if c[:3] == ["gh", "release", "create"])
            edit_call = next(c for c in calls if c[:3] == ["gh", "release", "edit"])
            self.assertIn("--prerelease=false", create_call)
            self.assertIn("--prerelease=false", edit_call)
            self.assertIn("--draft=false", edit_call)

    def test_resumes_incomplete_draft_and_skips_matching_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._make_dist(Path(tmp))
            sha = "2" * 40
            remote_assets = [{"name": "pkg.tar.gz", "size": (dist / "pkg.tar.gz").stat().st_size}]

            def fake_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(1, "", "HTTP 404: Not Found")
                if args[:2] == ["gh", "api"] and "releases?per_page=100" in args[2]:
                    return pr.CmdResult(
                        0, json.dumps([{"id": 88, "tag_name": "v0.1.0", "draft": True, "assets": remote_assets}])
                    )
                if args[:2] == ["gh", "api"] and args[2].endswith("/releases/88"):
                    return pr.CmdResult(
                        0, json.dumps({"id": 88, "tag_name": "v0.1.0", "draft": True, "assets": remote_assets})
                    )
                if args[:3] == ["gh", "release", "upload"]:
                    p = Path(args[4])
                    remote_assets.append(
                        {"name": p.name, "size": p.stat().st_size, "digest": f"sha256:{pr.sha256_file(p)}"}
                    )
                    return pr.CmdResult(0, "")
                if args[:3] == ["gh", "release", "download"]:
                    name = args[args.index("--pattern") + 1]
                    out_dir = Path(args[args.index("--dir") + 1])
                    (out_dir / name).write_bytes((dist / name).read_bytes())
                    return pr.CmdResult(0, "")
                return pr.CmdResult(0, "")

            out = pr.publish_release(
                repo="hungxqt/corroborant",
                tag="v0.1.0",
                expected_sha=sha,
                dist_dir=dist,
                runner=fake_runner,
            )
            self.assertEqual(out["action"], "resumed-and-published-draft")
            self.assertEqual(out["skipped"], ["pkg.tar.gz"])
            self.assertEqual(out["uploaded"], ["SHA256SUMS"])

    def test_m2_post_upload_mismatch_missing_tag_429_unexpected_asset_and_sigstore_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._make_dist(Path(tmp))
            (dist / "pkg.tar.gz.sigstore.json").write_bytes(b'{"local":true}')
            sha = "5" * 40

            # 1. Missing remote tag (404) fails closed instead of creating tag implicitly.
            def no_tag_runner(args: list[str]) -> pr.CmdResult:
                return pr.CmdResult(1, "", "HTTP 404: Not Found")

            with self.assertRaisesRegex(ValueError, "does not exist"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=no_tag_runner
                )

            # 2. HTTP 429 rate-limited is classified distinctly.
            def rate_limit_runner(args: list[str]) -> pr.CmdResult:
                return pr.CmdResult(1, "", "HTTP 429: secondary rate limit exceeded")

            with self.assertRaisesRegex(RuntimeError, "rate_limited"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=rate_limit_runner
                )

            # 3. Annotated tag resolves to expected commit SHA.
            def annot_tag_runner(args: list[str]) -> pr.CmdResult:
                if "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "tag", "sha": "a" * 40}}))
                if "git/tags/" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": "b" * 40}}))
                return pr.CmdResult(1, "", "HTTP 404")

            with self.assertRaisesRegex(ValueError, "points to"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=annot_tag_runner
                )

            # 4. Unexpected extra remote asset aborts without mutating draft.
            def extra_asset_runner(args: list[str]) -> pr.CmdResult:
                if "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                return pr.CmdResult(0, json.dumps({"draft": True, "assets": [{"name": "surprise.bin"}]}))

            with self.assertRaisesRegex(ValueError, "unexpected remote asset"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=extra_asset_runner
                )

            # 5. Duplicate remote asset name aborts.
            def dup_asset_runner(args: list[str]) -> pr.CmdResult:
                if "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                return pr.CmdResult(
                    0, json.dumps({"draft": True, "assets": [{"name": "pkg.tar.gz"}, {"name": "pkg.tar.gz"}]})
                )

            with self.assertRaisesRegex(ValueError, "duplicate asset name"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=dup_asset_runner
                )

            # 6. Post-upload remote digest mismatch keeps draft unpublished.
            edit_called = False
            uploaded_bad: list[dict] = []

            def bad_post_upload_runner(args: list[str]) -> pr.CmdResult:
                nonlocal edit_called
                if args[:3] == ["gh", "release", "edit"]:
                    edit_called = True
                    return pr.CmdResult(0, "")
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(1, "", "HTTP 404: Not Found")
                if args[:2] == ["gh", "api"] and "releases?per_page=100" in args[2]:
                    if not uploaded_bad:
                        return pr.CmdResult(0, json.dumps([]))
                    return pr.CmdResult(
                        0, json.dumps([{"id": 91, "tag_name": "v0.1.0", "draft": True, "assets": uploaded_bad}])
                    )
                if args[:3] == ["gh", "release", "upload"]:
                    p = Path(args[4])
                    bad_digest = "0" * 64 if p.name == "pkg.tar.gz" else pr.sha256_file(p)
                    uploaded_bad.append({"name": p.name, "size": p.stat().st_size, "digest": f"sha256:{bad_digest}"})
                    return pr.CmdResult(0, "")
                return pr.CmdResult(0, "")

            with self.assertRaisesRegex(ValueError, "digest conflict"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=bad_post_upload_runner
                )
            self.assertFalse(edit_called, "draft must NOT be published when post-upload digest mismatches")

            # 7. Already-published release missing an asset refuses mutation.
            def pub_missing_runner(args: list[str]) -> pr.CmdResult:
                if "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                return pr.CmdResult(0, json.dumps({"draft": False, "assets": [{"name": "pkg.tar.gz"}]}))

            with self.assertRaisesRegex(ValueError, "already published and missing asset"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=pub_missing_runner
                )

            # 8. Non-deterministic remote `.sigstore.json` reused only when cosign verifies it!
            remote_bundle = b'{"remote_resigned":true}'
            remote_bundle_sum = hashlib.sha256(remote_bundle).hexdigest()
            draft_assets = [
                {"name": "pkg.tar.gz", "size": (dist / "pkg.tar.gz").stat().st_size, "digest": f"sha256:{pr.sha256_file(dist / 'pkg.tar.gz')}"},
                {"name": "pkg.tar.gz.sigstore.json", "size": len(remote_bundle), "digest": f"sha256:{remote_bundle_sum}"},
            ]

            def sigstore_resume_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(1, "", "HTTP 404: Not Found")
                if args[:2] == ["gh", "api"] and ("releases?per_page=100" in args[2] or args[2].endswith("/releases/95")):
                    rel = {"id": 95, "tag_name": "v0.1.0", "draft": True, "assets": draft_assets}
                    return pr.CmdResult(0, json.dumps([rel] if "per_page=100" in args[2] else rel))
                if args[:3] == ["gh", "release", "download"]:
                    out_dir = Path(args[args.index("--dir") + 1])
                    (out_dir / "pkg.tar.gz.sigstore.json").write_bytes(remote_bundle)
                    return pr.CmdResult(0, "")
                if args[:2] == ["cosign", "verify-blob"]:
                    return pr.CmdResult(0, "Verified OK")
                if args[:3] == ["gh", "release", "upload"]:
                    p = Path(args[4])
                    draft_assets.append({"name": p.name, "size": p.stat().st_size, "digest": f"sha256:{pr.sha256_file(p)}"})
                    return pr.CmdResult(0, "")
                return pr.CmdResult(0, "")

            res = pr.publish_release(
                repo="hungxqt/corroborant",
                tag="v0.1.0",
                expected_sha=sha,
                dist_dir=dist,
                cosign_identity="https://github.com/hungxqt/corroborant/.github/workflows/release.yml@refs/tags/v0.1.0",
                cosign_issuer="https://token.actions.githubusercontent.com",
                runner=sigstore_resume_runner,
            )
            self.assertEqual(res["reused_bundles"], ["pkg.tar.gz.sigstore.json"])
            self.assertEqual(res["uploaded"], ["SHA256SUMS"])

            # 9. Invalid remote sigstore bundle fails closed.
            def bad_sigstore_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["cosign", "verify-blob"]:
                    return pr.CmdResult(1, "", "Error: verification failed")
                return sigstore_resume_runner(args)

            with self.assertRaisesRegex(ValueError, "digest conflict for existing sigstore bundle"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0",
                    expected_sha=sha,
                    dist_dir=dist,
                    cosign_identity="id",
                    cosign_issuer="iss",
                    runner=bad_sigstore_runner,
                )

            # 10. Duplicate drafts matching the same tag fail closed.
            def dup_draft_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(1, "", "HTTP 404: Not Found")
                if args[:2] == ["gh", "api"] and "releases?per_page=100" in args[2]:
                    return pr.CmdResult(
                        0,
                        json.dumps([
                            {"id": 101, "tag_name": "v0.1.0", "draft": True, "assets": []},
                            {"id": 102, "tag_name": "v0.1.0", "draft": True, "assets": []},
                        ]),
                    )
                return pr.CmdResult(0, "")

            with self.assertRaisesRegex(ValueError, "multiple releases/drafts"):
                pr.publish_release(
                    repo="hungxqt/corroborant", tag="v0.1.0", expected_sha=sha, dist_dir=dist, runner=dup_draft_runner
                )

    def test_already_published_identical_is_noop_and_digest_conflict_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._make_dist(Path(tmp))
            sha = "3" * 40

            def identical_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(
                        0,
                        json.dumps(
                            {
                                "draft": False,
                                "assets": [{"name": "pkg.tar.gz"}, {"name": "SHA256SUMS"}],
                            }
                        ),
                    )
                if args[:3] == ["gh", "release", "download"]:
                    name = args[args.index("--pattern") + 1]
                    out_dir = Path(args[args.index("--dir") + 1])
                    (out_dir / name).write_bytes((dist / name).read_bytes())
                    return pr.CmdResult(0, "")
                raise AssertionError(f"unexpected mutation call: {args}")

            out = pr.publish_release(
                repo="hungxqt/corroborant",
                tag="v0.1.0",
                expected_sha=sha,
                dist_dir=dist,
                runner=identical_runner,
            )
            self.assertEqual(out["action"], "verified-existing-published-release")
            self.assertEqual(out["uploaded"], [])

            def conflict_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(
                        0,
                        json.dumps(
                            {
                                "draft": False,
                                "assets": [{"name": "SHA256SUMS"}, {"name": "pkg.tar.gz"}],
                            }
                        ),
                    )
                if args[:3] == ["gh", "release", "download"]:
                    name = args[args.index("--pattern") + 1]
                    out_dir = Path(args[args.index("--dir") + 1])
                    if name == "pkg.tar.gz":
                        (out_dir / name).write_bytes(b"TAMPEREDBYTES")
                    else:
                        (out_dir / name).write_bytes((dist / name).read_bytes())
                    return pr.CmdResult(0, "")
                return pr.CmdResult(0, "")

            with self.assertRaisesRegex(ValueError, "digest conflict"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0",
                    expected_sha=sha,
                    dist_dir=dist,
                    runner=conflict_runner,
                )

            def size_conflict_runner(args: list[str]) -> pr.CmdResult:
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    return pr.CmdResult(
                        0,
                        json.dumps({"draft": False, "assets": [{"name": "SHA256SUMS"}, {"name": "pkg.tar.gz", "size": 8}]}),
                    )
                if args[:3] == ["gh", "release", "download"]:
                    name = args[args.index("--pattern") + 1]
                    out_dir = Path(args[args.index("--dir") + 1])
                    (out_dir / name).write_bytes((dist / name).read_bytes())
                    return pr.CmdResult(0, "")
                return pr.CmdResult(0, "")

            with self.assertRaisesRegex(ValueError, "size conflict"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0",
                    expected_sha=sha,
                    dist_dir=dist,
                    runner=size_conflict_runner,
                )

    def test_distinguishes_403_and_500_from_404_and_checks_tag_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._make_dist(Path(tmp))
            sha = "4" * 40

            def forbidden_runner(args: list[str]) -> pr.CmdResult:
                if "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                return pr.CmdResult(1, "", "HTTP 403: Resource not accessible")

            with self.assertRaisesRegex(RuntimeError, "auth_or_permission"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0",
                    expected_sha=sha,
                    dist_dir=dist,
                    runner=forbidden_runner,
                )

            def server_err_runner(args: list[str]) -> pr.CmdResult:
                if "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                return pr.CmdResult(1, "", "HTTP 502: Bad Gateway")

            with self.assertRaisesRegex(RuntimeError, "network_or_api"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0",
                    expected_sha=sha,
                    dist_dir=dist,
                    runner=server_err_runner,
                )

            def mismatch_tag_runner(args: list[str]) -> pr.CmdResult:
                return pr.CmdResult(
                    0, json.dumps({"object": {"type": "commit", "sha": "9" * 40}})
                )

            with self.assertRaisesRegex(ValueError, "points to"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0",
                    expected_sha=sha,
                    dist_dir=dist,
                    runner=mismatch_tag_runner,
                )

    def test_notes_file_used_on_create_and_publish_and_validated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist = self._make_dist(tmp_path)
            sha = "5" * 40
            missing = tmp_path / "missing.md"
            with self.assertRaisesRegex(ValueError, "missing or empty"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0-alpha.3",
                    expected_sha=sha,
                    dist_dir=dist,
                    notes_file=missing,
                    runner=lambda _: pr.CmdResult(0, ""),
                )
            empty = tmp_path / "empty.md"
            empty.write_text("   \n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing or empty"):
                pr.publish_release(
                    repo="hungxqt/corroborant",
                    tag="v0.1.0-alpha.3",
                    expected_sha=sha,
                    dist_dir=dist,
                    notes_file=empty,
                    runner=lambda _: pr.CmdResult(0, ""),
                )

            notes = tmp_path / "v0.1.0-alpha.3.md"
            notes.write_text("# Corroborant v0.1.0-alpha.3\n", encoding="utf-8")
            calls: list[list[str]] = []
            uploaded: set[str] = set()

            def runner(args: list[str]) -> pr.CmdResult:
                calls.append(args)
                if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                    return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
                if args[:2] == ["gh", "api"] and "releases/tags" in args[2]:
                    if not uploaded:
                        return pr.CmdResult(1, "", "HTTP 404: Not Found")
                    assets = [
                        {
                            "name": n,
                            "size": (dist / n).stat().st_size,
                            "digest": f"sha256:{pr.sha256_file(dist / n)}",
                        }
                        for n in sorted(uploaded)
                    ]
                    return pr.CmdResult(0, json.dumps({"id": 77, "draft": True, "assets": assets}))
                if args[:2] == ["gh", "api"] and "releases?per_page=100" in args[2]:
                    return pr.CmdResult(0, json.dumps([]))
                if args[:3] == ["gh", "release", "create"]:
                    return pr.CmdResult(0, "")
                if args[:3] == ["gh", "release", "upload"]:
                    uploaded.add(Path(args[4]).name)
                    return pr.CmdResult(0, "")
                if args[:3] == ["gh", "release", "edit"]:
                    return pr.CmdResult(0, "")
                raise AssertionError(f"unexpected call: {args}")

            out = pr.publish_release(
                repo="hungxqt/corroborant",
                tag="v0.1.0-alpha.3",
                expected_sha=sha,
                dist_dir=dist,
                notes_file=notes,
                runner=runner,
            )
            self.assertEqual(out["action"], "published-new-draft")
            create_call = next(c for c in calls if c[:3] == ["gh", "release", "create"])
            edit_call = next(c for c in calls if c[:3] == ["gh", "release", "edit"])
            self.assertIn("--notes-file", create_call)
            self.assertIn(str(notes), create_call)
            self.assertNotIn("--generate-notes", create_call)
            self.assertIn("--notes-file", edit_call)
            self.assertIn(str(notes), edit_call)


class ResolveReleaseTests(unittest.TestCase):
    def _make_root(self, tmp: str, version: str) -> Path:
        root = Path(tmp)
        (root / "Cargo.toml").write_text(
            f'[workspace.package]\nversion = "{version}"\n', encoding="utf-8"
        )
        return root

    def test_tag_push_resolves_without_creating_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sha = "a" * 40
            out = rr.resolve_release(
                event_name="push",
                root=self._make_root(tmp, "0.1.0-alpha.4"),
                repo="hungxqt/corroborant",
                ref_name="v0.1.0-alpha.4",
                sha=sha,
            )
            self.assertTrue(out["should_release"])
            self.assertEqual(out["tag"], "v0.1.0-alpha.4")
            self.assertFalse(out["create_tag"])
            self.assertEqual(out["reason"], "tag-push")

    def test_workflow_run_skips_existing_tag_and_selective_ci_and_triggers_on_full_ci(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_root(tmp, "0.1.0-alpha.4")
            sha = "b" * 40

            skip_existing = rr.resolve_release(
                event_name="workflow_run",
                root=root,
                repo="hungxqt/corroborant",
                ref_name="main",
                sha=sha,
                gh_api=lambda _: (200, "{}"),
            )
            self.assertFalse(skip_existing["should_release"])
            self.assertEqual(skip_existing["reason"], "tag-already-exists")

            def selective_ci(**_: object) -> dict:
                raise ValueError("ci run 99 did not run full CI (missing/non-success: ['postgres'])")

            skip_selective = rr.resolve_release(
                event_name="workflow_run",
                root=root,
                repo="hungxqt/corroborant",
                ref_name="main",
                sha=sha,
                gh_api=lambda _: (404, "not found"),
                full_ci_checker=selective_ci,
            )
            self.assertFalse(skip_selective["should_release"])
            self.assertEqual(skip_selective["reason"], "selective-ci-only")

            trigger = rr.resolve_release(
                event_name="workflow_run",
                root=root,
                repo="hungxqt/corroborant",
                ref_name="main",
                sha=sha,
                gh_api=lambda _: (404, "not found"),
                full_ci_checker=lambda **_: {"run_id": 123},
            )
            self.assertTrue(trigger["should_release"])
            self.assertTrue(trigger["create_tag"])
            self.assertEqual(trigger["tag"], "v0.1.0-alpha.4")
            self.assertEqual(trigger["reason"], "untagged-version-after-full-ci")

            with self.assertRaisesRegex(RuntimeError, "status=429"):
                rr.resolve_release(
                    event_name="workflow_run",
                    root=root,
                    repo="hungxqt/corroborant",
                    ref_name="main",
                    sha=sha,
                    gh_api=lambda _: (429, "rate limited"),
                )

    def test_ensure_remote_tag_creates_annotated_verifies_existing_and_rejects_conflict(self) -> None:
        sha = "c" * 40
        tag_obj_sha = "d" * 40
        calls: list[list[str]] = []

        def create_runner(args: list[str]) -> pr.CmdResult:
            calls.append(args)
            if args[:2] == ["gh", "api"] and "git/ref/tags" in args[2]:
                return pr.CmdResult(1, "", "HTTP 404: Not Found")
            if args[:2] == ["gh", "api"] and args[2] == "--method" and args[4].endswith("/git/tags"):
                return pr.CmdResult(0, json.dumps({"sha": tag_obj_sha}))
            if args[:2] == ["gh", "api"] and args[2] == "--method" and args[4].endswith("/git/refs"):
                return pr.CmdResult(0, "{}")
            raise AssertionError(f"unexpected call: {args}")

        created = rr.ensure_remote_tag(
            repo="hungxqt/corroborant",
            tag="v0.1.0-alpha.4",
            expected_sha=sha,
            runner=create_runner,
        )
        self.assertEqual(created["action"], "created-annotated-tag")
        self.assertEqual(created["tag_object_sha"], tag_obj_sha)

        def existing_runner(args: list[str]) -> pr.CmdResult:
            if "git/ref/tags" in args[2]:
                return pr.CmdResult(0, json.dumps({"object": {"type": "tag", "sha": tag_obj_sha}}))
            if "git/tags/" in args[2]:
                return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": sha}}))
            raise AssertionError(f"unexpected call: {args}")

        verified = rr.ensure_remote_tag(
            repo="hungxqt/corroborant",
            tag="v0.1.0-alpha.4",
            expected_sha=sha,
            runner=existing_runner,
        )
        self.assertEqual(verified["action"], "existing-tag-verified")

        def conflict_runner(args: list[str]) -> pr.CmdResult:
            return pr.CmdResult(0, json.dumps({"object": {"type": "commit", "sha": "e" * 40}}))

        with self.assertRaisesRegex(ValueError, "already points to"):
            rr.ensure_remote_tag(
                repo="hungxqt/corroborant",
                tag="v0.1.0-alpha.4",
                expected_sha=sha,
                runner=conflict_runner,
            )


class CheckDocsTests(unittest.TestCase):
    def test_repo_toolchain_sync_sha_pins_and_ci_paths(self) -> None:
        self.assertEqual(check_docs.check_toolchain_sync(REPO_ROOT), [])
        self.assertEqual(check_docs.check_action_sha_pins(REPO_ROOT), [])
        self.assertEqual(check_docs.check_ci_dependency_paths(REPO_ROOT), [])


if __name__ == "__main__":
    unittest.main()
