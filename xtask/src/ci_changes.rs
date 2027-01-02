//! `cargo xtask ci-changes`: dependency-aware change classification using
//! `cargo metadata` reverse dependencies (`M7`).
//!
//! Fails safe to `full_ci = true` whenever git history is unavailable, the diff
//! is empty, or root/toolchain/lockfile/workflow/layering files change.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

/// Selective CI flags derived from changed repository paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangePlan {
    /// True when every changed path is pure documentation/license metadata.
    pub docs_only: bool,
    /// True when full CI must run across every job.
    pub full_ci: bool,
    /// True when Rust code or build manifests changed.
    pub rust: bool,
    /// True when `corro-kernel` or its upstream changed.
    pub kernel: bool,
    /// True when storage crates or migrations changed.
    pub store: bool,
    /// True when SQL migration files or `FROZEN.sha256` changed.
    pub migrations: bool,
    /// True when WASM analyzer plugins or plugin-host/SDK changed.
    pub plugins: bool,
    /// True when `corro-server` or its dependencies changed.
    pub server: bool,
    /// True when `corro-agent` or its dependencies changed.
    pub agent: bool,
    /// True when `web/` frontend files changed.
    pub web: bool,
    /// True when `xtask/` changed.
    pub xtask: bool,
    /// True when `.github/` workflows changed.
    pub ci: bool,
    /// True when `release/` files changed.
    pub release: bool,
    /// True when `docs/reference/` or `docs/reports/traceability.md` changed.
    pub docs_checks: bool,
    /// Sorted list of workspace crates impacted (including reverse deps).
    pub impacted_crates: BTreeSet<String>,
}

impl ChangePlan {
    fn full() -> Self {
        Self {
            docs_only: false,
            full_ci: true,
            rust: true,
            kernel: true,
            store: true,
            migrations: true,
            plugins: true,
            server: true,
            agent: true,
            web: true,
            xtask: true,
            ci: true,
            release: true,
            docs_checks: true,
            impacted_crates: BTreeSet::new(),
        }
    }

    /// Serializes as deterministic JSON.
    pub fn to_json(&self) -> String {
        json!({
            "docs_only": self.docs_only,
            "full_ci": self.full_ci,
            "rust": self.rust,
            "kernel": self.kernel,
            "store": self.store,
            "migrations": self.migrations,
            "plugins": self.plugins,
            "server": self.server,
            "agent": self.agent,
            "web": self.web,
            "xtask": self.xtask,
            "ci": self.ci,
            "release": self.release,
            "docs_checks": self.docs_checks,
            "impacted_crates": self.impacted_crates.iter().collect::<Vec<_>>(),
        })
        .to_string()
    }

    /// Formats `key=value` lines suitable for `$GITHUB_OUTPUT`.
    pub fn to_github_outputs(&self) -> String {
        [
            ("docs_only", self.docs_only),
            ("full_ci", self.full_ci),
            ("rust", self.rust),
            ("kernel", self.kernel),
            ("store", self.store),
            ("migrations", self.migrations),
            ("plugins", self.plugins),
            ("server", self.server),
            ("agent", self.agent),
            ("web", self.web),
            ("xtask", self.xtask),
            ("ci", self.ci),
            ("release", self.release),
            ("docs_checks", self.docs_checks),
        ]
        .into_iter()
        .map(|(k, v)| format!("{k}={v}\n"))
        .collect()
    }
}

/// Loads `reverse_deps[crate] -> set of workspace crates depending on it` via `cargo metadata`.
pub fn load_reverse_deps(root: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err("cargo metadata failed".to_owned());
    }
    let meta: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid metadata JSON: {e}"))?;
    let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let pkgs = meta
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("cargo metadata missing packages")?;
    let names: BTreeSet<String> = pkgs
        .iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for pkg in pkgs {
        let Some(pkg_name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        rev.entry(pkg_name.to_owned()).or_default();
        if let Some(deps) = pkg.get("dependencies").and_then(Value::as_array) {
            for dep in deps {
                if let Some(dep_name) = dep.get("name").and_then(Value::as_str)
                    && names.contains(dep_name)
                {
                    rev.entry(dep_name.to_owned())
                        .or_default()
                        .insert(pkg_name.to_owned());
                }
            }
        }
    }
    Ok(rev)
}

fn expand_reverse_deps(
    seeds: &BTreeSet<String>,
    rev_deps: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut visited = seeds.clone();
    let mut queue: VecDeque<String> = seeds.iter().cloned().collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(dependents) = rev_deps.get(&cur) {
            for dep in dependents {
                if visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    visited
}

fn is_pure_doc(path: &str) -> bool {
    matches!(path, "LICENSE" | "LICENSE-MIT" | "NOTICE" | "TRADEMARKS.md") || path.ends_with(".md")
}

/// Classifies changed repository-relative paths using the workspace reverse-dependency map.
pub fn classify_paths(
    paths: &[String],
    rev_deps: &BTreeMap<String, BTreeSet<String>>,
) -> ChangePlan {
    if paths.is_empty() {
        return ChangePlan::full();
    }
    let mut plan = ChangePlan::default();
    let mut seeds = BTreeSet::new();
    let mut all_docs = true;

    for raw in paths {
        let path = raw.trim().replace('\\', "/");
        let path = path.trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        if !is_pure_doc(path) {
            all_docs = false;
        }
        if path == "docs/reference/exit-codes.md" || path == "docs/reference/cli.md" {
            plan.docs_checks = true;
            plan.rust = true;
            seeds.insert("corro".to_owned());
            continue;
        }
        if path == "docs/reference/refusal-codes.md" {
            plan.docs_checks = true;
            plan.rust = true;
            seeds.insert("corro-kernel".to_owned());
            continue;
        }
        if path.starts_with("docs/reference/") || path == "docs/reports/traceability.md" {
            plan.docs_checks = true;
            continue;
        }
        if matches!(
            path,
            "Cargo.toml"
                | "Cargo.lock"
                | "rust-toolchain.toml"
                | "deny.toml"
                | "clippy.toml"
                | "arch/layering.toml"
                | "arch/ci-dependencies.toml"
                | "arch/ci-plan.schema.json"
        ) || path.starts_with(".cargo/")
            || path.starts_with(".github/")
            || path.starts_with("arch/")
        {
            if path.starts_with(".github/") {
                plan.ci = true;
            }
            return ChangePlan::full();
        }
        if path.starts_with("release/") {
            plan.release = true;
            plan.plugins = true;
            continue;
        }
        if path.starts_with("web/") {
            plan.web = true;
            continue;
        }
        if path.starts_with("xtask/") {
            plan.xtask = true;
            plan.rust = true;
            seeds.insert("xtask".to_owned());
            continue;
        }
        if let Some(rest) = path.strip_prefix("crates/") {
            let crate_name = rest.split('/').next().unwrap_or("");
            if crate_name.is_empty() || !rev_deps.contains_key(crate_name) {
                return ChangePlan::full();
            }
            plan.rust = true;
            seeds.insert(crate_name.to_owned());
            if matches!(crate_name, "corro-engine-sca" | "corro-engine-static") {
                plan.plugins = true;
                seeds.insert("corro-plugin-host".to_owned());
                seeds.insert("corro".to_owned());
            }
            if crate_name == "corro-plugin-sdk" && rest.contains("/wit") {
                plan.plugins = true;
                seeds.insert("corro-engine-sca".to_owned());
                seeds.insert("corro-engine-static".to_owned());
                seeds.insert("corro-plugin-host".to_owned());
            }
            if rest.contains("/migrations/") || rest.ends_with(".sql") {
                plan.migrations = true;
                plan.store = true;
            }
            continue;
        }
        if is_pure_doc(path) {
            continue;
        }
        // Any unknown root file or script falls back safely to full CI.
        return ChangePlan::full();
    }

    plan.docs_only = all_docs;
    let impacted = expand_reverse_deps(&seeds, rev_deps);
    for c in &impacted {
        match c.as_str() {
            "corro-kernel" => plan.kernel = true,
            "corro-store"
            | "corro-store-sqlite"
            | "corro-store-postgres"
            | "corro-store-conformance" => plan.store = true,
            "corro-plugin-sdk"
            | "corro-plugin-host"
            | "corro-engine-sca"
            | "corro-engine-static" => plan.plugins = true,
            "corro-server" => plan.server = true,
            "corro-agent" => plan.agent = true,
            "xtask" => plan.xtask = true,
            _ => {}
        }
    }
    plan.impacted_crates = impacted;
    plan
}

/// Computes changed paths via `git diff --name-only <base> <head>`, or reads `--files-file`.
pub fn run_cli(root: &Path, args: &[&str]) -> Result<ChangePlan, String> {
    let mut base: Option<String> = None;
    let mut head: Option<String> = None;
    let mut files_file: Option<String> = None;
    let mut github_output: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--base" => base = Some(iter.next().ok_or("--base needs a ref")?.to_string()),
            "--head" => head = Some(iter.next().ok_or("--head needs a ref")?.to_string()),
            "--files-file" => {
                files_file = Some(iter.next().ok_or("--files-file needs a path")?.to_string());
            }
            "--github-output" => {
                github_output = Some(
                    iter.next()
                        .ok_or("--github-output needs a path")?
                        .to_string(),
                );
            }
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    let rev_deps = load_reverse_deps(root).unwrap_or_default();
    let plan = if let Some(file) = files_file {
        let text = fs::read_to_string(&file).map_err(|e| format!("cannot read {file}: {e}"))?;
        let paths: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        classify_paths(&paths, &rev_deps)
    } else if let (Some(b), Some(h)) = (base, head) {
        let out = Command::new("git")
            .current_dir(root)
            .args(["diff", "--name-only", &b, &h])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let paths: Vec<String> = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect();
                classify_paths(&paths, &rev_deps)
            }
            _ => ChangePlan::full(),
        }
    } else {
        ChangePlan::full()
    };

    if let Some(out_path) = github_output {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out_path)
            .map_err(|e| format!("cannot open {out_path}: {e}"))?;
        f.write_all(plan.to_github_outputs().as_bytes())
            .map_err(|e| format!("cannot write {out_path}: {e}"))?;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rev() -> BTreeMap<String, BTreeSet<String>> {
        let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        m.insert(
            "corro-model".to_owned(),
            ["corro-kernel", "corro-store"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
        m.insert(
            "corro-kernel".to_owned(),
            ["corro-server", "corro-agent"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
        m.insert(
            "corro-store".to_owned(),
            ["corro-server"].into_iter().map(str::to_owned).collect(),
        );
        m.insert("corro-server".to_owned(), BTreeSet::new());
        m.insert("corro-agent".to_owned(), BTreeSet::new());
        m.insert("corro-engine-static".to_owned(), BTreeSet::new());
        m
    }

    #[test]
    fn docs_only_web_only_and_reverse_deps() {
        let rev = sample_rev();
        let docs = classify_paths(&["README.md".to_owned()], &rev);
        assert!(docs.docs_only && !docs.rust && !docs.full_ci);

        let web = classify_paths(&["web/src/App.tsx".to_owned()], &rev);
        assert!(web.web && !web.rust && !web.server);

        let model = classify_paths(&["crates/corro-model/src/lib.rs".to_owned()], &rev);
        assert!(model.rust && model.kernel && model.store && model.server && model.agent);

        let mig = classify_paths(
            &["crates/corro-store/migrations/0006_p5_hardening.sql".to_owned()],
            &rev,
        );
        assert!(mig.migrations && mig.store && mig.server && !mig.agent);
    }

    #[test]
    fn ambiguous_empty_or_root_files_trigger_full_ci() {
        let rev = sample_rev();
        assert!(classify_paths(&[], &rev).full_ci);
        assert!(classify_paths(&["Cargo.lock".to_owned()], &rev).full_ci);
        assert!(classify_paths(&[".github/workflows/ci.yml".to_owned()], &rev).full_ci);
        assert!(classify_paths(&["scripts/unknown.sh".to_owned()], &rev).full_ci);
    }
}
