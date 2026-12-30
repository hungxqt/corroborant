//! Architecture lint: internal dependency layering, licence labels and the
//! product-binary budget (R-19). The policy lives in `arch/layering.toml`;
//! this module is its only interpreter.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

/// A crate manifest found in the workspace.
#[derive(Debug, Clone)]
pub struct CrateManifest {
    /// Directory relative to the workspace root, `/`-separated.
    pub dir: String,
    /// The parsed `Cargo.toml`.
    pub manifest: toml::Table,
    /// Number of binary targets.
    pub binaries: usize,
}

/// Everything the lint reads.
#[derive(Debug, Clone)]
pub struct Workspace {
    /// The root `Cargo.toml`.
    pub root_manifest: toml::Table,
    /// `arch/layering.toml`.
    pub policy: toml::Table,
    /// Member crates, sorted by directory.
    pub crates: Vec<CrateManifest>,
}

/// One rule violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A file could not be read or parsed.
    Unreadable {
        /// Path.
        path: String,
        /// Error text.
        detail: String,
    },
    /// A member manifest has no `package.name`.
    MissingName {
        /// Directory.
        dir: String,
    },
    /// A crate is missing from the policy.
    UnlistedCrate {
        /// Crate name.
        name: String,
    },
    /// An internal dependency the policy does not allow.
    ForbiddenEdge {
        /// Depending crate.
        from: String,
        /// Dependency.
        to: String,
        /// Manifest section.
        section: String,
    },
    /// An external dependency the policy forbids.
    ForbiddenExternal {
        /// Depending crate.
        from: String,
        /// Dependency.
        dependency: String,
    },
    /// The crate's licence label differs from the policy.
    WrongLicence {
        /// Crate name.
        name: String,
        /// Required label.
        expected: String,
        /// Label found.
        found: String,
    },
    /// A cycle among normal and build dependencies.
    Cycle {
        /// The crates on the cycle.
        path: Vec<String>,
    },
    /// Too many product binaries.
    BinaryBudget {
        /// Binaries found.
        found: usize,
        /// Budget.
        budget: usize,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, detail } => write!(f, "cannot read {path}: {detail}"),
            Self::MissingName { dir } => write!(f, "{dir}/Cargo.toml has no package.name"),
            Self::UnlistedCrate { name } => {
                write!(f, "crate {name} is not listed in arch/layering.toml")
            }
            Self::ForbiddenEdge { from, to, section } => {
                write!(f, "{from} may not depend on {to} ({section})")
            }
            Self::ForbiddenExternal { from, dependency } => {
                write!(f, "{from} may not depend on external crate {dependency}")
            }
            Self::WrongLicence {
                name,
                expected,
                found,
            } => write!(f, "{name} has licence {found:?}, expected {expected:?}"),
            Self::Cycle { path } => write!(f, "dependency cycle: {}", path.join(" -> ")),
            Self::BinaryBudget { found, budget } => {
                write!(f, "{found} product binaries exceed the budget of {budget}")
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CratePolicy {
    licence: String,
    deps: BTreeSet<String>,
    dev: BTreeSet<String>,
    forbid: BTreeSet<String>,
    product: bool,
}

/// Reads the workspace rooted at `root`.
pub fn load(root: &Path) -> Result<Workspace, Violation> {
    let root_manifest = read_toml(&root.join("Cargo.toml"))?;
    let policy = read_toml(&root.join("arch").join("layering.toml"))?;
    let mut crates = Vec::new();
    for member in members(&root_manifest) {
        for dir in expand_member(root, &member)? {
            let path = root.join(&dir);
            let manifest = read_toml(&path.join("Cargo.toml"))?;
            let binaries = count_binaries(&path, &manifest);
            crates.push(CrateManifest {
                dir,
                manifest,
                binaries,
            });
        }
    }
    crates.sort_by(|a, b| a.dir.cmp(&b.dir));
    Ok(Workspace {
        root_manifest,
        policy,
        crates,
    })
}

/// Checks every rule and returns all violations, sorted by their text.
pub fn check(workspace: &Workspace) -> Vec<Violation> {
    let policies = crate_policies(&workspace.policy);
    let workspace_licence = workspace
        .root_manifest
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("license"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned);
    let mut violations = Vec::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut product_binaries = 0;

    for krate in &workspace.crates {
        let Some(name) = package_str(&krate.manifest, "name") else {
            violations.push(Violation::MissingName {
                dir: krate.dir.clone(),
            });
            continue;
        };
        let Some(rules) = policies.get(&name) else {
            violations.push(Violation::UnlistedCrate { name });
            continue;
        };
        if rules.product {
            product_binaries += krate.binaries;
        }
        let found = licence(&krate.manifest, workspace_licence.as_deref());
        if found.as_deref() != Some(rules.licence.as_str()) {
            violations.push(Violation::WrongLicence {
                name: name.clone(),
                expected: rules.licence.clone(),
                found: found.unwrap_or_default(),
            });
        }
        for section in ["dependencies", "build-dependencies", "dev-dependencies"] {
            let is_dev = section == "dev-dependencies";
            for dependency in dependency_names(&krate.manifest, section) {
                if is_internal(&dependency) {
                    let allowed = rules.deps.contains(&dependency)
                        || (is_dev && rules.dev.contains(&dependency));
                    if !allowed {
                        violations.push(Violation::ForbiddenEdge {
                            from: name.clone(),
                            to: dependency.clone(),
                            section: section.to_owned(),
                        });
                    }
                    if !is_dev {
                        graph.entry(name.clone()).or_default().insert(dependency);
                    }
                } else if !is_dev && rules.forbid.contains(&dependency) {
                    violations.push(Violation::ForbiddenExternal {
                        from: name.clone(),
                        dependency,
                    });
                }
            }
        }
    }
    if let Some(path) = find_cycle(&graph) {
        violations.push(Violation::Cycle { path });
    }
    let budget = workspace
        .policy
        .get("budget")
        .and_then(|b| b.get("product_binaries"))
        .and_then(toml::Value::as_integer)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    if product_binaries > budget {
        violations.push(Violation::BinaryBudget {
            found: product_binaries,
            budget,
        });
    }
    violations.sort_by_key(ToString::to_string);
    violations
}

fn read_toml(path: &Path) -> Result<toml::Table, Violation> {
    let unreadable = |detail: String| Violation::Unreadable {
        path: path.display().to_string(),
        detail,
    };
    let text = fs::read_to_string(path).map_err(|e| unreadable(e.to_string()))?;
    text.parse::<toml::Table>()
        .map_err(|e| unreadable(e.to_string()))
}

fn members(root_manifest: &toml::Table) -> Vec<String> {
    root_manifest
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn expand_member(root: &Path, member: &str) -> Result<Vec<String>, Violation> {
    let Some(parent) = member.strip_suffix("/*") else {
        return Ok(vec![member.to_owned()]);
    };
    let dir = root.join(parent);
    let unreadable = |detail: String| Violation::Unreadable {
        path: dir.display().to_string(),
        detail,
    };
    let entries = fs::read_dir(&dir).map_err(|e| unreadable(e.to_string()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| unreadable(e.to_string()))?;
        if entry.path().join("Cargo.toml").is_file() {
            found.push(format!("{parent}/{}", entry.file_name().to_string_lossy()));
        }
    }
    found.sort();
    Ok(found)
}

fn count_binaries(dir: &Path, manifest: &toml::Table) -> usize {
    let declared = manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .map_or(0, Vec::len);
    if declared > 0 {
        declared
    } else {
        usize::from(dir.join("src").join("main.rs").is_file())
    }
}

fn crate_policies(policy: &toml::Table) -> BTreeMap<String, CratePolicy> {
    let mut out = BTreeMap::new();
    let Some(crates) = policy.get("crate").and_then(toml::Value::as_table) else {
        return out;
    };
    for (name, rules) in crates {
        let list = |key: &str| -> BTreeSet<String> {
            rules
                .get(key)
                .and_then(toml::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let entry = CratePolicy {
            licence: rules
                .get("licence")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            deps: list("deps"),
            dev: list("dev"),
            forbid: list("forbid"),
            product: rules
                .get("product")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false),
        };
        out.insert(name.clone(), entry);
    }
    out
}

fn package_str(manifest: &toml::Table, key: &str) -> Option<String> {
    manifest
        .get("package")?
        .get(key)?
        .as_str()
        .map(str::to_owned)
}

fn licence(manifest: &toml::Table, workspace_licence: Option<&str>) -> Option<String> {
    match manifest.get("package")?.get("license")? {
        toml::Value::String(text) => Some(text.clone()),
        toml::Value::Table(table)
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) =>
        {
            workspace_licence.map(str::to_owned)
        }
        _ => None,
    }
}

fn dependency_names(manifest: &toml::Table, section: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    collect_names(manifest.get(section), &mut names);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            collect_names(target.get(section), &mut names);
        }
    }
    names
}

fn collect_names(table: Option<&toml::Value>, names: &mut BTreeSet<String>) {
    let Some(table) = table.and_then(toml::Value::as_table) else {
        return;
    };
    for (key, value) in table {
        let name = value
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(key.as_str());
        names.insert(name.to_owned());
    }
}

fn is_internal(name: &str) -> bool {
    name == "corro" || name.starts_with("corro-")
}

fn find_cycle(graph: &BTreeMap<String, BTreeSet<String>>) -> Option<Vec<String>> {
    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        stack: &mut Vec<String>,
        done: &mut BTreeSet<String>,
    ) -> Option<Vec<String>> {
        if let Some(start) = stack.iter().position(|n| n == node) {
            let mut cycle = stack[start..].to_vec();
            cycle.push(node.to_owned());
            return Some(cycle);
        }
        if done.contains(node) {
            return None;
        }
        stack.push(node.to_owned());
        if let Some(children) = graph.get(node) {
            for child in children {
                if let Some(cycle) = visit(child, graph, stack, done) {
                    return Some(cycle);
                }
            }
        }
        stack.pop();
        done.insert(node.to_owned());
        None
    }

    let mut done = BTreeSet::new();
    for node in graph.keys() {
        let mut stack = Vec::new();
        if let Some(cycle) = visit(node, graph, &mut stack, &mut done) {
            return Some(cycle);
        }
    }
    None
}
