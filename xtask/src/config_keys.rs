//! Configuration-surface budget (R-12): the number of keys in
//! `crates/corro-config/corro.reference.toml` may not exceed
//! `[budget] config_keys` in `arch/layering.toml`. corro-config's unit tests
//! keep the reference file equal to the keys its parser accepts.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// The reference configuration, relative to the workspace root.
pub const REFERENCE: &str = "crates/corro-config/corro.reference.toml";

/// Tables whose keys are user-chosen names; their entries count once, as `<table>.*`.
pub const NAMED_TABLES: &[&str] = &["profiles"];

/// The dotted leaf keys of a configuration, with named tables collapsed to `<table>.*`.
pub fn keys(table: &toml::Table) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    collect(table, "", &mut out);
    out
}

fn collect(table: &toml::Table, prefix: &str, out: &mut BTreeSet<String>) {
    for (key, value) in table {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            toml::Value::Table(inner) if NAMED_TABLES.contains(&path.as_str()) => {
                for entry in inner.values() {
                    if let toml::Value::Table(entry) = entry {
                        collect(entry, &format!("{path}.*"), out);
                    }
                }
            }
            toml::Value::Table(inner) => collect(inner, &path, out),
            _ => {
                out.insert(path);
            }
        }
    }
}

/// Reads `[budget] config_keys` from `arch/layering.toml`.
pub fn budget(root: &Path) -> Result<usize, String> {
    let path = root.join("arch").join("layering.toml");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let policy: toml::Table = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    policy
        .get("budget")
        .and_then(|b| b.get("config_keys"))
        .and_then(toml::Value::as_integer)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "arch/layering.toml has no [budget] config_keys".to_owned())
}

/// Counts the reference configuration's keys; an error names the overrun or the unreadable file.
pub fn check(root: &Path, budget: usize) -> Result<usize, String> {
    let path = root.join(REFERENCE);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let table: toml::Table = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let count = keys(&table).len();
    if count > budget {
        Err(format!(
            "{REFERENCE} has {count} configuration keys, over the budget of {budget}"
        ))
    } else {
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_tables_count_once_and_arrays_are_leaves() {
        let table: toml::Table = "a = 1\n[b]\nc = [1, 2]\n[b.d]\ne = 1\n\
             [profiles.one]\nx = 1\n[profiles.two]\nx = 2\ny = 3\n"
            .parse()
            .unwrap();
        let found: Vec<String> = keys(&table).into_iter().collect();
        assert_eq!(found, ["a", "b.c", "b.d.e", "profiles.*.x", "profiles.*.y"]);
    }
}
