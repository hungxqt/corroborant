//! Migration checks: the per-backend budget (R-19) and frozen migrations
//! (plan §3.3). A backend keeps its migrations in `crates/<backend>/migrations/`
//! as `NNNN_<name>.sql`; `FROZEN.sha256` there lists `<sha256 hex>  <file>`
//! for every released migration, which may never change again.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Name of the frozen-migration list in each migrations directory.
pub const FROZEN_FILE: &str = "FROZEN.sha256";

/// Migration files per backend: crate directory (`crates/<name>`) to sorted file names.
pub fn migration_files(root: &Path) -> Result<BTreeMap<String, Vec<String>>, String> {
    let crates = root.join("crates");
    let mut found = BTreeMap::new();
    let entries = fs::read_dir(&crates).map_err(|e| format!("{}: {e}", crates.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let dir = entry.path().join("migrations");
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        for file in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let name = file
                .map_err(|e| e.to_string())?
                .file_name()
                .to_string_lossy()
                .into_owned();
            if name.ends_with(".sql") {
                files.push(name);
            }
        }
        files.sort();
        found.insert(
            format!("crates/{}", entry.file_name().to_string_lossy()),
            files,
        );
    }
    Ok(found)
}

/// Checks that no backend has more migrations than `budget`.
pub fn check_budget(files: &BTreeMap<String, Vec<String>>, budget: usize) -> Vec<String> {
    files
        .iter()
        .filter(|(_, names)| names.len() > budget)
        .map(|(backend, names)| {
            format!(
                "{backend} has {} migrations, over the budget of {budget}",
                names.len()
            )
        })
        .collect()
}

/// Reads `[budget] migrations_per_backend` from `arch/layering.toml`.
pub fn budget(root: &Path) -> Result<usize, String> {
    let path = root.join("arch").join("layering.toml");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let policy: toml::Table = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    policy
        .get("budget")
        .and_then(|b| b.get("migrations_per_backend"))
        .and_then(toml::Value::as_integer)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "arch/layering.toml has no [budget] migrations_per_backend".to_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Parses a frozen list; returns `(file, hex)` pairs or the first malformed line.
pub fn parse_frozen(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut entries = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let malformed = || format!("line {}: expected `<sha256 hex>  <file>`", number + 1);
        let (hex, file) = line.split_once("  ").ok_or_else(malformed)?;
        let valid_hex = hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid_hex || file.trim().is_empty() {
            return Err(malformed());
        }
        entries.push((file.trim().to_owned(), hex.to_owned()));
    }
    Ok(entries)
}

/// Parses `[workspace.package] version = "X.Y.Z"` from `Cargo.toml`.
pub fn workspace_version(root: &Path) -> Result<String, String> {
    let path = root.join("Cargo.toml");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let table: toml::Table = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    table
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "Cargo.toml has no [workspace.package] version".to_owned())
}

fn parse_semver3(text: &str) -> Option<(u64, u64, u64)> {
    let core = text.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Checks R-20 backfill headers (`-- corro:backfill expires=<version>`) across all migrations (F22).
pub fn check_backfills(
    root: &Path,
    files: &BTreeMap<String, Vec<String>>,
    current_version: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(current) = parse_semver3(current_version) else {
        problems.push(format!(
            "cannot parse workspace version {current_version:?} for R-20 backfill check"
        ));
        return problems;
    };
    for (backend, names) in files {
        let dir = root.join(backend).join("migrations");
        for file in names {
            let path = dir.join(file);
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) => {
                    problems.push(format!("{backend}/migrations/{file}: {error}"));
                    continue;
                }
            };
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("-- corro:backfill expires=") {
                    let expires = rest.trim();
                    match parse_semver3(expires) {
                        Some(exp) if current > exp => problems.push(format!(
                            "{backend}/migrations/{file} backfill expired at {expires} (workspace is {current_version})"
                        )),
                        Some(_) => {}
                        None => problems.push(format!(
                            "{backend}/migrations/{file} has malformed backfill header: {line}"
                        )),
                    }
                }
            }
        }
    }
    problems
}

/// Checks every backend's frozen list against the files on disk.
pub fn check_frozen(root: &Path, files: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut problems = Vec::new();
    for backend in files.keys() {
        let dir = root.join(backend).join("migrations");
        let list = dir.join(FROZEN_FILE);
        let text = match fs::read_to_string(&list) {
            Ok(text) => text,
            Err(error) => {
                problems.push(format!("{backend}/migrations/{FROZEN_FILE}: {error}"));
                continue;
            }
        };
        let entries = match parse_frozen(&text) {
            Ok(entries) => entries,
            Err(error) => {
                problems.push(format!("{backend}/migrations/{FROZEN_FILE}: {error}"));
                continue;
            }
        };
        for (file, expected) in entries {
            match fs::read(dir.join(&file)) {
                Ok(bytes) if sha256_hex(&bytes) == expected => {}
                Ok(_) => problems.push(format!(
                    "{backend}/migrations/{file} changed after it was frozen"
                )),
                Err(error) => problems.push(format!("{backend}/migrations/{file}: {error}")),
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_lists_parse_and_reject_malformed_lines() {
        let hex = "a".repeat(64);
        let text = format!("# released migrations\n\n{hex}  0001_p0.sql\n");
        assert_eq!(
            parse_frozen(&text),
            Ok(vec![("0001_p0.sql".to_owned(), hex.clone())])
        );
        assert!(parse_frozen(&format!("{hex} 0001_p0.sql")).is_err());
        assert!(parse_frozen("abc  0001_p0.sql").is_err());
        assert!(parse_frozen(&format!("{}  x.sql", "A".repeat(64))).is_err());
    }

    #[test]
    fn the_budget_counts_files_per_backend() {
        let mut files = BTreeMap::new();
        files.insert("crates/a".to_owned(), vec!["0001.sql".to_owned(); 3]);
        files.insert("crates/b".to_owned(), vec!["0001.sql".to_owned()]);
        assert_eq!(
            check_budget(&files, 2),
            ["crates/a has 3 migrations, over the budget of 2"]
        );
        assert!(check_budget(&files, 3).is_empty());
    }

    #[test]
    fn a_changed_frozen_file_is_reported() {
        let root = std::env::temp_dir().join(format!("corro-xtask-frozen-{}", std::process::id()));
        let dir = root.join("crates").join("backend").join("migrations");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("0001_a.sql"), "CREATE TABLE a (x INTEGER);").unwrap();
        let hex = sha256_hex(b"CREATE TABLE a (x INTEGER);");
        fs::write(dir.join(FROZEN_FILE), format!("{hex}  0001_a.sql\n")).unwrap();
        let files = migration_files(&root).unwrap();
        assert!(check_frozen(&root, &files).is_empty());
        fs::write(
            dir.join("0001_a.sql"),
            "CREATE TABLE a (x INTEGER, y INTEGER);",
        )
        .unwrap();
        assert_eq!(
            check_frozen(&root, &files),
            ["crates/backend/migrations/0001_a.sql changed after it was frozen"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn expired_backfill_headers_are_reported() {
        let root =
            std::env::temp_dir().join(format!("corro-xtask-backfill-{}", std::process::id()));
        let dir = root.join("crates").join("backend").join("migrations");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("0001_bf.sql"),
            "-- corro:backfill expires=0.1.0\nSELECT 1;\n",
        )
        .unwrap();
        let files = migration_files(&root).unwrap();
        assert!(check_backfills(&root, &files, "0.1.0").is_empty());
        assert_eq!(
            check_backfills(&root, &files, "0.2.0"),
            [
                "crates/backend/migrations/0001_bf.sql backfill expired at 0.1.0 (workspace is 0.2.0)"
            ]
        );
        fs::write(
            dir.join("0001_bf.sql"),
            "-- corro:backfill expires=not-a-version\nSELECT 1;\n",
        )
        .unwrap();
        assert_eq!(check_backfills(&root, &files, "0.1.0").len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }
}
