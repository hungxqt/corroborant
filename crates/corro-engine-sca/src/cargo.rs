//! `Cargo.lock` (versions 1 to 4) and `Cargo.toml`.

use corro_plugin_sdk::{Ecosystem, GapReason, HashAlgorithm, Origin};
use toml::{Table, Value};

use crate::checksum;
use crate::inventory::{LockResult, Occurrence};
use crate::manifest::ManifestInfo;
use crate::redact;

/// A `[[package]]` entry, before resolution.
struct Package {
    name: String,
    version: String,
    source: Option<String>,
    dependencies: Vec<String>,
    occurrence: usize,
}

pub(crate) fn parse_lock(path: &str, bytes: &[u8]) -> LockResult {
    let table = match crate::text::toml_table(bytes) {
        Ok(table) => table,
        Err(detail) => return LockResult::failed(path, GapReason::ParseError, detail),
    };
    match table.get("version") {
        None => {}
        Some(Value::Integer(3 | 4)) => {}
        Some(Value::Integer(version)) => {
            return LockResult::failed(
                path,
                GapReason::UnsupportedFormat,
                format!("Cargo.lock version {version} is not supported"),
            );
        }
        Some(_) => {
            return LockResult::failed(path, GapReason::ParseError, "`version` is not an integer");
        }
    }

    // Lockfiles before version 2 keep checksums in `[metadata]`.
    let legacy_checksums = match table.get("metadata") {
        None => None,
        Some(Value::Table(metadata)) => Some(metadata),
        Some(_) => {
            return LockResult::failed(path, GapReason::ParseError, "`metadata` is not a table");
        }
    };

    let mut entries: Vec<&Table> = Vec::new();
    // The oldest lockfiles hold the root package in `[root]`.
    if let Some(root) = table.get("root") {
        match root {
            Value::Table(root) => entries.push(root),
            _ => return LockResult::failed(path, GapReason::ParseError, "`root` is not a table"),
        }
    }
    match table.get("package") {
        None => {}
        Some(Value::Array(packages)) => {
            for (index, package) in packages.iter().enumerate() {
                match package {
                    Value::Table(package) => entries.push(package),
                    _ => {
                        return LockResult::failed(
                            path,
                            GapReason::ParseError,
                            format!("package entry {} is not a table", index + 1),
                        );
                    }
                }
            }
        }
        Some(_) => {
            return LockResult::failed(path, GapReason::ParseError, "`package` is not an array");
        }
    }

    let mut result = LockResult::default();
    let mut packages = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let entry_number = index + 1;
        let (Some(name), Some(version)) = (string(entry, "name"), string(entry, "version")) else {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package entry {entry_number} has no name or version"),
            );
            continue;
        };
        if name.is_empty() || version.is_empty() {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package entry {entry_number} has an empty name or version"),
            );
            continue;
        }
        let source = match entry.get("source") {
            None => None,
            Some(Value::String(source)) => Some(source.clone()),
            Some(_) => {
                result.gap(
                    path,
                    GapReason::ParseError,
                    format!("package `{name}` has a source that is not a string"),
                );
                continue;
            }
        };
        let (origin, location) = classify_source(source.as_deref());
        let mut occurrence = Occurrence::new(
            Ecosystem::Cargo,
            name.to_owned(),
            Some(version.to_owned()),
            origin,
            path,
        );
        occurrence.location = location;

        let declared = match entry.get("checksum") {
            Some(Value::String(value)) => Some(value.as_str()),
            Some(_) => {
                result.gap(
                    path,
                    GapReason::ParseError,
                    format!("package `{name}` has a checksum that is not a string"),
                );
                None
            }
            None => legacy_checksums.and_then(|metadata| {
                let source = source.as_deref()?;
                match metadata.get(&format!("checksum {name} {version} ({source})")) {
                    Some(Value::String(value)) => Some(value.as_str()),
                    _ => None,
                }
            }),
        };
        if let Some(value) = declared.filter(|value| *value != "<none>") {
            match checksum::hex(HashAlgorithm::Sha256, value) {
                Ok(checksum) => {
                    occurrence.checksums.insert(checksum);
                }
                Err(checksum::Malformed) => result.gap(
                    path,
                    GapReason::ParseError,
                    format!("package `{name}` has an invalid checksum"),
                ),
            }
        }

        let dependencies = match entry.get("dependencies") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect(),
            Some(_) => {
                result.gap(
                    path,
                    GapReason::ParseError,
                    format!("package `{name}` has dependencies that are not an array"),
                );
                Vec::new()
            }
        };
        if source.is_none() {
            result.member_names.push(name.to_owned());
        }
        let index = result.push(occurrence);
        packages.push(Package {
            name: name.to_owned(),
            version: version.to_owned(),
            source,
            dependencies,
            occurrence: index,
        });
    }

    for package in &packages {
        for reference in &package.dependencies {
            if let Some(child) = resolve(&packages, reference) {
                result.edges.push((package.occurrence, child));
            }
        }
    }
    result
}

/// Resolves `name`, `name version` or `name version (source)`; ambiguous references give none.
fn resolve(packages: &[Package], reference: &str) -> Option<usize> {
    let mut parts = reference.splitn(3, ' ');
    let name = parts.next()?;
    let version = parts.next();
    let source = parts
        .next()
        .and_then(|rest| rest.strip_prefix('(')?.strip_suffix(')'));
    let mut candidates = packages.iter().filter(|package| {
        package.name == name
            && version.is_none_or(|version| package.version == version)
            && source.is_none_or(|source| package.source.as_deref() == Some(source))
    });
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first.occurrence)
}

fn classify_source(source: Option<&str>) -> (Origin, Option<String>) {
    let Some(source) = source else {
        return (Origin::Path, None);
    };
    if let Some(url) = source.strip_prefix("registry+") {
        (Origin::Registry, Some(redact::location(url)))
    } else if let Some(url) = source.strip_prefix("sparse+") {
        (Origin::Registry, Some(redact::location(url)))
    } else if let Some(url) = source.strip_prefix("git+") {
        (Origin::Git, Some(redact::location(url)))
    } else {
        (Origin::Url, Some(redact::location(source)))
    }
}

fn string<'a>(table: &'a Table, key: &str) -> Option<&'a str> {
    table.get(key).and_then(Value::as_str)
}

const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
];

pub(crate) fn parse_manifest(bytes: &[u8]) -> Result<ManifestInfo, String> {
    let table = crate::text::toml_table(bytes)?;
    let has_dependencies = |table: &Table| {
        DEPENDENCY_TABLES.iter().any(|key| {
            table
                .get(*key)
                .and_then(Value::as_table)
                .is_some_and(|deps| !deps.is_empty())
        })
    };
    let mut needs_lock = has_dependencies(&table);
    if let Some(targets) = table.get("target").and_then(Value::as_table) {
        needs_lock |= targets
            .values()
            .filter_map(Value::as_table)
            .any(has_dependencies);
    }
    if let Some(workspace) = table.get("workspace").and_then(Value::as_table) {
        needs_lock |= workspace
            .get("dependencies")
            .and_then(Value::as_table)
            .is_some_and(|deps| !deps.is_empty());
    }
    let name = table
        .get("package")
        .and_then(Value::as_table)
        .and_then(|package| string(package, "name"))
        .map(str::to_owned);
    Ok(ManifestInfo { needs_lock, name })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    #[test]
    fn version_4_with_workspace_registry_and_git_packages() {
        let lock = format!(
            r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "tool 0.2.0", "tool 0.3.0 (git+https://user:tok@example.com/tool?rev=abc#abc)"]

[[package]]
name = "serde"
version = "1.0.200"
source = "{CRATES_IO}"
checksum = "{sum}"

[[package]]
name = "tool"
version = "0.2.0"
source = "sparse+https://index.crates.io/"

[[package]]
name = "tool"
version = "0.3.0"
source = "git+https://user:tok@example.com/tool?rev=abc#abc"
"#,
            sum = "ab".repeat(32)
        );
        let result = parse_lock("Cargo.lock", lock.as_bytes());
        assert!(result.gaps.is_empty(), "{:?}", result.gaps);
        assert_eq!(result.occurrences.len(), 4);
        assert_eq!(result.member_names, vec!["app"]);
        let git = &result.occurrences[3];
        assert_eq!(git.origin, Origin::Git);
        assert_eq!(git.location.as_deref(), Some("https://example.com/tool"));
        assert_eq!(result.edges, vec![(0, 1), (0, 2), (0, 3)]);
        assert_eq!(result.occurrences[1].checksums.len(), 1);
    }

    #[test]
    fn version_1_reads_checksums_from_metadata() {
        let lock = format!(
            r#"[[package]]
name = "app"
version = "0.1.0"
dependencies = ["libc 0.2.150 ({CRATES_IO})"]

[[package]]
name = "libc"
version = "0.2.150"
source = "{CRATES_IO}"

[metadata]
"checksum libc 0.2.150 ({CRATES_IO})" = "{sum}"
"#,
            sum = "cd".repeat(32)
        );
        let result = parse_lock("Cargo.lock", lock.as_bytes());
        assert!(result.gaps.is_empty(), "{:?}", result.gaps);
        assert_eq!(result.occurrences[1].checksums.len(), 1);
        assert_eq!(result.edges, vec![(0, 1)]);
    }

    #[test]
    fn unknown_versions_and_bad_checksums_are_gaps() {
        let result = parse_lock("Cargo.lock", b"version = 9\n");
        assert_eq!(result.gaps[0].reason, GapReason::UnsupportedFormat);

        let lock = format!(
            "version = 3\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"zz\"\n"
        );
        let result = parse_lock("Cargo.lock", lock.as_bytes());
        assert_eq!(result.occurrences.len(), 1);
        assert!(result.occurrences[0].checksums.is_empty());
        assert_eq!(result.gaps[0].reason, GapReason::ParseError);

        let result = parse_lock("Cargo.lock", b"[[package]]\nname = 1\n");
        assert_eq!(result.gaps[0].reason, GapReason::ParseError);
        assert!(result.occurrences.is_empty());
    }

    #[test]
    fn manifests_need_a_lock_only_when_they_declare_dependencies() {
        let plain = parse_manifest(b"[package]\nname = \"a\"\n").expect("parses");
        assert!(!plain.needs_lock);
        assert_eq!(plain.name.as_deref(), Some("a"));
        let with_target = parse_manifest(
            b"[package]\nname = \"a\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
        )
        .expect("parses");
        assert!(with_target.needs_lock);
        let workspace = parse_manifest(
            b"[workspace]\nmembers = [\"a\"]\n[workspace.dependencies]\nserde = \"1\"\n",
        )
        .expect("parses");
        assert!(workspace.needs_lock);
        assert_eq!(workspace.name, None);
        assert!(parse_manifest(b"[package\n").is_err());
    }
}
