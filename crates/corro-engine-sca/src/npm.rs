//! `package-lock.json` and `npm-shrinkwrap.json` (lockfile versions 2 and 3), and
//! `package.json`.

use std::collections::BTreeMap;

use corro_plugin_sdk::{Ecosystem, GapReason, Origin};
use serde_json::{Map, Value};

use crate::checksum;
use crate::inventory::{LockResult, Occurrence};
use crate::manifest::ManifestInfo;
use crate::paths;
use crate::redact;

const DEPENDENCY_FIELDS: [&str; 4] = [
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "devDependencies",
];

/// How a `packages` key resolves.
enum Entry<'a> {
    /// A real package, with its occurrence index.
    Package(usize, &'a Map<String, Value>),
    /// A symlink to another key (`link: true`), as a key relative to the lockfile.
    Link(String),
}

pub(crate) fn parse_lock(path: &str, bytes: &[u8]) -> LockResult {
    let document = match crate::text::json_value(bytes) {
        Ok(document) => document,
        Err(detail) => return LockResult::failed(path, GapReason::ParseError, detail),
    };
    let Some(document) = document.as_object() else {
        return LockResult::failed(
            path,
            GapReason::ParseError,
            "the lockfile is not a JSON object",
        );
    };
    match document.get("lockfileVersion").and_then(Value::as_u64) {
        Some(2 | 3) => {}
        Some(1) => {
            return LockResult::failed(
                path,
                GapReason::UnsupportedFormat,
                "lockfileVersion 1 is not supported; npm 7 or later writes version 2 or 3",
            );
        }
        Some(version) => {
            return LockResult::failed(
                path,
                GapReason::UnsupportedFormat,
                format!("lockfileVersion {version} is not supported"),
            );
        }
        None => {
            return LockResult::failed(
                path,
                GapReason::UnsupportedFormat,
                "lockfileVersion is missing or not a number",
            );
        }
    }
    let Some(packages) = document.get("packages").and_then(Value::as_object) else {
        return LockResult::failed(
            path,
            GapReason::ParseError,
            "the lockfile has no `packages` object",
        );
    };

    let lock_dir = paths::parent_dir(path);
    let mut result = LockResult::default();
    let mut entries: BTreeMap<&str, Entry<'_>> = BTreeMap::new();
    // Sorted explicitly: the JSON map keeps file order when a dependent enables that feature.
    let mut sorted: Vec<(&str, &Value)> = packages.iter().map(|(k, v)| (k.as_str(), v)).collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
    for (key, entry) in sorted {
        let Some(entry) = entry.as_object() else {
            result.gap(
                path,
                GapReason::ParseError,
                format!("packages entry `{key}` is not an object"),
            );
            continue;
        };
        let local = !paths::has_segment(key, "node_modules");
        if local && let Some(dir) = paths::join(lock_dir, key) {
            result.member_dirs.push(dir);
        }
        if entry.get("link").and_then(Value::as_bool) == Some(true) {
            if let Some(target) = entry.get("resolved").and_then(Value::as_str)
                && let Some(target_key) = paths::join("", target)
            {
                if let Some(dir) = paths::join(lock_dir, &target_key) {
                    result.member_dirs.push(dir);
                }
                entries.insert(key, Entry::Link(target_key));
            }
            continue;
        }
        let name = match entry.get("name").and_then(Value::as_str) {
            Some(name) => Some(name.to_owned()),
            None if key.is_empty() => document
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            None => key
                .rsplit_once("node_modules/")
                .map(|(_, name)| name.to_owned()),
        };
        let Some(name) = name.filter(|name| !name.is_empty()) else {
            // An unnamed project root or workspace folder has no package identity.
            continue;
        };
        let version = entry
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let resolved = entry.get("resolved").and_then(Value::as_str);
        let (origin, location) = if local {
            (Origin::Path, None)
        } else {
            classify_resolved(resolved)
        };
        if version.is_none() && origin != Origin::Path {
            result.gap(
                path,
                GapReason::ParseError,
                format!("packages entry `{key}` has no version"),
            );
            continue;
        }
        let mut occurrence = Occurrence::new(Ecosystem::Npm, name, version, origin, path);
        occurrence.location = location;
        if let Some(integrity) = entry.get("integrity") {
            match integrity.as_str().map(checksum::sri) {
                Some(Ok(checksums)) => occurrence.checksums.extend(checksums),
                _ => result.gap(
                    path,
                    GapReason::ParseError,
                    format!("packages entry `{key}` has an invalid integrity value"),
                ),
            }
        }
        let index = result.push(occurrence);
        entries.insert(key, Entry::Package(index, entry));
    }

    let mut edges = Vec::new();
    for (key, entry) in &entries {
        let Entry::Package(parent, fields) = entry else {
            continue;
        };
        for field in DEPENDENCY_FIELDS {
            let Some(dependencies) = fields.get(field).and_then(Value::as_object) else {
                continue;
            };
            for name in dependencies.keys() {
                if let Some(child) = resolve(&entries, key, name) {
                    edges.push((*parent, child));
                }
            }
        }
    }
    result.edges = edges;
    result
}

/// Node's lookup: `<dir>/node_modules/<name>`, walking up from the depending package.
fn resolve(entries: &BTreeMap<&str, Entry<'_>>, from: &str, name: &str) -> Option<usize> {
    let mut dir = from;
    loop {
        let candidate = if dir.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{dir}/node_modules/{name}")
        };
        if let Some(entry) = entries.get(candidate.as_str()) {
            return follow(entries, entry);
        }
        if dir.is_empty() {
            return None;
        }
        dir = paths::parent_dir(dir);
    }
}

/// Follows links to the package they point at; a link chain longer than a few hops is malformed.
fn follow(entries: &BTreeMap<&str, Entry<'_>>, entry: &Entry<'_>) -> Option<usize> {
    let mut current = entry;
    for _ in 0..8 {
        match current {
            Entry::Package(index, _) => return Some(*index),
            Entry::Link(target) => current = entries.get(target.as_str())?,
        }
    }
    None
}

fn classify_resolved(resolved: Option<&str>) -> (Origin, Option<String>) {
    let Some(resolved) = resolved else {
        // Bundled packages and lockfiles written without `resolved` still come from the registry.
        return (Origin::Registry, None);
    };
    let location = Some(redact::location(resolved));
    let git = ["git+", "git:", "github:", "gitlab:", "bitbucket:"];
    if git.iter().any(|prefix| resolved.starts_with(prefix)) {
        (Origin::Git, location)
    } else if resolved.starts_with("file:") {
        (Origin::Path, location)
    } else if resolved.starts_with("https://") || resolved.starts_with("http://") {
        // Registry tarballs live under `<registry>/<name>/-/<file>.tgz`.
        let path = resolved.split_once("://").map_or("", |(_, rest)| rest);
        if path.contains("/-/") {
            (Origin::Registry, location)
        } else {
            (Origin::Url, location)
        }
    } else {
        (Origin::Url, location)
    }
}

pub(crate) fn parse_manifest(bytes: &[u8]) -> Result<ManifestInfo, String> {
    let document = crate::text::json_value(bytes)?;
    let Some(document) = document.as_object() else {
        return Err("package.json is not a JSON object".to_owned());
    };
    let declares_dependencies = DEPENDENCY_FIELDS.iter().any(|field| {
        document
            .get(*field)
            .and_then(Value::as_object)
            .is_some_and(|dependencies| !dependencies.is_empty())
    });
    let declares_workspaces = match document.get("workspaces") {
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(fields)) => fields
            .get("packages")
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty()),
        _ => false,
    };
    Ok(ManifestInfo {
        needs_lock: declares_dependencies || declares_workspaces,
        name: document
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTEGRITY: &str = "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=";

    #[test]
    fn resolves_nested_scoped_linked_and_aliased_packages() {
        let lock = format!(
            r#"{{
  "name": "web", "lockfileVersion": 3,
  "packages": {{
    "": {{ "name": "web", "version": "1.0.0", "dependencies": {{ "a": "^1", "@s/b": "^2", "lib": "*", "alias": "npm:real@^3" }} }},
    "node_modules/a": {{ "version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{INTEGRITY}", "dependencies": {{ "@s/b": "^1" }} }},
    "node_modules/a/node_modules/@s/b": {{ "version": "1.5.0", "resolved": "https://registry.npmjs.org/@s/b/-/b-1.5.0.tgz" }},
    "node_modules/@s/b": {{ "version": "2.0.0", "resolved": "https://registry.npmjs.org/@s/b/-/b-2.0.0.tgz" }},
    "node_modules/alias": {{ "name": "real", "version": "3.1.0", "resolved": "https://registry.npmjs.org/real/-/real-3.1.0.tgz" }},
    "node_modules/lib": {{ "resolved": "packages/lib", "link": true }},
    "packages/lib": {{ "name": "lib", "version": "0.1.0", "dependencies": {{ "a": "^1" }} }}
  }}
}}"#
        );
        let result = parse_lock("web/package-lock.json", lock.as_bytes());
        assert!(result.gaps.is_empty(), "{:?}", result.gaps);
        let names: Vec<_> = result
            .occurrences
            .iter()
            .map(|o| format!("{}@{}", o.name, o.version.as_deref().unwrap_or("-")))
            .collect();
        assert_eq!(
            names,
            [
                "web@1.0.0",
                "@s/b@2.0.0",
                "a@1.0.0",
                "@s/b@1.5.0",
                "real@3.1.0",
                "lib@0.1.0"
            ]
        );
        let mut edges = result.edges.clone();
        edges.sort_unstable();
        // web -> a, @s/b 2, lib, real; a -> nested @s/b 1.5; lib -> a.
        assert_eq!(edges, vec![(0, 1), (0, 2), (0, 4), (0, 5), (2, 3), (5, 2)]);
        assert_eq!(
            result.member_dirs,
            vec!["web", "web/packages/lib", "web/packages/lib"]
        );
        assert_eq!(result.occurrences[2].checksums.len(), 1);
    }

    #[test]
    fn version_1_is_unsupported_and_bad_integrity_is_a_gap() {
        let result = parse_lock(
            "package-lock.json",
            br#"{"lockfileVersion": 1, "dependencies": {}}"#,
        );
        assert_eq!(result.gaps[0].reason, GapReason::UnsupportedFormat);
        let result = parse_lock(
            "package-lock.json",
            br#"{"lockfileVersion": 2, "packages": {"node_modules/x": {"version": "1.0.0", "integrity": "sha512-@@"}}}"#,
        );
        assert_eq!(result.occurrences.len(), 1);
        assert_eq!(result.gaps[0].reason, GapReason::ParseError);
    }

    #[test]
    fn classifies_resolved_locations() {
        assert_eq!(classify_resolved(None).0, Origin::Registry);
        assert_eq!(
            classify_resolved(Some("git+ssh://git@github.com/o/r.git#abc")),
            (Origin::Git, Some("git+ssh://github.com/o/r.git".to_owned()))
        );
        assert_eq!(
            classify_resolved(Some("https://example.com/x.tgz")).0,
            Origin::Url
        );
        assert_eq!(classify_resolved(Some("file:../x")).0, Origin::Path);
    }

    #[test]
    fn manifests_need_a_lock_for_dependencies_or_workspaces() {
        assert!(
            !parse_manifest(br#"{"name": "x"}"#)
                .expect("parses")
                .needs_lock
        );
        assert!(
            parse_manifest(br#"{"devDependencies": {"a": "1"}}"#)
                .expect("parses")
                .needs_lock
        );
        assert!(
            parse_manifest(br#"{"workspaces": ["packages/*"]}"#)
                .expect("parses")
                .needs_lock
        );
        assert!(parse_manifest(b"[]").is_err());
    }
}
