//! `poetry.lock`, `uv.lock`, `requirements*.txt` and `pyproject.toml`.

use std::collections::BTreeMap;

use corro_plugin_sdk::{Ecosystem, GapReason, Origin};
use toml::{Table, Value};

use crate::checksum;
use crate::inventory::{LockResult, Occurrence};
use crate::manifest::ManifestInfo;
use crate::paths;
use crate::redact;

/// A package name normalised as in PEP 503: lowercase, runs of `-`, `_` and `.` become `-`.
pub(crate) fn normalise_name(name: &str) -> String {
    let mut normalised = String::with_capacity(name.len());
    let mut separator = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
            continue;
        }
        if separator && !normalised.is_empty() {
            normalised.push('-');
        }
        separator = false;
        normalised.push(c.to_ascii_lowercase());
    }
    normalised
}

fn string<'a>(table: &'a Table, key: &str) -> Option<&'a str> {
    table.get(key).and_then(Value::as_str)
}

fn tables(value: Option<&Value>) -> impl Iterator<Item = &Table> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
}

/// Adds `<algorithm>:<hex>` values to an occurrence; returns false when one is malformed.
fn add_hashes<'a>(occurrence: &mut Occurrence, hashes: impl Iterator<Item = &'a str>) -> bool {
    let mut valid = true;
    for hash in hashes {
        match checksum::prefixed_hex(hash) {
            Ok(Some(checksum)) => {
                occurrence.checksums.insert(checksum);
            }
            Ok(None) => {}
            Err(checksum::Malformed) => valid = false,
        }
    }
    valid
}

/// Adds edges from `parent` to every package named `name` (several versions can be locked for
/// different environment markers).
fn edges_by_name(
    result: &mut LockResult,
    by_name: &BTreeMap<String, Vec<usize>>,
    parent: usize,
    name: &str,
) {
    if let Some(children) = by_name.get(&normalise_name(name)) {
        for &child in children {
            result.edges.push((parent, child));
        }
    }
}

pub(crate) fn parse_poetry_lock(path: &str, bytes: &[u8]) -> LockResult {
    let table = match crate::text::toml_table(bytes) {
        Ok(table) => table,
        Err(detail) => return LockResult::failed(path, GapReason::ParseError, detail),
    };
    let Some(metadata) = table.get("metadata").and_then(Value::as_table) else {
        return LockResult::failed(
            path,
            GapReason::UnsupportedFormat,
            "poetry.lock has no [metadata] table",
        );
    };
    // `lock-version` appeared with format 1.0; older lockfiles use the 1.x layout.
    let lock_version = match metadata.get("lock-version") {
        None => "1.0",
        Some(Value::String(version)) => version.as_str(),
        Some(_) => {
            return LockResult::failed(
                path,
                GapReason::ParseError,
                "`lock-version` is not a string",
            );
        }
    };
    let major = lock_version.split('.').next().unwrap_or_default();
    if !matches!(major, "1" | "2") {
        let shown = if lock_version.len() <= 16
            && lock_version
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
        {
            lock_version
        } else {
            "(unrecognised)"
        };
        return LockResult::failed(
            path,
            GapReason::UnsupportedFormat,
            format!("poetry.lock lock-version {shown} is not supported"),
        );
    }
    let legacy_files = metadata.get("files").and_then(Value::as_table);

    let mut result = LockResult::default();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut packages = Vec::new();
    for (index, package) in tables(table.get("package")).enumerate() {
        let (Some(name), Some(version)) = (string(package, "name"), string(package, "version"))
        else {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package entry {} has no name or version", index + 1),
            );
            continue;
        };
        let source = package.get("source").and_then(Value::as_table);
        let origin = match source.and_then(|source| string(source, "type")) {
            Some("git") => Origin::Git,
            Some("directory" | "file") => Origin::Path,
            Some("url") => Origin::Url,
            _ => Origin::Registry,
        };
        let normalised = normalise_name(name);
        let mut occurrence = Occurrence::new(
            Ecosystem::PyPi,
            normalised.clone(),
            Some(version.trim().to_owned()),
            origin,
            path,
        );
        occurrence.location = source
            .and_then(|source| string(source, "url"))
            .map(redact::location);
        let hashes: Vec<&str> = tables(package.get("files"))
            .filter_map(|file| string(file, "hash"))
            .collect();
        if !add_hashes(&mut occurrence, hashes.into_iter()) {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package `{normalised}` has an invalid hash"),
            );
        }
        let index = result.push(occurrence);
        by_name.entry(normalised.clone()).or_default().push(index);
        packages.push((index, package, normalised));
    }

    // Format 1.x keeps hashes in `[metadata.files]`, keyed by name only; they are attached only
    // when exactly one locked package has that name.
    if let Some(files) = legacy_files {
        for (name, entries) in files {
            let normalised = normalise_name(name);
            let Some(&[index]) = by_name.get(&normalised).map(Vec::as_slice) else {
                continue;
            };
            let hashes: Vec<&str> = tables(Some(entries))
                .filter_map(|file| string(file, "hash"))
                .collect();
            if !add_hashes(&mut result.occurrences[index], hashes.into_iter()) {
                result.gap(
                    path,
                    GapReason::ParseError,
                    format!("package `{normalised}` has an invalid hash"),
                );
            }
        }
    }

    for (index, package, _) in &packages {
        if let Some(dependencies) = package.get("dependencies").and_then(Value::as_table) {
            for name in dependencies.keys() {
                edges_by_name(&mut result, &by_name, *index, name);
            }
        }
    }
    result
}

/// The origin, location and (for local packages) the directory of a `uv.lock` source table.
fn uv_source(source: Option<&Table>) -> (Origin, Option<String>, Option<String>) {
    let Some(source) = source else {
        return (Origin::Registry, None, None);
    };
    for (key, origin) in [
        ("registry", Origin::Registry),
        ("git", Origin::Git),
        ("url", Origin::Url),
        ("editable", Origin::Path),
        ("virtual", Origin::Path),
        ("directory", Origin::Path),
        ("path", Origin::Path),
    ] {
        if let Some(value) = string(source, key) {
            let dir = matches!(key, "editable" | "virtual" | "directory").then(|| value.to_owned());
            return (origin, Some(redact::location(value)), dir);
        }
    }
    (Origin::Registry, None, None)
}

pub(crate) fn parse_uv_lock(path: &str, bytes: &[u8]) -> LockResult {
    let table = match crate::text::toml_table(bytes) {
        Ok(table) => table,
        Err(detail) => return LockResult::failed(path, GapReason::ParseError, detail),
    };
    match table.get("version") {
        Some(Value::Integer(1)) => {}
        Some(Value::Integer(version)) => {
            return LockResult::failed(
                path,
                GapReason::UnsupportedFormat,
                format!("uv.lock version {version} is not supported"),
            );
        }
        _ => {
            return LockResult::failed(
                path,
                GapReason::UnsupportedFormat,
                "uv.lock has no integer `version`",
            );
        }
    }

    let lock_dir = paths::parent_dir(path);
    let mut result = LockResult::default();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut packages = Vec::new();
    for (index, package) in tables(table.get("package")).enumerate() {
        let Some(name) = string(package, "name") else {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package entry {} has no name", index + 1),
            );
            continue;
        };
        let normalised = normalise_name(name);
        let source = package.get("source").and_then(Value::as_table);
        let (origin, location, dir) = uv_source(source);
        let version = string(package, "version").map(|version| version.trim().to_owned());
        if version.is_none() && origin != Origin::Path {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package `{normalised}` has no version"),
            );
            continue;
        }
        if let Some(dir) = dir.and_then(|dir| paths::join(lock_dir, &dir)) {
            result.member_dirs.push(dir);
        }
        let mut occurrence =
            Occurrence::new(Ecosystem::PyPi, normalised.clone(), version, origin, path);
        occurrence.location = location;
        let sdist = package
            .get("sdist")
            .and_then(Value::as_table)
            .and_then(|sdist| string(sdist, "hash"));
        let wheels = tables(package.get("wheels")).filter_map(|wheel| string(wheel, "hash"));
        if !add_hashes(&mut occurrence, sdist.into_iter().chain(wheels)) {
            result.gap(
                path,
                GapReason::ParseError,
                format!("package `{normalised}` has an invalid hash"),
            );
        }
        let index = result.push(occurrence);
        by_name.entry(normalised).or_default().push(index);
        packages.push((index, package));
    }

    for (parent, package) in &packages {
        let mut references: Vec<&Table> = tables(package.get("dependencies")).collect();
        for group in ["optional-dependencies", "dev-dependencies"] {
            if let Some(groups) = package.get(group).and_then(Value::as_table) {
                for members in groups.values() {
                    references.extend(tables(Some(members)));
                }
            }
        }
        for reference in references {
            let Some(name) = string(reference, "name") else {
                continue;
            };
            let Some(candidates) = by_name.get(&normalise_name(name)) else {
                continue;
            };
            let version = string(reference, "version");
            let source = reference
                .get("source")
                .and_then(Value::as_table)
                .map(|s| uv_source(Some(s)));
            for &child in candidates {
                let candidate = &result.occurrences[child];
                let version_ok = version.is_none_or(|v| candidate.version.as_deref() == Some(v));
                let source_ok = source.as_ref().is_none_or(|(origin, location, _)| {
                    candidate.origin == *origin && candidate.location == *location
                });
                if version_ok && source_ok {
                    result.edges.push((*parent, child));
                }
            }
        }
    }
    result
}

/// What a `requirements*.txt` file contributed, with the files it includes.
pub(crate) struct Requirements {
    pub(crate) result: LockResult,
    /// `(line, path relative to the scan root or None when it leaves the root)`.
    pub(crate) includes: Vec<(usize, String, Option<String>)>,
}

pub(crate) fn parse_requirements(path: &str, bytes: &[u8]) -> Requirements {
    let mut parsed = Requirements {
        result: LockResult::default(),
        includes: Vec::new(),
    };
    let text = match crate::text::utf8(bytes) {
        Ok(text) => text,
        Err(detail) => {
            parsed.result.gap(path, GapReason::ParseError, detail);
            return parsed;
        }
    };
    let dir = paths::parent_dir(path);
    for (number, line) in logical_lines(text) {
        let line = strip_comment(&line);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('-') {
            option_line(path, dir, number, line, &mut parsed);
        } else {
            requirement_line(path, number, line, &mut parsed.result);
        }
    }
    parsed
}

/// Joins `\`-continued lines; yields the 1-based number of each logical line's first line.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, line) in text.lines().enumerate() {
        let (start, mut joined) = current.take().unwrap_or((index + 1, String::new()));
        match line.strip_suffix('\\') {
            Some(head) => {
                joined.push_str(head);
                joined.push(' ');
                current = Some((start, joined));
            }
            None => {
                joined.push_str(line);
                lines.push((start, joined));
            }
        }
    }
    lines.extend(current);
    lines
}

/// pip treats `#` at the start of a line, or after whitespace, as the start of a comment.
fn strip_comment(line: &str) -> String {
    let mut previous_is_space = true;
    for (index, c) in line.char_indices() {
        if c == '#' && previous_is_space {
            return line[..index].to_owned();
        }
        previous_is_space = c.is_whitespace();
    }
    line.to_owned()
}

fn option_line(path: &str, dir: &str, number: usize, line: &str, parsed: &mut Requirements) {
    let (flag, value) = split_option(line);
    match flag {
        "-r" | "--requirement" => {
            if value.is_empty() {
                parsed.result.gap(
                    path,
                    GapReason::ParseError,
                    format!("line {number}: `{flag}` has no file"),
                );
            } else if value.contains("://") {
                parsed.result.gap(
                    path,
                    GapReason::MissingLockfile,
                    format!("line {number}: a requirements file included by URL was not analysed"),
                );
            } else {
                parsed
                    .includes
                    .push((number, value.to_owned(), paths::join(dir, value)));
            }
        }
        "-e" | "--editable" => parsed.result.gap(
            path,
            GapReason::UnpinnedVersion,
            format!("line {number}: an editable requirement is not pinned to a version"),
        ),
        // Constraints restrict versions without adding requirements; index and build options do
        // not change what is installed.
        _ => {}
    }
}

/// `-r file`, `-rfile`, `--requirement file` or `--requirement=file`.
fn split_option(line: &str) -> (&str, &str) {
    if let Some(rest) = line.strip_prefix("--") {
        let end = rest
            .find(|c: char| c == '=' || c.is_whitespace())
            .map_or(line.len(), |index| index + 2);
        let flag = &line[..end];
        let value = line[end..].trim_start_matches('=').trim();
        return (flag, value);
    }
    if line.len() >= 2 && line.is_char_boundary(2) {
        let (flag, value) = line.split_at(2);
        return (flag, value.trim());
    }
    (line, "")
}

fn requirement_line(path: &str, number: usize, line: &str, result: &mut LockResult) {
    // Per-requirement options (`--hash`, `--config-settings`, ...) start at the first ` --`.
    let options_start = line
        .char_indices()
        .find(|&(index, c)| c.is_whitespace() && line[index + c.len_utf8()..].starts_with("--"))
        .map(|(index, c)| (index, index + c.len_utf8()));
    let (spec, options) = match options_start {
        Some((spec_end, options_begin)) => (&line[..spec_end], &line[options_begin..]),
        None => (line, ""),
    };
    let spec = spec
        .split_once(';')
        .map_or(spec, |(requirement, _markers)| requirement)
        .trim();

    let name_end = spec
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(spec.len());
    let name = &spec[..name_end];
    let starts_alphanumeric = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    if !starts_alphanumeric || spec.contains("://") || spec.starts_with(['.', '/']) {
        let reason = if spec.contains("://") || spec.starts_with(['.', '/']) || spec.contains(" @ ")
        {
            GapReason::UnpinnedVersion
        } else {
            GapReason::ParseError
        };
        let detail = match reason {
            GapReason::UnpinnedVersion => {
                format!("line {number}: a URL or path requirement is not pinned to a version")
            }
            _ => format!("line {number}: the requirement cannot be parsed"),
        };
        result.gap(path, reason, detail);
        return;
    }
    let normalised = normalise_name(name);
    let mut rest = spec[name_end..].trim_start();
    if let Some(after) = rest.strip_prefix('[') {
        let Some((_, after_extras)) = after.split_once(']') else {
            result.gap(
                path,
                GapReason::ParseError,
                format!("line {number}: unterminated extras for `{normalised}`"),
            );
            return;
        };
        rest = after_extras.trim_start();
    }
    if rest.starts_with('@') {
        result.gap(
            path,
            GapReason::UnpinnedVersion,
            format!("line {number}: `{normalised}` refers to a URL, not a pinned version"),
        );
        return;
    }
    let rest = rest
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
        .unwrap_or(rest)
        .trim();
    let Some(version) = pinned_version(rest) else {
        result.gap(
            path,
            GapReason::UnpinnedVersion,
            format!("line {number}: `{normalised}` is not pinned with `==`"),
        );
        return;
    };
    let mut occurrence = Occurrence::new(
        Ecosystem::PyPi,
        normalised.clone(),
        Some(version.to_owned()),
        Origin::Registry,
        path,
    );
    let mut hashes = Vec::new();
    let mut tokens = options.split_whitespace();
    while let Some(token) = tokens.next() {
        if let Some(value) = token.strip_prefix("--hash=") {
            hashes.push(value);
        } else if token == "--hash" {
            hashes.extend(tokens.next());
        }
    }
    if !add_hashes(&mut occurrence, hashes.into_iter()) {
        result.gap(
            path,
            GapReason::ParseError,
            format!("line {number}: invalid --hash for `{normalised}`"),
        );
    }
    result.push(occurrence);
}

/// The version of a single `==` or `===` clause, without wildcards.
fn pinned_version(specifier: &str) -> Option<&str> {
    if specifier.contains(',') {
        return None;
    }
    let version = specifier
        .strip_prefix("===")
        .or_else(|| specifier.strip_prefix("=="))?
        .trim();
    let valid = !version.is_empty()
        && !version.ends_with(".*")
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '!' | '+' | '-' | '_'));
    valid.then_some(version)
}

const POETRY_DEPENDENCY_TABLES: [&str; 2] = ["dependencies", "dev-dependencies"];

pub(crate) fn parse_pyproject(bytes: &[u8]) -> Result<ManifestInfo, String> {
    let table = crate::text::toml_table(bytes)?;
    let non_empty = |value: Option<&Value>| match value {
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Table(fields)) => !fields.is_empty(),
        _ => false,
    };
    let project = table.get("project").and_then(Value::as_table);
    let mut needs_lock = project.is_some_and(|project| {
        non_empty(project.get("dependencies"))
            || project
                .get("optional-dependencies")
                .and_then(Value::as_table)
                .is_some_and(|groups| groups.values().any(|group| non_empty(Some(group))))
            || project
                .get("dynamic")
                .and_then(Value::as_array)
                .is_some_and(|fields| fields.iter().any(|f| f.as_str() == Some("dependencies")))
    });
    needs_lock |= table
        .get("dependency-groups")
        .and_then(Value::as_table)
        .is_some_and(|groups| groups.values().any(|group| non_empty(Some(group))));
    if let Some(poetry) = table
        .get("tool")
        .and_then(Value::as_table)
        .and_then(|tool| tool.get("poetry"))
        .and_then(Value::as_table)
    {
        let declares = |dependencies: &Table| dependencies.keys().any(|name| name != "python");
        needs_lock |= POETRY_DEPENDENCY_TABLES
            .iter()
            .filter_map(|key| poetry.get(*key).and_then(Value::as_table))
            .any(declares);
        needs_lock |= poetry
            .get("group")
            .and_then(Value::as_table)
            .is_some_and(|groups| {
                groups
                    .values()
                    .filter_map(Value::as_table)
                    .filter_map(|group| group.get("dependencies").and_then(Value::as_table))
                    .any(declares)
            });
    }
    let name = project
        .and_then(|project| string(project, "name"))
        .map(normalise_name);
    Ok(ManifestInfo { needs_lock, name })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn names_are_normalised_as_in_pep_503() {
        assert_eq!(normalise_name("Foo.Bar__baz"), "foo-bar-baz");
        assert_eq!(normalise_name("requests"), "requests");
        assert_eq!(normalise_name("zope.interface"), "zope-interface");
    }

    #[test]
    fn poetry_lock_with_sources_hashes_and_dependencies() {
        let lock = format!(
            r#"[[package]]
name = "Requests"
version = "2.31.0"
files = [{{file = "requests-2.31.0.tar.gz", hash = "{SHA_A}"}}, {{file = "requests-2.31.0-py3-none-any.whl", hash = "{SHA_B}"}}]

[package.dependencies]
urllib3 = ">=1.21.1,<3"

[[package]]
name = "urllib3"
version = "2.2.1"
files = []

[[package]]
name = "internal"
version = "0.3.0"
files = []

[package.source]
type = "git"
url = "https://token@git.example.com/internal.git"
reference = "main"

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
content-hash = "x"
"#
        );
        let result = parse_poetry_lock("poetry.lock", lock.as_bytes());
        assert!(result.gaps.is_empty(), "{:?}", result.gaps);
        assert_eq!(result.occurrences[0].name, "requests");
        assert_eq!(result.occurrences[0].checksums.len(), 2);
        assert_eq!(result.occurrences[2].origin, Origin::Git);
        assert_eq!(
            result.occurrences[2].location.as_deref(),
            Some("https://git.example.com/internal.git")
        );
        assert_eq!(result.edges, vec![(0, 1)]);

        let unsupported = parse_poetry_lock("poetry.lock", b"[metadata]\nlock-version = \"3.0\"\n");
        assert_eq!(unsupported.gaps[0].reason, GapReason::UnsupportedFormat);
    }

    #[test]
    fn uv_lock_with_workspace_members_and_disambiguated_dependencies() {
        let lock = format!(
            r#"version = 1
requires-python = ">=3.11"

[[package]]
name = "app"
version = "0.1.0"
source = {{ editable = "." }}
dependencies = [{{ name = "numpy", version = "2.0.0", source = {{ registry = "https://pypi.org/simple" }} }}, {{ name = "lib" }}]

[package.dev-dependencies]
dev = [{{ name = "pytest" }}]

[[package]]
name = "lib"
source = {{ editable = "packages/lib" }}

[[package]]
name = "numpy"
version = "1.26.4"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://files.example/numpy-1.26.4.tar.gz", hash = "{SHA_A}" }}

[[package]]
name = "numpy"
version = "2.0.0"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{{ url = "https://files.example/numpy-2.0.0.whl", hash = "{SHA_B}" }}]

[[package]]
name = "pytest"
version = "8.0.0"
source = {{ registry = "https://pypi.org/simple" }}
"#
        );
        let result = parse_uv_lock("svc/uv.lock", lock.as_bytes());
        assert!(result.gaps.is_empty(), "{:?}", result.gaps);
        assert_eq!(result.member_dirs, vec!["svc", "svc/packages/lib"]);
        assert_eq!(result.occurrences[1].version, None);
        assert_eq!(result.edges, vec![(0, 3), (0, 1), (0, 4)]);

        let unsupported = parse_uv_lock("uv.lock", b"version = 2\n");
        assert_eq!(unsupported.gaps[0].reason, GapReason::UnsupportedFormat);
    }

    #[test]
    fn requirements_pins_hashes_includes_and_unpinned_lines() {
        let text = format!(
            "# comment\n--index-url https://user:pw@index.example/simple\nrequests==2.31.0 \\\n    --hash={SHA_A} \\\n    --hash {SHA_B}\nDjango[argon2] === 5.0.1 ; python_version >= \"3.10\"\nflask>=3\nnumpy==1.*\nlocalpkg @ https://user:pw@files.example/x.whl\n./vendor/pkg\n-e git+https://example.com/repo.git#egg=x\n-r base.txt\n-r ../../outside.txt\n-c constraints.txt\nurllib3==2.2.1#not-a-comment\n=bad\n"
        );
        let parsed = parse_requirements("svc/requirements.txt", text.as_bytes());
        let result = parsed.result;
        let pins: Vec<_> = result
            .occurrences
            .iter()
            .map(|o| (o.name.as_str(), o.version.as_deref(), o.checksums.len()))
            .collect();
        assert_eq!(
            pins,
            vec![
                ("requests", Some("2.31.0"), 2),
                ("django", Some("5.0.1"), 0),
            ]
        );
        let gaps: Vec<_> = result
            .gaps
            .iter()
            .map(|g| (g.reason, g.detail.as_str()))
            .collect();
        assert_eq!(
            gaps,
            vec![
                (
                    GapReason::UnpinnedVersion,
                    "line 7: `flask` is not pinned with `==`"
                ),
                (
                    GapReason::UnpinnedVersion,
                    "line 8: `numpy` is not pinned with `==`"
                ),
                (
                    GapReason::UnpinnedVersion,
                    "line 9: a URL or path requirement is not pinned to a version"
                ),
                (
                    GapReason::UnpinnedVersion,
                    "line 10: a URL or path requirement is not pinned to a version"
                ),
                (
                    GapReason::UnpinnedVersion,
                    "line 11: an editable requirement is not pinned to a version"
                ),
                (
                    GapReason::UnpinnedVersion,
                    "line 15: `urllib3` is not pinned with `==`"
                ),
                (
                    GapReason::ParseError,
                    "line 16: the requirement cannot be parsed"
                ),
            ]
        );
        assert!(gaps.iter().all(|(_, detail)| !detail.contains("pw")));
        assert_eq!(
            parsed.includes,
            vec![
                (12, "base.txt".to_owned(), Some("svc/base.txt".to_owned())),
                (13, "../../outside.txt".to_owned(), None),
            ]
        );
    }

    #[test]
    fn pyproject_declares_dependencies_in_several_places() {
        let plain = parse_pyproject(b"[tool.black]\nline-length = 100\n").expect("parses");
        assert!(!plain.needs_lock);
        let project =
            parse_pyproject(b"[project]\nname = \"My_App\"\ndependencies = [\"requests\"]\n")
                .expect("parses");
        assert!(project.needs_lock);
        assert_eq!(project.name.as_deref(), Some("my-app"));
        let poetry_python_only =
            parse_pyproject(b"[tool.poetry.dependencies]\npython = \"^3.11\"\n").expect("parses");
        assert!(!poetry_python_only.needs_lock);
        let poetry_group =
            parse_pyproject(b"[tool.poetry.group.dev.dependencies]\npytest = \"*\"\n")
                .expect("parses");
        assert!(poetry_group.needs_lock);
        let dynamic = parse_pyproject(b"[project]\nname = \"x\"\ndynamic = [\"dependencies\"]\n")
            .expect("parses");
        assert!(dynamic.needs_lock);
    }
}
