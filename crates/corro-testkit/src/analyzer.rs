//! A fake analyzer for pipeline and CLI tests.
//!
//! It reads a small, well-defined subset of the lockfile formats the real
//! analyzer understands, so tests can drive the pipeline with real directories
//! before (and independently of) the sandboxed component:
//!
//! - `Cargo.lock`: `[[package]]` blocks with `name`, `version`, `source` and `checksum`;
//! - `package-lock.json` and `npm-shrinkwrap.json` (lockfile version 2 or 3): `packages`;
//! - `requirements*.txt`: `name==version` lines; other requirement lines are `unpinned-version`;
//! - `go.mod`: `require` lines and blocks;
//! - `Cargo.toml`, `package.json` and `pyproject.toml` without a lockfile beside them give
//!   `missing-lockfile`; a file that is not UTF-8 or not valid JSON gives `parse-error`.
//!
//! Each input byte costs one unit of fuel; a run that needs more fuel than it
//! was given ends with [`FakeOutcome::FuelExhausted`]. Locations are redacted
//! with [`corro_model::redact_url`], as the real analyzer does before its
//! output leaves the sandbox.

use std::collections::{BTreeMap, BTreeSet};

use corro_model::redact_url;
use corro_plugin_sdk::{
    AnalyzeOutput, Checksum, Component, CoverageGap, Ecosystem, GapReason, HashAlgorithm,
    InputFile, Origin,
};

/// Producer name of the fake analyzer.
pub const FAKE_PRODUCER: &str = "corro-fake-analyzer";
/// Producer version of the fake analyzer.
pub const FAKE_VERSION: &str = "0.0.0-test";

/// How a fake run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeOutcome {
    /// The analysis finished.
    Completed(AnalyzeOutput),
    /// The input needed more fuel than the run was given.
    FuelExhausted,
}

/// The fake analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeAnalyzer {
    fuel: u64,
}

impl Default for FakeAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct Merged {
    origin: Option<Origin>,
    locations: BTreeSet<String>,
    checksums: BTreeMap<String, BTreeSet<Checksum>>,
    lockfiles: BTreeSet<String>,
}

impl FakeAnalyzer {
    /// A fake with unlimited fuel.
    pub const fn new() -> Self {
        Self { fuel: u64::MAX }
    }

    /// A fake that runs out of fuel after `fuel` input bytes.
    pub const fn with_fuel(fuel: u64) -> Self {
        Self { fuel }
    }

    /// Analyses `files` (relative `/`-separated paths with their content).
    pub fn analyze(&self, files: &[InputFile]) -> FakeOutcome {
        let needed: u64 = files.iter().map(|file| file.bytes.len() as u64).sum();
        if needed > self.fuel {
            return FakeOutcome::FuelExhausted;
        }
        let paths: BTreeSet<&str> = files.iter().map(|file| file.path.as_str()).collect();
        let mut components: BTreeMap<(Ecosystem, String, Option<String>), Merged> = BTreeMap::new();
        let mut gaps = BTreeSet::new();
        for file in files {
            let name = file.path.rsplit('/').next().unwrap_or(&file.path);
            let dir = file.path.strip_suffix(name).unwrap_or("");
            let Ok(text) = std::str::from_utf8(&file.bytes) else {
                gaps.insert(gap(&file.path, GapReason::ParseError, "not UTF-8"));
                continue;
            };
            let mut add = |ecosystem, name: &str, version: Option<&str>, entry: Entry| {
                let merged = components
                    .entry((ecosystem, name.to_owned(), version.map(str::to_owned)))
                    .or_default();
                merged.origin = merged.origin.or(Some(entry.origin));
                merged
                    .locations
                    .extend(entry.location.map(|l| redact_url(&l)));
                merged
                    .checksums
                    .entry(file.path.clone())
                    .or_default()
                    .extend(entry.checksum);
                merged.lockfiles.insert(file.path.clone());
            };
            match name {
                "Cargo.lock" => cargo_lock(text, &mut add),
                "package-lock.json" | "npm-shrinkwrap.json" => {
                    if let Err((reason, detail)) = npm_lock(text, &mut add) {
                        gaps.insert(gap(&file.path, reason, detail));
                    }
                }
                "go.mod" => go_mod(text, &mut add),
                "Cargo.toml" => {
                    let locked =
                        ancestors(dir).any(|d| paths.contains(format!("{d}Cargo.lock").as_str()));
                    if !locked {
                        gaps.insert(gap(&file.path, GapReason::MissingLockfile, "no Cargo.lock"));
                    }
                }
                "package.json" => {
                    let locked = ["package-lock.json", "npm-shrinkwrap.json"]
                        .iter()
                        .any(|lock| paths.contains(format!("{dir}{lock}").as_str()));
                    if !locked {
                        gaps.insert(gap(
                            &file.path,
                            GapReason::MissingLockfile,
                            "no package-lock.json",
                        ));
                    }
                }
                "pyproject.toml" => {
                    let locked = ["poetry.lock", "uv.lock"]
                        .iter()
                        .any(|lock| paths.contains(format!("{dir}{lock}").as_str()));
                    if !locked {
                        gaps.insert(gap(
                            &file.path,
                            GapReason::MissingLockfile,
                            "no poetry.lock or uv.lock",
                        ));
                    }
                }
                other if other.starts_with("requirements") && other.ends_with(".txt") => {
                    for unpinned in requirements(text, &mut add) {
                        gaps.insert(gap(&file.path, GapReason::UnpinnedVersion, &unpinned));
                    }
                }
                _ => {}
            }
        }
        let components = components
            .into_iter()
            .map(|((ecosystem, name, version), merged)| {
                // INV-17: lockfiles that disagree on the checksum report none.
                let sets: BTreeSet<&BTreeSet<Checksum>> = merged
                    .checksums
                    .values()
                    .filter(|set| !set.is_empty())
                    .collect();
                let withheld = sets.len() > 1;
                let checksums = match (withheld, sets.into_iter().next()) {
                    (false, Some(set)) => set.iter().cloned().collect(),
                    _ => Vec::new(),
                };
                Component {
                    ecosystem,
                    name,
                    version,
                    origin: merged.origin.unwrap_or(Origin::Registry),
                    locations: merged.locations.into_iter().collect(),
                    checksums,
                    checksum_withheld: withheld,
                    lockfiles: merged.lockfiles.into_iter().collect(),
                }
            })
            .collect();
        FakeOutcome::Completed(AnalyzeOutput {
            components,
            edges: Vec::new(),
            gaps: gaps.into_iter().collect(),
        })
    }
}

struct Entry {
    origin: Origin,
    location: Option<String>,
    checksum: Option<Checksum>,
}

fn gap(path: &str, reason: GapReason, detail: &str) -> CoverageGap {
    CoverageGap {
        path: path.to_owned(),
        reason,
        detail: detail.to_owned(),
    }
}

/// `dir` (with a trailing `/`, or empty for the root) and each of its parents.
fn ancestors(dir: &str) -> impl Iterator<Item = String> + '_ {
    let mut current = Some(dir.to_owned());
    std::iter::from_fn(move || {
        let this = current.take()?;
        if !this.is_empty() {
            let trimmed = this.trim_end_matches('/');
            current = Some(match trimmed.rfind('/') {
                Some(index) => trimmed[..=index].to_owned(),
                None => String::new(),
            });
        }
        Some(this)
    })
}

fn quoted(line: &str, key: &str) -> Option<String> {
    let rest = line
        .strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    Some(rest.strip_prefix('"')?.strip_suffix('"')?.to_owned())
}

fn cargo_lock(text: &str, add: &mut impl FnMut(Ecosystem, &str, Option<&str>, Entry)) {
    let mut blocks: Vec<BTreeMap<&str, String>> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line == "[[package]]" {
            blocks.push(BTreeMap::new());
            continue;
        }
        let Some(block) = blocks.last_mut() else {
            continue;
        };
        for key in ["name", "version", "source", "checksum"] {
            if let Some(value) = quoted(line, key) {
                block.insert(key, value);
            }
        }
    }
    for block in blocks {
        let Some(name) = block.get("name") else {
            continue;
        };
        let source = block.get("source");
        let origin = match source.map(String::as_str) {
            Some(s) if s.starts_with("git+") => Origin::Git,
            Some(_) => Origin::Registry,
            None => Origin::Path,
        };
        let checksum = block.get("checksum").map(|value| Checksum {
            algorithm: HashAlgorithm::Sha256,
            value: value.clone(),
        });
        add(
            Ecosystem::Cargo,
            name,
            block.get("version").map(String::as_str),
            Entry {
                origin,
                location: source.cloned(),
                checksum,
            },
        );
    }
}

fn npm_lock(
    text: &str,
    add: &mut impl FnMut(Ecosystem, &str, Option<&str>, Entry),
) -> Result<(), (GapReason, &'static str)> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| (GapReason::ParseError, "not valid JSON"))?;
    let version = value["lockfileVersion"].as_u64().unwrap_or(0);
    if version < 2 {
        return Err((GapReason::UnsupportedFormat, "lockfile version 1"));
    }
    let Some(packages) = value["packages"].as_object() else {
        return Err((GapReason::ParseError, "no packages"));
    };
    for (key, package) in packages {
        let Some(index) = key.rfind("node_modules/") else {
            continue;
        };
        let name = &key[index + "node_modules/".len()..];
        add(
            Ecosystem::Npm,
            name,
            package["version"].as_str(),
            Entry {
                origin: Origin::Registry,
                location: package["resolved"].as_str().map(str::to_owned),
                checksum: None,
            },
        );
    }
    Ok(())
}

fn go_mod(text: &str, add: &mut impl FnMut(Ecosystem, &str, Option<&str>, Entry)) {
    let mut in_block = false;
    for line in text.lines().map(str::trim) {
        let requirement = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            line
        } else if line == "require (" {
            in_block = true;
            continue;
        } else if let Some(rest) = line.strip_prefix("require ") {
            rest
        } else {
            continue;
        };
        let mut parts = requirement.split_whitespace();
        if let (Some(module), Some(version)) = (parts.next(), parts.next()) {
            add(
                Ecosystem::Go,
                module,
                Some(version),
                Entry {
                    origin: Origin::Registry,
                    location: None,
                    checksum: None,
                },
            );
        }
    }
}

/// PEP 503 normalisation: lowercase, runs of `-`, `_` and `.` become `-`.
fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut separator = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
        } else {
            if separator && !out.is_empty() {
                out.push('-');
            }
            separator = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// Adds pinned requirements and returns the unpinned ones.
fn requirements(
    text: &str,
    add: &mut impl FnMut(Ecosystem, &str, Option<&str>, Entry),
) -> Vec<String> {
    let mut unpinned = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        match line.split_once("==") {
            Some((name, version)) if !version.trim().is_empty() => add(
                Ecosystem::PyPi,
                &pep503(name.trim()),
                Some(version.trim()),
                Entry {
                    origin: Origin::Registry,
                    location: None,
                    checksum: None,
                },
            ),
            _ => unpinned.push(line.to_owned()),
        }
    }
    unpinned
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, text: &str) -> InputFile {
        InputFile {
            path: path.to_owned(),
            bytes: text.as_bytes().to_vec(),
        }
    }

    fn completed(outcome: FakeOutcome) -> AnalyzeOutput {
        match outcome {
            FakeOutcome::Completed(output) => output,
            FakeOutcome::FuelExhausted => panic!("unexpected fuel exhaustion"),
        }
    }

    #[test]
    fn reads_the_supported_subset() {
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"ab\"\n";
        let npm = r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0","resolved":"https://user:secret@registry.example/left-pad.tgz"}}}"#;
        let output = completed(FakeAnalyzer::new().analyze(&[
            file("Cargo.lock", lock),
            file("Cargo.toml", "[package]"),
            file("web/package-lock.json", npm),
            file("web/package.json", "{}"),
            file("py/requirements.txt", "Django==4.2.0\nflask>=2\n"),
            file("py/pyproject.toml", ""),
        ]));
        let names: Vec<&str> = output.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["serde", "left-pad", "django"]);
        assert!(!output.components[1].locations[0].contains("secret"));
        let reasons: Vec<(&str, GapReason)> = output
            .gaps
            .iter()
            .map(|g| (g.path.as_str(), g.reason))
            .collect();
        assert_eq!(
            reasons,
            [
                ("py/pyproject.toml", GapReason::MissingLockfile),
                ("py/requirements.txt", GapReason::UnpinnedVersion),
            ]
        );
    }

    #[test]
    fn fuel_is_counted_in_input_bytes() {
        let files = [file("go.mod", "require example.com/m v1.0.0\n")];
        assert!(matches!(
            FakeAnalyzer::with_fuel(3).analyze(&files),
            FakeOutcome::FuelExhausted
        ));
        let output = completed(FakeAnalyzer::new().analyze(&files));
        assert_eq!(output.components[0].version.as_deref(), Some("v1.0.0"));
    }

    #[test]
    fn missing_lockfiles_and_bad_json_are_gaps() {
        let output = completed(
            FakeAnalyzer::new()
                .analyze(&[file("a/Cargo.toml", ""), file("b/package-lock.json", "{")]),
        );
        let reasons: Vec<GapReason> = output.gaps.iter().map(|g| g.reason).collect();
        assert_eq!(reasons, [GapReason::MissingLockfile, GapReason::ParseError]);
    }
}
