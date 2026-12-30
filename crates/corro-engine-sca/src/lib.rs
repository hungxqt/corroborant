//! First-party SCA analyzer: lockfile and manifest parsers (INV-14).
//!
//! Pure computation over `corro_plugin_sdk::InputFile` values. Compiled
//! natively for tests and, from milestone M5, to a `wasm32-wasip2` component
//! that only the plugin host runs.
//!
//! [`analyze`] reads `Cargo.lock`, `package-lock.json` and `npm-shrinkwrap.json`
//! (versions 2 and 3), `go.mod` with `go.sum`, `poetry.lock`, `uv.lock` and
//! `requirements*.txt`. It never guesses: a file it cannot read, a format version it does not
//! know, a requirement without an exact pin and a manifest that no lockfile covers each become
//! a coverage gap, and a checksum the lockfiles disagree on is withheld (INV-17).

use std::collections::{BTreeMap, BTreeSet};

use corro_plugin_sdk::{AnalyzeOutput, Ecosystem, GapReason, InputFile};

mod cargo;
mod checksum;
#[cfg(target_arch = "wasm32")]
mod component;
pub mod detect;
mod go;
mod inventory;
mod manifest;
mod npm;
mod paths;
mod python;
mod redact;
mod text;

use detect::ManifestKind;
use inventory::{Inventory, LockResult, gap};
use manifest::ManifestInfo;

/// Which manifests a lockfile can cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockFamily {
    Cargo,
    Npm,
    /// `poetry.lock` and `uv.lock`.
    PythonLock,
    /// `requirements*.txt`: covers a `pyproject.toml` in the same directory only.
    Requirements,
}

struct Lock {
    family: LockFamily,
    dir: String,
    member_dirs: Vec<String>,
    member_names: Vec<String>,
}

struct Manifest<'a> {
    path: &'a str,
    kind: ManifestKind,
    dir: &'a str,
    name: Option<String>,
}

impl Manifest<'_> {
    fn covered_by(&self, lock: &Lock) -> bool {
        let family_matches = match self.kind {
            ManifestKind::CargoManifest => lock.family == LockFamily::Cargo,
            ManifestKind::NpmManifest => lock.family == LockFamily::Npm,
            _ => matches!(
                lock.family,
                LockFamily::PythonLock | LockFamily::Requirements
            ),
        };
        if !family_matches {
            return false;
        }
        if lock.dir == self.dir {
            return true;
        }
        // A lockfile further up covers the manifest only when it resolves it as a member.
        if !paths::is_within(self.dir, &lock.dir) {
            return false;
        }
        match lock.family {
            LockFamily::Cargo => self
                .name
                .as_ref()
                .is_some_and(|name| lock.member_names.contains(name)),
            LockFamily::Npm | LockFamily::PythonLock => {
                lock.member_dirs.iter().any(|dir| dir == self.dir)
            }
            LockFamily::Requirements => false,
        }
    }

    fn missing_lock_detail(&self) -> &'static str {
        match self.kind {
            ManifestKind::CargoManifest => {
                "Cargo.toml declares dependencies, but no Cargo.lock covers it"
            }
            ManifestKind::NpmManifest => {
                "package.json declares dependencies, but no package-lock.json or npm-shrinkwrap.json covers it"
            }
            _ => {
                "pyproject.toml declares dependencies, but no poetry.lock, uv.lock or requirements*.txt covers it"
            }
        }
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Analyses the recognised manifests and lockfiles among `files`; other files are ignored.
///
/// The result does not depend on the order of `files`.
pub fn analyze(files: &[InputFile]) -> AnalyzeOutput {
    let mut files: Vec<&InputFile> = files.iter().collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let classified: Vec<(&InputFile, ManifestKind)> = files
        .iter()
        .filter_map(|file| detect::classify(&file.path).map(|kind| (*file, kind)))
        // Packages installed under `node_modules` are described by the project's lockfile.
        .filter(|(file, kind)| {
            kind.ecosystem() != Ecosystem::Npm || !paths::has_segment(&file.path, "node_modules")
        })
        .collect();
    let dirs_with = |name: &str| -> BTreeSet<&str> {
        classified
            .iter()
            .filter(|(file, _)| file_name(&file.path) == name)
            .map(|(file, _)| paths::parent_dir(&file.path))
            .collect()
    };
    let shrinkwrap_dirs = dirs_with("npm-shrinkwrap.json");
    let go_mod_dirs = dirs_with("go.mod");
    let go_sums: BTreeMap<&str, &InputFile> = classified
        .iter()
        .filter(|(_, kind)| *kind == ManifestKind::GoSum)
        .map(|(file, _)| (paths::parent_dir(&file.path), *file))
        .collect();
    let requirements: BTreeSet<&str> = classified
        .iter()
        .filter(|(_, kind)| *kind == ManifestKind::Requirements)
        .map(|(file, _)| file.path.as_str())
        .collect();

    let mut inventory = Inventory::default();
    let mut locks = Vec::new();
    let mut manifests = Vec::new();
    let mut add_lock = |inventory: &mut Inventory, family, path: &str, mut result: LockResult| {
        locks.push(Lock {
            family,
            dir: paths::parent_dir(path).to_owned(),
            member_dirs: std::mem::take(&mut result.member_dirs),
            member_names: std::mem::take(&mut result.member_names),
        });
        inventory.add(result);
    };

    for &(file, kind) in &classified {
        let path = file.path.as_str();
        let dir = paths::parent_dir(path);
        let bytes = file.bytes.as_slice();
        match kind {
            ManifestKind::CargoLock => {
                add_lock(
                    &mut inventory,
                    LockFamily::Cargo,
                    path,
                    cargo::parse_lock(path, bytes),
                );
            }
            ManifestKind::NpmLock => {
                // npm ignores `package-lock.json` when `npm-shrinkwrap.json` is beside it.
                if file_name(path) == "package-lock.json" && shrinkwrap_dirs.contains(dir) {
                    continue;
                }
                add_lock(
                    &mut inventory,
                    LockFamily::Npm,
                    path,
                    npm::parse_lock(path, bytes),
                );
            }
            ManifestKind::PoetryLock => {
                let result = python::parse_poetry_lock(path, bytes);
                add_lock(&mut inventory, LockFamily::PythonLock, path, result);
            }
            ManifestKind::UvLock => {
                let result = python::parse_uv_lock(path, bytes);
                add_lock(&mut inventory, LockFamily::PythonLock, path, result);
            }
            ManifestKind::Requirements => {
                let parsed = python::parse_requirements(path, bytes);
                for (line, reference, resolved) in &parsed.includes {
                    let analysed = resolved
                        .as_deref()
                        .is_some_and(|included| requirements.contains(included));
                    if !analysed {
                        inventory.gap(gap(
                            path,
                            GapReason::MissingLockfile,
                            format!("line {line}: included file `{reference}` was not analysed"),
                        ));
                    }
                }
                add_lock(
                    &mut inventory,
                    LockFamily::Requirements,
                    path,
                    parsed.result,
                );
            }
            ManifestKind::GoMod => {
                let sum = go_sums
                    .get(dir)
                    .map(|sum| (sum.path.as_str(), sum.bytes.as_slice()));
                inventory.add(go::parse(path, bytes, sum));
            }
            ManifestKind::GoSum => {
                if !go_mod_dirs.contains(dir) {
                    inventory.gap(gap(
                        path,
                        GapReason::UnsupportedFormat,
                        "go.sum has no go.mod beside it, so the selected versions are unknown",
                    ));
                }
            }
            ManifestKind::CargoManifest | ManifestKind::NpmManifest | ManifestKind::PyProject => {
                let parsed = match kind {
                    ManifestKind::CargoManifest => cargo::parse_manifest(bytes),
                    ManifestKind::NpmManifest => npm::parse_manifest(bytes),
                    _ => python::parse_pyproject(bytes),
                };
                match parsed {
                    Ok(ManifestInfo {
                        needs_lock: true,
                        name,
                    }) => manifests.push(Manifest {
                        path,
                        kind,
                        dir,
                        name,
                    }),
                    Ok(_) => {}
                    Err(detail) => inventory.gap(gap(path, GapReason::ParseError, detail)),
                }
            }
        }
    }

    for manifest in &manifests {
        if !locks.iter().any(|lock| manifest.covered_by(lock)) {
            inventory.gap(gap(
                manifest.path,
                GapReason::MissingLockfile,
                manifest.missing_lock_detail(),
            ));
        }
    }
    inventory.finish()
}
