//! Acquisition and detection (§2.7 steps 1 and 2).
//!
//! The target directory is walked without following symbolic links. Only
//! files with a recognised manifest or lockfile name are read; directories
//! excluded by the engagement policy are skipped and disclosed. Files are
//! handed to the analyzer in byte order of their relative `/`-separated paths.
//! Anything that could not be acquired within the limits is a coverage gap,
//! never a silent omission (INV-15).

use std::fs;
use std::path::{Path, PathBuf};

use corro_model::{Digest32, sha256};
use corro_plugin_sdk::InputFile;

use crate::coverage::{Gap, reasons};

/// Acquisition limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcquireLimits {
    /// Largest file read, in bytes.
    pub file_bytes: u64,
    /// Largest total input, in bytes.
    pub total_bytes: u64,
    /// Most directory entries visited.
    pub entries: u64,
}

impl Default for AcquireLimits {
    fn default() -> Self {
        Self {
            file_bytes: 64 << 20,
            total_bytes: 512 << 20,
            entries: 100_000,
        }
    }
}

/// Whether a file name is a manifest or lockfile the analyzer reads (§2.7 step 2).
pub fn recognised(name: &str) -> bool {
    matches!(
        name,
        "Cargo.lock"
            | "Cargo.toml"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "package.json"
            | "go.mod"
            | "go.sum"
            | "poetry.lock"
            | "uv.lock"
            | "pyproject.toml"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

fn is_npm_file(name: &str) -> bool {
    matches!(
        name,
        "package.json" | "package-lock.json" | "npm-shrinkwrap.json"
    )
}

fn in_node_modules(relative: &str) -> bool {
    relative.split('/').any(|segment| segment == "node_modules")
}

/// One acquired file, as listed in the input manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Relative `/`-separated path.
    pub path: String,
    /// Plain SHA-256 of the content.
    pub sha256: Digest32,
    /// Size in bytes.
    pub size: u64,
}

/// The result of acquisition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Acquired {
    /// Files for the analyzer, by path.
    pub files: Vec<InputFile>,
    /// The input manifest entries, by path.
    pub manifest: Vec<ManifestEntry>,
    /// Gaps, sorted.
    pub gaps: Vec<Gap>,
    /// Relative paths of excluded directories, sorted.
    pub exclusions: Vec<String>,
}

/// The target cannot be acquired at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot read the scan target: {0}")]
pub struct AcquireError(pub String);

fn excluded(relative: &str, name: &str, exclude: &[String]) -> bool {
    exclude.iter().any(|entry| {
        let entry = entry.trim_matches('/');
        if entry.contains('/') {
            entry == relative
        } else {
            entry == name
        }
    })
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

/// Walks `root` and reads every recognised file within `limits`.
pub fn acquire(
    root: &Path,
    exclude: &[String],
    limits: &AcquireLimits,
) -> Result<Acquired, AcquireError> {
    let metadata = fs::metadata(root).map_err(|e| AcquireError(e.to_string()))?;
    if !metadata.is_dir() {
        return Err(AcquireError("the target is not a directory".to_owned()));
    }
    let mut out = Acquired::default();
    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut stack: Vec<(String, PathBuf)> = vec![(String::new(), root.to_path_buf())];
    let mut visited: u64 = 0;
    'walk: while let Some((relative, dir)) = stack.pop() {
        let shown = if relative.is_empty() { "." } else { &relative };
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                out.gaps.push(Gap::new(shown, reasons::UNREADABLE));
                continue;
            }
        };
        let mut named = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                out.gaps.push(Gap::new(shown, reasons::UNREADABLE));
                continue;
            };
            match entry.file_name().into_string() {
                Ok(name) => named.push((name, entry)),
                Err(raw) => {
                    let lossy = raw.to_string_lossy().into_owned();
                    out.gaps
                        .push(Gap::new(join(&relative, &lossy), reasons::UNREADABLE));
                }
            }
        }
        named.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut subdirs = Vec::new();
        for (name, entry) in named {
            visited += 1;
            if visited > limits.entries {
                out.gaps.push(Gap::new(shown, reasons::SIZE_LIMIT));
                break 'walk;
            }
            let path = entry.path();
            let child = join(&relative, &name);
            let Ok(kind) = entry.file_type() else {
                out.gaps.push(Gap::new(child, reasons::UNREADABLE));
                continue;
            };
            if kind.is_symlink() {
                let points_to_dir = fs::metadata(&path).is_ok_and(|m| m.is_dir());
                if points_to_dir || recognised(&name) {
                    out.gaps
                        .push(Gap::new(child, reasons::SYMLINK_NOT_FOLLOWED));
                }
            } else if kind.is_dir() {
                if excluded(&child, &name, exclude) {
                    out.exclusions.push(child);
                } else {
                    subdirs.push((child, path));
                }
            } else if kind.is_file() && recognised(&name) {
                // Analyzer ignores npm files under node_modules/; skip them here too.
                if in_node_modules(&child) && is_npm_file(&name) {
                    continue;
                }
                match entry.metadata() {
                    Ok(metadata) if metadata.len() > limits.file_bytes => {
                        out.gaps.push(Gap::new(child, reasons::SIZE_LIMIT));
                    }
                    Ok(metadata) => candidates.push((child, path, metadata.len())),
                    Err(_) => out.gaps.push(Gap::new(child, reasons::UNREADABLE)),
                }
            }
        }
        // Depth-first; the stack pops the smallest name first.
        stack.extend(subdirs.into_iter().rev());
    }
    candidates.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut total: u64 = 0;
    for (relative, path, size) in candidates {
        if total.saturating_add(size) > limits.total_bytes {
            out.gaps.push(Gap::new(relative, reasons::SIZE_LIMIT));
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => {
                out.gaps.push(Gap::new(relative, reasons::UNREADABLE));
                continue;
            }
        };
        let size = bytes.len() as u64;
        if size > limits.file_bytes || total.saturating_add(size) > limits.total_bytes {
            out.gaps.push(Gap::new(relative, reasons::SIZE_LIMIT));
            continue;
        }
        total += size;
        out.manifest.push(ManifestEntry {
            path: relative.clone(),
            sha256: sha256(&bytes),
            size,
        });
        out.files.push(InputFile {
            path: relative,
            bytes,
        });
    }
    out.gaps.sort();
    out.gaps.dedup();
    out.exclusions.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognised_names_follow_the_detection_table() {
        for name in [
            "Cargo.lock",
            "Cargo.toml",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "package.json",
            "go.mod",
            "go.sum",
            "poetry.lock",
            "uv.lock",
            "requirements.txt",
            "requirements-dev.txt",
            "pyproject.toml",
        ] {
            assert!(recognised(name), "{name}");
        }
        for name in [
            "README.md",
            "Cargo.lock.bak",
            "requirements.in",
            "yarn.lock",
        ] {
            assert!(!recognised(name), "{name}");
        }
    }

    #[test]
    fn exclusions_match_names_or_relative_paths() {
        let exclude = vec!["node_modules".to_owned(), "tests/fixtures/".to_owned()];
        assert!(excluded("web/node_modules", "node_modules", &exclude));
        assert!(excluded("tests/fixtures", "fixtures", &exclude));
        assert!(!excluded("other/fixtures", "fixtures", &exclude));
    }
}
