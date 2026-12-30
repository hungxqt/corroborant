//! Recognises the manifest and lockfile names the P0 analyzer reads.

use corro_plugin_sdk::Ecosystem;

/// What a recognised file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ManifestKind {
    /// `Cargo.lock`.
    CargoLock,
    /// `Cargo.toml`.
    CargoManifest,
    /// `package-lock.json` or `npm-shrinkwrap.json`.
    NpmLock,
    /// `package.json`.
    NpmManifest,
    /// `go.mod`.
    GoMod,
    /// `go.sum`.
    GoSum,
    /// `poetry.lock`.
    PoetryLock,
    /// `uv.lock`.
    UvLock,
    /// `requirements*.txt`.
    Requirements,
    /// `pyproject.toml`.
    PyProject,
}

impl ManifestKind {
    /// The ecosystem this file belongs to.
    pub const fn ecosystem(self) -> Ecosystem {
        match self {
            Self::CargoLock | Self::CargoManifest => Ecosystem::Cargo,
            Self::NpmLock | Self::NpmManifest => Ecosystem::Npm,
            Self::GoMod | Self::GoSum => Ecosystem::Go,
            Self::PoetryLock | Self::UvLock | Self::Requirements | Self::PyProject => {
                Ecosystem::PyPi
            }
        }
    }
}

/// Classifies a `/`-separated relative path by its file name.
pub fn classify(path: &str) -> Option<ManifestKind> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let kind = match name {
        "Cargo.lock" => ManifestKind::CargoLock,
        "Cargo.toml" => ManifestKind::CargoManifest,
        "package-lock.json" | "npm-shrinkwrap.json" => ManifestKind::NpmLock,
        "package.json" => ManifestKind::NpmManifest,
        "go.mod" => ManifestKind::GoMod,
        "go.sum" => ManifestKind::GoSum,
        "poetry.lock" => ManifestKind::PoetryLock,
        "uv.lock" => ManifestKind::UvLock,
        "pyproject.toml" => ManifestKind::PyProject,
        other if other.starts_with("requirements") && other.ends_with(".txt") => {
            ManifestKind::Requirements
        }
        _ => return None,
    };
    Some(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_p0_file_names() {
        assert_eq!(classify("Cargo.lock"), Some(ManifestKind::CargoLock));
        assert_eq!(
            classify("web/package-lock.json"),
            Some(ManifestKind::NpmLock)
        );
        assert_eq!(classify("svc/go.sum"), Some(ManifestKind::GoSum));
        assert_eq!(
            classify("requirements-dev.txt"),
            Some(ManifestKind::Requirements)
        );
        assert_eq!(classify("README.md"), None);
        assert_eq!(classify("Cargo.lock.bak"), None);
    }

    #[test]
    fn kinds_map_to_their_ecosystem() {
        assert_eq!(ManifestKind::UvLock.ecosystem(), Ecosystem::PyPi);
        assert_eq!(ManifestKind::GoMod.ecosystem(), Ecosystem::Go);
        assert_eq!(ManifestKind::NpmManifest.ecosystem(), Ecosystem::Npm);
    }
}
