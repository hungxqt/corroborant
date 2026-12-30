//! What a manifest (`Cargo.toml`, `package.json`, `pyproject.toml`) says about locking.

/// The facts the missing-lockfile check needs from a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManifestInfo {
    /// The manifest declares dependencies (or workspace members), so a lockfile must cover it.
    pub(crate) needs_lock: bool,
    /// The package name, when the manifest declares one (normalised for PyPI).
    pub(crate) name: Option<String>,
}
