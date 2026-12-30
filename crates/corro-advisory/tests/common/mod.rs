//! Fixture helpers shared by the golden tests.

use std::path::{Path, PathBuf};

use corro_advisory::osv::OsvRecord;
use corro_model::{Ecosystem, Purl};

/// A path under `tests/`.
pub fn test_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(relative)
}

/// Every OSV fixture record, in file-name order.
pub fn osv_fixtures() -> Vec<OsvRecord> {
    let dir = test_path("fixtures/osv");
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut paths: Vec<_> = entries
        .map(|entry| entry.unwrap_or_else(|e| panic!("{e}")).path())
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            OsvRecord::from_json(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        })
        .collect()
}

/// A versioned Package-URL.
pub fn purl(ecosystem: Ecosystem, name: &str, version: &str) -> Purl {
    Purl::new(ecosystem, name, Some(version)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Compares `actual` with the golden file at `relative`; `CORRO_BLESS=1` rewrites it.
pub fn assert_golden(relative: &str, actual: &str) {
    let path = test_path(relative);
    if std::env::var_os("CORRO_BLESS").is_some() {
        std::fs::write(&path, actual).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    let expected =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        actual, expected,
        "golden mismatch for {relative}; actual output:\n{actual}"
    );
}
