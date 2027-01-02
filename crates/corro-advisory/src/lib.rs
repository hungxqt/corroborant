//! Advisory catalogue (OSV, KEV, EPSS), version comparison and matching.
//! Milestone M6 adds import, sync and matching.

pub mod affected;
pub mod alias;
pub mod catalogue;
pub mod csaf;
pub mod date;
pub mod document;
pub mod epss;
pub mod import;
pub mod input;
pub mod kev;
pub mod matching;
pub mod osv;
pub mod ranking;
pub mod score;
pub mod sync;
pub mod version;

use corro_model::Ecosystem;

pub use version::{Pep440Version, SemVersion, Version, VersionError, VersionScheme};

/// The OSV ecosystem name for a P0 ecosystem.
pub const fn osv_ecosystem(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Cargo => "crates.io",
        Ecosystem::Npm => "npm",
        Ecosystem::Go => "Go",
        Ecosystem::PyPi => "PyPI",
    }
}

/// The P0 ecosystem for an OSV ecosystem name; `None` for unsupported ecosystems.
pub fn from_osv_ecosystem(name: &str) -> Option<Ecosystem> {
    Ecosystem::ALL
        .into_iter()
        .find(|ecosystem| osv_ecosystem(*ecosystem) == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osv_names_round_trip() {
        for ecosystem in Ecosystem::ALL {
            assert_eq!(
                from_osv_ecosystem(osv_ecosystem(ecosystem)),
                Some(ecosystem)
            );
        }
        assert_eq!(from_osv_ecosystem("Maven"), None);
    }
}
