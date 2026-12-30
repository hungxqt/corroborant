//! Package ecosystems supported in P0, with their Package-URL types.

/// A package ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// Rust crates (crates.io).
    Cargo,
    /// npm packages.
    Npm,
    /// Go modules.
    Go,
    /// Python packages (PyPI).
    PyPi,
}

impl Ecosystem {
    /// Every supported ecosystem.
    pub const ALL: [Self; 4] = [Self::Cargo, Self::Npm, Self::Go, Self::PyPi];

    /// The Package-URL type (`pkg:<type>/…`).
    pub const fn purl_type(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::Go => "golang",
            Self::PyPi => "pypi",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purl_types_are_unique() {
        let mut types: Vec<&str> = Ecosystem::ALL.iter().map(|e| e.purl_type()).collect();
        types.sort_unstable();
        types.dedup();
        assert_eq!(types.len(), Ecosystem::ALL.len());
    }
}
