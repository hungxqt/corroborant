//! Output formats: CycloneDX, SPDX, SARIF and canonical JSON. Writers land in M7.

/// Output formats supported in P0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// CycloneDX 1.7 JSON.
    CycloneDx17,
    /// CycloneDX 1.6 JSON.
    CycloneDx16,
    /// SPDX 2.3 JSON.
    Spdx23,
    /// SARIF 2.1.0.
    Sarif210,
    /// Canonical JSON (RFC 8785 profile `corro-jcs-1`).
    Json,
}

impl Format {
    /// Every format.
    pub const ALL: [Self; 5] = [
        Self::CycloneDx17,
        Self::CycloneDx16,
        Self::Spdx23,
        Self::Sarif210,
        Self::Json,
    ];

    /// The specification version written into documents of this format.
    pub const fn spec_version(self) -> &'static str {
        match self {
            Self::CycloneDx17 => "1.7",
            Self::CycloneDx16 => "1.6",
            Self::Spdx23 => "SPDX-2.3",
            Self::Sarif210 => "2.1.0",
            Self::Json => "corro-jcs-1",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_versions_are_distinct() {
        let mut versions: Vec<&str> = Format::ALL.iter().map(|f| f.spec_version()).collect();
        versions.sort_unstable();
        versions.dedup();
        assert_eq!(versions.len(), Format::ALL.len());
    }
}
