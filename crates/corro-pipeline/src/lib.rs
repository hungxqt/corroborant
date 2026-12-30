//! The single scan execution path (R-14). Milestone M7 implements the stages.

/// Pipeline stages, in execution order (§2.7 of the P0 plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// Authorisation, acceptable use and the execution gate.
    Admit,
    /// Sandboxed, size-bounded acquisition of the target.
    Acquire,
    /// Manifest and lockfile detection.
    Detect,
    /// Analyzer run inside the plugin host.
    Analyze,
    /// SBOM generation.
    Sbom,
    /// Advisory matching.
    Match,
    /// Risk ordering.
    Prioritise,
    /// Finding derivation.
    Derive,
    /// Evidence sealing and provenance.
    Seal,
}

impl Stage {
    /// Every stage in execution order.
    pub const ORDER: [Self; 9] = [
        Self::Admit,
        Self::Acquire,
        Self::Detect,
        Self::Analyze,
        Self::Sbom,
        Self::Match,
        Self::Prioritise,
        Self::Derive,
        Self::Seal,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_order_is_execution_order() {
        let mut sorted = Stage::ORDER;
        sorted.sort();
        assert_eq!(sorted, Stage::ORDER);
        assert_eq!(Stage::ORDER.first(), Some(&Stage::Admit));
    }
}
