//! The closed set of gated actions. Only this crate can define actions.

mod sealed {
    /// Prevents implementations of [`super::Action`] outside the kernel. The name is unique
    /// in the dependency graph, so compiler hints never point at another crate's trait.
    pub trait KernelActionSeal {}
}

/// A gated action. Its tool family is the prefix of [`Action::NAME`] before the first `.` (INV-7).
pub trait Action: sealed::KernelActionSeal + Send + Sync + 'static {
    /// Stable action name, for example `sca.analyze`.
    const NAME: &'static str;
}

/// Software-composition analysis of an acquired target.
#[derive(Debug)]
pub enum ScaAnalyze {}

impl sealed::KernelActionSeal for ScaAnalyze {}

impl Action for ScaAnalyze {
    const NAME: &'static str = "sca.analyze";
}

/// First-party static, secret-fingerprinting, and IaC analysis (P1.5).
#[derive(Debug)]
pub enum StaticAnalyze {}

impl sealed::KernelActionSeal for StaticAnalyze {}

impl Action for StaticAnalyze {
    const NAME: &'static str = "static.analyze";
}

/// Ecosystem-bounded dependency reachability analysis (P1.6).
#[derive(Debug)]
pub enum ReachabilityAnalyze {}

impl sealed::KernelActionSeal for ReachabilityAnalyze {}

impl Action for ReachabilityAnalyze {
    const NAME: &'static str = "reachability.analyze";
}

/// The tool family of an action name: its prefix before the first `.`.
pub fn tool_family_of(action_name: &str) -> &str {
    action_name.split('.').next().unwrap_or(action_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_family_is_the_stable_prefix() {
        assert_eq!(tool_family_of(ScaAnalyze::NAME), "sca");
        assert_eq!(tool_family_of("recon.dns.passive"), "recon");
    }
}
