//! The closed set of gated actions. Only this crate can define actions.

mod sealed {
    /// Prevents implementations of [`super::Action`] outside the kernel.
    pub trait Sealed {}
}

/// A gated action. Its tool family is the prefix of [`Action::NAME`] before the first `.` (INV-7).
pub trait Action: sealed::Sealed + Send + Sync + 'static {
    /// Stable action name, for example `sca.analyze`.
    const NAME: &'static str;
}

/// Software-composition analysis of an acquired target (the only P0 action).
#[derive(Debug)]
pub enum ScaAnalyze {}

impl sealed::Sealed for ScaAnalyze {}

impl Action for ScaAnalyze {
    const NAME: &'static str = "sca.analyze";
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
