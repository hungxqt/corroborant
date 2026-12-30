//! Scope matching: deny wins; a malformed deny entry denies everything; a
//! malformed allow entry grants nothing (INV-2). Pure: no name resolution or
//! other I/O (INV-3). Milestone M3 adds the matchers for all eight target kinds.

/// A target an action wants to touch (scaffold subset; M3 adds the other kinds).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// A repository, by normalised location.
    Repository(String),
    /// A domain name, lowercase ASCII.
    Domain(String),
}

/// One scope entry as written in the engagement policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeEntry {
    /// A well-formed entry matching exactly one target.
    Exact(Target),
    /// An entry that failed to parse; kept so INV-2 applies to it.
    Malformed(String),
}

/// In-scope and out-of-scope entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// In-scope entries.
    pub allow: Vec<ScopeEntry>,
    /// Out-of-scope entries; they always win.
    pub deny: Vec<ScopeEntry>,
}

/// The outcome of matching one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeDecision {
    /// Allowed by the allow entry at this index.
    Allowed {
        /// Index into [`Scope::allow`].
        allow_index: usize,
    },
    /// Denied by the deny entry at this index.
    Denied {
        /// Index into [`Scope::deny`].
        deny_index: usize,
    },
    /// No allow entry matched.
    NotAllowed,
}

impl Scope {
    /// Decides `target`; deny entries are checked first, so deny always wins.
    pub fn decide(&self, target: &Target) -> ScopeDecision {
        for (deny_index, entry) in self.deny.iter().enumerate() {
            let matches = match entry {
                ScopeEntry::Exact(denied) => denied == target,
                ScopeEntry::Malformed(_) => true,
            };
            if matches {
                return ScopeDecision::Denied { deny_index };
            }
        }
        for (allow_index, entry) in self.allow.iter().enumerate() {
            if matches!(entry, ScopeEntry::Exact(allowed) if allowed == target) {
                return ScopeDecision::Allowed { allow_index };
            }
        }
        ScopeDecision::NotAllowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(path: &str) -> Target {
        Target::Repository(path.to_owned())
    }

    #[test]
    fn deny_wins_over_allow() {
        let scope = Scope {
            allow: vec![ScopeEntry::Exact(repo("/work/app"))],
            deny: vec![ScopeEntry::Exact(repo("/work/app"))],
        };
        assert_eq!(
            scope.decide(&repo("/work/app")),
            ScopeDecision::Denied { deny_index: 0 }
        );
    }

    #[test]
    fn malformed_allow_grants_nothing_and_malformed_deny_denies_all() {
        let allow_only = Scope {
            allow: vec![ScopeEntry::Malformed("*.".to_owned())],
            deny: Vec::new(),
        };
        assert_eq!(
            allow_only.decide(&repo("/work/app")),
            ScopeDecision::NotAllowed
        );

        let with_bad_deny = Scope {
            allow: vec![ScopeEntry::Exact(repo("/work/app"))],
            deny: vec![ScopeEntry::Malformed("[::1".to_owned())],
        };
        assert_eq!(
            with_bad_deny.decide(&Target::Domain("example.com".to_owned())),
            ScopeDecision::Denied { deny_index: 0 }
        );
    }
}
