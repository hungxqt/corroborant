//! Fuzzes scope target and policy-entry parsing and matching invariants (INV-2, INV-3):
//! never panics, a malformed deny entry denies every target, and matching never crashes.

#![no_main]

use corro_kernel::scope::{Scope, ScopeDecision, ScopeEntry, Target, TargetKind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let kind = TargetKind::ALL[usize::from(selector) % TargetKind::ALL.len()];

    let target = Target::parse(kind, text);
    let entry = ScopeEntry::from_policy(kind.as_str(), text);

    if let Ok(ref parsed_target) = target {
        // An empty scope never allows.
        let empty = Scope {
            allow: Vec::new(),
            deny: Vec::new(),
        };
        assert!(matches!(empty.decide(parsed_target), ScopeDecision::NotAllowed));

        // Deny always wins over allow for the exact same entry.
        let both = Scope {
            allow: vec![entry.clone()],
            deny: vec![entry.clone()],
        };
        assert!(!matches!(both.decide(parsed_target), ScopeDecision::Allowed { .. }));

        // A malformed deny entry always denies every target (INV-2).
        if matches!(entry, ScopeEntry::Malformed { .. }) {
            let deny_malformed = Scope {
                allow: vec![ScopeEntry::from_policy(
                    kind.as_str(),
                    &parsed_target.to_string(),
                )],
                deny: vec![entry],
            };
            assert!(matches!(
                deny_malformed.decide(parsed_target),
                ScopeDecision::Denied { deny_index: 0 }
            ));
        }
    }
});
