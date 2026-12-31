//! Fuzzes engagement policy decoding (TOML and canonical JSON): it must never panic,
//! and any accepted policy must round-trip cleanly through its canonical JSON form.

#![no_main]

use corro_kernel::EngagementPolicy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(policy) = EngagementPolicy::from_toml(text)
    {
        let canonical = policy.canonical_json();
        let reparsed = EngagementPolicy::from_canonical_json(canonical)
            .expect("encoded policy must re-parse");
        assert_eq!(reparsed.canonical_json(), canonical);
        assert_eq!(reparsed.sha256(), policy.sha256());
    }
    if let Ok(policy) = EngagementPolicy::from_canonical_json(data) {
        let canonical = policy.canonical_json();
        let reparsed = EngagementPolicy::from_canonical_json(canonical)
            .expect("canonical policy must re-parse");
        assert_eq!(reparsed.canonical_json(), canonical);
    }
});
