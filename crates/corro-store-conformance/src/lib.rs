//! Behavioural contract shared by every `corro_store::Store` backend (R-13).
//!
//! M2 implements each case as `async fn case(store: &impl Store)`; every
//! backend's tests call `run_all`. The case names are the contract.

/// Conformance cases, in execution order.
pub const CASES: &[&str] = &[
    "audit-is-last",
    "failed-write-rolls-back-audit",
    "audit-failure-rolls-back-writes",
    "optimistic-conflict",
    "evidence-single-successor",
    "seal-idempotent",
    "job-claim-lease-fencing",
    "stale-fencing-token-rejected",
    "boundary-isolation",
    "deterministic-read-order",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_names_are_unique_kebab_case() {
        let mut names = CASES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CASES.len());
        assert!(
            CASES
                .iter()
                .all(|name| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
    }
}
