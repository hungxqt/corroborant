//! Phase P2.1 CSAF 2.0, union/alias reconciliation, and conservative signed-retraction
//! tests (`C4`, `INV-18..INV-23`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_advisory::csaf::{parse_csaf_document, union_affected_purls, verify_signed_retraction};
use ed25519_dalek::{Signer, SigningKey};

#[test]
fn parses_multi_vuln_and_empty_vuln_csaf_and_rejects_malformed() {
    let multi = br#"{
        "document": {
            "category": "csaf_vex",
            "tracking": { "id": "VENDOR-2026-42", "status": "final", "version": "3" }
        },
        "product_tree": {
            "branches": [{
                "product": {
                    "product_identification_helper": { "purl": "pkg:cargo/base@1.0.0" }
                }
            }]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-0001",
                "ids": [
                    { "system_name": "GHSA", "text": "GHSA-1111-2222-3333" },
                    { "system_name": "GHSA", "text": "GHSA-1111-2222-3333" }
                ],
                "product_status": {
                    "known_affected": [{ "purl": "pkg:npm/sub@2.0.0" }]
                }
            },
            {
                "cve": "CVE-2026-0002",
                "ids": [{ "system_name": "OSV", "text": "RUSTSEC-2026-0002" }]
            }
        ]
    }"#;
    let parsed = parse_csaf_document(multi).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].tracking_id, "CVE-2026-0001");
    assert!(!parsed[0].retracted);
    // Aliases deduplicated & sorted.
    assert_eq!(
        parsed[0].aliases,
        vec!["CVE-2026-0001", "GHSA-1111-2222-3333"]
    );
    // Global product_tree + vuln-local PURLs unioned.
    assert_eq!(
        parsed[0].affected_purls,
        vec!["pkg:cargo/base@1.0.0", "pkg:npm/sub@2.0.0"]
    );
    // Union across multiple advisories/revisions (INV-18).
    let union = union_affected_purls(&parsed);
    assert_eq!(union, vec!["pkg:cargo/base@1.0.0", "pkg:npm/sub@2.0.0"]);

    // Empty vulnerabilities still returns tracking header without inferring retraction.
    let empty_vulns = br#"{
        "document": {
            "tracking": { "id": "VENDOR-2026-EMPTY", "status": "interim", "version": "1" }
        },
        "product_tree": {
            "branches": [{ "product": { "product_identification_helper": { "purl": "pkg:pypi/demo@0.9.0" } } }]
        }
    }"#;
    let empty_parsed = parse_csaf_document(empty_vulns).unwrap();
    assert_eq!(empty_parsed.len(), 1);
    assert!(!empty_parsed[0].retracted);
    assert_eq!(empty_parsed[0].affected_purls, vec!["pkg:pypi/demo@0.9.0"]);

    // Malformed / missing tracking fields rejected fail-closed.
    assert!(parse_csaf_document(b"not-json").is_err());
    assert!(parse_csaf_document(br#"{}"#).is_err());
    assert!(parse_csaf_document(br#"{"document":{}}"#).is_err());
    assert!(parse_csaf_document(br#"{"document":{"tracking":{"id":"   "}}}"#).is_err());
}

#[test]
fn signed_retraction_rejects_tampering_wrong_namespace_and_missing_reason() {
    let sk = SigningKey::from_bytes(&[9_u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let msg = "CORRO-RETRACT-V1\ncsaf-a\nCVE-2026-7777\n4\nfalse advisory withdrawn";
    let sig = sk.sign(msg.as_bytes()).to_bytes();

    assert!(verify_signed_retraction(
        "csaf-a",
        "csaf-a",
        "CVE-2026-7777",
        "4",
        "false advisory withdrawn",
        &pk,
        &sig,
    ));
    // Wrong namespace rejected.
    assert!(!verify_signed_retraction(
        "csaf-b",
        "csaf-a",
        "CVE-2026-7777",
        "4",
        "false advisory withdrawn",
        &pk,
        &sig,
    ));
    // Tampered revision rejected (stale/late-arriving revision cannot reuse signature).
    assert!(!verify_signed_retraction(
        "csaf-a",
        "csaf-a",
        "CVE-2026-7777",
        "3",
        "false advisory withdrawn",
        &pk,
        &sig,
    ));
    // Empty reason / bad signature length / flipped byte rejected.
    assert!(!verify_signed_retraction(
        "csaf-a",
        "csaf-a",
        "CVE-2026-7777",
        "4",
        "",
        &pk,
        &sig,
    ));
    assert!(!verify_signed_retraction(
        "csaf-a",
        "csaf-a",
        "CVE-2026-7777",
        "4",
        "false advisory withdrawn",
        &pk,
        &sig[..32],
    ));
    let mut bad = sig;
    bad[0] ^= 0x01;
    assert!(!verify_signed_retraction(
        "csaf-a",
        "csaf-a",
        "CVE-2026-7777",
        "4",
        "false advisory withdrawn",
        &pk,
        &bad,
    ));
}
