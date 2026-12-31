//! Cross-platform golden values (M1 1.6).
//!
//! CI runs this test on Linux, macOS and Windows; every line of
//! `golden/model-v1.txt` must be reproduced byte for byte on each of them.
//! Regenerate the file with `CORRO_BLESS=1 cargo test -p corro-model --test
//! golden` only for an intended encoding change, recorded in a decision note.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corro_model::hash::domains;
use corro_model::risk_order::{
    CatalogueState, Catalogues, CvssEvidence, EpssScore, KevListing, RankInput, v1,
};
use corro_model::{
    AuditDraft, AuditLink, AuditOutcome, Blake3Digest, BoundaryId, CanonDuration, Criticality,
    CvssScore, Ecosystem, EngagementId, EpssPcm, EvidenceDraft, EvidenceLink, Exposure, FindingId,
    JobId, PrincipalId, Purl, Reachability, RetentionClass, ScanRunId, Severity, SyncRunId,
    UtcTimestamp, framed_sha256, redact_url, sha256, to_canonical_value_bytes,
    value_from_slice_strict,
};
use serde_json::{Value, json};

const GOLDEN: &str = include_str!("golden/model-v1.txt");

fn jcs(value: &Value) -> Vec<u8> {
    to_canonical_value_bytes(value).unwrap()
}

fn generate() -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut push = |label: &str, value: String| lines.push(format!("{label} {value}"));

    // Canonical JSON (RFC 8785, corro-jcs-1).
    let ordering = json!({
        "\u{20ac}": "Euro Sign", "\r": "Carriage Return", "\u{fb33}": "Dalet",
        "1": "One", "\u{1f600}": "Grinning Face", "\u{80}": "Control", "\u{f6}": "o-umlaut",
        "nested": {"z": [3, -2, 1], "a": null, "m": [true, false, "\u{1}\u{1f}\"\\"]},
    });
    let ordering_bytes = jcs(&ordering);
    push("jcs.utf16-order", sha256(&ordering_bytes).to_string());
    let round_trip = jcs(&value_from_slice_strict(&ordering_bytes).unwrap());
    push("jcs.strict-round-trip", sha256(&round_trip).to_string());
    push(
        "jcs.ascii",
        String::from_utf8(jcs(
            &json!({"b": [1, {"d": "x", "c": 9007199254740991_i64}], "a": ""}),
        ))
        .unwrap(),
    );

    // Framed SHA-256 under every registered domain.
    for domain in domains::ALL {
        push(
            &format!("hash.{}", domain.as_str()),
            framed_sha256(*domain, br#"{"k":"v"}"#).to_hex(),
        );
    }

    // Deterministic identifiers.
    let boundary = BoundaryId::derive(&json!({"install_key": "00".repeat(32)})).unwrap();
    push("id.boundary", boundary.to_string());
    let principal = PrincipalId::derive(
        &json!({"boundary": boundary, "kind": "human", "key_fp": "ab".repeat(32)}),
    )
    .unwrap();
    push("id.principal", principal.to_string());
    let engagement =
        EngagementId::derive(&json!({"boundary": boundary, "slug": "local-quickstart"})).unwrap();
    push("id.engagement", engagement.to_string());
    let run = ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).unwrap();
    push("id.scan-run", run.to_string());
    let job = JobId::derive(&json!({
        "boundary": boundary,
        "kind": "scan",
        "idempotency_key": {"engagement": engagement, "ordinal": 1},
    }))
    .unwrap();
    push("id.job", job.to_string());
    let sync = SyncRunId::derive(
        &json!({"boundary": boundary, "source": "osv", "input_sha256": sha256(b"").to_string()}),
    )
    .unwrap();
    push("id.sync-run", sync.to_string());
    let finding = FindingId::derive(&json!({
        "engagement": engagement,
        "dedup_key": "dependency:CVE-2026-0001:pkg:npm/%40a/b@1.0.0",
    }))
    .unwrap();
    push("id.finding", finding.to_string());

    // Chain links.
    let at = UtcTimestamp::parse_canonical("2027-01-04T09:30:00.000000Z").unwrap();
    let audit = AuditLink::build(
        &boundary,
        None,
        AuditDraft::new(
            principal.clone(),
            "engagement.activate",
            engagement.as_str(),
            AuditOutcome::Allowed,
            at,
        )
        .with_details(json!({"from": "draft", "to": "active"})),
    )
    .unwrap();
    push("chain.audit-genesis", audit.prev.to_string());
    push("chain.audit-link", audit.link_hash.to_string());
    let evidence = EvidenceLink::build(
        &boundary,
        &engagement,
        None,
        EvidenceDraft {
            content_sha256: sha256(b"manifest"),
            content_blake3: Blake3Digest::from_bytes([0xab; 32]),
            content_type: "application/json".into(),
            size: 8,
            captured_at: at,
            producer: "corro-pipeline/0.0.0".into(),
            retention_class: RetentionClass::Custody,
            idempotency_key: "input-manifest".into(),
        },
    )
    .unwrap();
    push("chain.evidence-genesis", evidence.prev.to_string());
    push("chain.evidence-link", evidence.link_hash.to_string());

    // Timestamps and durations.
    for input in [
        "2027-01-04T16:30:00.1234567+07:00",
        "2027-01-04t09:30:00z",
        "2024-02-29T23:59:59-00:30",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59.999999Z",
    ] {
        let parsed = UtcTimestamp::parse_lenient(input).unwrap();
        push(&format!("time.lenient {input}"), parsed.to_string());
    }
    for input in ["PT0S", "PT90M", "P1DT25H", "PT86399S", "P30D"] {
        let parsed = CanonDuration::parse(input).unwrap();
        push(&format!("duration {input}"), parsed.to_string());
    }

    // Package URLs and redaction.
    for (ecosystem, name, version) in [
        (Ecosystem::Cargo, "serde_json", "1.0.157"),
        (Ecosystem::Npm, "@scope/Pkg", "1.0.0-rc.1+build"),
        (
            Ecosystem::Go,
            "github.com/Org/mod/v2",
            "v2.0.0+incompatible",
        ),
        (Ecosystem::PyPi, "Zope.Interface", "5.0RC1"),
    ] {
        let purl = Purl::new(ecosystem, name, Some(version)).unwrap();
        push(&format!("purl {name}"), purl.to_string());
    }
    push(
        "redact",
        redact_url("https://u:p@h.example:8443/a;s=1/b?q=2#f"),
    );

    // Risk-ordering policy v1.
    let catalogues = Catalogues {
        kev: CatalogueState::Imported {
            as_of: "2026.12.29".into(),
        },
        epss: CatalogueState::NotImported,
    };
    let inputs: Vec<RankInput> = [
        (
            "b",
            true,
            Some(50_000),
            Some(98),
            Reachability::NotReachable,
        ),
        ("a", false, Some(10_000), None, Reachability::Unknown),
        ("c", false, None, Some(55), Reachability::Reachable),
    ]
    .into_iter()
    .map(|(key, kev, epss, cvss, reachability)| RankInput {
        dedup_key: key.into(),
        advisory_revision: None,
        kev: kev.then(|| KevListing {
            date_added: "2026-01-01".into(),
        }),
        epss: epss.map(|pcm| EpssScore {
            score: EpssPcm::from_pcm(pcm).unwrap(),
            score_date: "2026-12-29".into(),
        }),
        cvss: cvss.map(|tenths| CvssEvidence {
            score: CvssScore::from_tenths(tenths).unwrap(),
            source: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
        }),
        reachability,
        criticality: Criticality::Known(Severity::High),
        exposure: Exposure::NotExposed,
    })
    .collect();
    let ranking = v1(&catalogues, &inputs);
    push("risk-order.policy", ranking.policy_sha256.to_string());
    let ranked: Vec<Value> = ranking
        .items
        .iter()
        .map(|item| {
            json!({
                "position": item.position,
                "dedup_key": item.dedup_key,
                "explanation": item.explanation,
            })
        })
        .collect();
    push(
        "risk-order.ranking",
        sha256(&jcs(
            &json!({"coverage": ranking.ordering_coverage, "items": ranked}),
        ))
        .to_string(),
    );

    let mut text = lines.join("\n");
    text.push('\n');
    text
}

#[test]
fn golden_values_match_on_every_platform() {
    let generated = generate();
    if std::env::var_os("CORRO_BLESS").is_some() {
        // F21: never silently overwrite golden files inside CI.
        assert!(
            std::env::var_os("CI").is_none(),
            "CORRO_BLESS must not be set in CI"
        );
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/model-v1.txt");
        std::fs::write(path, &generated).unwrap();
        return;
    }
    assert_eq!(
        generated, GOLDEN,
        "golden values changed; the generated file is:\n{generated}"
    );
}
