//! Golden documents for the "demo-app" fixture in every export format (M7 7.2).
//!
//! The files under `tests/golden/` are also what `cargo xtask schemas` validates against the
//! official CycloneDX, SPDX and SARIF schemas. Set `CORRO_BLESS=1` to rewrite them after an
//! intended change.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use corro_export::json as corro_json;
use corro_export::{
    CatalogueAge, Checksum, Component, Coverage, CoverageEntry, CoverageStatus, Dependency,
    DimensionCoverage, ExportError, Finding, FindingsReport, Format, GateOutcome, GateResult,
    HashAlgorithm, MatchStatus, Origin, Rank, RankingPolicy, Sbom, ScanSummary, Tool,
    export_findings, export_sbom,
};
use corro_model::risk_order::{
    CatalogueState, Catalogues, CvssEvidence, EpssScore, KevListing, RankInput, v1,
};
use corro_model::{
    BoundaryId, Criticality, CvssScore, Ecosystem, EngagementId, EpssPcm, Exposure, FindingId,
    Purl, Reachability, ScanRunId, Severity, sha256, to_canonical_value_bytes,
};
use corro_testkit::at_seconds;
use serde_json::json;

/// 2027-01-04T09:30:00Z.
const ADMITTED: i64 = 1_799_055_000;

fn purl(ecosystem: Ecosystem, name: &str, version: &str) -> Purl {
    Purl::new(ecosystem, name, Some(version)).unwrap()
}

fn tool() -> Tool {
    Tool {
        name: "corro".into(),
        version: "0.0.0".into(),
    }
}

fn ids() -> (EngagementId, ScanRunId) {
    let boundary = BoundaryId::derive(&json!({"install_key": "00".repeat(32)})).unwrap();
    let engagement =
        EngagementId::derive(&json!({"boundary": boundary, "slug": "local-quickstart"})).unwrap();
    let run = ScanRunId::derive(&json!({"engagement": engagement, "ordinal": 1})).unwrap();
    (engagement, run)
}

fn component(
    purl: Purl,
    origin: Origin,
    checksums: &[(HashAlgorithm, &str)],
    paths: &[&str],
) -> Component {
    Component {
        purl,
        origin,
        checksums: checksums
            .iter()
            .map(|(algorithm, value)| Checksum {
                algorithm: *algorithm,
                value: (*value).into(),
            })
            .collect(),
        checksum_withheld: false,
        source_paths: paths.iter().map(|p| (*p).into()).collect(),
    }
}

fn sbom() -> Sbom {
    let (engagement, run) = ids();
    let acme = purl(Ecosystem::Cargo, "acme-parser", "1.1.0");
    let app = purl(Ecosystem::Cargo, "demo-app", "0.1.0");
    let ui = purl(Ecosystem::Npm, "@acme/ui", "3.2.1");
    let widget = purl(Ecosystem::Npm, "left-widget", "1.8.0");
    let small = purl(Ecosystem::Npm, "small-lib", "2.0.1");
    let module = purl(Ecosystem::Go, "example.com/mod", "v1.4.1");
    let tool_py = purl(Ecosystem::PyPi, "Data_Tool", "2.9");
    let mut withheld = component(
        widget.clone(),
        Origin::Registry,
        &[],
        &["web/package-lock.json", "package-lock.json"],
    );
    withheld.checksum_withheld = true;
    Sbom {
        tool: tool(),
        subject: "demo-app".into(),
        run: run.clone(),
        admitted_at: at_seconds(ADMITTED),
        serial_seed: to_canonical_value_bytes(
            &json!({"engagement": engagement, "run": run, "ordinal": 1}),
        )
        .unwrap(),
        components: vec![
            component(
                acme.clone(),
                Origin::Registry,
                &[(HashAlgorithm::Sha256, &"ab".repeat(32))],
                &["Cargo.lock"],
            ),
            component(app.clone(), Origin::Path, &[], &["Cargo.lock"]),
            component(
                ui.clone(),
                Origin::Registry,
                &[(HashAlgorithm::Sha512, &"cd".repeat(64))],
                &["package-lock.json"],
            ),
            withheld,
            component(
                small.clone(),
                Origin::Registry,
                &[(HashAlgorithm::Sha1, &"ef".repeat(20))],
                &["package-lock.json"],
            ),
            component(
                module,
                Origin::Registry,
                &[(
                    HashAlgorithm::GoH1,
                    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
                )],
                &["go.sum"],
            ),
            component(
                tool_py,
                Origin::Registry,
                &[(HashAlgorithm::Sha256, &"01".repeat(32))],
                &["services/my api/poetry.lock"],
            ),
        ],
        dependencies: vec![
            Dependency {
                parent: app,
                child: acme,
            },
            Dependency {
                parent: ui,
                child: widget.clone(),
            },
            Dependency {
                parent: widget,
                child: small,
            },
        ],
    }
}

fn coverage() -> Coverage {
    let entry = |subject: &str, reason: &str| CoverageEntry {
        subject: subject.into(),
        reason: reason.into(),
    };
    Coverage {
        status: CoverageStatus::Partial,
        dimensions: vec![DimensionCoverage {
            dimension: "sca".into(),
            status: CoverageStatus::Partial,
            gaps: vec![
                entry("services/legacy/requirements.txt", "unpinned-version"),
                entry("golang", "advisory-coverage-missing"),
            ],
            exclusions: vec![
                entry("target", "excluded-by-policy"),
                entry(".git", "excluded-by-policy"),
                entry("node_modules", "excluded-by-policy"),
            ],
        }],
        catalogues: vec![
            CatalogueAge {
                ecosystem: Ecosystem::PyPi,
                as_of: Some("2026-12-29T00:00:00.000000Z".into()),
                source_state: Some("live".into()),
                latest_status: Some("complete".into()),
                quarantined: 0,
                unattached: 0,
            },
            CatalogueAge {
                ecosystem: Ecosystem::Go,
                as_of: None,
                source_state: None,
                latest_status: None,
                quarantined: 0,
                unattached: 0,
            },
            CatalogueAge {
                ecosystem: Ecosystem::Cargo,
                as_of: Some("2026-12-29T00:00:00.000000Z".into()),
                source_state: Some("live".into()),
                latest_status: Some("complete".into()),
                quarantined: 0,
                unattached: 0,
            },
            CatalogueAge {
                ecosystem: Ecosystem::Npm,
                as_of: Some("2026-12-28T00:00:00.000000Z".into()),
                source_state: Some("live".into()),
                latest_status: Some("partial".into()),
                quarantined: 1,
                unattached: 0,
            },
        ],
    }
}

struct Spec {
    advisory: &'static str,
    aliases: &'static [&'static str],
    purl: Purl,
    cvss: Option<u8>,
    kev: bool,
    epss: Option<u32>,
    locations: &'static [&'static str],
}

fn report() -> FindingsReport {
    let (engagement, run) = ids();
    let specs = [
        Spec {
            advisory: "CVE-2026-1001",
            aliases: &["GHSA-aaaa-0001-0001", "RUSTSEC-2026-0001"],
            purl: purl(Ecosystem::Cargo, "acme-parser", "1.1.0"),
            cvss: Some(98),
            kev: true,
            epss: Some(50_000),
            locations: &["Cargo.lock"],
        },
        Spec {
            advisory: "CVE-2026-1003",
            aliases: &["GO-2026-0003"],
            purl: purl(Ecosystem::Go, "example.com/mod", "v1.4.1"),
            cvss: None,
            kev: false,
            epss: Some(25_000),
            locations: &["go.sum"],
        },
        Spec {
            advisory: "GHSA-bbbb-0002-0002",
            aliases: &[],
            purl: purl(Ecosystem::Npm, "left-widget", "1.8.0"),
            cvss: Some(93),
            kev: false,
            epss: None,
            locations: &["package-lock.json", "web/package-lock.json"],
        },
        Spec {
            advisory: "GHSA-dddd-0004-0004",
            aliases: &[],
            purl: purl(Ecosystem::Npm, "small-lib", "2.0.1"),
            cvss: Some(53),
            kev: false,
            epss: None,
            locations: &["package-lock.json"],
        },
        Spec {
            advisory: "CVE-2026-1004",
            aliases: &["PYSEC-2026-4"],
            purl: purl(Ecosystem::PyPi, "data-tool", "2.9"),
            cvss: Some(75),
            kev: false,
            epss: Some(2_000),
            locations: &["services/my api/poetry.lock"],
        },
    ];
    let dedup = |spec: &Spec| format!("dependency:{}:{}", spec.advisory, spec.purl.as_str());
    let inputs: Vec<RankInput> = specs
        .iter()
        .map(|spec| RankInput {
            dedup_key: dedup(spec),
            advisory_revision: Some(format!("{}@2026-03-02T00:00:00.000000Z", spec.advisory)),
            kev: spec.kev.then(|| KevListing {
                date_added: "2026-04-15".into(),
            }),
            epss: spec.epss.map(|pcm| EpssScore {
                score: EpssPcm::from_pcm(pcm).unwrap(),
                score_date: "2026-12-29".into(),
            }),
            cvss: spec.cvss.map(|tenths| CvssEvidence {
                score: CvssScore::from_tenths(tenths).unwrap(),
                source: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
            }),
            reachability: Reachability::Unknown,
            criticality: Criticality::Unknown,
            exposure: Exposure::Unknown,
        })
        .collect();
    let ranking = v1(
        &Catalogues {
            kev: CatalogueState::Imported {
                as_of: "2026.12.29".into(),
            },
            epss: CatalogueState::NotImported,
        },
        &inputs,
    );
    let finding_id = |key: &str| {
        FindingId::derive(&json!({"engagement": engagement, "dedup_key": key})).unwrap()
    };
    let mut findings: Vec<Finding> = specs
        .iter()
        .map(|spec| {
            let key = dedup(spec);
            let item = ranking.items.iter().find(|i| i.dedup_key == key).unwrap();
            let cvss = spec.cvss.map(|t| CvssScore::from_tenths(t).unwrap());
            Finding {
                id: finding_id(&key),
                dedup_key: key,
                advisory: spec.advisory.into(),
                withheld_aliases: spec.aliases.iter().map(|a| (*a).into()).collect(),
                component: spec.purl.clone(),
                status: MatchStatus::Affected,
                severity: cvss.map_or(Severity::Critical, CvssScore::severity),
                cvss,
                locations: spec.locations.iter().map(|l| (*l).into()).collect(),
                rank: Some(Rank::from(item)),
            }
        })
        .collect();
    let undecided_purl = purl(Ecosystem::Cargo, "acme-parser", "1.1.0");
    let undecided_key = format!("dependency:OSV-2026-5:{}", undecided_purl.as_str());
    findings.push(Finding {
        id: finding_id(&undecided_key),
        dedup_key: undecided_key,
        advisory: "OSV-2026-5".into(),
        withheld_aliases: vec![],
        component: undecided_purl,
        status: MatchStatus::Undecided,
        severity: Severity::Critical,
        cvss: None,
        locations: vec!["Cargo.lock".into()],
        rank: None,
    });
    FindingsReport {
        tool: tool(),
        engagement,
        run,
        policy: RankingPolicy::from(&ranking),
        coverage: coverage(),
        findings,
    }
}

fn summary() -> ScanSummary {
    let (engagement, run) = ids();
    let sbom = sbom();
    ScanSummary {
        tool: tool(),
        engagement,
        run,
        subject: "demo-app".into(),
        admitted_at: at_seconds(ADMITTED),
        finished_at: at_seconds(ADMITTED + 3),
        run_manifest_sha256: sha256(&sbom.serial_seed),
        components: 7,
        findings: 6,
        coverage: coverage(),
        gate: None,
    }
}

/// The summary `gate ci --fail-at high --strict-coverage` writes for the same run.
fn gate_summary(report: &FindingsReport) -> ScanSummary {
    let gate = GateResult::evaluate(
        Severity::High,
        true,
        &report.findings,
        report.coverage.status,
    );
    ScanSummary {
        gate: Some(gate),
        ..summary()
    }
}

/// Every golden document, as (file name, bytes).
fn documents(
    sbom: &Sbom,
    report: &FindingsReport,
    summary: &ScanSummary,
) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "demo-app.cdx-1.7.json",
            export_sbom(Format::CycloneDx17, sbom).unwrap(),
        ),
        (
            "demo-app.cdx-1.6.json",
            export_sbom(Format::CycloneDx16, sbom).unwrap(),
        ),
        (
            "demo-app.spdx.json",
            export_sbom(Format::Spdx23, sbom).unwrap(),
        ),
        (
            "demo-app.sarif",
            export_findings(Format::Sarif210, report).unwrap(),
        ),
        (
            "demo-app.findings.json",
            export_findings(Format::Json, report).unwrap(),
        ),
        ("demo-app.scan.json", corro_json::scan(summary).unwrap()),
        (
            "demo-app.gate.json",
            corro_json::scan(&gate_summary(report)).unwrap(),
        ),
        (
            "demo-app.coverage.json",
            corro_json::coverage(&summary.run, &summary.coverage).unwrap(),
        ),
    ]
}

fn golden_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join(name)
}

#[test]
fn every_format_matches_its_golden_file() {
    let bless = std::env::var_os("CORRO_BLESS").is_some();
    for (name, bytes) in documents(&sbom(), &report(), &summary()) {
        let path = golden_path(name);
        if bless {
            std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        let expected = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            bytes == expected,
            "golden mismatch for {name}; actual output:\n{}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

#[test]
fn input_order_does_not_change_any_output() {
    let (sbom_forward, report_forward, summary_forward) = (sbom(), report(), summary());
    let mut sbom_reversed = sbom();
    sbom_reversed.components.reverse();
    sbom_reversed.dependencies.reverse();
    for component in &mut sbom_reversed.components {
        component.source_paths.reverse();
        component.checksums.reverse();
    }
    let mut report_reversed = report();
    report_reversed.findings.reverse();
    for finding in &mut report_reversed.findings {
        finding.withheld_aliases.reverse();
        finding.locations.reverse();
    }
    let mut summary_reversed = summary();
    for coverage in [
        &mut report_reversed.coverage,
        &mut summary_reversed.coverage,
    ] {
        coverage.catalogues.reverse();
        for dimension in &mut coverage.dimensions {
            dimension.gaps.reverse();
            dimension.exclusions.reverse();
        }
    }
    assert_eq!(
        documents(&sbom_forward, &report_forward, &summary_forward),
        documents(&sbom_reversed, &report_reversed, &summary_reversed)
    );
}

#[test]
fn sbom_formats_never_carry_a_wall_clock_time_or_an_absolute_path() {
    let sbom = sbom();
    for format in [Format::CycloneDx17, Format::CycloneDx16, Format::Spdx23] {
        let text = String::from_utf8(export_sbom(format, &sbom).unwrap()).unwrap();
        assert!(text.contains("2027-01-04T09:30:00"), "{format:?}");
        assert!(
            !text.contains("/home/") && !text.contains(":\\"),
            "{format:?}"
        );
    }
    let mut leaked = sbom;
    leaked.components[0].source_paths = vec!["/home/user/demo-app/Cargo.lock".into()];
    assert!(matches!(
        export_sbom(Format::CycloneDx17, &leaked),
        Err(ExportError::InvalidPath {
            field: "source_paths",
            ..
        })
    ));
}

#[test]
fn invalid_sboms_are_refused() {
    let mut duplicate = sbom();
    duplicate.components.push(duplicate.components[0].clone());
    assert!(matches!(
        export_sbom(Format::CycloneDx17, &duplicate),
        Err(ExportError::DuplicateComponent(_))
    ));

    let mut dangling = sbom();
    dangling.dependencies.push(Dependency {
        parent: purl(Ecosystem::Cargo, "demo-app", "0.1.0"),
        child: purl(Ecosystem::Cargo, "not-listed", "1.0.0"),
    });
    assert!(matches!(
        export_sbom(Format::Spdx23, &dangling),
        Err(ExportError::UnknownDependency { .. })
    ));

    let mut bad_hex = sbom();
    bad_hex.components[0].checksums[0].value = "AB".repeat(32);
    assert!(matches!(
        export_sbom(Format::CycloneDx16, &bad_hex),
        Err(ExportError::InvalidChecksum { .. })
    ));

    // m13: withheld checksum with values is refused.
    let mut withheld_with_hash = sbom();
    withheld_with_hash.components[0].checksum_withheld = true;
    assert!(
        export_sbom(Format::CycloneDx17, &withheld_with_hash).is_err(),
        "m13: checksum_withheld with checksums must fail"
    );

    // m13: complete status with gaps, duplicate dimensions, or duplicate catalogues must fail.
    let mut bad_cov = coverage();
    bad_cov.status = CoverageStatus::Complete;
    assert!(
        corro_json::coverage(&summary().run, &bad_cov).is_err(),
        "m13: complete coverage with gaps must fail"
    );
    let mut dup_dim = coverage();
    dup_dim.dimensions.push(dup_dim.dimensions[0].clone());
    assert!(
        corro_json::coverage(&summary().run, &dup_dim).is_err(),
        "m13: duplicate dimensions must fail"
    );
    let mut dup_cat = coverage();
    dup_cat.catalogues.push(dup_cat.catalogues[0].clone());
    assert!(
        corro_json::coverage(&summary().run, &dup_cat).is_err(),
        "m13: duplicate catalogues must fail"
    );

    // m14: absolute paths, traversal segments and path-like subjects must fail.
    for bad_path in [
        "/home/u/app/Cargo.lock",
        "C:\\app\\Cargo.lock",
        "../Cargo.lock",
        "a/../Cargo.lock",
    ] {
        let mut s = sbom();
        s.components[0].source_paths = vec![bad_path.into()];
        assert!(
            export_sbom(Format::CycloneDx17, &s).is_err(),
            "m14: SBOM must refuse {bad_path}"
        );
        let mut r = report();
        r.findings[0].locations = vec![bad_path.into()];
        assert!(
            export_findings(Format::Sarif210, &r).is_err(),
            "m14: SARIF must refuse {bad_path}"
        );
    }
    for bad_subject in ["/home/u/app", "C:\\app", "org/app", ".."] {
        let mut s = sbom();
        s.subject = bad_subject.into();
        assert!(
            export_sbom(Format::Spdx23, &s).is_err(),
            "m14: SBOM subject must refuse {bad_subject}"
        );
        let mut sm = summary();
        sm.subject = bad_subject.into();
        assert!(
            corro_json::scan(&sm).is_err(),
            "m14: scan subject must refuse {bad_subject}"
        );
    }
}

#[test]
fn formats_apply_only_to_their_document_kind() {
    assert!(matches!(
        export_sbom(Format::Sarif210, &sbom()),
        Err(ExportError::UnsupportedFormat { .. })
    ));
    assert!(matches!(
        export_findings(Format::Spdx23, &report()),
        Err(ExportError::UnsupportedFormat { .. })
    ));
}

#[test]
fn the_gate_counts_affected_findings_and_treats_review_items_as_incomplete() {
    let report = report();
    let affected: Vec<Finding> = report
        .findings
        .iter()
        .filter(|f| f.status == MatchStatus::Affected)
        .cloned()
        .collect();
    let review: Vec<Finding> = report
        .findings
        .iter()
        .filter(|f| f.status == MatchStatus::Undecided)
        .cloned()
        .collect();
    let (complete, partial) = (CoverageStatus::Complete, CoverageStatus::Partial);

    // Findings over the threshold win over incomplete coverage (exit 4).
    let over = GateResult::evaluate(Severity::High, true, &report.findings, partial);
    assert_eq!(over.outcome, GateOutcome::FindingsOverThreshold);
    assert_eq!((over.over_threshold, over.review_items), (4, 1));
    assert_eq!(over.outcome.exit_code(), 4);

    // An undecided pair never counts against the threshold, even when its band is critical.
    let only_review = GateResult::evaluate(Severity::Low, false, &review, complete);
    assert_eq!(only_review.over_threshold, 0);
    assert_eq!(only_review.outcome, GateOutcome::Pass);

    // Under strict coverage a review item or partial coverage is incomplete (exit 3).
    for (findings, coverage) in [(&review, complete), (&Vec::new(), partial)] {
        let strict = GateResult::evaluate(Severity::Critical, true, findings, coverage);
        assert_eq!(strict.outcome, GateOutcome::IncompleteCoverage);
        assert_eq!(strict.outcome.exit_code(), 3);
    }
    let low: Vec<Finding> = affected
        .into_iter()
        .filter(|f| f.severity < Severity::High)
        .collect();
    let pass = GateResult::evaluate(Severity::High, true, &low, complete);
    assert_eq!(pass.outcome, GateOutcome::Pass);
    assert_eq!(pass.outcome.exit_code(), 0);
}
