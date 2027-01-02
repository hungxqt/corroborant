//! Labelled claim-kind benchmark corpus evaluation (P1.7, INV-44, INV-45, R-17).
//!
//! Computes exact TP, FP, precision in basis points (`None` when denominator is 0,
//! never 100%), sample size, unsupported payloads, and insufficient-sample counts
//! directly from `fixtures/claim_corpus.json`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use corro_model::{ClaimPayload, ConfidenceBars};
use serde::Deserialize;

const CORPUS_JSON: &str = include_str!("fixtures/claim_corpus.json");
const MIN_SUFFICIENT_SAMPLES: usize = 5;

#[derive(Debug, Deserialize)]
struct CorpusFile {
    cases: Vec<CorpusCase>,
}

#[derive(Debug, Deserialize)]
struct CorpusCase {
    id: String,
    kind: String,
    confidence_bps: u16,
    ground_truth: bool,
    payload: serde_json::Value,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct KindMetrics {
    tp: usize,
    fp: usize,
    sample_size: usize,
    unsupported: usize,
    insufficient_sample: bool,
    /// Precision in basis points (`0..=10000`); `None` when `tp + fp == 0` (never 100%!).
    precision_bps: Option<u32>,
}

fn evaluate_corpus(cases: &[CorpusCase], bars: ConfidenceBars) -> BTreeMap<String, KindMetrics> {
    let mut out: BTreeMap<String, KindMetrics> = BTreeMap::new();
    for kind in ClaimPayload::ALL_KINDS {
        out.entry((*kind).to_owned()).or_default();
    }
    for case in cases {
        let entry = out.entry(case.kind.clone()).or_default();
        let Ok(payload) = serde_json::from_value::<ClaimPayload>(case.payload.clone()) else {
            entry.unsupported += 1;
            continue;
        };
        if payload.validate().is_err() || payload.kind_name() != case.kind {
            entry.unsupported += 1;
            continue;
        }
        entry.sample_size += 1;
        let bar = bars.bar_for(payload.claim_class());
        let accepted = case.confidence_bps >= bar;
        if accepted {
            if case.ground_truth {
                entry.tp += 1;
            } else {
                entry.fp += 1;
            }
        }
    }
    for metrics in out.values_mut() {
        let denom = metrics.tp + metrics.fp;
        metrics.precision_bps = if denom == 0 {
            None
        } else {
            Some(((metrics.tp as u64 * 10_000) / denom as u64) as u32)
        };
        metrics.insufficient_sample = metrics.sample_size < MIN_SUFFICIENT_SAMPLES;
    }
    out
}

#[test]
fn labelled_corpus_covers_all_ten_kinds_and_never_fabricates_empty_precision() {
    let corpus: CorpusFile = serde_json::from_str(CORPUS_JSON).unwrap();
    let bars = ConfidenceBars::default();
    let report = evaluate_corpus(&corpus.cases, bars);

    for kind in ClaimPayload::ALL_KINDS {
        let m = report.get(*kind).expect("kind missing from report");
        assert!(
            m.sample_size >= 1,
            "kind {kind} must have >=1 labelled case"
        );
        assert_eq!(m.unsupported, 0, "valid kind {kind} had unsupported case");
        assert!(
            m.insufficient_sample,
            "small synthetic fixture should disclose insufficient_sample"
        );
    }

    // Proof-class bar (9500) rejects dyn-2 (9100), so dynamic-analysis has TP=1, FP=0, precision=10000.
    let dyn_m = &report["dynamic-analysis"];
    assert_eq!((dyn_m.tp, dyn_m.fp, dyn_m.sample_size), (1, 0, 2));
    assert_eq!(dyn_m.precision_bps, Some(10_000));

    // reachability: reach-1 TP (8200>=7500, true), reach-2 FP (7900>=7500, false), reach-3 rejected (6000<7500).
    let reach_m = &report["reachability"];
    assert_eq!((reach_m.tp, reach_m.fp, reach_m.sample_size), (1, 1, 3));
    assert_eq!(reach_m.precision_bps, Some(5_000));

    // severity-change: sev-1 TP (9600>=9500, true), sev-2 FP (9550>=9500, false).
    let sev_m = &report["severity-change"];
    assert_eq!((sev_m.tp, sev_m.fp, sev_m.sample_size), (1, 1, 2));
    assert_eq!(sev_m.precision_bps, Some(5_000));

    // Unsupported kind is counted and never enters TP/FP.
    let unsup = &report["exec-command"];
    assert_eq!((unsup.tp, unsup.fp, unsup.unsupported), (0, 0, 1));
    assert_eq!(unsup.precision_bps, None);

    // Empty corpus must produce None precision (never 100%).
    let empty = evaluate_corpus(&[], bars);
    for (kind, m) in &empty {
        assert_eq!(m.sample_size, 0, "{kind}");
        assert_eq!(
            m.precision_bps, None,
            "empty corpus must not report 100% for {kind}"
        );
        assert!(m.insufficient_sample, "{kind}");
    }

    // Verify all case IDs are unique.
    let ids: std::collections::BTreeSet<&str> =
        corpus.cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), corpus.cases.len());

    // Emit deterministic per-claim-kind JSON report (synthetic fixture mechanics only;
    // live LLM evaluation is NOT_RUN).
    let per_kind: BTreeMap<String, serde_json::Value> = report
        .iter()
        .map(|(kind, m)| {
            (
                kind.clone(),
                serde_json::json!({
                    "tp": m.tp,
                    "fp": m.fp,
                    "sample_size": m.sample_size,
                    "unsupported": m.unsupported,
                    "insufficient_sample": m.insufficient_sample,
                    "precision_bps": m.precision_bps,
                }),
            )
        })
        .collect();
    let json_report = serde_json::json!({
        "schema": "corro.claim-corpus-report/v1",
        "mode": "synthetic-fixture-mechanics",
        "live_llm_evaluation": "NOT_RUN",
        "min_sufficient_samples": MIN_SUFFICIENT_SAMPLES,
        "confidence_bars": {
            "standard_bps": bars.standard_bps,
            "proof_bps": bars.proof_bps,
            "deterministic_bps": bars.deterministic_bps,
        },
        "kinds": per_kind,
    });
    println!("CLAIM_CORPUS_REPORT_JSON={json_report}");
}

#[tokio::test]
async fn verify_claim_enforces_exact_bps_boundaries_and_non_retroactivity() {
    use corro_kernel::claim::{propose_claim, verify_claim};
    use corro_kernel::identity::{OperatorKey, principal_id};
    use corro_kernel::{Authorizer, EngagementPolicy, Operation, ResourceRef, authn, engagement};
    use corro_model::{AuditDraft, AuditOutcome, ClaimStatus, FindingId, UtcTimestamp, sha256};
    use corro_store::{
        AupAcceptance, CredentialKind, CredentialRecord, PrincipalKind, PrincipalRecord, Role,
        RoleBinding, Store, UnitOfWork, Write,
    };
    use corro_store_sqlite::SqliteStore;

    let dir = tempfile::tempdir().unwrap();
    let now = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
    let store = SqliteStore::open(&dir.path().join("claims.db"), now)
        .await
        .unwrap();
    let install = OperatorKey::generate().unwrap();
    let proposer_key = OperatorKey::generate().unwrap();
    let verifier_key = OperatorKey::generate().unwrap();
    let init = authn::initialise(&store, &install, &proposer_key, "proposer", now)
        .await
        .unwrap();
    let verifier_id = principal_id(&init.boundary, PrincipalKind::Human, &verifier_key).unwrap();
    let cur = corro_kernel::aup::current();
    store
        .commit(
            &init.boundary,
            UnitOfWork::new()
                .with(Write::PutPrincipal(PrincipalRecord {
                    id: verifier_id.clone(),
                    kind: PrincipalKind::Human,
                    display_name: "verifier".to_owned(),
                    created_at: now,
                }))
                .with(Write::PutCredential(CredentialRecord {
                    key_sha256: sha256(&verifier_key.public_key()),
                    principal: verifier_id.clone(),
                    kind: CredentialKind::LocalKey,
                    created_at: now,
                    revoked_at: None,
                }))
                .with(Write::PutRoleBinding(RoleBinding {
                    principal: verifier_id.clone(),
                    role: Role::Reviewer,
                }))
                .with(Write::PutAupAcceptance(AupAcceptance {
                    principal: verifier_id.clone(),
                    aup_version: cur.version.to_owned(),
                    aup_sha256: cur.sha256,
                    accepted_at: now,
                })),
            AuditDraft::new(
                init.operator.clone(),
                "test.seed",
                verifier_id.as_str(),
                AuditOutcome::Allowed,
                now,
            ),
        )
        .await
        .unwrap();

    let proposer = authn::authenticate(&store, &init.boundary, &proposer_key, now)
        .await
        .unwrap();
    let verifier = authn::authenticate(&store, &init.boundary, &verifier_key, now)
        .await
        .unwrap();
    let authz = Authorizer::built_in().unwrap();
    let res = ResourceRef {
        boundary: init.boundary.clone(),
    };
    let eng_auth = authz
        .decide_operation_audited(&store, &proposer, Operation::EngagementCreate, &res, now)
        .await
        .unwrap();
    let eng = engagement::create(
        &store,
        &eng_auth,
        &EngagementPolicy::local_quickstart_with_slug("claims", "/work/claims", now).unwrap(),
        now,
    )
    .await
    .unwrap();
    let prop_auth = authz
        .decide_operation_audited(&store, &proposer, Operation::ClaimPropose, &res, now)
        .await
        .unwrap();
    let verify_auth = authz
        .decide_operation_audited(&store, &verifier, Operation::ClaimVerify, &res, now)
        .await
        .unwrap();
    let self_verify_auth = authz
        .decide_operation_audited(&store, &proposer, Operation::ClaimVerify, &res, now)
        .await
        .unwrap();

    let std_low = propose_claim(
        &store,
        &prop_auth,
        &eng.id,
        ClaimPayload::StaticAnalysis {
            rule_id: "sast.boundary-low".to_owned(),
            path: "src/app.rs".to_owned(),
            line: 10,
            rationale: "boundary test low".to_owned(),
        },
        false,
        now,
    )
    .await
    .unwrap();
    let std_ok = propose_claim(
        &store,
        &prop_auth,
        &eng.id,
        ClaimPayload::StaticAnalysis {
            rule_id: "sast.boundary-ok".to_owned(),
            path: "src/app.rs".to_owned(),
            line: 11,
            rationale: "boundary test exact".to_owned(),
        },
        false,
        now,
    )
    .await
    .unwrap();
    let proof_low = propose_claim(
        &store,
        &prop_auth,
        &eng.id,
        ClaimPayload::DynamicAnalysis {
            finding_id: FindingId::derive(&serde_json::json!({"e": eng.id, "k": "b-low"})).unwrap(),
            evidence_seq: 1,
            rationale: "proof boundary low".to_owned(),
        },
        false,
        now,
    )
    .await
    .unwrap();
    let proof_ok = propose_claim(
        &store,
        &prop_auth,
        &eng.id,
        ClaimPayload::DynamicAnalysis {
            finding_id: FindingId::derive(&serde_json::json!({"e": eng.id, "k": "b-ok"})).unwrap(),
            evidence_seq: 2,
            rationale: "proof boundary exact".to_owned(),
        },
        false,
        now,
    )
    .await
    .unwrap();

    let bars = ConfidenceBars::default();

    // Self-verification by proposer must fail (INV-43).
    assert!(
        verify_claim(
            &store,
            &self_verify_auth,
            &std_low.id,
            7500,
            bars,
            "self",
            now
        )
        .await
        .is_err()
    );

    // 7499 rejected, 7500 accepted on standard claim; 9901 rejected (> max 9900).
    let v_low = verify_claim(&store, &verify_auth, &std_low.id, 7499, bars, "low", now)
        .await
        .unwrap();
    assert_eq!(v_low.decision, ClaimStatus::Rejected);
    assert_eq!(v_low.applied_threshold_bps, 7500);
    assert!(
        verify_claim(&store, &verify_auth, &std_ok.id, 9901, bars, "over", now)
            .await
            .is_err()
    );
    let v_std_ok = verify_claim(&store, &verify_auth, &std_ok.id, 7500, bars, "exact", now)
        .await
        .unwrap();
    assert_eq!(v_std_ok.decision, ClaimStatus::Verified);
    assert_eq!(v_std_ok.applied_threshold_bps, 7500);

    // Proof claim: 9499 rejected, 9500 accepted, 9901 rejected.
    let p_low = verify_claim(
        &store,
        &verify_auth,
        &proof_low.id,
        9499,
        bars,
        "below proof",
        now,
    )
    .await
    .unwrap();
    assert_eq!(p_low.decision, ClaimStatus::Rejected);
    assert_eq!(p_low.applied_threshold_bps, 9500);
    assert!(
        verify_claim(
            &store,
            &verify_auth,
            &proof_ok.id,
            9901,
            bars,
            "over max",
            now,
        )
        .await
        .is_err()
    );
    let p_ok = verify_claim(
        &store,
        &verify_auth,
        &proof_ok.id,
        9500,
        bars,
        "exact proof",
        now,
    )
    .await
    .unwrap();
    assert_eq!(p_ok.decision, ClaimStatus::Verified);
    assert_eq!(p_ok.applied_threshold_bps, 9500);

    // Already-verified claim keeps its recorded threshold even after bars are raised later.
    let stored = store
        .get_claim(&init.boundary, &std_ok.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, ClaimStatus::Verified);
    let verdicts = store
        .claim_verdicts(&init.boundary, &std_ok.id)
        .await
        .unwrap();
    assert_eq!(verdicts.last().unwrap().applied_threshold_bps, 7500);
    let raised = ConfidenceBars {
        standard_bps: 9000,
        proof_bps: 9900,
        deterministic_bps: 9900,
    };
    let std_after = propose_claim(
        &store,
        &prop_auth,
        &eng.id,
        ClaimPayload::StaticAnalysis {
            rule_id: "sast.after-raise".to_owned(),
            path: "src/app.rs".to_owned(),
            line: 12,
            rationale: "after bar raise".to_owned(),
        },
        false,
        now,
    )
    .await
    .unwrap();
    let v_after = verify_claim(
        &store,
        &verify_auth,
        &std_after.id,
        8500,
        raised,
        "raised",
        now,
    )
    .await
    .unwrap();
    assert_eq!(v_after.decision, ClaimStatus::Rejected);
    assert_eq!(v_after.applied_threshold_bps, 9000);
    // Earlier verified claim stays Verified with applied_threshold_bps = 7500.
    let still_verified = store
        .get_claim(&init.boundary, &std_ok.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_verified.status, ClaimStatus::Verified);
    let old_verdicts = store
        .claim_verdicts(&init.boundary, &std_ok.id)
        .await
        .unwrap();
    assert_eq!(old_verdicts.last().unwrap().applied_threshold_bps, 7500);
}
