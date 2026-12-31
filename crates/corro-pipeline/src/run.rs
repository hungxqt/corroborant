//! Execution of a single scan job (plan §2.7 stages 0–8).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use corro_advisory::catalogue::{self, match_stored, rank_stored};
use corro_advisory::matching::{AdvisoryMatch, MatchGap, MatchStatus as AdvisoryMatchStatus};
use corro_advisory::ranking::Finding as AdvisoryFinding;
use corro_export::{
    Checksum, Component as ExportComponent, Dependency as ExportDependency, Format, Origin, Sbom,
    Tool, export_sbom,
};
use corro_kernel::audit::AuditBuilder;
use corro_kernel::evidence::{SCAN_COMPLETED, SealRequest, seal};
use corro_kernel::policy::EngagementPolicy;
use corro_kernel::scope::Target;
use corro_kernel::{
    Authorizer, ExecutionGate, KernelError, ResourceRef, SandboxReady, ScaAnalyze, TargetBinding,
    aup, authn,
};
use corro_model::canon::to_canonical_value_bytes;
use corro_model::risk_order;
use corro_model::{
    AuditOutcome, BoundaryId, FindingId, PrincipalId, Purl, RetentionClass, ScanRunId,
    UtcTimestamp, sha256, value_from_slice_strict,
};
use corro_store::{
    ClaimedJob, ComponentEdge, ComponentRecord, CoverageEntry, CoverageStatus, FindingUpsert,
    JobOutcome, MatchStatus as StoreMatchStatus, RankingItem, RankingRecord, ScanRunRecord,
    ScanStatus, Store, UnitOfWork, VulnMatch, WorkQueue, Write,
};
use serde_json::json;

use crate::acquire::acquire;
use crate::analyzer::{AnalysisOutput, Analyzer, AnalyzerError};
use crate::coverage::{self, Gap, reasons};
use crate::documents::{
    RunManifestInput, format_checksums, input_manifest_bytes, matches_ranking_bytes,
    producer_manifest_record, run_manifest_bytes, stopped_output, to_export_checksum,
    to_export_origin, to_model_ecosystem,
};
use crate::job::{Operator, PipelineSettings, ScanOutcome, ScanPayload, ScanResult};

/// Merges analyzer components that map to the same canonical Package-URL,
/// applying INV-17 checksum withholding when non-empty checksum sets disagree.
struct MergedComponent {
    purl: Purl,
    origin: Origin,
    checksum_sets: BTreeSet<BTreeSet<Checksum>>,
    withheld: bool,
    source_paths: BTreeSet<String>,
}

fn error_jcs(code: &str, message: &str) -> String {
    to_canonical_value_bytes(&json!({"code": code, "message": message}))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_else(|_| r#"{"code":"error"}"#.to_owned())
}

fn result_jcs(result: &ScanResult) -> String {
    to_canonical_value_bytes(&json!({
        "components": result.components,
        "coverage_status": result.coverage_status.as_str(),
        "evidence_head": {
            "link_hash": result.evidence_head.link_hash.to_string(),
            "seq": result.evidence_head.seq,
        },
        "findings": result.findings,
        "ordinal": result.ordinal,
        "review_items": result.review_items,
        "run_manifest_sha256": result.run_manifest_sha256.to_string(),
        "scan_run": result.scan_run_id,
    }))
    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    .unwrap_or_else(|_| r#"{"status":"completed"}"#.to_owned())
}

struct Failure<'a> {
    subject: &'a str,
    action: &'a str,
    code: &'a str,
    message: String,
    run_to_finish: Option<ScanRunRecord>,
}

async fn fail_job<S: Store + WorkQueue>(
    store: &S,
    job: &ClaimedJob,
    actor: &PrincipalId,
    failure: Failure<'_>,
    now: UtcTimestamp,
) -> ScanOutcome {
    let mut work = UnitOfWork::new();
    if let Some(mut run) = failure.run_to_finish {
        run.status = ScanStatus::Failed;
        run.finished_at = Some(now);
        work.push(Write::FinishScanRun(run));
    }
    let audit = AuditBuilder::new(
        actor,
        failure.action,
        failure.subject,
        AuditOutcome::Refused,
        now,
    )
    .reason(failure.code)
    .detail("job_id", job.id.as_str())
    .detail("error", failure.message.as_str())
    .build();
    let _ = store
        .complete(
            &job.boundary,
            &job.id,
            job.fencing_token,
            JobOutcome::Failed {
                result_jcs: error_jcs(failure.code, &failure.message),
            },
            work,
            audit,
        )
        .await;
    ScanOutcome::Failed(failure.message)
}

async fn refuse_job<S: Store + WorkQueue>(
    store: &S,
    job: &ClaimedJob,
    actor: &PrincipalId,
    subject: &str,
    refusal: corro_kernel::Refusal,
    now: UtcTimestamp,
) -> ScanOutcome {
    let audit = AuditBuilder::new(actor, "scan.refused", subject, AuditOutcome::Refused, now)
        .reason(refusal.code())
        .detail("job_id", job.id.as_str())
        .build();
    let _ = store
        .complete(
            &job.boundary,
            &job.id,
            job.fencing_token,
            JobOutcome::Failed {
                result_jcs: error_jcs(refusal.code(), &refusal.to_string()),
            },
            UnitOfWork::new(),
            audit,
        )
        .await;
    ScanOutcome::Refused(refusal)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_scan<S, A>(
    store: &S,
    analyzer: &Arc<A>,
    operator: &Operator,
    authorizer: &Authorizer,
    settings: &PipelineSettings,
    job: &ClaimedJob,
    sandbox_ready: SandboxReady,
    now: UtcTimestamp,
) -> ScanOutcome
where
    S: Store + WorkQueue,
    A: Analyzer,
{
    let boundary = &job.boundary;
    let payload: ScanPayload = match value_from_slice_strict(job.payload_jcs.as_bytes())
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
    {
        Some(payload) => payload,
        None => {
            let fallback_actor = match PrincipalId::derive(&json!({"system": "scheduler"})) {
                Ok(id) => id,
                Err(e) => return ScanOutcome::Failed(e.to_string()),
            };
            return fail_job(
                store,
                job,
                &fallback_actor,
                Failure {
                    subject: job.id.as_str(),
                    action: "scan.failed",
                    code: "invalid-payload",
                    message: "scan job payload is invalid".to_owned(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };

    // Stage 0: Authenticate -> Authorize -> AUP -> Gate admit.
    let who = match authn::authenticate(store, boundary, &operator.key, now).await {
        Ok(who) => who,
        Err(KernelError::Refused(refusal)) => {
            let fallback_actor = match PrincipalId::derive(&json!({"system": "unauthenticated"})) {
                Ok(id) => id,
                Err(e) => return ScanOutcome::Failed(e.to_string()),
            };
            return refuse_job(
                store,
                job,
                &fallback_actor,
                payload.engagement.as_str(),
                refusal,
                now,
            )
            .await;
        }
        Err(error) => {
            let fallback_actor = match PrincipalId::derive(&json!({"system": "scheduler"})) {
                Ok(id) => id,
                Err(e) => return ScanOutcome::Failed(e.to_string()),
            };
            return fail_job(
                store,
                job,
                &fallback_actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "auth-error",
                    message: error.to_string(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };
    let actor = who.principal_id().clone();
    let resource = ResourceRef {
        boundary: boundary.clone(),
    };
    let authorization = match authorizer
        .decide_audited::<ScaAnalyze, S>(store, &who, &resource, now)
        .await
    {
        Ok(auth) => auth,
        Err(refusal) => {
            return refuse_job(
                store,
                job,
                &actor,
                payload.engagement.as_str(),
                refusal,
                now,
            )
            .await;
        }
    };
    let authorization = match aup::accept_for(store, authorization, now).await {
        Ok(auth) => auth,
        Err(KernelError::Refused(refusal)) => {
            return refuse_job(
                store,
                job,
                &actor,
                payload.engagement.as_str(),
                refusal,
                now,
            )
            .await;
        }
        Err(error) => {
            return fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "aup-error",
                    message: error.to_string(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };
    let canonical_root = match std::fs::canonicalize(&payload.target) {
        Ok(path) => path,
        Err(error) => {
            return fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "acquire-failed",
                    message: format!("cannot canonicalize scan target: {error}"),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };
    let Some(canonical_text) = canonical_root.to_str() else {
        return fail_job(
            store,
            job,
            &actor,
            Failure {
                subject: payload.engagement.as_str(),
                action: "scan.failed",
                code: "acquire-failed",
                message: "canonical scan target path is not valid UTF-8".to_owned(),
                run_to_finish: None,
            },
            now,
        )
        .await;
    };
    let target = match Target::local_repository(canonical_text) {
        Ok(target) => target,
        Err(error) => {
            return fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "invalid-target",
                    message: error.to_string(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };
    let gate = ExecutionGate::new(settings.skew);
    let permit = match gate
        .admit(
            store,
            authorization,
            &payload.engagement,
            &TargetBinding::Live(target.clone()),
            now,
            Ok(sandbox_ready),
        )
        .await
    {
        Ok(permit) => permit,
        Err(refusal) => {
            return refuse_job(
                store,
                job,
                &actor,
                payload.engagement.as_str(),
                refusal,
                now,
            )
            .await;
        }
    };
    let admitted_at = permit.admitted_at();

    // Read engagement policy for scan exclusions.
    let engagement_record = match store.get_engagement(boundary, &payload.engagement).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            return fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "engagement-missing",
                    message: "engagement disappeared after admission".to_owned(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
        Err(error) => {
            return fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "store-error",
                    message: error.to_string(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };
    let policy =
        match EngagementPolicy::from_canonical_json(engagement_record.policy_jcs.as_bytes()) {
            Ok(policy) => policy,
            Err(error) => {
                return fail_job(
                    store,
                    job,
                    &actor,
                    Failure {
                        subject: payload.engagement.as_str(),
                        action: "scan.failed",
                        code: "policy-error",
                        message: error.to_string(),
                        run_to_finish: None,
                    },
                    now,
                )
                .await;
            }
        };

    // Derive ScanRunId and insert running scan_run (insert-only, F5).
    let scan_run_id = match ScanRunId::derive(&json!({
        "boundary": boundary,
        "engagement": payload.engagement,
        "ordinal": payload.ordinal,
    })) {
        Ok(id) => id,
        Err(error) => {
            return fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "id-error",
                    message: error.to_string(),
                    run_to_finish: None,
                },
                now,
            )
            .await;
        }
    };
    let scan_run = ScanRunRecord {
        id: scan_run_id.clone(),
        engagement: payload.engagement.clone(),
        ordinal: payload.ordinal,
        target: target.to_string(),
        status: ScanStatus::Running,
        admitted_at,
        finished_at: None,
        run_manifest_sha256: None,
        coverage_status: None,
    };
    let start_audit = AuditBuilder::new(
        &actor,
        "scan.started",
        payload.engagement.as_str(),
        AuditOutcome::Recorded,
        admitted_at,
    )
    .detail("scan_run", scan_run_id.as_str())
    .detail("ordinal", payload.ordinal)
    .detail("job_id", job.id.as_str())
    .build();
    if let Err(error) = store
        .commit(
            boundary,
            UnitOfWork::new().with(Write::PutScanRun(scan_run.clone())),
            start_audit,
        )
        .await
    {
        return fail_job(
            store,
            job,
            &actor,
            Failure {
                subject: payload.engagement.as_str(),
                action: "scan.failed",
                code: "scan-run-conflict",
                message: error.to_string(),
                run_to_finish: None,
            },
            now,
        )
        .await;
    }

    // Stages 1–8. On error after PutScanRun, finish the run as Failed.
    let ctx = RunContext {
        store,
        boundary,
        actor: &actor,
        analyzer,
        settings,
        job,
        payload: &payload,
        canonical_root: &canonical_root,
        target: &target,
        policy: &policy,
        scan_run: &scan_run,
        now,
    };
    match run_stages(&ctx, permit).await {
        Ok(result) => ScanOutcome::Completed(result),
        Err(message) => {
            fail_job(
                store,
                job,
                &actor,
                Failure {
                    subject: payload.engagement.as_str(),
                    action: "scan.failed",
                    code: "scan-failed",
                    message,
                    run_to_finish: Some(scan_run),
                },
                now,
            )
            .await
        }
    }
}

struct RunContext<'a, S, A> {
    store: &'a S,
    boundary: &'a BoundaryId,
    actor: &'a PrincipalId,
    analyzer: &'a Arc<A>,
    settings: &'a PipelineSettings,
    job: &'a ClaimedJob,
    payload: &'a ScanPayload,
    canonical_root: &'a Path,
    target: &'a Target,
    policy: &'a EngagementPolicy,
    scan_run: &'a ScanRunRecord,
    now: UtcTimestamp,
}

async fn run_stages<S, A>(
    ctx: &RunContext<'_, S, A>,
    permit: corro_kernel::Permit<ScaAnalyze>,
) -> Result<ScanResult, String>
where
    S: Store + WorkQueue,
    A: Analyzer,
{
    let store = ctx.store;
    let boundary = ctx.boundary;
    let scan_run_id = &ctx.scan_run.id;
    let engagement = &ctx.payload.engagement;
    let admitted_at = ctx.scan_run.admitted_at;

    // Stages 1 & 2: Acquire & Detect (on blocking thread to avoid stalling executor).
    let root = ctx.canonical_root.to_path_buf();
    let exclude = ctx.policy.scan_exclude.clone();
    let limits = ctx.settings.acquire_limits;
    let acquired = tokio::task::spawn_blocking(move || acquire(&root, &exclude, &limits))
        .await
        .map_err(|e| format!("acquire task failed: {e}"))?
        .map_err(|e| e.to_string())?;
    let mut gaps: BTreeSet<Gap> = acquired.gaps.iter().cloned().collect();
    let input_manifest = input_manifest_bytes(&acquired).map_err(|e| e.to_string())?;
    let input_manifest_sha256 = sha256(&input_manifest);

    // Stage 3: Analyze (MUST run via spawn_blocking; engine host uses sync WASI bindings).
    let analyzer_handle = Arc::clone(ctx.analyzer);
    let target_for_analyzer = ctx.target.clone();
    let files_for_analyzer = acquired.files.clone();
    let producer = ctx.analyzer.producer();
    let producer_label = format!("{}/{}", producer.name, producer.version);
    let analysis_result = tokio::task::spawn_blocking(move || {
        analyzer_handle.analyze(permit, target_for_analyzer, files_for_analyzer)
    })
    .await
    .map_err(|e| format!("analyzer task failed: {e}"))?;
    let analysis: AnalysisOutput = match analysis_result {
        Ok(output) => output,
        Err(AnalyzerError::ResourceLimit { limit }) => {
            stopped_output(&acquired.files, &limit).map_err(|e| e.to_string())?
        }
        Err(AnalyzerError::Failed(detail)) => return Err(detail),
    };

    for gap in &analysis.output.gaps {
        gaps.insert(Gap::new(&gap.path, coverage::from_sdk_gap(gap.reason)));
    }
    if analysis.limit.is_some() {
        // INV-94: a run stopped by a resource limit is always partial with
        // one `resource-limit` gap per input file ("." when none exist).
        if acquired.files.is_empty() {
            gaps.insert(Gap::new(".", reasons::RESOURCE_LIMIT));
        } else {
            for file in &acquired.files {
                gaps.insert(Gap::new(&file.path, reasons::RESOURCE_LIMIT));
            }
        }
    }

    // Build canonical components and edges (merging duplicate purls with INV-17).
    let mut index_to_purl: Vec<Option<Purl>> = Vec::with_capacity(analysis.output.components.len());
    let mut merged: BTreeMap<Purl, MergedComponent> = BTreeMap::new();
    for component in &analysis.output.components {
        let ecosystem = to_model_ecosystem(component.ecosystem);
        let purl = match Purl::new(ecosystem, &component.name, component.version.as_deref()) {
            Ok(purl) => purl,
            Err(_) => {
                index_to_purl.push(None);
                let subject = component
                    .lockfiles
                    .first()
                    .map_or(".", String::as_str)
                    .to_owned();
                gaps.insert(Gap::new(subject, reasons::PARSE_ERROR));
                continue;
            }
        };
        index_to_purl.push(Some(purl.clone()));
        let origin = to_export_origin(component.origin);
        let checksum_set: BTreeSet<Checksum> =
            component.checksums.iter().map(to_export_checksum).collect();
        let entry = merged
            .entry(purl.clone())
            .or_insert_with(|| MergedComponent {
                purl,
                origin,
                checksum_sets: BTreeSet::new(),
                withheld: false,
                source_paths: BTreeSet::new(),
            });
        entry.origin = entry.origin.min(origin);
        entry.withheld |= component.checksum_withheld;
        if !checksum_set.is_empty() {
            entry.checksum_sets.insert(checksum_set);
        }
        entry
            .source_paths
            .extend(component.lockfiles.iter().cloned());
    }

    let mut export_components = Vec::with_capacity(merged.len());
    let mut store_components = Vec::with_capacity(merged.len());
    let mut inventory_ecosystems = BTreeSet::new();
    for component in merged.into_values() {
        inventory_ecosystems.insert(component.purl.ecosystem());
        let withheld = component.withheld || component.checksum_sets.len() > 1;
        let checksums: Vec<Checksum> = match (withheld, component.checksum_sets.into_iter().next())
        {
            (false, Some(set)) => set.into_iter().collect(),
            _ => Vec::new(),
        };
        let source_paths: Vec<String> = component.source_paths.into_iter().collect();
        store_components.push(ComponentRecord {
            purl: component.purl.clone(),
            checksum: format_checksums(&checksums, withheld),
            scope: None,
            source_paths: source_paths.clone(),
        });
        export_components.push(ExportComponent {
            purl: component.purl,
            origin: component.origin,
            checksums,
            checksum_withheld: withheld,
            source_paths,
        });
    }

    let mut edge_set: BTreeSet<(Purl, Purl)> = BTreeSet::new();
    for edge in &analysis.output.edges {
        if let (Some(Some(parent)), Some(Some(child))) = (
            index_to_purl.get(edge.parent as usize),
            index_to_purl.get(edge.child as usize),
        ) {
            edge_set.insert((parent.clone(), child.clone()));
        }
    }
    let export_edges: Vec<ExportDependency> = edge_set
        .iter()
        .map(|(parent, child)| ExportDependency {
            parent: parent.clone(),
            child: child.clone(),
        })
        .collect();
    let store_edges: Vec<ComponentEdge> = edge_set
        .into_iter()
        .map(|(parent, child)| ComponentEdge { parent, child })
        .collect();

    // Build producer manifest and run manifest (free of output hashes).
    let producer_manifest = producer_manifest_record(&producer).map_err(|e| e.to_string())?;
    let run_manifest = run_manifest_bytes(&RunManifestInput {
        scan_run: scan_run_id,
        engagement,
        ordinal: ctx.payload.ordinal,
        subject: &ctx.payload.subject,
        admitted_at,
        input_manifest_sha256,
        producer: &producer,
        tool_name: &ctx.settings.tool_name,
        tool_version: &ctx.settings.tool_version,
        ranking_policy_id: risk_order::POLICY_ID,
        ranking_policy_version: risk_order::POLICY_VERSION,
        ranking_policy_sha256: risk_order::policy_sha256(),
    })
    .map_err(|e| e.to_string())?;
    let run_manifest_sha256 = sha256(&run_manifest);

    // Stage 4: SBOM (deterministic CycloneDX 1.7, serial derived from run_manifest).
    let sbom = Sbom {
        tool: Tool {
            name: ctx.settings.tool_name.clone(),
            version: ctx.settings.tool_version.clone(),
        },
        subject: ctx.payload.subject.clone(),
        run: scan_run_id.clone(),
        admitted_at,
        run_manifest: run_manifest.clone(),
        components: export_components,
        dependencies: export_edges,
    };
    let sbom_bytes = export_sbom(Format::CycloneDx17, &sbom).map_err(|e| e.to_string())?;

    // Stage 5: Match against stored advisory catalogue.
    let cat_coverage = catalogue::coverage(store, boundary)
        .await
        .map_err(|e| e.to_string())?;
    for match_gap in corro_advisory::matching::missing_catalogues(
        inventory_ecosystems,
        &cat_coverage.imported_ecosystems(),
    ) {
        if let MatchGap::AdvisoryCoverageMissing { ecosystem } = match_gap {
            gaps.insert(Gap::new(
                ecosystem.purl_type(),
                reasons::ADVISORY_COVERAGE_MISSING,
            ));
        }
    }

    let mut matched_pairs: Vec<(Purl, AdvisoryMatch)> = Vec::new();
    for component in &store_components {
        let component_matches = match_stored(store, boundary, &component.purl)
            .await
            .map_err(|e| e.to_string())?;
        for m in component_matches {
            matched_pairs.push((component.purl.clone(), m));
        }
    }
    matched_pairs
        .sort_by(|(pa, ma), (pb, mb)| ma.dedup_key(pa).as_bytes().cmp(mb.dedup_key(pb).as_bytes()));

    // Stages 6 & 7: Prioritise (affected only) and derive findings (affected only).
    // Undecided pairs are review items: stored in vuln_match, never confirmed
    // findings, never ranked, and emit `range-unevaluable` gaps (decision 0003 §8).
    let mut store_matches = Vec::with_capacity(matched_pairs.len());
    let mut advisory_findings = Vec::new();
    let mut finding_upserts = Vec::new();
    let mut dedup_to_finding_id: BTreeMap<String, FindingId> = BTreeMap::new();
    let mut review_items: u64 = 0;

    for (purl, matched) in &matched_pairs {
        let dedup_key = matched.dedup_key(purl);
        let status = match matched.status() {
            AdvisoryMatchStatus::Affected => StoreMatchStatus::Affected,
            AdvisoryMatchStatus::Undecided => StoreMatchStatus::Undecided,
        };
        store_matches.push(VulnMatch {
            dedup_key: dedup_key.clone(),
            winner_id: matched.winner_id().to_owned(),
            withheld_aliases: matched.withheld_aliases().to_vec(),
            purl: purl.clone(),
            status,
        });
        match status {
            StoreMatchStatus::Affected => {
                let finding_id = FindingId::derive(&json!({
                    "dedup_key": dedup_key,
                    "engagement": engagement,
                }))
                .map_err(|e| e.to_string())?;
                dedup_to_finding_id.insert(dedup_key.clone(), finding_id.clone());
                finding_upserts.push(FindingUpsert {
                    id: finding_id,
                    dedup_key,
                    kind: "dependency".to_owned(),
                });
                advisory_findings.push(AdvisoryFinding {
                    component: purl,
                    matched,
                });
            }
            StoreMatchStatus::Undecided => {
                review_items += 1;
                gaps.insert(Gap::new(dedup_key, reasons::RANGE_UNEVALUABLE));
            }
        }
    }

    let ranking = rank_stored(store, boundary, &advisory_findings)
        .await
        .map_err(|e| e.to_string())?;
    let ordering_coverage_jcs = corro_model::to_canonical_bytes(&ranking.ordering_coverage)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| e.to_string())?;
    let mut ranking_items = Vec::with_capacity(ranking.items.len());
    for item in &ranking.items {
        let finding = dedup_to_finding_id
            .get(&item.dedup_key)
            .cloned()
            .ok_or_else(|| format!("ranking item {} has no finding id", item.dedup_key))?;
        let explanation_jcs = item
            .explanation
            .to_canonical_bytes()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| e.to_string())?;
        ranking_items.push(RankingItem {
            finding,
            position: item.position,
            tier: item.tier.number(),
            explanation_jcs,
        });
    }
    let ranking_record = RankingRecord {
        scan_run: scan_run_id.clone(),
        policy_id: ranking.policy_id.to_owned(),
        policy_version: ranking.policy_version,
        policy_sha256: ranking.policy_sha256,
        ordering_coverage_jcs,
        items: ranking_items,
    };
    let matches_ranking =
        matches_ranking_bytes(&store_matches, &ranking_record).map_err(|e| e.to_string())?;

    // Coverage entries: exclusions do not make coverage partial; any gap does.
    let coverage_status = if gaps.is_empty() {
        CoverageStatus::Complete
    } else {
        CoverageStatus::Partial
    };
    let mut coverage_entries: Vec<CoverageEntry> = gaps
        .into_iter()
        .map(|gap| CoverageEntry {
            dimension: coverage::SCA.to_owned(),
            subject: gap.subject,
            reason: gap.reason.to_owned(),
            status: coverage::GAP.to_owned(),
        })
        .collect();
    for exclusion in &acquired.exclusions {
        coverage_entries.push(CoverageEntry {
            dimension: coverage::SCA.to_owned(),
            subject: exclusion.clone(),
            reason: reasons::EXCLUDED_BY_POLICY.to_owned(),
            status: coverage::EXCLUDED.to_owned(),
        });
    }

    // Stage 8: Seal in exact order (§2.7 step 8):
    // input-manifest, raw-output (RawOutput class!), sbom, matches-ranking, run-manifest.
    let seals = [
        (
            "input-manifest",
            "application/vnd.corro.input-manifest+json",
            RetentionClass::FindingHistory,
            input_manifest,
        ),
        (
            "raw-output",
            "application/vnd.corro.sca-output+json",
            RetentionClass::RawOutput,
            analysis.raw,
        ),
        (
            "sbom",
            "application/vnd.cyclonedx+json",
            RetentionClass::FindingHistory,
            sbom_bytes,
        ),
        (
            "matches-ranking",
            "application/vnd.corro.matches-ranking+json",
            RetentionClass::FindingHistory,
            matches_ranking,
        ),
        (
            "run-manifest",
            "application/vnd.corro.run-manifest+json",
            RetentionClass::FindingHistory,
            run_manifest,
        ),
    ];
    let mut evidence_head = None;
    for (label, content_type, retention_class, content) in seals {
        let link = seal(
            store,
            boundary,
            ctx.actor,
            &SealRequest {
                engagement: engagement.clone(),
                content,
                content_type: content_type.to_owned(),
                producer: producer_label.clone(),
                retention_class,
                idempotency_key: format!("scan:{scan_run_id}:{label}"),
            },
            ctx.now,
        )
        .await
        .map_err(|e| format!("sealing {label}: {e}"))?;
        evidence_head = Some(link.head());
    }
    let final_head = evidence_head.ok_or_else(|| "no evidence links sealed".to_owned())?;

    let components_count = store_components.len() as u64;
    let findings_count = finding_upserts.len() as u64;
    let finished_run = ScanRunRecord {
        status: ScanStatus::Completed,
        finished_at: Some(ctx.now),
        run_manifest_sha256: Some(run_manifest_sha256),
        coverage_status: Some(coverage_status),
        ..ctx.scan_run.clone()
    };
    let result = ScanResult {
        job_id: ctx.job.id.clone(),
        scan_run_id: scan_run_id.clone(),
        engagement: engagement.clone(),
        ordinal: ctx.payload.ordinal,
        subject: ctx.payload.subject.clone(),
        admitted_at,
        finished_at: ctx.now,
        run_manifest_sha256,
        coverage_status,
        components: components_count,
        findings: findings_count,
        review_items,
        evidence_head: final_head,
    };

    let mut work = UnitOfWork::new();
    work.push(Write::PutProducerManifest {
        scan_run: scan_run_id.clone(),
        manifest: producer_manifest,
    });
    work.push(Write::PutComponents {
        scan_run: scan_run_id.clone(),
        components: store_components,
        edges: store_edges,
    });
    work.push(Write::PutCoverage {
        scan_run: scan_run_id.clone(),
        entries: coverage_entries,
    });
    work.push(Write::PutMatches {
        scan_run: scan_run_id.clone(),
        matches: store_matches,
    });
    if !finding_upserts.is_empty() {
        work.push(Write::UpsertFindings {
            engagement: engagement.clone(),
            scan_run: scan_run_id.clone(),
            findings: finding_upserts,
        });
    }
    work.push(Write::PutRanking(ranking_record));
    work.push(Write::FinishScanRun(finished_run));

    let audit = AuditBuilder::new(
        ctx.actor,
        SCAN_COMPLETED,
        engagement.as_str(),
        AuditOutcome::Recorded,
        ctx.now,
    )
    .detail("scan_run", scan_run_id.as_str())
    .detail("ordinal", ctx.payload.ordinal)
    .detail("coverage_status", coverage_status.as_str())
    .detail("components", components_count)
    .detail("findings", findings_count)
    .detail("review_items", review_items)
    .detail("run_manifest_sha256", run_manifest_sha256.to_string())
    .detail(
        "evidence_head",
        corro_kernel::evidence::head_detail(Some(&final_head)),
    )
    .build();

    store
        .complete(
            boundary,
            &ctx.job.id,
            ctx.job.fencing_token,
            JobOutcome::Succeeded {
                result_jcs: result_jcs(&result),
            },
            work,
            audit,
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(result)
}
