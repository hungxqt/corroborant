//! Executor-free, engagement-pinned MCP JSON-RPC 2.0 stdio host (`P1.7`, `R-17`).
//!
//! Security guarantees:
//! - Pins exactly one verified `EngagementId` at startup (refuses missing or broken custody).
//! - Exposes ONLY read-only redacted resources (`summary`, `findings`, `coverage`) with
//!   restricted source paths stripped (`INV-36`) and secrets redacted (`redact_text`).
//! - `tools/list` advertises ONLY `propose_claim`. Zero execution, shell, file-write,
//!   verification, or confirmation tools exist.
//! - `tools/call` strictly decodes the closed 10-variant `ClaimPayload` (`deny_unknown_fields`),
//!   verifies any referenced finding/engagement belongs to the pinned engagement, and records
//!   proposals with `proposer_is_machine = true` (`INV-42`, `INV-43`, `INV-45`).

use std::io::{BufRead, Write};

use corro_kernel::claim::propose_claim_inner;
use corro_kernel::evidence::{self, VerifyOptions};
use corro_model::{
    BoundaryId, ClaimPayload, EngagementId, PrincipalId, UtcTimestamp, is_restricted_source_path,
    redact_text,
};
use corro_store::Store;
use serde_json::{Value, json};

/// MCP protocol revision implemented by this host.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Sole tool exposed by the MCP host (`R-17`).
pub const PROPOSE_CLAIM_TOOL: &str = "propose_claim";

/// Error returned when starting the MCP host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpStartError {
    /// Pinned engagement does not exist in the boundary.
    EngagementNotFound,
    /// Evidence chain is not intact (CLI exit code `6`).
    CustodyNotIntact {
        /// Break sequence number.
        seq: u64,
        /// Break kind code.
        kind: &'static str,
    },
    /// Store/verification failure.
    Runtime(String),
}

/// Verifies that `engagement` exists and its evidence chain is intact before serving MCP.
pub async fn verify_session_start<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    engagement: &EngagementId,
) -> Result<(), McpStartError> {
    if store
        .get_engagement(boundary, engagement)
        .await
        .map_err(|e| McpStartError::Runtime(e.to_string()))?
        .is_none()
    {
        return Err(McpStartError::EngagementNotFound);
    }
    let check = evidence::verify(store, boundary, engagement, &VerifyOptions::default())
        .await
        .map_err(|e| McpStartError::Runtime(e.to_string()))?;
    if let Some((seq, kind)) = check.broken {
        return Err(McpStartError::CustodyNotIntact {
            seq,
            kind: kind.as_str(),
        });
    }
    Ok(())
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": redact_text(message),
        }
    })
}

fn resource_uris(engagement: &EngagementId) -> [String; 3] {
    [
        format!("corro://engagement/{engagement}/summary"),
        format!("corro://engagement/{engagement}/findings"),
        format!("corro://engagement/{engagement}/coverage"),
    ]
}

async fn check_claim_pinned<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    pinned_engagement: &EngagementId,
    payload: &ClaimPayload,
) -> Result<(), &'static str> {
    let finding_belongs = async |fid: &corro_model::FindingId| -> bool {
        matches!(
            store.finding(boundary, fid).await,
            Ok(Some(f)) if &f.engagement == pinned_engagement
        )
    };
    match payload {
        ClaimPayload::Reachability { finding_id, .. }
        | ClaimPayload::DynamicAnalysis { finding_id, .. }
        | ClaimPayload::SeverityChange { finding_id, .. }
        | ClaimPayload::VexJustification { finding_id, .. }
        | ClaimPayload::InvestigationNote { finding_id, .. } => {
            if !finding_belongs(finding_id).await {
                return Err("finding does not belong to pinned engagement");
            }
        }
        ClaimPayload::ThreatAssessment {
            finding_id: Some(fid),
            ..
        } => {
            if !finding_belongs(fid).await {
                return Err("finding does not belong to pinned engagement");
            }
        }
        ClaimPayload::CorrelationNote {
            primary_finding_id,
            related_finding_id,
            ..
        } => {
            if !finding_belongs(primary_finding_id).await
                || !finding_belongs(related_finding_id).await
            {
                return Err("correlation findings must belong to pinned engagement");
            }
        }
        ClaimPayload::RiskSummary { engagement_id, .. } => {
            if engagement_id != pinned_engagement {
                return Err("risk-summary engagement_id must match pinned engagement");
            }
        }
        ClaimPayload::StaticAnalysis { path, .. } => {
            if is_restricted_source_path(path) {
                return Err("restricted source paths are never accepted via MCP");
            }
        }
        ClaimPayload::ClaimReview {
            target_claim_id, ..
        } => {
            let ok = matches!(
                store.get_claim(boundary, target_claim_id).await,
                Ok(Some(c)) if &c.engagement == pinned_engagement
            );
            if !ok {
                return Err("target claim does not belong to pinned engagement");
            }
        }
        ClaimPayload::ThreatAssessment {
            finding_id: None, ..
        } => {}
    }
    Ok(())
}

/// Processes a single JSON-RPC 2.0 request line against the pinned engagement.
/// Returns `None` for notifications (messages lacking an `id`).
pub async fn handle_jsonrpc_line<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    proposer: &PrincipalId,
    pinned_engagement: &EngagementId,
    line: &str,
    now: UtcTimestamp,
) -> Option<Value> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(rpc_err(Value::Null, -32700, &format!("parse error: {e}"))),
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").unwrap_or(&Value::Null);

    // JSON-RPC notifications have no `id` and receive no response.
    let id = id?;

    let resp = match method {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {
                    "name": "corro-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "capabilities": {
                    "resources": { "subscribe": false, "listChanged": false },
                    "tools": { "listChanged": false },
                },
                "pinnedEngagement": pinned_engagement.as_str(),
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "resources/list" => {
            let [sum, fnds, cov] = resource_uris(pinned_engagement);
            rpc_ok(
                id,
                json!({
                    "resources": [
                        { "uri": sum, "name": "Engagement Summary", "mimeType": "application/json" },
                        { "uri": fnds, "name": "Engagement Findings (redacted)", "mimeType": "application/json" },
                        { "uri": cov, "name": "Coverage Disclosure", "mimeType": "application/json" },
                    ]
                }),
            )
        }
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            let [sum, fnds, cov] = resource_uris(pinned_engagement);
            if uri == sum {
                match store.get_engagement(boundary, pinned_engagement).await {
                    Ok(Some(eng)) => {
                        let text = json!({
                            "id": eng.id.as_str(),
                            "slug": redact_text(&eng.slug),
                            "status": eng.status.as_str(),
                            "version": eng.version,
                            "policy_sha256": eng.policy_sha256.to_string(),
                        })
                        .to_string();
                        rpc_ok(
                            id,
                            json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }),
                        )
                    }
                    Ok(None) => rpc_err(id, -32004, "engagement not found"),
                    Err(e) => rpc_err(id, -32603, &e.to_string()),
                }
            } else if uri == fnds {
                match store.findings(boundary, pinned_engagement).await {
                    Ok(rows) => {
                        let safe: Vec<Value> = rows
                            .into_iter()
                            .filter(|f| !is_restricted_source_path(&f.dedup_key))
                            .map(|f| {
                                json!({
                                    "id": f.id.as_str(),
                                    "dedup_key": redact_text(&f.dedup_key),
                                    "kind": f.kind,
                                    "class": f.class.as_str(),
                                    "status": f.status,
                                    "remediation_status": f.remediation_status.as_str(),
                                    "priority_score": f.priority_score,
                                    "version": f.version,
                                })
                            })
                            .collect();
                        rpc_ok(
                            id,
                            json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": json!({ "items": safe }).to_string() }] }),
                        )
                    }
                    Err(e) => rpc_err(id, -32603, &e.to_string()),
                }
            } else if uri == cov {
                match store.scan_runs(boundary, pinned_engagement).await {
                    Ok(runs) => {
                        let items: Vec<Value> = runs
                            .into_iter()
                            .map(|r| {
                                json!({
                                    "run_id": r.id.as_str(),
                                    "ordinal": r.ordinal,
                                    "status": r.status.as_str(),
                                    "coverage_status": r.coverage_status.map(|c| c.as_str()),
                                })
                            })
                            .collect();
                        rpc_ok(
                            id,
                            json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": json!({ "runs": items }).to_string() }] }),
                        )
                    }
                    Err(e) => rpc_err(id, -32603, &e.to_string()),
                }
            } else {
                rpc_err(id, -32002, "resource outside pinned engagement scope")
            }
        }
        "tools/list" => rpc_ok(
            id,
            json!({
                "tools": [{
                    "name": PROPOSE_CLAIM_TOOL,
                    "description": "Propose a typed analytical claim for the pinned engagement (recorded as machine-proposed; requires independent human verification and confirmation).",
                    "inputSchema": {
                        "type": "object",
                        "required": ["payload"],
                        "additionalProperties": false,
                        "properties": {
                            "payload": {
                                "type": "object",
                                "description": "Closed 10-variant ClaimPayload JSON object with kind discriminator."
                            }
                        }
                    }
                }]
            }),
        ),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name != PROPOSE_CLAIM_TOOL {
                rpc_err(id, -32602, "only propose_claim tool is permitted")
            } else {
                let args = params.get("arguments").unwrap_or(&Value::Null);
                let payload_val = match args.get("payload") {
                    Some(p) => p.clone(),
                    None => {
                        return Some(rpc_err(id, -32602, "missing arguments.payload"));
                    }
                };
                if let Some(obj) = args.as_object()
                    && obj.keys().any(|k| k != "payload")
                {
                    return Some(rpc_err(id, -32602, "unexpected arguments field"));
                }
                let payload: ClaimPayload = match serde_json::from_value(payload_val) {
                    Ok(p) => p,
                    Err(e) => {
                        return Some(rpc_err(id, -32602, &format!("invalid ClaimPayload: {e}")));
                    }
                };
                if let Err(msg) =
                    check_claim_pinned(store, boundary, pinned_engagement, &payload).await
                {
                    return Some(rpc_err(id, -32003, msg));
                }
                match propose_claim_inner(
                    store,
                    boundary,
                    proposer,
                    pinned_engagement,
                    payload,
                    true,
                    now,
                )
                .await
                {
                    Ok(claim) => rpc_ok(
                        id,
                        json!({
                            "content": [{
                                "type": "text",
                                "text": json!({
                                    "claim_id": claim.id.as_str(),
                                    "kind": claim.kind,
                                    "status": claim.status.as_str(),
                                    "proposer_is_machine": true,
                                }).to_string()
                            }],
                            "isError": false,
                        }),
                    ),
                    Err(e) => rpc_err(id, -32003, &e.to_string()),
                }
            }
        }
        _ => rpc_err(id, -32601, "method not found"),
    };
    Some(resp)
}

const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let mut total = 0_usize;
    loop {
        let available = reader.fill_buf().map_err(|e| redact_text(&e.to_string()))?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            if total + chunk.len() > MAX_MCP_LINE_BYTES {
                return Err("MCP request line exceeds 1 MiB limit".to_owned());
            }
            buf.extend_from_slice(chunk);
            let consumed = chunk.len();
            reader.consume(consumed);
            break;
        }
        if total + available.len() > MAX_MCP_LINE_BYTES {
            return Err("MCP request line exceeds 1 MiB limit".to_owned());
        }
        buf.extend_from_slice(available);
        total += available.len();
        let consumed = available.len();
        reader.consume(consumed);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "MCP request line is not valid UTF-8".to_owned())
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP loop on `stdin`/`stdout`.
pub async fn serve_stdio<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    proposer: &PrincipalId,
    pinned_engagement: &EngagementId,
    now_fn: impl Fn() -> Result<UtcTimestamp, String>,
) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    while let Some(line) = read_bounded_line(&mut reader)? {
        if line.trim().is_empty() {
            continue;
        }
        let now = now_fn()?;
        if let Some(resp) =
            handle_jsonrpc_line(store, boundary, proposer, pinned_engagement, &line, now).await
        {
            let encoded = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            writeln!(out, "{encoded}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use corro_kernel::audit::AuditBuilder;
    use corro_kernel::identity::OperatorKey;
    use corro_kernel::{Authorizer, EngagementPolicy, Operation, ResourceRef, authn, engagement};
    use corro_model::{AuditOutcome, FindingClass, FindingId, FindingKind, ScanRunId, sha256};
    use corro_store::{FindingUpsert, UnitOfWork, Write};
    use corro_store_sqlite::SqliteStore;

    use super::*;

    #[test]
    fn mcp_pins_engagement_exposes_only_propose_claim_and_redacts_secrets() {
        let rt = crate::context::build_runtime().unwrap();
        rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let now = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
        let store = SqliteStore::open(&dir.path().join("corro.db"), now)
            .await
            .unwrap();
        let install = OperatorKey::generate().unwrap();
        let op = OperatorKey::generate().unwrap();
        let init = authn::initialise(&store, &install, &op, "op", now)
            .await
            .unwrap();
        let who = authn::authenticate(&store, &init.boundary, &op, now)
            .await
            .unwrap();
        let authz = Authorizer::built_in().unwrap();
        let res = ResourceRef {
            boundary: init.boundary.clone(),
        };
        let eng_auth = authz
            .decide_operation_audited(&store, &who, Operation::EngagementCreate, &res, now)
            .await
            .unwrap();
        let eng1 = engagement::create(
            &store,
            &eng_auth,
            &EngagementPolicy::local_quickstart_with_slug("one", "/work/a", now).unwrap(),
            now,
        )
        .await
        .unwrap();
        let eng2 = engagement::create(
            &store,
            &eng_auth,
            &EngagementPolicy::local_quickstart_with_slug("two", "/work/b", now).unwrap(),
            now,
        )
        .await
        .unwrap();
        let run = ScanRunId::derive(&json!({"engagement": eng1.id, "ordinal": 1})).unwrap();
        let fnd = FindingId::derive(&json!({
            "engagement": eng1.id,
            "dedup_key": "token=ghp_123456789012345678901234567890123456"
        }))
        .unwrap();
        store
            .commit(
                &init.boundary,
                UnitOfWork::new()
                    .with(Write::PutScanRun(corro_store::ScanRunRecord {
                        id: run.clone(),
                        engagement: eng1.id.clone(),
                        ordinal: 1,
                        target: "/work/a".to_owned(),
                        status: corro_store::ScanStatus::Completed,
                        admitted_at: now,
                        finished_at: Some(now),
                        coverage_status: Some(corro_store::CoverageStatus::Complete),
                        run_manifest_sha256: Some(sha256(b"m")),
                    }))
                    .with(Write::UpsertFindings {
                        engagement: eng1.id.clone(),
                        scan_run: run,
                        findings: vec![FindingUpsert {
                            id: fnd.clone(),
                            dedup_key: "token=ghp_123456789012345678901234567890123456".to_owned(),
                            kind: FindingKind::Secret.as_str().to_owned(),
                            class: FindingClass::ActionableFirstParty,
                            proposed_by: None,
                            proposed_by_machine: false,
                            priority_score: 80,
                        }],
                    }),
                AuditBuilder::new(
                    who.principal_id(),
                    "test.seed",
                    fnd.as_str(),
                    AuditOutcome::Allowed,
                    now,
                )
                .build(),
            )
            .await
            .unwrap();

        verify_session_start(&store, &init.boundary, &eng1.id)
            .await
            .unwrap();

        // tools/list returns ONLY propose_claim.
        let tools = handle_jsonrpc_line(
            &store,
            &init.boundary,
            who.principal_id(),
            &eng1.id,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            now,
        )
        .await
        .unwrap();
        let arr = tools["result"]["tools"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["name"], PROPOSE_CLAIM_TOOL);

        // Any other tool call is refused.
        let denied_tool = handle_jsonrpc_line(
            &store,
            &init.boundary,
            who.principal_id(),
            &eng1.id,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"id"}}}"#,
            now,
        )
        .await
        .unwrap();
        assert!(denied_tool.get("error").is_some());

        // Cross-engagement resource read is refused.
        let cross = handle_jsonrpc_line(
            &store,
            &init.boundary,
            who.principal_id(),
            &eng1.id,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": { "uri": format!("corro://engagement/{}/summary", eng2.id) }
            })
            .to_string(),
            now,
        )
        .await
        .unwrap();
        assert!(cross.get("error").is_some());

        // Findings read redacts secrets.
        let fnds = handle_jsonrpc_line(
            &store,
            &init.boundary,
            who.principal_id(),
            &eng1.id,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": { "uri": format!("corro://engagement/{}/findings", eng1.id) }
            })
            .to_string(),
            now,
        )
        .await
        .unwrap();
        let text = fnds["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(!text.contains("ghp_123456789012345678901234567890123456"));

        // Restricted source path in StaticAnalysis claim is refused.
        let restricted = handle_jsonrpc_line(
            &store,
            &init.boundary,
            who.principal_id(),
            &eng1.id,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "propose_claim",
                    "arguments": {
                        "payload": {
                            "kind": "static-analysis",
                            "rule_id": "sast.x",
                            "path": ".env.production",
                            "line": 1,
                            "rationale": "x"
                        }
                    }
                }
            })
            .to_string(),
            now,
        )
        .await
        .unwrap();
        assert!(restricted.get("error").is_some());

        // Valid propose_claim persists as Proposed with proposer_is_machine = true.
        let ok = handle_jsonrpc_line(
            &store,
            &init.boundary,
            who.principal_id(),
            &eng1.id,
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "propose_claim",
                    "arguments": {
                        "payload": {
                            "kind": "investigation-note",
                            "finding_id": fnd.as_str(),
                            "note": "checked lockfile"
                        }
                    }
                }
            })
            .to_string(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(ok["result"]["isError"], false);
        let claims = store.claims(&init.boundary, &eng1.id).await.unwrap();
        assert_eq!(claims.len(), 1);
        assert!(claims[0].proposer_is_machine);
        assert_eq!(claims[0].status, corro_model::ClaimStatus::Proposed);
        });
    }
}
