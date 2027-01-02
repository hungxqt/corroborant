//! `corro push` client: signed append-only event export, optional RFC 3161
//! timestamp anchoring, and idempotent HTTP push to `corro-server` (P1.4).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use corro_kernel::audit::AuditBuilder;
use corro_kernel::identity::OperatorKey;
use corro_kernel::sync as kernel_sync;
use corro_kernel::tsa;
use corro_model::sync::SyncEventKind;
use corro_model::{AuditOutcome, BoundaryId, ChainHead, UtcTimestamp, sha256};
use corro_store::{Store, SyncCursorRecord, SyncEventRecord, UnitOfWork, Write};
use serde_json::{Value, json};

/// Validates a remote HTTPS or loopback HTTP endpoint URL without embedded credentials.
pub fn validate_endpoint_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed).map_err(|_| "invalid endpoint URL".to_owned())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("endpoint URL must not embed credentials".to_owned());
    }
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("");
    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
    if scheme != "https" && !(scheme == "http" && is_loopback) {
        return Err(
            "endpoint URL must use https:// (or http:// on loopback for local testing)".to_owned(),
        );
    }
    Ok(trimmed.to_owned())
}

fn sign_headers(
    key: &OperatorKey,
    method: &str,
    path_and_query: &str,
    now: UtcTimestamp,
    body: &[u8],
) -> [(String, String); 3] {
    let ts = now.to_string();
    let msg = format!(
        "CORRO-HTTP-V1\n{method}\n{path_and_query}\n{ts}\n{}",
        sha256(body)
    );
    [
        (
            "x-corro-key-pub".to_owned(),
            B64_STD.encode(key.public_key()),
        ),
        ("x-corro-timestamp".to_owned(), ts),
        (
            "x-corro-signature".to_owned(),
            B64_STD.encode(key.sign_raw(msg.as_bytes())),
        ),
    ]
}

fn event_to_wire(e: &SyncEventRecord) -> Value {
    let mut obj = json!({
        "seq": e.seq,
        "event_id": e.event_id.as_str(),
        "prev_hash": e.prev_hash.to_string(),
        "event_hash": e.event_hash.to_string(),
        "schema_version": e.schema_version,
        "kind": e.kind,
        "payload_jcs": e.payload_jcs,
        "signer_fp": e.signer_fp,
        "signature_b64": B64_STD.encode(&e.signature),
        "created_at": e.created_at.to_string(),
    });
    if let Some(token) = &e.tsa_token_der
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("tsa_token_b64".to_owned(), json!(B64_STD.encode(token)));
    }
    obj
}

/// Ensures local engagements and findings have corresponding signed events in `sync_event`.
pub async fn materialize_local_sync_events<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    signer: &OperatorKey,
    actor: &corro_model::PrincipalId,
    now: UtcTimestamp,
) -> Result<usize, String> {
    let existing = store
        .sync_events(boundary, 1, 10_000)
        .await
        .map_err(|e| e.to_string())?;
    let mut existing_payloads: std::collections::BTreeSet<(String, String)> = existing
        .iter()
        .map(|e| (e.kind.clone(), e.payload_jcs.clone()))
        .collect();
    let mut head: Option<ChainHead> = existing.last().map(|e| ChainHead {
        seq: e.seq,
        link_hash: e.event_hash,
    });
    let mut work = UnitOfWork::new();
    let mut created = 0_usize;

    let mut queue_event = |kind: SyncEventKind, val: Value| -> Result<(), String> {
        let jcs = String::from_utf8(
            corro_model::to_canonical_value_bytes(&val).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let key = (kind.as_str().to_owned(), jcs);
        if existing_payloads.contains(&key) {
            return Ok(());
        }
        let ev =
            kernel_sync::sign_sync_event(boundary, head.as_ref(), kind, &val, signer, now, None)
                .map_err(|e| e.to_string())?;
        let expected_head = head;
        head = Some(ChainHead {
            seq: ev.seq,
            link_hash: ev.event_hash,
        });
        existing_payloads.insert(key);
        work.push(Write::AppendSyncEvent {
            expected_head,
            event: ev,
        });
        created += 1;
        Ok(())
    };

    queue_event(
        SyncEventKind::BoundaryInit,
        json!({ "boundary": boundary.as_str() }),
    )?;
    for eng in store
        .list_engagements(boundary)
        .await
        .map_err(|e| e.to_string())?
    {
        queue_event(
            SyncEventKind::EngagementPut,
            json!({
                "id": eng.id.as_str(),
                "slug": eng.slug,
                "status": eng.status.as_str(),
                "version": eng.version,
                "policy_sha256": eng.policy_sha256.to_string(),
            }),
        )?;
        for run in store
            .scan_runs(boundary, &eng.id)
            .await
            .map_err(|e| e.to_string())?
        {
            queue_event(
                SyncEventKind::ScanRunRecord,
                json!({
                    "id": run.id.as_str(),
                    "engagement": eng.id.as_str(),
                    "ordinal": run.ordinal,
                    "status": run.status.as_str(),
                }),
            )?;
        }
        for f in store
            .findings(boundary, &eng.id)
            .await
            .map_err(|e| e.to_string())?
        {
            queue_event(
                SyncEventKind::FindingTriage,
                json!({
                    "id": f.id.as_str(),
                    "engagement": eng.id.as_str(),
                    "status": f.status,
                    "remediation_status": f.remediation_status.as_str(),
                    "version": f.version,
                }),
            )?;
        }
        if let Some(ev_head) = store
            .evidence_head(boundary, &eng.id)
            .await
            .map_err(|e| e.to_string())?
        {
            queue_event(
                SyncEventKind::EvidenceLink,
                json!({
                    "engagement": eng.id.as_str(),
                    "seq": ev_head.seq,
                    "link_hash": ev_head.link_hash.to_string(),
                }),
            )?;
        }
    }
    if created > 0 {
        let audit = AuditBuilder::new(
            actor,
            "sync.prepare",
            boundary.as_str(),
            AuditOutcome::Recorded,
            now,
        )
        .detail("events_prepared", created as u64)
        .build();
        store
            .commit(boundary, work, audit)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(created)
}

/// Summary returned by [`push_to_server`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSummary {
    /// Events newly applied by the server.
    pub applied: u64,
    /// Duplicate events skipped idempotently.
    pub skipped_duplicates: u64,
    /// Resulting contiguous sequence number.
    pub last_seq: u64,
    /// Whether an RFC 3161 TSA token was requested and verified.
    pub tsa_anchored: bool,
}

/// Typed error returned by [`push_to_server`] so CLI exit codes are preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushError {
    /// Invalid URL, configuration, or bad caller input (exit `2`).
    Usage(String),
    /// Server or authorization refusal (exit `5`).
    Refused(String),
    /// Network, store, or verification failure (exit `1`).
    Runtime(String),
}

/// Request parameters for [`push_to_server`].
#[derive(Debug, Clone, Copy)]
pub struct PushRequest<'a> {
    /// Server base URL (`https://...` or loopback `http://`).
    pub server_url: &'a str,
    /// Logical peer identifier stored with the cursor.
    pub peer_id: &'a str,
    /// Initial migration into an empty boundary when `true`.
    pub initial: bool,
    /// Optional RFC 3161 TSA endpoint URL.
    pub tsa_url: Option<&'a str>,
    /// Optional pinned Ed25519 TSA public key for response verification.
    pub tsa_pubkey: Option<&'a [u8; 32]>,
}

/// Pushes signed local sync events to `server_url` and advances the local cursor.
pub async fn push_to_server<S: Store>(
    store: &S,
    boundary: &BoundaryId,
    signer: &OperatorKey,
    actor: &corro_model::PrincipalId,
    req_cfg: PushRequest<'_>,
    now: UtcTimestamp,
) -> Result<PushSummary, PushError> {
    let base = validate_endpoint_url(req_cfg.server_url).map_err(PushError::Usage)?;
    let _ = materialize_local_sync_events(store, boundary, signer, actor, now)
        .await
        .map_err(PushError::Runtime)?;
    let from_seq = if req_cfg.initial {
        1
    } else {
        store
            .sync_cursor(boundary, req_cfg.peer_id)
            .await
            .map_err(|e| PushError::Runtime(e.to_string()))?
            .map_or(1, |c| c.last_seq + 1)
    };
    let mut events = store
        .sync_events(boundary, from_seq, 1_000)
        .await
        .map_err(|e| PushError::Runtime(e.to_string()))?;
    if events.is_empty() {
        let head_seq = store
            .sync_head(boundary)
            .await
            .map_err(|e| PushError::Runtime(e.to_string()))?
            .map_or(0, |h| h.seq);
        return Ok(PushSummary {
            applied: 0,
            skipped_duplicates: 0,
            last_seq: head_seq,
            tsa_anchored: false,
        });
    }

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| PushError::Runtime(format!("cannot initialize HTTP client: {e}")))?;

    let mut tsa_anchored = false;
    if let Some(raw_tsa) = req_cfg.tsa_url {
        let tsa_endpoint = validate_endpoint_url(raw_tsa).map_err(PushError::Usage)?;
        let last = events
            .last_mut()
            .ok_or_else(|| PushError::Runtime("empty sync batch".to_owned()))?;
        let nonce = u64::from_be_bytes(
            last.event_hash.as_bytes()[..8]
                .try_into()
                .unwrap_or([0_u8; 8]),
        );
        let req_der = tsa::build_timestamp_request(&last.event_hash, nonce);
        let resp = client
            .post(&tsa_endpoint)
            .header("content-type", "application/timestamp-query")
            .body(req_der)
            .send()
            .await
            .map_err(|e| {
                PushError::Runtime(format!(
                    "TSA request failed: {}",
                    corro_model::redact_text(&e.to_string())
                ))
            })?;
        if !resp.status().is_success() {
            return Err(PushError::Runtime(format!(
                "TSA returned HTTP {}",
                resp.status()
            )));
        }
        let resp_der = resp
            .bytes()
            .await
            .map_err(|e| PushError::Runtime(format!("failed reading TSA response: {e}")))?;
        tsa::verify_timestamp_response(
            &resp_der,
            &last.event_hash,
            Some(nonce),
            req_cfg.tsa_pubkey,
        )
        .map_err(|e| PushError::Runtime(format!("TSA verification failed: {e}")))?;
        last.tsa_token_der = Some(resp_der.to_vec());
        tsa_anchored = true;
    }

    let route = if req_cfg.initial { "initial" } else { "events" };
    let path = format!("/v1/boundaries/{boundary}/sync/{route}");
    let body = serde_json::to_vec(&json!({
        "peer_id": req_cfg.peer_id,
        "signer_public_key_b64": B64_STD.encode(signer.public_key()),
        "events": events.iter().map(event_to_wire).collect::<Vec<_>>(),
    }))
    .map_err(|e| PushError::Runtime(e.to_string()))?;
    let hdrs = sign_headers(signer, "POST", &path, now, &body);
    let mut req = client
        .post(format!("{base}{path}"))
        .header("content-type", "application/json")
        .body(body);
    for (k, v) in hdrs {
        req = req.header(k, v);
    }
    let resp = req.send().await.map_err(|e| {
        PushError::Runtime(format!(
            "sync push failed: {}",
            corro_model::redact_text(&e.to_string())
        ))
    })?;
    let status = resp.status();
    let resp_bytes = resp
        .bytes()
        .await
        .map_err(|e| PushError::Runtime(format!("failed reading server response: {e}")))?;
    if !status.is_success() {
        let msg = String::from_utf8_lossy(&resp_bytes);
        let formatted = format!(
            "server rejected push (HTTP {status}): {}",
            corro_model::redact_text(&msg)
        );
        return if matches!(
            status,
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ) {
            Err(PushError::Refused(formatted))
        } else {
            Err(PushError::Runtime(formatted))
        };
    }
    let parsed: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| PushError::Runtime(format!("invalid server response: {e}")))?;
    let applied = parsed["applied"].as_u64().unwrap_or(0);
    let skipped_duplicates = parsed["skipped_duplicates"].as_u64().unwrap_or(0);
    let last_seq = parsed["last_seq"].as_u64().unwrap_or(0);
    let last_hash_str = parsed["last_event_hash"]
        .as_str()
        .ok_or_else(|| PushError::Runtime("server response missing last_event_hash".to_owned()))?;
    let last_event_hash = corro_model::Digest32::parse(last_hash_str)
        .map_err(|e| PushError::Runtime(format!("invalid server last_event_hash: {e}")))?;

    if last_seq > 0 {
        let audit = AuditBuilder::new(
            actor,
            "sync.cursor",
            req_cfg.peer_id,
            AuditOutcome::Recorded,
            now,
        )
        .detail("last_seq", last_seq)
        .detail("tsa_anchored", tsa_anchored)
        .build();
        store
            .commit(
                boundary,
                UnitOfWork::new().with(Write::UpsertSyncCursor(SyncCursorRecord {
                    peer_id: req_cfg.peer_id.to_owned(),
                    last_seq,
                    last_event_hash,
                    updated_at: now,
                })),
                audit,
            )
            .await
            .map_err(|e| PushError::Runtime(e.to_string()))?;
    }
    Ok(PushSummary {
        applied,
        skipped_duplicates,
        last_seq,
        tsa_anchored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_endpoint_urls_strictly() {
        assert!(validate_endpoint_url("https://corro.example/").is_ok());
        assert!(validate_endpoint_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_endpoint_url("http://localhost:9000").is_ok());
        assert!(validate_endpoint_url("http://corro.example").is_err());
        assert!(validate_endpoint_url("https://user:pass@corro.example").is_err());
        assert!(validate_endpoint_url("ftp://corro.example").is_err());
    }
}
