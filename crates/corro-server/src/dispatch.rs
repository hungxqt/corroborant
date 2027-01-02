//! Bounded transactional outbox & durable remote-write HTTP dispatcher (`P2.3`, `INV-85..88`).
//!
//! Never sends requests to `RemoteWriteState::Unknown` entries without prior
//! operator reconciliation (`INV-87`). Every HTTP request forwards an
//! `Idempotency-Key` header and uses `rustls` with `ring` (`ensure_rustls_provider`).

use std::time::Duration;

use corro_kernel::authz::Authorized;
use corro_kernel::p2::{self as kernel_p2, LeaderFence, OutboxDeliveryUpdate, P2Error};
use corro_model::{OutboxState, RemoteWriteState, UtcTimestamp, validate_destination_url};
use corro_store::{OutboxEventRecord, RemoteWriteJournalRecord, Store};
use reqwest::Client;

use crate::auth::ensure_rustls_provider;

/// Dispatch summary for a single bounded outbox or remote-write batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatchReport {
    /// Confirmed delivered / remote-confirmed items.
    pub confirmed: usize,
    /// Rejected (`4xx`) or permanently invalid items.
    pub rejected: usize,
    /// Ambiguous (`5xx` / network / timeout) remote writes moved to `unknown` (`INV-87`).
    pub unknown: usize,
    /// Items skipped because they were not in `queued`/`pending` (e.g. `unknown`).
    pub skipped: usize,
}

fn build_client(timeout: Duration) -> Result<Client, P2Error> {
    ensure_rustls_provider();
    Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| P2Error::Refused("http-client-init-failed"))
}

/// Dispatches up to `limit` pending outbox events to enabled matching notification rules
/// (or a fallback sink strictly for isolated tests) under a verified leader fence.
pub async fn dispatch_pending_outbox<S: Store>(
    store: &S,
    auth: &Authorized,
    fence: LeaderFence<'_>,
    limit: usize,
    allow_loopback_http: bool,
    now: UtcTimestamp,
) -> Result<DispatchReport, P2Error> {
    let client = build_client(Duration::from_secs(5))?;
    let rules = store.notification_rules(auth.boundary()).await?;
    let events: Vec<OutboxEventRecord> = store
        .outbox_events(auth.boundary())
        .await?
        .into_iter()
        .filter(|e| e.state == OutboxState::Pending && e.next_attempt_at <= now)
        .take(limit)
        .collect();
    let mut report = DispatchReport::default();
    for event in events {
        let targets: Vec<_> = rules
            .iter()
            .filter(|r| {
                r.event_kind == event.event_kind
                    // INV-86: mandatory custody-break alerts cannot be muted even if a rule row
                    // were somehow toggled in storage directly.
                    && (r.enabled || event.mandatory_alert)
            })
            .collect();
        if targets.is_empty() {
            report.skipped += 1;
            continue;
        }
        let mut all_ok = true;
        let mut last_err: Option<String> = None;
        for rule in targets {
            let url = match validate_destination_url(&rule.channel_url, allow_loopback_http) {
                Ok(u) => u,
                Err(msg) => {
                    all_ok = false;
                    last_err = Some(msg.to_owned());
                    continue;
                }
            };
            let res = client
                .post(&url)
                .header("content-type", "application/json")
                .header("idempotency-key", &event.idempotency_key)
                .body(event.payload_jcs.clone())
                .send()
                .await;
            match res {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    all_ok = false;
                    last_err = Some(format!("sink returned HTTP {}", resp.status().as_u16()));
                }
                Err(err) => {
                    all_ok = false;
                    last_err = Some(err.to_string());
                }
            }
        }
        let next_attempts = event.attempts.saturating_add(1);
        let (state, next_at) = if all_ok {
            report.confirmed += 1;
            (OutboxState::Delivered, now)
        } else {
            report.rejected += 1;
            if next_attempts < 3 {
                let backoff = 30_i64.saturating_mul(1_i64 << (next_attempts - 1));
                let retry = now.checked_add_seconds(backoff).unwrap_or(now);
                (OutboxState::Pending, retry)
            } else {
                (OutboxState::Failed, now)
            }
        };
        kernel_p2::record_outbox_delivery(
            store,
            auth,
            fence,
            OutboxDeliveryUpdate {
                event_id: &event.id,
                state,
                attempts: next_attempts,
                next_attempt_at: next_at,
                last_error: last_err.as_deref(),
            },
            now,
        )
        .await?;
    }
    Ok(report)
}

/// Dispatches up to `limit` `queued` remote-write journal rows (`INV-87`, `INV-88`).
/// Any row in `unknown`, `sending`, `confirmed`, or `rejected` is strictly skipped.
pub async fn dispatch_queued_remote_writes<S: Store>(
    store: &S,
    auth: &Authorized,
    limit: usize,
    allow_loopback_http: bool,
    now: UtcTimestamp,
) -> Result<DispatchReport, P2Error> {
    let client = build_client(Duration::from_secs(5))?;
    let destinations = store.publish_destinations(auth.boundary()).await?;
    let rows: Vec<RemoteWriteJournalRecord> = store.remote_writes(auth.boundary()).await?;
    let mut report = DispatchReport::default();
    let mut processed = 0_usize;
    for row in rows {
        if !row.state.can_auto_send() {
            report.skipped += 1;
            continue;
        }
        if processed >= limit {
            break;
        }
        processed += 1;
        let Some(dest) = destinations
            .iter()
            .find(|d| d.id == row.destination && d.enabled)
        else {
            report.skipped += 1;
            continue;
        };
        let url = match validate_destination_url(&dest.endpoint_url, allow_loopback_http) {
            Ok(u) => u,
            Err(msg) => {
                let _ = kernel_p2::transition_remote_write(
                    store,
                    auth,
                    &row.id,
                    RemoteWriteState::Sending,
                    None,
                    None,
                    now,
                )
                .await?;
                let _ = kernel_p2::transition_remote_write(
                    store,
                    auth,
                    &row.id,
                    RemoteWriteState::Rejected,
                    None,
                    Some(msg),
                    now,
                )
                .await?;
                report.rejected += 1;
                continue;
            }
        };
        // Persist `sending` BEFORE performing any HTTP I/O so crashes stay inspectable.
        kernel_p2::transition_remote_write(
            store,
            auth,
            &row.id,
            RemoteWriteState::Sending,
            None,
            None,
            now,
        )
        .await?;
        let resp = client
            .post(&url)
            .header("content-type", "application/json")
            .header("idempotency-key", &row.idempotency_key)
            .body(row.payload_jcs.clone())
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => {
                let remote_ref = r
                    .headers()
                    .get("x-remote-ref")
                    .and_then(|h| h.to_str().ok())
                    .map(ToOwned::to_owned);
                kernel_p2::transition_remote_write(
                    store,
                    auth,
                    &row.id,
                    RemoteWriteState::Confirmed,
                    remote_ref.as_deref(),
                    None,
                    now,
                )
                .await?;
                report.confirmed += 1;
            }
            Ok(r) if r.status().is_client_error() => {
                let msg = format!("HTTP {}", r.status().as_u16());
                kernel_p2::transition_remote_write(
                    store,
                    auth,
                    &row.id,
                    RemoteWriteState::Rejected,
                    None,
                    Some(&msg),
                    now,
                )
                .await?;
                report.rejected += 1;
            }
            Ok(r) => {
                // 5xx or ambiguous status -> MUST move to `unknown` (never blind retry).
                let msg = format!("ambiguous HTTP {}", r.status().as_u16());
                kernel_p2::transition_remote_write(
                    store,
                    auth,
                    &row.id,
                    RemoteWriteState::Unknown,
                    None,
                    Some(&msg),
                    now,
                )
                .await?;
                report.unknown += 1;
            }
            Err(err) => {
                // Transport error / timeout -> `unknown` (reconcile before resend).
                let msg = err.to_string();
                kernel_p2::transition_remote_write(
                    store,
                    auth,
                    &row.id,
                    RemoteWriteState::Unknown,
                    None,
                    Some(&msg),
                    now,
                )
                .await?;
                report.unknown += 1;
            }
        }
    }
    Ok(report)
}
