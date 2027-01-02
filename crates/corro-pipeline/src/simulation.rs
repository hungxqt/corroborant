//! Pure in-memory offline synthetic event simulator (`P3.2`, `R-18`).
//!
//! **STRICT SAFETY BOUNDARY:** Zero network I/O, zero subprocess execution,
//! zero target connections, zero customer data. Every output carries a
//! non-removable `SimulationBanner { is_simulated: true, label: "SIMULATED" }`
//! and explicitly refuses conversion into authoritative evidence or client reports.

use std::collections::BTreeSet;

use corro_model::{SimulationBanner, UtcTimestamp, sha256, to_canonical_value_bytes};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Synthetic event fed into [`run_simulation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticEvent {
    /// Deterministic idempotency key for replay prevention.
    pub event_id: String,
    /// Kind (`authorize`, `halt`, `resume`, `approval-expired`, `soc-alert`, `capture-purge`).
    pub kind: String,
    /// Event timestamp.
    pub occurred_at: UtcTimestamp,
    /// Optional symbolic target label (never resolved or contacted).
    #[serde(default)]
    pub target_label: String,
    /// Optional approval state for governance checks.
    #[serde(default)]
    pub approved: bool,
    /// Optional halt epoch for monotonic fence checks.
    #[serde(default)]
    pub epoch: Option<u64>,
    /// Optional legal hold flag for 90-day synthetic purge checks.
    #[serde(default)]
    pub legal_hold: bool,
}

/// Deterministic simulated outcome recorded for one synthetic event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedOutcome {
    /// 1-based processing sequence.
    pub seq: u64,
    /// Input event ID.
    pub event_id: String,
    /// Event kind.
    pub kind: String,
    /// Outcome (`allowed`, `refused`, `halted`, `resumed`, `dropped-replay`, `dropped-late`, `alert-sent`, `purge-held`, `purge-eligible`).
    pub outcome: String,
    /// Optional refusal code.
    pub refusal_code: Option<String>,
    /// Non-removable marker (`true`).
    pub is_simulated: bool,
    /// Event timestamp.
    pub occurred_at: UtcTimestamp,
}

/// Complete output of an offline synthetic simulation run (`R-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationReport {
    /// Always present and `is_simulated == true`.
    pub banner: SimulationBanner,
    /// Deterministic seed.
    pub seed: i64,
    /// Evaluated outcomes in deterministic order.
    pub outcomes: Vec<SimulatedOutcome>,
    /// Simulated SOC alerts routed exclusively to the in-memory test sink.
    pub soc_sink_alerts: Vec<String>,
    /// Count of replay duplicates rejected.
    pub replays_rejected: usize,
    /// Count of out-of-order / late events rejected or flagged.
    pub late_events: usize,
    /// True if simulation ended halted.
    pub halted: bool,
    /// Final monotonic halt/resume epoch.
    pub final_epoch: u64,
    /// Canonical SHA-256 digest of the simulation outcomes.
    pub summary_sha256: String,
}

/// Errors from simulation isolation guards.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SimulationError {
    /// Simulated data can NEVER be converted into real evidence or published reports (`R-18`).
    #[error("simulated results cannot be exported as real evidence or client reports (R-18)")]
    CannotPromoteToRealEvidence,
    /// Canonical encoding error.
    #[error("canonicalization failed: {0}")]
    Canonical(String),
}

/// Executes a deterministic offline simulation purely in memory (`P3.2`–`P3.3`, `R-18`).
pub fn run_simulation(
    seed: i64,
    events: &[SyntheticEvent],
    watermark: Option<UtcTimestamp>,
) -> Result<SimulationReport, SimulationError> {
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    let mut outcomes = Vec::with_capacity(events.len());
    let mut soc_sink_alerts = Vec::new();
    let mut replays_rejected = 0_usize;
    let mut late_events = 0_usize;
    let mut halted = false;
    let mut epoch = 0_u64;
    let mut last_ts: Option<UtcTimestamp> = watermark;

    for (idx, ev) in events.iter().enumerate() {
        let seq = u64::try_from(idx).unwrap_or(0).saturating_add(1);
        if !seen_ids.insert(ev.event_id.as_str()) {
            replays_rejected += 1;
            outcomes.push(SimulatedOutcome {
                seq,
                event_id: ev.event_id.clone(),
                kind: ev.kind.clone(),
                outcome: "dropped-replay".to_owned(),
                refusal_code: Some("replay-event-rejected".to_owned()),
                is_simulated: true,
                occurred_at: ev.occurred_at,
            });
            continue;
        }
        if let Some(prev) = last_ts
            && ev.occurred_at < prev
        {
            late_events += 1;
            outcomes.push(SimulatedOutcome {
                seq,
                event_id: ev.event_id.clone(),
                kind: ev.kind.clone(),
                outcome: "dropped-late".to_owned(),
                refusal_code: Some("out-of-order-late-event".to_owned()),
                is_simulated: true,
                occurred_at: ev.occurred_at,
            });
            continue;
        }
        last_ts = Some(ev.occurred_at);

        let (outcome, refusal_code) = match ev.kind.as_str() {
            "halt" => {
                let next_epoch = ev.epoch.unwrap_or_else(|| epoch.saturating_add(1));
                if next_epoch > epoch {
                    epoch = next_epoch;
                    halted = true;
                    soc_sink_alerts
                        .push(format!("SIMULATED: halt epoch={epoch} id={}", ev.event_id));
                    ("halted", None)
                } else {
                    ("refused", Some("stale-halt-epoch"))
                }
            }
            "resume" => {
                let req_epoch = ev.epoch.unwrap_or(0);
                if halted && ev.approved && req_epoch == epoch {
                    halted = false;
                    soc_sink_alerts.push(format!(
                        "SIMULATED: resume epoch={epoch} id={}",
                        ev.event_id
                    ));
                    ("resumed", None)
                } else if !ev.approved {
                    ("refused", Some("missing-human-resume-approval"))
                } else {
                    ("refused", Some("stale-resume-epoch"))
                }
            }
            "soc-alert" => {
                soc_sink_alerts.push(format!(
                    "SIMULATED: alert id={} target={}",
                    ev.event_id, ev.target_label
                ));
                ("alert-sent", None)
            }
            "capture-purge" => {
                if ev.legal_hold {
                    ("purge-held", Some("legal-hold-active"))
                } else {
                    ("purge-eligible", None)
                }
            }
            "authorize" => {
                if halted {
                    ("refused", Some("simulation-halted"))
                } else if !ev.approved {
                    ("refused", Some("approval-required"))
                } else {
                    ("allowed", None)
                }
            }
            _ => ("refused", Some("unknown-synthetic-event")),
        };

        outcomes.push(SimulatedOutcome {
            seq,
            event_id: ev.event_id.clone(),
            kind: ev.kind.clone(),
            outcome: outcome.to_owned(),
            refusal_code: refusal_code.map(ToOwned::to_owned),
            is_simulated: true,
            occurred_at: ev.occurred_at,
        });
    }

    let summary_bytes = to_canonical_value_bytes(&json!({
        "is_simulated": true,
        "seed": seed,
        "halted": halted,
        "final_epoch": epoch,
        "replays_rejected": replays_rejected,
        "late_events": late_events,
        "outcome_count": outcomes.len(),
        "soc_alerts": soc_sink_alerts.len(),
    }))
    .map_err(|e| SimulationError::Canonical(e.to_string()))?;

    Ok(SimulationReport {
        banner: SimulationBanner::default(),
        seed,
        outcomes,
        soc_sink_alerts,
        replays_rejected,
        late_events,
        halted,
        final_epoch: epoch,
        summary_sha256: sha256(&summary_bytes).to_string(),
    })
}

/// Refuses promoting any simulated report into authoritative evidence or a client deliverable (`R-18`).
pub fn refuse_real_export(_report: &SimulationReport) -> Result<(), SimulationError> {
    Err(SimulationError::CannotPromoteToRealEvidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(sec: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_micros((1_798_761_600 + sec) * 1_000_000).unwrap()
    }

    #[test]
    fn simulator_handles_replay_late_halt_resume_soc_sink_and_blocks_real_export() {
        let events = vec![
            SyntheticEvent {
                event_id: "e1".into(),
                kind: "authorize".into(),
                occurred_at: ts(1),
                target_label: "lab-a".into(),
                approved: false,
                epoch: None,
                legal_hold: false,
            },
            SyntheticEvent {
                event_id: "e2".into(),
                kind: "halt".into(),
                occurred_at: ts(2),
                target_label: String::new(),
                approved: true,
                epoch: Some(1),
                legal_hold: false,
            },
            SyntheticEvent {
                event_id: "e3".into(),
                kind: "authorize".into(),
                occurred_at: ts(3),
                target_label: "lab-a".into(),
                approved: true,
                epoch: None,
                legal_hold: false,
            },
            // Replay of e2 rejected.
            SyntheticEvent {
                event_id: "e2".into(),
                kind: "halt".into(),
                occurred_at: ts(4),
                target_label: String::new(),
                approved: true,
                epoch: Some(2),
                legal_hold: false,
            },
            // Late out-of-order event rejected.
            SyntheticEvent {
                event_id: "e-late".into(),
                kind: "authorize".into(),
                occurred_at: ts(1),
                target_label: "lab-a".into(),
                approved: true,
                epoch: None,
                legal_hold: false,
            },
            // Stale resume epoch rejected, matching resume epoch succeeds.
            SyntheticEvent {
                event_id: "e-r-bad".into(),
                kind: "resume".into(),
                occurred_at: ts(5),
                target_label: String::new(),
                approved: true,
                epoch: Some(99),
                legal_hold: false,
            },
            SyntheticEvent {
                event_id: "e-r-ok".into(),
                kind: "resume".into(),
                occurred_at: ts(6),
                target_label: String::new(),
                approved: true,
                epoch: Some(1),
                legal_hold: false,
            },
            SyntheticEvent {
                event_id: "e-purge".into(),
                kind: "capture-purge".into(),
                occurred_at: ts(7),
                target_label: String::new(),
                approved: true,
                epoch: None,
                legal_hold: true,
            },
        ];
        let r1 = run_simulation(42, &events, None).unwrap();
        let r2 = run_simulation(42, &events, None).unwrap();
        assert_eq!(r1, r2, "simulation must be deterministic");
        assert!(r1.banner.is_simulated);
        assert_eq!(r1.banner.label, "SIMULATED");
        assert!(!r1.halted);
        assert_eq!(r1.replays_rejected, 1);
        assert_eq!(r1.late_events, 1);
        assert_eq!(r1.soc_sink_alerts.len(), 2);
        assert_eq!(r1.outcomes[0].outcome, "refused");
        assert_eq!(
            r1.outcomes[2].refusal_code.as_deref(),
            Some("simulation-halted")
        );
        assert_eq!(
            r1.outcomes[5].refusal_code.as_deref(),
            Some("stale-resume-epoch")
        );
        assert_eq!(r1.outcomes[7].outcome, "purge-held");
        assert!(matches!(
            refuse_real_export(&r1),
            Err(SimulationError::CannotPromoteToRealEvidence)
        ));
    }
}
