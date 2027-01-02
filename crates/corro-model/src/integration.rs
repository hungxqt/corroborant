//! Outbox events, mandatory custody-break alerts, durable remote-write journal,
//! and canonical HTTPS destination validation (`P2.3`, `C21`, `C22`, `INV-85..88`).

use serde::{Deserialize, Serialize};
use url::Url;

/// Canonical versioned event payload schema identifier (`corro.event/v1`).
pub const EVENT_SCHEMA_V1: &str = "corro.event/v1";

/// Event kind reserved for un-mutable evidence/audit custody break alerts (`INV-86`).
pub const CUSTODY_BREAK_EVENT_KIND: &str = "custody.break";

/// Maximum human mentions permitted on a single comment (`INV-41`).
pub const MAX_MENTIONS_PER_COMMENT: usize = 10;

/// Transactional outbox delivery state (`INV-85`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutboxState {
    /// Queued inside the domain transaction; awaiting delivery.
    Pending,
    /// Confirmed delivered to sink/adapter.
    Delivered,
    /// Delivery permanently failed after retries (inspectable by operators).
    Failed,
}

impl OutboxState {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    /// Parses stored state.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(Self::Pending),
            "delivered" => Some(Self::Delivered),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Durable remote-write journal state (`INV-87`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemoteWriteState {
    /// Queued locally; not yet transmitted.
    Queued,
    /// Attempt in flight.
    Sending,
    /// Confirmed written on remote destination.
    Confirmed,
    /// Explicitly rejected (4xx/validation) by remote destination.
    Rejected,
    /// Ambiguous network/timeout outcome; MUST be reconciled before any resend (`INV-87`).
    Unknown,
}

impl RemoteWriteState {
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sending => "sending",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }

    /// Parses stored state.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "queued" => Some(Self::Queued),
            "sending" => Some(Self::Sending),
            "confirmed" => Some(Self::Confirmed),
            "rejected" => Some(Self::Rejected),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Whether automatic resend is permitted without operator reconciliation.
    pub const fn can_auto_send(self) -> bool {
        matches!(self, Self::Queued)
    }

    /// Whether transition `self -> next` is legal (`unknown` never jumps straight to `sending`).
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Sending)
                | (
                    Self::Sending,
                    Self::Confirmed | Self::Rejected | Self::Unknown
                )
                | (
                    Self::Unknown,
                    Self::Confirmed | Self::Rejected | Self::Queued
                )
        )
    }
}

/// Validates a canonical HTTPS outbound destination URL without embedded credentials (`INV-88`).
/// Permits loopback `http://127.0.0.1` strictly for isolated local test sinks.
pub fn validate_destination_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| "malformed destination URL")?;
    let is_loopback =
        parsed.host_str() == Some("127.0.0.1") || parsed.host_str() == Some("localhost");
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback_http && is_loopback => {}
        _ => return Err("destination URL must use https://"),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("destination URL must not embed credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("destination URL must not contain query or fragment");
    }
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_remote_write_blocks_blind_resend() {
        assert!(RemoteWriteState::Queued.can_auto_send());
        assert!(!RemoteWriteState::Unknown.can_auto_send());
        assert!(!RemoteWriteState::Sending.can_auto_send());
        assert!(!RemoteWriteState::Confirmed.can_auto_send());
        assert!(!RemoteWriteState::Unknown.can_transition_to(RemoteWriteState::Sending));
        assert!(RemoteWriteState::Unknown.can_transition_to(RemoteWriteState::Confirmed));
    }

    #[test]
    fn destination_url_rejects_http_credentials_and_queries() {
        assert!(validate_destination_url("https://hooks.example.org/corro", false).is_ok());
        assert!(validate_destination_url("http://hooks.example.org/corro", false).is_err());
        assert!(validate_destination_url("http://127.0.0.1:9000/sink", true).is_ok());
        assert!(
            validate_destination_url("https://user:pass@hooks.example.org/corro", false).is_err()
        );
        assert!(
            validate_destination_url("https://hooks.example.org/corro?token=abc", false).is_err()
        );
    }
}
