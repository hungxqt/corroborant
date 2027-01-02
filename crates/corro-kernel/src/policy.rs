//! Engagement policy `corro.engagement/v1` (TOML, unknown keys rejected).
//!
//! ```toml
//! schema = "corro.engagement/v1"
//! slug = "web-2027-q1"
//! name = "Quarterly assessment"      # optional
//! retest = false                     # optional; a re-test needs a bounded window (INV-5)
//!
//! [window]                           # both edges are required; "open" must be explicit
//! start = "2027-01-04T09:00:00Z"
//! end = "open"
//!
//! [scope]
//! allow = [{ repository = "/work/app" }, { domain = "*.example.com" }]
//! deny = [{ repository = "/work/app/vendor" }]
//!
//! [roe]
//! tool_families = ["sca"]
//! blackouts = [{ start = "2027-01-10T00:00:00Z", end = "2027-01-11T00:00:00Z" }]
//!
//! [scan]
//! exclude = [".git", "node_modules", "target"]
//! ```
//!
//! The stored form is the canonical JSON of the same structure, with
//! timestamps in canonical form and scope entries as written, so malformed
//! entries survive a round trip and keep applying INV-2.

use std::collections::BTreeSet;

use corro_model::{Digest32, UtcTimestamp, sha256, to_canonical_value_bytes};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::refusal::RefusalReason;
use crate::roe::{Blackout, RoeError, RulesOfEngagement};
use crate::scope::{Scope, ScopeEntry, ScopeParseError};
use crate::window::{AuthorizationWindow, WindowBound};

/// The policy schema identifier.
pub const SCHEMA: &str = "corro.engagement/v1";

/// Errors in an engagement policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The text is not valid TOML.
    #[error("policy is not valid TOML: {0}")]
    Toml(String),
    /// The structure does not match `corro.engagement/v1` (including unknown keys).
    #[error("policy does not match {SCHEMA}: {0}")]
    Schema(String),
    /// The `schema` key names another schema.
    #[error("unsupported policy schema {0:?}; expected {SCHEMA:?}")]
    UnsupportedSchema(String),
    /// The slug is not `[a-z0-9][a-z0-9-]{0,62}`.
    #[error("invalid slug {0:?}: use 1-63 lower-case letters, digits and '-'")]
    Slug(String),
    /// A window edge or blackout edge is not a timestamp (or `open` for the window).
    #[error("invalid {field}: {detail}")]
    Time {
        /// The field, for example `window.start`.
        field: String,
        /// What is wrong.
        detail: String,
    },
    /// A blackout ends before it starts, or a bounded window ends before it starts.
    #[error("{0} ends before it starts")]
    Inverted(String),
    /// Rules of engagement are invalid.
    #[error(transparent)]
    Roe(#[from] RoeError),
    /// The policy could not be canonicalised.
    #[error("policy cannot be canonicalised: {0}")]
    Canon(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    schema: String,
    slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default)]
    retest: bool,
    window: WindowFile,
    scope: ScopeFile,
    roe: RoeFile,
    #[serde(default)]
    scan: ScanFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowFile {
    start: String,
    end: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    #[serde(default)]
    allow: Vec<Value>,
    #[serde(default)]
    deny: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoeFile {
    tool_families: Vec<String>,
    #[serde(default)]
    blackouts: Vec<BlackoutFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlackoutFile {
    start: String,
    end: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanFile {
    #[serde(default)]
    exclude: Vec<String>,
}

/// A decoded engagement policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementPolicy {
    /// Slug, unique in the boundary.
    pub slug: String,
    /// Display name.
    pub name: Option<String>,
    /// Whether this is a re-test engagement (INV-5).
    pub retest: bool,
    /// Authorisation window.
    pub window: AuthorizationWindow,
    /// Scope.
    pub scope: Scope,
    /// Rules of engagement.
    pub roe: RulesOfEngagement,
    /// Directories excluded from scans (disclosed as `excluded-by-policy`).
    pub scan_exclude: Vec<String>,
    canonical: Vec<u8>,
}

/// Converts TOML to JSON; TOML date-times become their text.
fn toml_to_json(value: toml::Value) -> Value {
    match value {
        toml::Value::String(text) => Value::String(text),
        toml::Value::Integer(int) => Value::from(int),
        toml::Value::Float(float) => {
            serde_json::Number::from_f64(float).map_or(Value::Null, Value::Number)
        }
        toml::Value::Boolean(flag) => Value::Bool(flag),
        toml::Value::Datetime(datetime) => Value::String(datetime.to_string()),
        toml::Value::Array(items) => Value::Array(items.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(table) => Value::Object(
            table
                .into_iter()
                .map(|(key, value)| (key, toml_to_json(value)))
                .collect(),
        ),
    }
}

fn parse_time(field: &str, text: &str) -> Result<UtcTimestamp, PolicyError> {
    UtcTimestamp::parse_lenient(text).map_err(|e| PolicyError::Time {
        field: field.to_owned(),
        detail: e.to_string(),
    })
}

fn parse_bound(field: &str, text: &str) -> Result<WindowBound, PolicyError> {
    if text == "open" {
        Ok(WindowBound::Open)
    } else {
        parse_time(field, text).map(WindowBound::At)
    }
}

fn bound_text(bound: WindowBound) -> String {
    match bound {
        WindowBound::Open => "open".to_owned(),
        WindowBound::At(at) => at.to_string(),
    }
}

/// One scope entry: a table with exactly one `kind = "value"` pair.
fn scope_entry(value: &Value) -> ScopeEntry {
    if let Value::Object(map) = value
        && map.len() == 1
        && let Some((kind, Value::String(text))) = map.iter().next()
    {
        return ScopeEntry::from_policy(kind, text);
    }
    ScopeEntry::Malformed {
        raw: value.to_string(),
        error: ScopeParseError::Invalid {
            kind: "scope entry",
            value: value.to_string(),
            detail: "expected a table with one kind = \"value\" pair".to_owned(),
        },
    }
}

fn valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

impl EngagementPolicy {
    /// Parses a policy file.
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let table: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| PolicyError::Toml(e.to_string()))?;
        Self::from_json_value(toml_to_json(toml::Value::Table(table)))
    }

    /// Parses the stored canonical JSON form.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self, PolicyError> {
        let value = corro_model::value_from_slice_strict(bytes)
            .map_err(|e| PolicyError::Canon(e.to_string()))?;
        Self::from_json_value(value)
    }

    fn from_json_value(value: Value) -> Result<Self, PolicyError> {
        let mut file: PolicyFile =
            serde_json::from_value(value).map_err(|e| PolicyError::Schema(e.to_string()))?;
        if file.schema != SCHEMA {
            return Err(PolicyError::UnsupportedSchema(file.schema));
        }
        if !valid_slug(&file.slug) {
            return Err(PolicyError::Slug(file.slug));
        }
        let window = AuthorizationWindow {
            start: parse_bound("window.start", &file.window.start)?,
            end: parse_bound("window.end", &file.window.end)?,
        };
        if let (WindowBound::At(start), WindowBound::At(end)) = (window.start, window.end)
            && end <= start
        {
            return Err(PolicyError::Inverted("the window".to_owned()));
        }
        let mut blackouts = Vec::with_capacity(file.roe.blackouts.len());
        for (index, blackout) in file.roe.blackouts.iter_mut().enumerate() {
            let start = parse_time(&format!("roe.blackouts[{index}].start"), &blackout.start)?;
            let end = parse_time(&format!("roe.blackouts[{index}].end"), &blackout.end)?;
            if end <= start {
                return Err(PolicyError::Inverted(format!("roe.blackouts[{index}]")));
            }
            blackout.start = start.to_string();
            blackout.end = end.to_string();
            blackouts.push(Blackout { start, end });
        }
        let families: BTreeSet<String> = file.roe.tool_families.iter().cloned().collect();
        let roe = RulesOfEngagement::new(families.clone(), blackouts)?;
        file.roe.tool_families = families.into_iter().collect();
        file.window.start = bound_text(window.start);
        file.window.end = bound_text(window.end);
        let scope = Scope {
            allow: file.scope.allow.iter().map(scope_entry).collect(),
            deny: file.scope.deny.iter().map(scope_entry).collect(),
        };
        let canonical_value =
            serde_json::to_value(&file).map_err(|e| PolicyError::Canon(e.to_string()))?;
        let canonical = to_canonical_value_bytes(&canonical_value)
            .map_err(|e| PolicyError::Canon(e.to_string()))?;
        Ok(Self {
            slug: file.slug,
            name: file.name,
            retest: file.retest,
            window,
            scope,
            roe,
            scan_exclude: file.scan.exclude,
            canonical,
        })
    }

    /// The policy of `engagement new --local-quickstart` with an explicit slug.
    pub fn local_quickstart_with_slug(
        slug: &str,
        target: &str,
        now: UtcTimestamp,
    ) -> Result<Self, PolicyError> {
        let mut entry = Map::new();
        entry.insert("repository".to_owned(), Value::String(target.to_owned()));
        let value = serde_json::json!({
            "schema": SCHEMA,
            "slug": slug,
            "name": "Local quickstart",
            "window": {"start": now.to_string(), "end": "open"},
            "scope": {"allow": [Value::Object(entry)], "deny": []},
            "roe": {"tool_families": ["sca"], "blackouts": []},
            "scan": {"exclude": [".git", "node_modules", "target"]},
        });
        Self::from_json_value(value)
    }

    /// The policy of `engagement new --local-quickstart`: the canonical target
    /// directory in scope, the window open from `now` (deliberately), SCA only,
    /// and the usual build and VCS directories excluded.
    pub fn local_quickstart(target: &str, now: UtcTimestamp) -> Result<Self, PolicyError> {
        Self::local_quickstart_with_slug("local-quickstart", target, now)
    }

    /// Canonical JSON of the policy, as stored.
    pub fn canonical_json(&self) -> &[u8] {
        &self.canonical
    }

    /// The canonical JSON as text.
    pub fn canonical_text(&self) -> String {
        String::from_utf8_lossy(&self.canonical).into_owned()
    }

    /// SHA-256 of the canonical JSON.
    pub fn sha256(&self) -> Digest32 {
        sha256(&self.canonical)
    }

    /// INV-5: a re-test may only be activated with a bounded window and
    /// explicitly permitted tool families.
    pub fn check_activation(&self) -> Result<(), RefusalReason> {
        let bounded = matches!(
            (self.window.start, self.window.end),
            (WindowBound::At(_), WindowBound::At(_))
        );
        if self.retest && (!bounded || self.roe.tool_families().is_empty()) {
            return Err(RefusalReason::RetestAuthorisationIncomplete);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use corro_testkit::at_seconds;

    use super::*;
    use crate::scope::{ScopeDecision, Target, TargetKind};

    const FULL: &str = r#"
schema = "corro.engagement/v1"
slug = "web-2027-q1"
name = "Quarterly"
[window]
start = 2027-01-04T16:00:00+07:00
end = "open"
[scope]
allow = [{ repository = "/work/app" }, { domain = "*.example.com" }]
deny = [{ repository = "/work/app/vendor" }, { cidr = "10.0.0.0/33" }]
[roe]
tool_families = ["sca", "sca"]
blackouts = [{ start = "2027-01-10T00:00:00Z", end = "2027-01-11T00:00:00Z" }]
[scan]
exclude = [".git"]
"#;

    #[test]
    fn a_full_policy_decodes_and_round_trips_canonically() {
        let policy = EngagementPolicy::from_toml(FULL).unwrap();
        assert_eq!(policy.slug, "web-2027-q1");
        assert_eq!(
            policy.window.start,
            WindowBound::At(UtcTimestamp::parse_canonical("2027-01-04T09:00:00.000000Z").unwrap())
        );
        assert_eq!(policy.window.end, WindowBound::Open);
        assert_eq!(policy.scope.malformed().count(), 1);
        let repo = Target::parse(TargetKind::Repository, "/work/app/vendor/x").unwrap();
        assert!(matches!(
            policy.scope.decide(&repo),
            ScopeDecision::Denied { .. }
        ));
        let stored = EngagementPolicy::from_canonical_json(policy.canonical_json()).unwrap();
        assert_eq!(stored, policy);
        assert_eq!(stored.sha256(), policy.sha256());
        let text = policy.canonical_text();
        assert!(
            text.contains(r#""start":"2027-01-04T09:00:00.000000Z""#),
            "{text}"
        );
        assert!(text.contains(r#""tool_families":["sca"]"#), "{text}");
    }

    #[test]
    fn window_edges_must_be_written_and_open_must_be_explicit() {
        let missing_end = FULL.replace("end = \"open\"\n", "");
        assert!(matches!(
            EngagementPolicy::from_toml(&missing_end),
            Err(PolicyError::Schema(_))
        ));
        let empty = FULL.replace("end = \"open\"", "end = \"\"");
        assert!(matches!(
            EngagementPolicy::from_toml(&empty),
            Err(PolicyError::Time { .. })
        ));
        let inverted = FULL.replace("end = \"open\"", "end = \"2027-01-01T00:00:00Z\"");
        assert!(matches!(
            EngagementPolicy::from_toml(&inverted),
            Err(PolicyError::Inverted(_))
        ));
    }

    #[test]
    fn unknown_keys_schemas_slugs_and_empty_families_are_rejected() {
        let unknown = FULL.replace("[scan]", "[scan]\nfollow_symlinks = true");
        assert!(matches!(
            EngagementPolicy::from_toml(&unknown),
            Err(PolicyError::Schema(_))
        ));
        let schema = FULL.replace("corro.engagement/v1", "corro.engagement/v2");
        assert!(matches!(
            EngagementPolicy::from_toml(&schema),
            Err(PolicyError::UnsupportedSchema(_))
        ));
        let slug = FULL.replace("web-2027-q1", "Web Q1");
        assert!(matches!(
            EngagementPolicy::from_toml(&slug),
            Err(PolicyError::Slug(_))
        ));
        let no_family = FULL.replace("[\"sca\", \"sca\"]", "[]");
        assert_eq!(
            EngagementPolicy::from_toml(&no_family),
            Err(PolicyError::Roe(RoeError::NoToolFamily))
        );
        assert!(matches!(
            EngagementPolicy::from_toml("schema = "),
            Err(PolicyError::Toml(_))
        ));
    }

    #[test]
    fn a_retest_needs_a_bounded_window_to_activate() {
        let open_retest = FULL.replace("name = \"Quarterly\"", "retest = true");
        let policy = EngagementPolicy::from_toml(&open_retest).unwrap();
        assert_eq!(
            policy.check_activation(),
            Err(RefusalReason::RetestAuthorisationIncomplete)
        );
        let bounded = open_retest.replace("end = \"open\"", "end = \"2027-02-01T00:00:00Z\"");
        assert_eq!(
            EngagementPolicy::from_toml(&bounded)
                .unwrap()
                .check_activation(),
            Ok(())
        );
        assert_eq!(
            EngagementPolicy::from_toml(FULL)
                .unwrap()
                .check_activation(),
            Ok(())
        );
    }

    #[test]
    fn the_local_quickstart_is_deterministic_and_open_ended() {
        let a = EngagementPolicy::local_quickstart("/work/app", at_seconds(100)).unwrap();
        let b = EngagementPolicy::local_quickstart("/work/app", at_seconds(100)).unwrap();
        assert_eq!(a.canonical_json(), b.canonical_json());
        assert_eq!(a.window.end, WindowBound::Open);
        assert!(a.roe.permits_family("sca"));
        assert_eq!(a.scan_exclude, [".git", "node_modules", "target"]);
        let inside = Target::parse(TargetKind::Repository, "/work/app/src").unwrap();
        assert!(matches!(
            a.scope.decide(&inside),
            ScopeDecision::Allowed { allow_index: 0 }
        ));
    }
}
