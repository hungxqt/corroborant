//! Long-lived Project aggregate, source bindings, quality measures, secret
//! fingerprints, suppressions, restricted source guards, and SBOM quality scoring
//! (P1.5, C3, C5-C7, INV-30..INV-36, R-8).

use serde::{Deserialize, Serialize};
use url::Url;

use crate::hash::{Digest32, domains, framed_sha256};

/// Maximum restricted source path check length.
const MAX_PATH_BYTES: usize = 4096;

/// Errors raised when validating project or code-assurance domain values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProjectError {
    /// Source binding URL is invalid or carries credentials (`INV-34`).
    #[error("invalid credential-free HTTPS Git URL: {0}")]
    InvalidGitUrl(&'static str),
    /// Project slug does not match lowercase kebab-case rules.
    #[error("invalid project slug {0:?}")]
    InvalidSlug(String),
    /// Quality measure or score input is out of range.
    #[error("invalid quality value: {0}")]
    InvalidValue(&'static str),
    /// Restricted source access refused (`INV-36`).
    #[error("restricted source material is never exposed: {0}")]
    RestrictedSource(String),
}

/// Validates a project slug (`[a-z0-9][a-z0-9-]{0,63}`).
pub fn validate_project_slug(slug: &str) -> Result<(), ProjectError> {
    let bytes = slug.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ProjectError::InvalidSlug(slug.to_owned()));
    }
    Ok(())
}

/// Credential-free HTTPS Git source binding (`INV-34`).
/// Rejects `http://`, `ssh://`, `git@`, embedded userinfo, fragments, and
/// credential-bearing query parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSourceBinding {
    /// Normalized credential-free `https://` repository URL.
    pub repo_url: String,
    /// Tracked branch name.
    pub default_branch: String,
}

impl GitSourceBinding {
    /// Validates and constructs a credential-free HTTPS Git source binding.
    pub fn new(raw_url: &str, default_branch: &str) -> Result<Self, ProjectError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(ProjectError::InvalidGitUrl("URL must not be empty"));
        }
        if trimmed.contains("git@") && !trimmed.starts_with("https://") {
            return Err(ProjectError::InvalidGitUrl(
                "SSH/SCP git syntax is not allowed",
            ));
        }
        let parsed =
            Url::parse(trimmed).map_err(|_| ProjectError::InvalidGitUrl("malformed URL"))?;
        if parsed.scheme() != "https" {
            return Err(ProjectError::InvalidGitUrl("scheme must be https"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ProjectError::InvalidGitUrl(
                "embedded credentials are forbidden",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(ProjectError::InvalidGitUrl("missing host"));
        }
        if parsed.query().is_some() {
            return Err(ProjectError::InvalidGitUrl(
                "query parameters are forbidden on git bindings",
            ));
        }
        if parsed.fragment().is_some() {
            return Err(ProjectError::InvalidGitUrl(
                "fragments are forbidden on git bindings",
            ));
        }
        let branch = default_branch.trim();
        if branch.is_empty() || branch.contains('\0') || branch.contains("..") {
            return Err(ProjectError::InvalidValue("invalid branch name"));
        }
        Ok(Self {
            repo_url: parsed.to_string(),
            default_branch: branch.to_owned(),
        })
    }
}

/// Snapshot coverage scope for branch-scoped immutable project snapshots.
/// `ChangedLines` must never replace a `FullBaseline` (`P1.5`, `C5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectSnapshotKind {
    /// Complete repository baseline snapshot.
    FullBaseline,
    /// Incremental diff-scoped snapshot (never replaces full baseline).
    ChangedLines,
}

impl ProjectSnapshotKind {
    /// Every kind.
    pub const ALL: &'static [Self] = &[Self::FullBaseline, Self::ChangedLines];

    /// Stable kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullBaseline => "full-baseline",
            Self::ChangedLines => "changed-lines",
        }
    }

    /// Parses a stored kind name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == text)
    }

    /// Whether this snapshot may serve as a project's full baseline.
    pub const fn is_full_baseline(self) -> bool {
        matches!(self, Self::FullBaseline)
    }
}

/// Deterministic code-quality rating band (`A` best through `E` worst).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QualityRating {
    /// Excellent (`0` critical/high issues).
    A,
    /// Good.
    B,
    /// Moderate.
    C,
    /// Poor.
    D,
    /// Severe.
    E,
}

impl QualityRating {
    /// All ratings in best-to-worst order.
    pub const ALL: &'static [Self] = &[Self::A, Self::B, Self::C, Self::D, Self::E];

    /// Stable single-letter code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::E => "E",
        }
    }

    /// Parses a rating letter.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.as_str() == text)
    }

    /// Computes a deterministic rating from issue counts.
    pub const fn from_issue_counts(critical: u32, high: u32, medium: u32, low: u32) -> Self {
        if critical > 0 {
            Self::E
        } else if high >= 3 {
            Self::D
        } else if high > 0 || medium >= 5 {
            Self::C
        } else if medium > 0 || low >= 10 {
            Self::B
        } else {
            Self::A
        }
    }
}

/// Computes the domain-separated SHA-256 fingerprint of a detected secret (`INV-31`).
/// Callers must discard the raw secret bytes immediately after fingerprinting.
pub fn compute_secret_fingerprint(secret_bytes: &[u8]) -> Digest32 {
    framed_sha256(domains::SECRET_FINGERPRINT, secret_bytes)
}

/// Returns `true` when `rel_path` names restricted source material whose raw text
/// must never be served on API, diff, snippet, measure, or MCP routes (`INV-36`).
pub fn is_restricted_source_path(rel_path: &str) -> bool {
    if rel_path.len() > MAX_PATH_BYTES || rel_path.contains('\0') {
        return true;
    }
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or(&lower);
    if filename == ".env"
        || filename.starts_with(".env.")
        || filename == ".npmrc"
        || filename == ".pypirc"
        || filename == ".netrc"
        || filename == "id_rsa"
        || filename.starts_with("id_rsa.")
        || filename == "id_ed25519"
        || filename.starts_with("id_ed25519.")
        || filename.ends_with(".pem")
        || filename.ends_with(".key")
        || filename.ends_with(".p12")
        || filename.ends_with(".pfx")
        || filename.ends_with(".jks")
        || filename.ends_with(".kdbx")
        || filename.contains("secret")
        || filename.contains("credentials")
        || filename.contains("credential.")
    {
        return true;
    }
    lower
        .split('/')
        .any(|seg| seg == ".ssh" || seg == ".aws" || seg == ".gnupg" || seg == "secrets")
}

/// Deterministic informational SBOM quality score breakdown (`0..=100`, `C3`, `P1.5`).
/// Explicitly informational: must never be used to fail a CI gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomQualityScore {
    /// Overall score `0..=100`.
    pub total: u8,
    /// Completeness of version & PURL fields (`0..=25`).
    pub identity_points: u8,
    /// Coverage of verified/declared checksums (`0..=25`).
    pub checksum_points: u8,
    /// Coverage of SPDX licence declarations (`0..=25`).
    pub licence_points: u8,
    /// Coverage of supplier/origin provenance (`0..=25`).
    pub provenance_points: u8,
}

impl SbomQualityScore {
    /// Computes a deterministic score from component counts. Empty SBOM scores `0`.
    pub fn compute(
        total_components: usize,
        with_version: usize,
        with_checksum: usize,
        with_licence: usize,
        with_origin: usize,
    ) -> Self {
        if total_components == 0 {
            return Self {
                total: 0,
                identity_points: 0,
                checksum_points: 0,
                licence_points: 0,
                provenance_points: 0,
            };
        }
        let scale = |count: usize| -> u8 {
            let capped = count.min(total_components) as u64;
            let denom = total_components as u64;
            ((capped * 25) / denom) as u8
        };
        let identity_points = scale(with_version);
        let checksum_points = scale(with_checksum);
        let licence_points = scale(with_licence);
        let provenance_points = scale(with_origin);
        let total = identity_points + checksum_points + licence_points + provenance_points;
        Self {
            total,
            identity_points,
            checksum_points,
            licence_points,
            provenance_points,
        }
    }

    /// Always `false`: SBOM quality scores are informational only (`P1.5`).
    pub const fn blocks_ci_gate(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_source_binding_enforces_credential_free_https() {
        assert!(GitSourceBinding::new("https://github.com/org/repo.git", "main").is_ok());
        for bad in [
            "",
            "http://github.com/org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "git@github.com:org/repo.git",
            "https://user:pass@github.com/org/repo.git",
            "https://token@github.com/org/repo.git",
            "https://github.com/org/repo.git?token=abc",
            "https://github.com/org/repo.git#frag",
        ] {
            assert!(GitSourceBinding::new(bad, "main").is_err(), "{bad:?}");
        }
        assert!(GitSourceBinding::new("https://github.com/org/repo", "../bad").is_err());
    }

    #[test]
    fn restricted_source_guard_catches_sensitive_paths() {
        for path in [
            ".env",
            "config/.env.production",
            "certs/server.pem",
            "keys/private.key",
            "deploy/client.p12",
            "certs/tls.pfx",
            "keystore.jks",
            "vault.kdbx",
            "home/.ssh/id_rsa",
            "id_ed25519",
            ".npmrc",
            ".pypirc",
            ".netrc",
            "config/app-secrets.yaml",
            "aws/credentials.json",
            "secrets/prod.toml",
            ".aws/config",
            "dir\\sub\\.env.local",
        ] {
            assert!(
                is_restricted_source_path(path),
                "expected restricted: {path}"
            );
        }
        for allowed in [
            "src/main.rs",
            "Cargo.toml",
            "docs/readme.md",
            "web/src/App.tsx",
        ] {
            assert!(
                !is_restricted_source_path(allowed),
                "unexpectedly restricted: {allowed}"
            );
        }
    }

    #[test]
    fn quality_rating_and_sbom_score_are_deterministic_and_non_blocking() {
        assert_eq!(
            QualityRating::from_issue_counts(0, 0, 0, 0),
            QualityRating::A
        );
        assert_eq!(
            QualityRating::from_issue_counts(0, 0, 1, 0),
            QualityRating::B
        );
        assert_eq!(
            QualityRating::from_issue_counts(0, 1, 0, 0),
            QualityRating::C
        );
        assert_eq!(
            QualityRating::from_issue_counts(0, 3, 0, 0),
            QualityRating::D
        );
        assert_eq!(
            QualityRating::from_issue_counts(1, 0, 0, 0),
            QualityRating::E
        );

        let empty = SbomQualityScore::compute(0, 0, 0, 0, 0);
        assert_eq!(empty.total, 0);
        assert!(!empty.blocks_ci_gate());
        let full = SbomQualityScore::compute(10, 10, 10, 10, 10);
        assert_eq!(full.total, 100);
        assert!(!full.blocks_ci_gate());
    }

    #[test]
    fn secret_fingerprint_uses_dedicated_domain() {
        let a = compute_secret_fingerprint(b"super-secret-value");
        let b = compute_secret_fingerprint(b"super-secret-value");
        assert_eq!(a, b);
        assert_ne!(a, crate::hash::sha256(b"super-secret-value"));
    }
}
