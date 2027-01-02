//! The shared redactor (INV-104).
//!
//! [`Redacted`] wraps a value so that `Debug`, `Display` and `Serialize` print
//! `[redacted]` instead of it. [`redact_url`] removes credentials and other
//! secrets from a URL before it is logged, sealed, exported or stored.
//! [`is_sensitive_field`] names the structured-log fields whose values the
//! logging layer replaces.

use std::fmt;

use serde::{Serialize, Serializer};
use url::Url;

/// Text written in place of a redacted value.
pub const REDACTED: &str = "[redacted]";

/// URL-safe text written in place of a redacted path-parameter value.
pub const URL_PLACEHOLDER: &str = "redacted";

/// Field-name markers that make a structured-log field sensitive (matched
/// case-insensitively as substrings).
///
/// Bare `"auth"` is matched for equality in [`is_sensitive_field`] so it catches
/// `"auth"` and `"_auth"` without matching governance keys such as `authz_policy`
/// or `authorized_at` (F16).
pub const SENSITIVE_FIELD_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "_auth",
    "auth_token",
    "auth_header",
    "auth_secret",
    "auth_key",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "signing_key",
    "authorization",
    "bearer",
    "cookie",
    "credential",
    "session",
    "dsn",
    "connection_string",
];

/// Schemes whose name alone may be kept when redacting a URL that cannot be a base (F16).
const ALLOWED_OPAQUE_SCHEMES: &[&str] = &[
    "http",
    "https",
    "postgres",
    "postgresql",
    "git",
    "git+https",
    "git+ssh",
    "ssh",
    "file",
    "mailto",
    "data",
];

/// Whether values of a structured-log field with this name must be redacted.
pub fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "auth"
        || SENSITIVE_FIELD_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
}

/// A value that never prints or serialises in clear text.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    /// Wraps a value.
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrows the clear value; callers must not log or persist it.
    pub const fn expose(&self) -> &T {
        &self.0
    }

    /// Returns the clear value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for Redacted<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> Serialize for Redacted<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

/// Removes the userinfo, query and fragment of a URL and replaces every path
/// parameter value (`;name=value`) with [`URL_PLACEHOLDER`].
///
/// Fails closed: text that does not parse as a URL becomes [`REDACTED`], and a
/// URL without a hierarchical path (such as `mailto:`) keeps only its scheme.
pub fn redact_url(text: &str) -> String {
    let Ok(mut url) = Url::parse(text) else {
        return REDACTED.to_owned();
    };
    if url.cannot_be_a_base() {
        let scheme = url.scheme();
        if ALLOWED_OPAQUE_SCHEMES.contains(&scheme) {
            return format!("{scheme}:{REDACTED}");
        }
        return REDACTED.to_owned();
    }
    // Both calls fail only for URLs that cannot carry credentials (no host, or
    // `file:`); the check below fails closed if any credential survives.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    if !url.username().is_empty() || url.password().is_some() {
        return REDACTED.to_owned();
    }
    url.set_query(None);
    url.set_fragment(None);
    if url.path().contains(';') {
        let path: Vec<String> = url.path().split('/').map(redact_segment).collect();
        url.set_path(&path.join("/"));
    }
    url.into()
}

/// Known secret token prefixes replaced by [`redact_text`].
const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "sk-",
    "xoxb-",
    "xoxp-",
    "npm_",
    "pypi-",
    "glpat-",
];

/// Redacts PEM private keys, credentialed URLs, bearer/basic auth headers,
/// known secret prefixes, and sensitive `key=value` / `key:value` assignments
/// inside free-form text (comments, notes, logs) while leaving ordinary prose intact.
pub fn redact_text(input: &str) -> String {
    let mut after_pem = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        after_pem.push_str(&rest[..start]);
        let tail = &rest[start..];
        let is_private_key = tail
            .lines()
            .next()
            .is_some_and(|header| header.contains("PRIVATE KEY-----"));
        if is_private_key {
            if let Some(end_marker) = tail.find("-----END ") {
                let end_tail = &tail[end_marker..];
                let end_offset = end_tail
                    .find("-----")
                    .and_then(|_| end_tail[9..].find("-----").map(|i| 9 + i + 5))
                    .unwrap_or(end_tail.len());
                after_pem.push_str(REDACTED);
                rest = &end_tail[end_offset..];
                continue;
            }
            // Unclosed private key header fails closed for the rest of the text.
            after_pem.push_str(REDACTED);
            rest = "";
            break;
        }
        after_pem.push_str("-----BEGIN ");
        rest = &tail["-----BEGIN ".len()..];
    }
    after_pem.push_str(rest);

    let mut out = String::with_capacity(after_pem.len());
    let mut redact_next_auth_value = false;
    let mut chars = after_pem.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch.is_whitespace() {
            out.push(ch);
            continue;
        }
        let mut end = idx + ch.len_utf8();
        while let Some(&(next_idx, next_ch)) = chars.peek() {
            if next_ch.is_whitespace() {
                break;
            }
            end = next_idx + next_ch.len_utf8();
            chars.next();
        }
        let token = &after_pem[idx..end];
        if redact_next_auth_value {
            let trimmed_punct = token.trim_end_matches([',', ';', '.', ')', ']']);
            let suffix = &token[trimmed_punct.len()..];
            out.push_str(REDACTED);
            out.push_str(suffix);
            redact_next_auth_value = false;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" {
            out.push_str(token);
            redact_next_auth_value = true;
            continue;
        }
        out.push_str(&redact_token(token));
    }
    out
}

fn is_url_prefix(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "postgres://",
        "postgresql://",
        "git+https://",
        "git+ssh://",
        "ssh://",
    ]
    .iter()
    .any(|scheme| lower.starts_with(scheme))
}

fn redact_token(token: &str) -> String {
    let trimmed = token.trim_end_matches([',', ';', '.', ')', ']']);
    let suffix = &token[trimmed.len()..];
    if is_url_prefix(trimmed)
        && (trimmed.contains('@')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains(';'))
    {
        return format!("{}{suffix}", redact_url(trimmed));
    }
    let clean_start = trimmed.trim_start_matches(['"', '\'', '(', '[']);
    let prefix = &trimmed[..trimmed.len() - clean_start.len()];
    if SECRET_PREFIXES.iter().any(|p| clean_start.starts_with(p)) {
        return format!("{prefix}{REDACTED}{suffix}");
    }
    if let Some((sep_idx, sep)) = clean_start
        .find('=')
        .map(|i| (i, '='))
        .or_else(|| clean_start.find(':').map(|i| (i, ':')))
    {
        let key = &clean_start[..sep_idx];
        let val = &clean_start[sep_idx + 1..];
        if !key.is_empty() && !val.is_empty() {
            if is_sensitive_field(key) {
                return format!("{prefix}{key}{sep}{REDACTED}{suffix}");
            }
            if is_url_prefix(val)
                && (val.contains('@')
                    || val.contains('?')
                    || val.contains('#')
                    || val.contains(';'))
            {
                return format!("{prefix}{key}{sep}{}{suffix}", redact_url(val));
            }
        }
    }
    token.to_owned()
}

fn redact_segment(segment: &str) -> String {
    let Some((head, params)) = segment.split_once(';') else {
        return segment.to_owned();
    };
    let mut out = head.to_owned();
    for param in params.split(';') {
        out.push(';');
        match param.split_once('=') {
            Some((name, _)) => {
                out.push_str(name);
                out.push('=');
                out.push_str(URL_PLACEHOLDER);
            }
            None => out.push_str(URL_PLACEHOLDER),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn redacted_values_never_print() {
        let secret = Redacted::new("hunter2".to_owned());
        assert_eq!(format!("{secret:?}"), REDACTED);
        assert_eq!(format!("{secret}"), REDACTED);
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"[redacted]\"");
        assert_eq!(format!("{:?}", Some(Redacted::new(5))), "Some([redacted])");
        assert_eq!(secret.expose(), "hunter2");
        assert_eq!(secret.into_inner(), "hunter2");
    }

    #[test]
    fn userinfo_query_and_fragment_are_removed() {
        let cases = [
            (
                "https://user:pa55@registry.example.com/pkg/-/x-1.0.tgz?token=abc#frag",
                "https://registry.example.com/pkg/-/x-1.0.tgz",
            ),
            (
                "git+https://ghp_secret@github.com/org/repo.git#0123abc",
                "git+https://github.com/org/repo.git",
            ),
            (
                "git+ssh://git@github.com/org/repo.git",
                "git+ssh://github.com/org/repo.git",
            ),
            (
                "https://:only-password@host.example:8443/a",
                "https://host.example:8443/a",
            ),
            ("file:///tmp/x?y=1", "file:///tmp/x"),
            ("https://host.example/", "https://host.example/"),
        ];
        for (input, expected) in cases {
            assert_eq!(redact_url(input), expected, "{input}");
        }
    }

    #[test]
    fn path_parameter_values_are_replaced() {
        assert_eq!(
            redact_url("https://h.example/a;jsessionid=XYZ/b;v=1;flag/c"),
            "https://h.example/a;jsessionid=redacted/b;v=redacted;redacted/c"
        );
    }

    #[test]
    fn unparseable_or_opaque_urls_fail_closed() {
        assert_eq!(redact_url("not a url with secret"), REDACTED);
        assert_eq!(redact_url("git@github.com:org/repo.git"), REDACTED);
        assert_eq!(redact_url("KEYID:secret@host/path"), REDACTED);
        assert_eq!(redact_url("mailto:me@example.com"), "mailto:[redacted]");
        assert_eq!(redact_url("data:text/plain,secret"), "data:[redacted]");
    }

    #[test]
    fn sensitive_field_names_are_recognised() {
        for name in [
            "password",
            "pwd",
            "db_pwd",
            "NPM_TOKEN",
            "access_token",
            "auth",
            "_auth",
            "npm_auth",
            "auth_token",
            "auth_header",
            "auth_secret",
            "auth_key",
            "Authorization",
            "client_secret",
            "session_id",
            "dsn",
            "database_dsn",
            "connection_string",
        ] {
            assert!(is_sensitive_field(name), "{name}");
        }
        for name in [
            "engagement",
            "purl",
            "key_fp",
            "idempotency_key",
            "path",
            "authz_policy",
            "authz_policy_sha256",
            "authz_trace",
            "authorized_at",
        ] {
            assert!(!is_sensitive_field(name), "{name}");
        }
    }

    #[test]
    fn redact_text_scrubs_secrets_urls_headers_and_pem_without_corrupting_prose() {
        let prose = "Verified upgrade of serde to 1.0.230 on branch main.";
        assert_eq!(redact_text(prose), prose);

        assert_eq!(
            redact_text("checked with ghp_secret123456, done"),
            "checked with [redacted], done"
        );
        assert_eq!(
            redact_text("aws key AKIAIOSFODNN7EXAMPLE leaked"),
            "aws key [redacted] leaked"
        );
        assert_eq!(
            redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(
            redact_text("api_key=supersecret123 and token:xyz987"),
            "api_key=[redacted] and token:[redacted]"
        );
        assert_eq!(
            redact_text("see https://user:pw@example.com/path?token=1#frag please"),
            "see https://example.com/path please"
        );
        assert_eq!(
            redact_text("db=postgres://admin:s3cr3t@db.internal:5432/corro?sslmode=require"),
            "db=postgres://db.internal:5432/corro"
        );
        assert_eq!(
            redact_text("connecting to postgresql://u:p@127.0.0.1:5432/corro?options=x"),
            "connecting to postgresql://127.0.0.1:5432/corro"
        );
        let pem =
            "key:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----\nend";
        let scrubbed = redact_text(pem);
        assert!(!scrubbed.contains("MIIEvQIBADANBg=="), "{scrubbed}");
        assert!(scrubbed.contains(REDACTED), "{scrubbed}");
        assert!(scrubbed.contains("end"), "{scrubbed}");
    }

    proptest! {
        #[test]
        fn credentials_and_queries_never_survive(
            user in "U[a-z0-9]{8}",
            password in "P[a-z0-9]{8}",
            query in "Q[a-z0-9]{8}",
            fragment in "F[a-z0-9]{8}",
            param in "M[a-z0-9]{8}",
            path in "[a-z]{1,6}",
        ) {
            let input = format!(
                "https://{user}:{password}@h.example/{path};k={param}?q={query}#{fragment}"
            );
            let output = redact_url(&input);
            for secret in [&user, &password, &query, &fragment, &param] {
                prop_assert!(!output.contains(secret.as_str()), "{output}");
            }
            prop_assert_eq!(output, format!("https://h.example/{path};k=redacted"));
        }
    }
}
