//! Removes credentials from locations before they leave the sandbox.
//!
//! A location is a registry, repository or archive URL, or a relative path, as a lockfile
//! wrote it. The redactor drops user information, the query, the fragment and `;` path
//! parameters, because any of them can carry a token. A URL whose authority does not parse
//! as `host[:port]` is replaced as a whole.

/// Text that replaces a location that cannot be redacted safely.
pub(crate) const REDACTED: &str = "[redacted]";

/// The location without user information, query, fragment or path parameters.
pub(crate) fn location(raw: &str) -> String {
    let raw = raw.trim();
    if let Some((scheme, rest)) = raw.split_once("://") {
        return url(scheme, rest);
    }
    let without_suffix = cut_query_and_fragment(raw);
    strip_path_parameters(scp_host_and_path(without_suffix).unwrap_or(without_suffix))
}

fn url(scheme: &str, rest: &str) -> String {
    let scheme_ok = !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok {
        return REDACTED.to_owned();
    }
    // The authority ends at the first `/`. A password may contain an unescaped `?` or `#`,
    // so those only end the authority when no `@` precedes the first `/`.
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_end);
    let host = match authority.rsplit_once('@') {
        Some((_, host)) => cut_query_and_fragment(host),
        None => {
            let cut = cut_query_and_fragment(authority);
            if cut.len() < authority.len() {
                // The query or fragment started inside the authority: there is no path.
                return if valid_host(cut) {
                    format!("{scheme}://{cut}")
                } else {
                    REDACTED.to_owned()
                };
            }
            cut
        }
    };
    if !valid_host(host) {
        return REDACTED.to_owned();
    }
    let path = strip_path_parameters(cut_query_and_fragment(path));
    format!("{scheme}://{host}{path}")
}

fn cut_query_and_fragment(text: &str) -> &str {
    text.find(['?', '#']).map_or(text, |index| &text[..index])
}

/// The `host:path` part of `user@host:path`, as git writes SSH remotes.
fn scp_host_and_path(text: &str) -> Option<&str> {
    let (user, rest) = text.split_once('@')?;
    if user.is_empty() || user.contains(['/', ':']) || !rest.contains(':') {
        return None;
    }
    Some(rest)
}

/// `host`, `host:port`, or a bracketed IPv6 literal with an optional port.
fn valid_host(host: &str) -> bool {
    let (name_ok, port) = match host.strip_prefix('[') {
        Some(bracketed) => {
            let Some((address, tail)) = bracketed.split_once(']') else {
                return false;
            };
            let port = match tail {
                "" => None,
                _ => match tail.strip_prefix(':') {
                    Some(port) => Some(port),
                    None => return false,
                },
            };
            let address_ok = !address.is_empty()
                && address
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
            (address_ok, port)
        }
        None => {
            let (name, port) = match host.rsplit_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (host, None),
            };
            let name_ok = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            (name_ok, port)
        }
    };
    name_ok && port.is_none_or(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

fn strip_path_parameters(path: &str) -> String {
    path.split('/')
        .map(|segment| segment.split_once(';').map_or(segment, |(kept, _)| kept))
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_userinfo_query_and_fragment() {
        assert_eq!(
            location("https://user:s3cret@registry.example.com/pkg/-/pkg-1.0.0.tgz?token=abc#frag"),
            "https://registry.example.com/pkg/-/pkg-1.0.0.tgz"
        );
        assert_eq!(
            location("git+ssh://git@github.com/org/repo.git#0123abcd"),
            "git+ssh://github.com/org/repo.git"
        );
    }

    #[test]
    fn keeps_scoped_npm_paths() {
        assert_eq!(
            location("https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz"),
            "https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz"
        );
    }

    #[test]
    fn unescaped_password_characters_never_leak() {
        assert_eq!(
            location("https://user:pa?ss#word@host.example/x"),
            "https://host.example/x"
        );
        // An unescaped `/` in a password breaks the authority; the whole location goes.
        assert_eq!(location("https://user:pa/ss@host.example/x"), REDACTED);
        assert_eq!(location("ht tp://host/x"), REDACTED);
    }

    #[test]
    fn handles_ports_ipv6_and_hosts_without_a_path() {
        assert_eq!(
            location("http://localhost:4873/a"),
            "http://localhost:4873/a"
        );
        assert_eq!(location("http://[::1]:8080/a"), "http://[::1]:8080/a");
        assert_eq!(location("https://host.example?x=1"), "https://host.example");
        assert_eq!(location("https://host.example:abc/a"), REDACTED);
    }

    #[test]
    fn drops_scp_user_and_path_parameters() {
        assert_eq!(
            location("git@github.com:org/repo.git"),
            "github.com:org/repo.git"
        );
        assert_eq!(
            location("https://host.example/a;jsessionid=XYZ/b"),
            "https://host.example/a/b"
        );
        assert_eq!(location("file:../local-pkg"), "file:../local-pkg");
    }
}
