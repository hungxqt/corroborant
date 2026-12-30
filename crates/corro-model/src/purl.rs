//! Package-URL (purl) identities for the four P0 ecosystems.
//!
//! Canonical text: `pkg:<type>/<namespace>/<name>@<version>`. Every component
//! is percent-encoded (upper-case hex) except ASCII letters, digits, `.-_~`
//! and `:`, as the Package-URL specification requires. Type rules:
//!
//! - `cargo`: no namespace; the name keeps its case.
//! - `npm`: the scope, with its `@` (encoded `%40`), is the namespace; names
//!   keep their case because the type is case sensitive.
//! - `golang`: the module path splits into a namespace (all but the last
//!   segment) and a name (the last segment). Case is kept, because the type is
//!   declared case sensitive and Go module paths differ by case.
//! - `pypi`: no namespace; the name is normalised (PEP 503: lower case, every
//!   run of `-`, `_` and `.` becomes `-`) and the version is lower-cased.
//!
//! Qualifiers and subpaths are not used by P0 components and are rejected.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ecosystem::Ecosystem;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Errors raised when building or parsing a package URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PurlError {
    /// The text does not start with `pkg:`.
    #[error("package URL must start with \"pkg:\"")]
    Scheme,
    /// The type is not one of the P0 ecosystems.
    #[error("unsupported package URL type {0:?}")]
    UnsupportedType(String),
    /// Qualifiers (`?`) or a subpath (`#`) were present.
    #[error("package URL qualifiers and subpaths are not supported")]
    QualifiersOrSubpath,
    /// A `%` escape is malformed or decodes to invalid UTF-8.
    #[error("invalid percent-encoding in package URL")]
    Encoding,
    /// The package name is not valid for the ecosystem.
    #[error("package name {name:?} is not valid for {ecosystem}")]
    InvalidName {
        /// The rejected package name.
        name: String,
        /// The Package-URL type.
        ecosystem: &'static str,
    },
    /// The version is present but empty.
    #[error("package URL version must not be empty")]
    EmptyVersion,
}

/// A canonical package URL. Equality, hashing and ordering use the canonical text.
#[derive(Clone)]
pub struct Purl {
    ecosystem: Ecosystem,
    namespace: Option<String>,
    name: String,
    version: Option<String>,
    canonical: String,
}

impl Purl {
    /// Builds a purl from an ecosystem-native package name (`@scope/name` for
    /// npm, the module path for Go) and an optional version.
    pub fn new(
        ecosystem: Ecosystem,
        package: &str,
        version: Option<&str>,
    ) -> Result<Self, PurlError> {
        let (namespace, name) = split_package(ecosystem, package)?;
        let version = match version {
            None => None,
            Some("") => return Err(PurlError::EmptyVersion),
            Some(text) if ecosystem == Ecosystem::PyPi => Some(text.to_ascii_lowercase()),
            Some(text) => Some(text.to_owned()),
        };
        let canonical = render(ecosystem, namespace.as_deref(), &name, version.as_deref());
        Ok(Self {
            ecosystem,
            namespace,
            name,
            version,
            canonical,
        })
    }

    /// Parses a package URL and normalises it to the canonical form.
    pub fn parse(text: &str) -> Result<Self, PurlError> {
        let rest = text.strip_prefix("pkg:").ok_or(PurlError::Scheme)?;
        let rest = rest.trim_start_matches('/');
        if rest.contains(['?', '#']) {
            return Err(PurlError::QualifiersOrSubpath);
        }
        let (type_text, rest) = rest
            .split_once('/')
            .ok_or_else(|| PurlError::UnsupportedType(rest.to_owned()))?;
        let type_lower = type_text.to_ascii_lowercase();
        let ecosystem = Ecosystem::ALL
            .into_iter()
            .find(|e| e.purl_type() == type_lower)
            .ok_or_else(|| PurlError::UnsupportedType(type_text.to_owned()))?;
        let (path, version) = match rest.rsplit_once('@') {
            Some((path, version)) => (path, Some(decode(version)?)),
            None => (rest, None),
        };
        let mut segments = Vec::new();
        for raw in path.split('/').filter(|segment| !segment.is_empty()) {
            let segment = decode(raw)?;
            if segment.contains('/') {
                return Err(PurlError::Encoding);
            }
            segments.push(segment);
        }
        Self::new(ecosystem, &segments.join("/"), version.as_deref())
    }

    /// The ecosystem (Package-URL type).
    pub const fn ecosystem(&self) -> Ecosystem {
        self.ecosystem
    }

    /// The decoded namespace (`@scope` for npm, the module path prefix for Go).
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// The decoded, normalised name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The decoded version.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The ecosystem-native package name: `@scope/name`, the Go module path, or the name.
    pub fn package_name(&self) -> String {
        match &self.namespace {
            Some(namespace) => format!("{namespace}/{}", self.name),
            None => self.name.clone(),
        }
    }

    /// The canonical text.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

fn invalid(ecosystem: Ecosystem, package: &str) -> PurlError {
    PurlError::InvalidName {
        name: package.to_owned(),
        ecosystem: ecosystem.purl_type(),
    }
}

fn split_package(
    ecosystem: Ecosystem,
    package: &str,
) -> Result<(Option<String>, String), PurlError> {
    let fail = || invalid(ecosystem, package);
    match ecosystem {
        Ecosystem::Cargo => {
            if package.is_empty() || package.contains('/') {
                return Err(fail());
            }
            Ok((None, package.to_owned()))
        }
        Ecosystem::PyPi => {
            let valid = !package.is_empty()
                && package
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !valid {
                return Err(fail());
            }
            Ok((None, normalise_pypi(package)))
        }
        Ecosystem::Npm => match package.split_once('/') {
            Some((scope, name)) => {
                let valid = scope.len() > 1
                    && scope.starts_with('@')
                    && !name.is_empty()
                    && !name.contains('/');
                if !valid {
                    return Err(fail());
                }
                Ok((Some(scope.to_owned()), name.to_owned()))
            }
            None if !package.is_empty() && !package.starts_with('@') => {
                Ok((None, package.to_owned()))
            }
            None => Err(fail()),
        },
        Ecosystem::Go => {
            if package.is_empty() || package.split('/').any(str::is_empty) {
                return Err(fail());
            }
            match package.rsplit_once('/') {
                Some((namespace, name)) => Ok((Some(namespace.to_owned()), name.to_owned())),
                None => Ok((None, package.to_owned())),
            }
        }
    }
}

/// PEP 503 name normalisation for ASCII names.
fn normalise_pypi(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_separator_run = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !in_separator_run {
                out.push('-');
            }
            in_separator_run = true;
        } else {
            out.push(ch.to_ascii_lowercase());
            in_separator_run = false;
        }
    }
    out
}

fn encode_into(text: &str, out: &mut String) {
    for &byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~' | b':') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
            out.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
        }
    }
}

fn render(
    ecosystem: Ecosystem,
    namespace: Option<&str>,
    name: &str,
    version: Option<&str>,
) -> String {
    let mut out = String::from("pkg:");
    out.push_str(ecosystem.purl_type());
    out.push('/');
    if let Some(namespace) = namespace {
        for segment in namespace.split('/') {
            encode_into(segment, &mut out);
            out.push('/');
        }
    }
    encode_into(name, &mut out);
    if let Some(version) = version {
        out.push('@');
        encode_into(version, &mut out);
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode(text: &str) -> Result<String, PurlError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes.get(index + 1).copied().and_then(hex_value);
            let low = bytes.get(index + 2).copied().and_then(hex_value);
            match (high, low) {
                (Some(high), Some(low)) => out.push((high << 4) | low),
                _ => return Err(PurlError::Encoding),
            }
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PurlError::Encoding)
}

impl fmt::Display for Purl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl fmt::Debug for Purl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Purl({})", self.canonical)
    }
}

impl PartialEq for Purl {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for Purl {}

impl Hash for Purl {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl PartialOrd for Purl {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Purl {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.as_bytes().cmp(other.canonical.as_bytes())
    }
}

impl Serialize for Purl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for Purl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn purl(ecosystem: Ecosystem, package: &str, version: &str) -> String {
        Purl::new(ecosystem, package, Some(version))
            .unwrap()
            .to_string()
    }

    #[test]
    fn canonical_forms_for_each_ecosystem() {
        assert_eq!(
            purl(Ecosystem::Cargo, "serde_json", "1.0.157"),
            "pkg:cargo/serde_json@1.0.157"
        );
        assert_eq!(
            purl(Ecosystem::Npm, "@angular/core", "17.0.0"),
            "pkg:npm/%40angular/core@17.0.0"
        );
        assert_eq!(
            purl(Ecosystem::Npm, "JSONStream", "1.3.5"),
            "pkg:npm/JSONStream@1.3.5"
        );
        assert_eq!(
            purl(Ecosystem::Go, "github.com/BurntSushi/toml", "v1.3.2"),
            "pkg:golang/github.com/BurntSushi/toml@v1.3.2"
        );
        assert_eq!(
            purl(Ecosystem::Go, "github.com/x/y", "v2.0.0+incompatible"),
            "pkg:golang/github.com/x/y@v2.0.0%2Bincompatible"
        );
        assert_eq!(
            purl(Ecosystem::PyPi, "Zope.Interface__Extra", "1.0RC1"),
            "pkg:pypi/zope-interface-extra@1.0rc1"
        );
        assert_eq!(
            Purl::new(Ecosystem::Cargo, "serde", None)
                .unwrap()
                .to_string(),
            "pkg:cargo/serde"
        );
    }

    #[test]
    fn accessors_expose_decoded_components() {
        let p = Purl::parse("pkg:npm/%40types/node@20.1.0").unwrap();
        assert_eq!(p.ecosystem(), Ecosystem::Npm);
        assert_eq!(p.namespace(), Some("@types"));
        assert_eq!(p.name(), "node");
        assert_eq!(p.version(), Some("20.1.0"));
        assert_eq!(p.package_name(), "@types/node");
        let go = Purl::parse("pkg:golang/golang.org/x/net@v0.17.0").unwrap();
        assert_eq!(go.namespace(), Some("golang.org/x"));
        assert_eq!(go.package_name(), "golang.org/x/net");
    }

    #[test]
    fn parse_normalises_lenient_input() {
        let p = Purl::parse("pkg://PyPI/Django_REST@3.0").unwrap();
        assert_eq!(p.as_str(), "pkg:pypi/django-rest@3.0");
        let npm = Purl::parse("pkg:npm/@angular/core@17.0.0").unwrap();
        assert_eq!(npm.as_str(), "pkg:npm/%40angular/core@17.0.0");
        let lower_hex = Purl::parse("pkg:golang/a/b@v1%2bx").unwrap();
        assert_eq!(lower_hex.as_str(), "pkg:golang/a/b@v1%2Bx");
    }

    #[test]
    fn invalid_input_is_rejected() {
        assert_eq!(Purl::parse("cargo/serde"), Err(PurlError::Scheme));
        assert_eq!(
            Purl::parse("pkg:maven/a/b@1"),
            Err(PurlError::UnsupportedType("maven".into()))
        );
        assert_eq!(
            Purl::parse("pkg:npm/a@1?arch=x"),
            Err(PurlError::QualifiersOrSubpath)
        );
        assert_eq!(
            Purl::parse("pkg:golang/a/b#sub"),
            Err(PurlError::QualifiersOrSubpath)
        );
        assert_eq!(Purl::parse("pkg:cargo/a%2"), Err(PurlError::Encoding));
        assert_eq!(Purl::parse("pkg:cargo/a%ff"), Err(PurlError::Encoding));
        assert_eq!(Purl::parse("pkg:cargo/a%2Fb"), Err(PurlError::Encoding));
        assert_eq!(Purl::parse("pkg:cargo/a@"), Err(PurlError::EmptyVersion));
        assert!(Purl::parse("pkg:cargo/a/b").is_err());
        assert!(Purl::new(Ecosystem::Npm, "@scope", None).is_err());
        assert!(Purl::new(Ecosystem::Npm, "scope/name", None).is_err());
        assert!(Purl::new(Ecosystem::Npm, "@s/a/b", None).is_err());
        assert!(Purl::new(Ecosystem::Go, "a//b", None).is_err());
        assert!(Purl::new(Ecosystem::PyPi, "na me", None).is_err());
        assert!(Purl::new(Ecosystem::Cargo, "", None).is_err());
    }

    #[test]
    fn ordering_follows_the_canonical_text() {
        let mut purls = [
            Purl::new(Ecosystem::Npm, "b", Some("1")).unwrap(),
            Purl::new(Ecosystem::Cargo, "z", Some("1")).unwrap(),
            Purl::new(Ecosystem::Npm, "@a/x", Some("1")).unwrap(),
        ];
        purls.sort();
        let texts: Vec<&str> = purls.iter().map(Purl::as_str).collect();
        assert_eq!(texts, ["pkg:cargo/z@1", "pkg:npm/%40a/x@1", "pkg:npm/b@1"]);
    }

    #[test]
    fn serde_uses_the_canonical_text() {
        let p = Purl::new(Ecosystem::Npm, "@a/b", Some("1.0.0")).unwrap();
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(json, "\"pkg:npm/%40a/b@1.0.0\"");
        assert_eq!(serde_json::from_str::<Purl>(&json).unwrap(), p);
    }

    fn package_strategy() -> impl Strategy<Value = (Ecosystem, String)> {
        prop_oneof![
            "[^/]{1,12}".prop_map(|n| (Ecosystem::Cargo, n)),
            "[A-Za-z0-9._-]{1,12}".prop_map(|n| (Ecosystem::PyPi, n)),
            "[^/@][^/]{0,11}".prop_map(|n| (Ecosystem::Npm, n)),
            ("[^/]{1,8}", "[^/]{1,8}").prop_map(|(s, n)| (Ecosystem::Npm, format!("@{s}/{n}"))),
            prop::collection::vec("[^/]{1,8}", 1..4).prop_map(|s| (Ecosystem::Go, s.join("/"))),
        ]
    }

    proptest! {
        #[test]
        fn canonical_text_round_trips(
            (ecosystem, package) in package_strategy(),
            version in proptest::option::of("\\PC{1,10}"),
        ) {
            let p = Purl::new(ecosystem, &package, version.as_deref()).unwrap();
            let parsed = Purl::parse(p.as_str()).unwrap();
            prop_assert_eq!(&parsed, &p);
            prop_assert_eq!(parsed.namespace(), p.namespace());
            prop_assert_eq!(parsed.name(), p.name());
            prop_assert_eq!(parsed.version(), p.version());
            prop_assert!(p.as_str().bytes().all(|b| b.is_ascii_alphanumeric()
                || b".-_~:%/@".contains(&b)));
            let again = Purl::new(ecosystem, &p.package_name(), p.version()).unwrap();
            prop_assert_eq!(again, p);
        }
    }
}
