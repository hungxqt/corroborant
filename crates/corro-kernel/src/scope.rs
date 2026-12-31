//! Scope matching for the eight target kinds (INV-2, INV-3).
//!
//! Deny entries are checked first, so deny always wins; a malformed deny entry
//! denies every target; a malformed allow entry grants nothing. Every function
//! here is pure and works on normalised data: there is no name resolution or
//! file-system access (path canonicalisation happens at acquisition).
//!
//! Allow and deny entries are normalised the same way. Deny entries then match
//! more loosely, so that a spelling the target service may treat as the same
//! resource cannot slip past them; allow entries never match loosely.
//!
//! Matching rules:
//! - Domain: IDNA to A-label, lower case, no trailing dot; labels hold only
//!   letters, digits, `-` and `_`. `*.example.com` matches sub-domains at any
//!   depth but not the apex; `*` is allowed nowhere else.
//! - IP: IPv4-mapped IPv6 addresses are read as IPv4.
//! - CIDR: an allow entry needs the target inside it and in the same address
//!   family; a deny entry matches when the ranges intersect, reading IPv4 also
//!   as its IPv4-mapped IPv6 range (so `::/0` denies every IPv4 target).
//! - URL: scheme, host, effective port and a segment-wise path prefix
//!   (`/apple` does not match `/applesauce`); query and fragment are ignored.
//!   Segments compare after decoding percent-encoded unreserved characters and
//!   upper-casing the remaining escapes (RFC 3986 §6.2.2). A deny entry also
//!   matches after full percent-decoding, splitting on `/` and `\`, dropping
//!   `;params`, resolving dot segments and ignoring ASCII case.
//! - Repository: local paths by component-wise containment. `\` separates
//!   components on Windows and in Windows-style paths (`C:\`, `\\server`), not
//!   in POSIX paths elsewhere; a drive letter needs a root (`C:\`). Allow
//!   entries ignore ASCII case on Windows and macOS and compare exactly
//!   elsewhere; deny entries ignore case on every platform and, for Windows
//!   paths, trailing dots and spaces. HTTPS URLs match exactly after the URL
//!   normalisation, lower-casing the host and removing `.git`; deny entries
//!   also match after the loose URL rules.
//! - Image: the Docker reference grammar. A name without a registry, or on
//!   `docker.io`, `index.docker.io` or `registry-1.docker.io`, lives on
//!   `docker.io`, where a one-component name means `library/<name>`. An entry
//!   without tag or digest matches every tag and digest.
//! - Cloud account (`<provider>:<account-id>`) and process: exact; a cloud
//!   account deny entry ignores ASCII case in the account id.
//! - Across kinds: a URL target also matches domain, IP and CIDR entries
//!   through its host. Deny entries go further: domain, IP and CIDR entries
//!   also match remote repositories through their host and images through
//!   their registry, and URL entries match remote repositories.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The kind of a target or scope entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetKind {
    /// A DNS name.
    Domain,
    /// One IP address.
    Ip,
    /// An IP range.
    Cidr,
    /// A URL.
    Url,
    /// A source repository (local path or HTTPS URL).
    Repository,
    /// A container image reference.
    Image,
    /// A cloud account.
    CloudAccount,
    /// An opaque process identifier.
    Process,
}

impl TargetKind {
    /// Every kind.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::Ip,
        Self::Cidr,
        Self::Url,
        Self::Repository,
        Self::Image,
        Self::CloudAccount,
        Self::Process,
    ];

    /// Stable kebab-case name (also the policy key).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ip => "ip",
            Self::Cidr => "cidr",
            Self::Url => "url",
            Self::Repository => "repository",
            Self::Image => "image",
            Self::CloudAccount => "cloud-account",
            Self::Process => "process",
        }
    }

    /// Parses a stable name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

/// Why a target or scope entry could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeParseError {
    /// The kind is not one of the eight target kinds.
    #[error("unknown target kind {0:?}")]
    UnknownKind(String),
    /// The value is empty.
    #[error("empty {0} value")]
    Empty(&'static str),
    /// The value is not valid for its kind.
    #[error("invalid {kind} {value:?}: {detail}")]
    Invalid {
        /// The kind.
        kind: &'static str,
        /// The rejected value.
        value: String,
        /// What is wrong.
        detail: String,
    },
}

fn invalid(kind: TargetKind, value: &str, detail: impl Into<String>) -> ScopeParseError {
    ScopeParseError::Invalid {
        kind: kind.as_str(),
        value: value.to_owned(),
        detail: detail.into(),
    }
}

/// A normalised DNS name: A-labels, lower case, no trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName(String);

impl DomainName {
    /// Normalises a DNS name (IDNA, lower case); IP literals and names with
    /// characters other than letters, digits, `-` and `_` are rejected.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        let trimmed = text.strip_suffix('.').unwrap_or(text);
        if trimmed.is_empty() {
            return Err(ScopeParseError::Empty("domain"));
        }
        match url::Host::parse(trimmed) {
            Ok(url::Host::Domain(name)) if !name.is_empty() => {
                check_dns_name(&name)
                    .map_err(|detail| invalid(TargetKind::Domain, text, detail))?;
                Ok(Self(name))
            }
            Ok(_) => Err(invalid(
                TargetKind::Domain,
                text,
                "an IP address is not a domain",
            )),
            Err(error) => Err(invalid(TargetKind::Domain, text, error.to_string())),
        }
    }

    /// The normalised name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_strict_subdomain_of(&self, parent: &Self) -> bool {
        self.0.len() > parent.0.len()
            && self.0.ends_with(parent.0.as_str())
            && self.0.as_bytes()[self.0.len() - parent.0.len() - 1] == b'.'
    }
}

/// Checks an A-label name: 1 to 63 characters per label, 253 in total, and
/// only letters, digits, `-` and `_` (so a literal `*` never parses).
fn check_dns_name(name: &str) -> Result<(), &'static str> {
    if name.len() > 253 {
        return Err("a DNS name has at most 253 characters");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("a DNS label has 1 to 63 characters");
        }
        let valid = label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !valid {
            return Err(
                "a DNS label has only letters, digits, '-' and '_' (a wildcard is only allowed as a leading *.)",
            );
        }
    }
    Ok(())
}

/// Reads IPv4-mapped IPv6 addresses as IPv4.
fn normalise_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn parse_ip(text: &str) -> Result<IpAddr, ScopeParseError> {
    let bare = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text);
    bare.parse::<IpAddr>()
        .map(normalise_ip)
        .map_err(|e| invalid(TargetKind::Ip, text, e.to_string()))
}

fn ip_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

/// A range in the IPv6 space: IPv4 is read as `::ffff:a.b.c.d`.
fn v6_space(network: IpAddr, prefix: u8) -> (u128, u8) {
    match network {
        IpAddr::V4(v4) => ((0xffff_u128 << 32) | u128::from(u32::from(v4)), prefix + 96),
        IpAddr::V6(v6) => (u128::from(v6), prefix),
    }
}

fn mask(bits: u128, width: u8, prefix: u8) -> u128 {
    if prefix == 0 {
        return 0;
    }
    let shift = u32::from(width - prefix);
    let all = if width == 128 {
        u128::MAX
    } else {
        (1_u128 << width) - 1
    };
    bits & (all >> shift << shift)
}

/// An IP range with its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `address/prefix`; host bits are cleared and IPv4-mapped ranges read as IPv4.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        let (address, prefix) = text
            .split_once('/')
            .ok_or_else(|| invalid(TargetKind::Cidr, text, "expected address/prefix"))?;
        let raw: IpAddr = address.parse().map_err(|e: std::net::AddrParseError| {
            invalid(TargetKind::Cidr, text, e.to_string())
        })?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| invalid(TargetKind::Cidr, text, "prefix must be a number"))?;
        let (ip, prefix) = match raw {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() && prefix >= 96 => {
                (normalise_ip(raw), prefix - 96)
            }
            other => (other, prefix),
        };
        let (bits, width) = ip_bits(ip);
        if prefix > width {
            return Err(invalid(
                TargetKind::Cidr,
                text,
                "prefix longer than the address",
            ));
        }
        let masked = mask(bits, width, prefix);
        let network = match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(masked as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(masked)),
        };
        Ok(Self { network, prefix })
    }

    /// Whether `ip` is inside the range (same family).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (bits, width) = ip_bits(normalise_ip(ip));
        let (network, net_width) = ip_bits(self.network);
        width == net_width && mask(bits, width, self.prefix) == network
    }

    /// Whether `other` lies entirely inside this range (same family).
    pub fn contains_range(&self, other: &Self) -> bool {
        other.prefix >= self.prefix && self.contains(other.network)
    }

    /// Whether the two ranges share an address. An IPv4 range is also read as
    /// its IPv4-mapped IPv6 range, so `::/0` intersects every IPv4 range.
    pub fn intersects(&self, other: &Self) -> bool {
        let (a, a_prefix) = v6_space(self.network, self.prefix);
        let (b, b_prefix) = v6_space(other.network, other.prefix);
        let prefix = a_prefix.min(b_prefix);
        mask(a, 128, prefix) == mask(b, 128, prefix)
    }

    fn single(ip: IpAddr) -> Self {
        let ip = normalise_ip(ip);
        Self {
            network: ip,
            prefix: ip_bits(ip).1,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// The host part of a URL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UrlHost {
    /// A DNS name.
    Domain(DomainName),
    /// An IP address.
    Ip(IpAddr),
}

impl fmt::Display for UrlHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(name) => f.write_str(name.as_str()),
            Self::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        b'A'..=b'F' => digit - b'A' + 10,
        _ => 0,
    }
}

/// The byte of a `%XX` escape, given the two bytes after `%`.
fn escaped_byte(pair: &[u8]) -> Option<u8> {
    match pair {
        [high, low] if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
            Some((hex_value(*high) << 4) | hex_value(*low))
        }
        _ => None,
    }
}

const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 §6.2.2 for one path segment: percent-encoded unreserved
/// characters are decoded and the remaining escapes use upper-case hex.
fn normalise_segment(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escape = (byte == b'%')
            .then(|| bytes.get(index + 1..index + 3).and_then(escaped_byte))
            .flatten();
        match escape {
            Some(value) if is_unreserved(value) => out.push(value),
            Some(value) => out.extend_from_slice(&[
                b'%',
                UPPER_HEX[usize::from(value >> 4)],
                UPPER_HEX[usize::from(value & 0x0f)],
            ]),
            None => out.push(byte),
        }
        index += if escape.is_some() { 3 } else { 1 };
    }
    // Only ASCII escapes were rewritten, so the bytes are still UTF-8.
    String::from_utf8(out).unwrap_or_else(|_| segment.to_owned())
}

fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escape = (byte == b'%')
            .then(|| bytes.get(index + 1..index + 3).and_then(escaped_byte))
            .flatten();
        out.push(escape.unwrap_or(byte));
        index += if escape.is_some() { 3 } else { 1 };
    }
    out
}

/// The form deny entries also compare: fully percent-decoded, split on `/`
/// and `\`, `;params` dropped, dot segments resolved, ASCII lower case.
fn loose_path(segments: &[String]) -> Vec<Vec<u8>> {
    let decoded = percent_decode(segments.join("/").as_bytes());
    let mut out: Vec<Vec<u8>> = Vec::new();
    for piece in decoded.split(|&b| b == b'/' || b == b'\\') {
        let piece = piece.split(|&b| b == b';').next().unwrap_or_default();
        match piece {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            other => out.push(other.to_ascii_lowercase()),
        }
    }
    out
}

/// A normalised URL: scheme, host, effective port and path segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UrlTarget {
    scheme: String,
    host: UrlHost,
    port: Option<u16>,
    path: Vec<String>,
}

impl UrlTarget {
    /// Parses and normalises a URL; userinfo, query and fragment are dropped.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        Self::parse_as(TargetKind::Url, text)
    }

    fn parse_as(kind: TargetKind, text: &str) -> Result<Self, ScopeParseError> {
        let url = url::Url::parse(text).map_err(|e| invalid(kind, text, e.to_string()))?;
        let host = match url.host() {
            Some(url::Host::Domain(name)) => UrlHost::Domain(DomainName::parse(name)?),
            Some(url::Host::Ipv4(v4)) => UrlHost::Ip(IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => UrlHost::Ip(normalise_ip(IpAddr::V6(v6))),
            None => return Err(invalid(kind, text, "a URL target needs a host")),
        };
        let path = url
            .path_segments()
            .map(|segments| {
                segments
                    .filter(|segment| !segment.is_empty())
                    .map(normalise_segment)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host,
            port: url.port_or_known_default(),
            path,
        })
    }

    /// The host.
    pub fn host(&self) -> &UrlHost {
        &self.host
    }

    fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.host == other.host && self.port == other.port
    }

    fn is_within(&self, prefix: &Self) -> bool {
        self.same_origin(prefix) && self.path.starts_with(&prefix.path)
    }

    /// The deny rule: within `prefix` exactly or after the loose path rules.
    fn is_loosely_within(&self, prefix: &Self) -> bool {
        self.is_within(prefix)
            || (self.same_origin(prefix)
                && loose_path(&self.path).starts_with(&loose_path(&prefix.path)))
    }
}

impl fmt::Display for UrlTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme, self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        write!(f, "/{}", self.path.join("/"))
    }
}

/// Whether local repository paths compare case-insensitively on this platform.
pub const CASE_INSENSITIVE_PATHS: bool = cfg!(any(windows, target_os = "macos"));

/// A repository: a canonical local path or a normalised HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepoRef {
    /// A local directory, as path components (the first is `/` or a drive or share).
    Local(Vec<String>),
    /// An HTTPS URL normalised like a URL target, without a trailing `.git`.
    Remote(UrlTarget),
}

/// Whether local path components compare equal. Allow entries follow the
/// platform (ASCII case only, so no Unicode folding widens an allow); deny
/// entries ignore case everywhere and, on Windows paths, the trailing dots
/// and spaces that Win32 drops.
fn same_component(entry: &str, path: &str, deny: bool, windows_path: bool) -> bool {
    if !deny {
        return if CASE_INSENSITIVE_PATHS {
            entry.eq_ignore_ascii_case(path)
        } else {
            entry == path
        };
    }
    let (entry, path) = if windows_path {
        (
            entry.trim_end_matches(['.', ' ']),
            path.trim_end_matches(['.', ' ']),
        )
    } else {
        (entry, path)
    };
    entry == path
        || entry.to_lowercase() == path.to_lowercase()
        || entry.to_uppercase() == path.to_uppercase()
}

/// The loose path of a remote repository: the loose URL path without `.git`.
fn loose_remote_path(url: &UrlTarget) -> Vec<Vec<u8>> {
    let mut path = loose_path(&url.path);
    let drop_last = match path.last_mut() {
        Some(last) if last.ends_with(b".git") => {
            last.truncate(last.len() - 4);
            last.is_empty()
        }
        _ => false,
    };
    if drop_last {
        path.pop();
    }
    path
}

impl RepoRef {
    /// Parses an absolute local path or an `https://` URL.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        if text.is_empty() {
            return Err(ScopeParseError::Empty("repository"));
        }
        if text.contains("://") {
            return Self::parse_remote(text);
        }
        Self::parse_local(text)
    }

    fn parse_remote(text: &str) -> Result<Self, ScopeParseError> {
        let mut url = UrlTarget::parse_as(TargetKind::Repository, text)?;
        if url.scheme != "https" {
            return Err(invalid(
                TargetKind::Repository,
                text,
                "remote repositories must use https",
            ));
        }
        let stem = url
            .path
            .last()
            .and_then(|last| last.strip_suffix(".git"))
            .map(str::to_owned);
        if let Some(stem) = stem {
            url.path.pop();
            if !stem.is_empty() {
                url.path.push(stem);
            }
        }
        Ok(Self::Remote(url))
    }

    fn parse_local(text: &str) -> Result<Self, ScopeParseError> {
        // Verbatim and device prefixes: \\?\C:\x, \\?\UNC\host\share and \\.\C:\x.
        let unprefixed = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = text
            .strip_prefix(r"\\?\")
            .or_else(|| text.strip_prefix(r"\\.\"))
        {
            rest.to_owned()
        } else {
            text.to_owned()
        };
        let bytes = unprefixed.as_bytes();
        let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        // POSIX reads a leading `//` as `/`; only Windows has `//server/share`.
        let (root, rest, windows_path) =
            if unprefixed.starts_with('/') && !(cfg!(windows) && unprefixed.starts_with("//")) {
                ("/".to_owned(), &unprefixed[1..], false)
            } else if unprefixed.starts_with(r"\\") || unprefixed.starts_with("//") {
                (r"\\".to_owned(), &unprefixed[2..], true)
            } else if drive && matches!(bytes.get(2), Some(b'\\' | b'/')) {
                (unprefixed[..2].to_ascii_uppercase(), &unprefixed[3..], true)
            } else if drive {
                return Err(invalid(
                    TargetKind::Repository,
                    text,
                    r"a drive letter needs a root, as in C:\",
                ));
            } else {
                return Err(invalid(
                    TargetKind::Repository,
                    text,
                    "path must be absolute",
                ));
            };
        let separators: &[char] = if windows_path || cfg!(windows) {
            &['/', '\\']
        } else {
            &['/']
        };
        let mut components = vec![root];
        for part in rest.split(separators) {
            match part {
                "" | "." => {}
                ".." => {
                    return Err(invalid(
                        TargetKind::Repository,
                        text,
                        "path must be canonical (no ..)",
                    ));
                }
                other => components.push(other.to_owned()),
            }
        }
        Ok(Self::Local(components))
    }

    fn contains(&self, other: &Self, deny: bool) -> bool {
        match (self, other) {
            (Self::Local(prefix), Self::Local(path)) => {
                let windows_path = cfg!(windows) || prefix.first().is_some_and(|root| root != "/");
                path.len() >= prefix.len()
                    && prefix
                        .iter()
                        .zip(path)
                        .all(|(a, b)| same_component(a, b, deny, windows_path))
            }
            (Self::Remote(a), Self::Remote(b)) => {
                a == b || (deny && a.same_origin(b) && loose_remote_path(a) == loose_remote_path(b))
            }
            _ => false,
        }
    }
}

impl fmt::Display for RepoRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote(url) => {
                write!(f, "https://{}", url.host)?;
                if let Some(port) = url.port.filter(|&port| port != 443) {
                    write!(f, ":{port}")?;
                }
                url.path
                    .iter()
                    .try_for_each(|segment| write!(f, "/{segment}"))
            }
            Self::Local(components) => {
                let (root, rest) = components
                    .split_first()
                    .map_or(("/", &[][..]), |(r, rest)| (r.as_str(), rest));
                let separator = if root == "/" { "/" } else { "\\" };
                let root = if root == "/" || root == r"\\" {
                    root.to_owned()
                } else {
                    format!("{root}\\")
                };
                write!(f, "{root}{}", rest.join(separator))
            }
        }
    }
}

/// The tag or digest of an image reference.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImageVersion {
    /// `:tag`.
    Tag(String),
    /// `@algorithm:hex`, in lower case.
    Digest(String),
}

const DOCKER_HUB: &str = "docker.io";

/// Registry names that reach Docker Hub.
const DOCKER_HUB_ALIASES: &[&str] = &["docker.io", "index.docker.io", "registry-1.docker.io"];

/// `[a-z0-9]+` components joined by `.`, `_`, `__` or runs of `-`.
fn is_image_path_component(component: &str) -> bool {
    let alphanumeric = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = component.as_bytes();
    bytes.first().is_some_and(alphanumeric)
        && bytes.last().is_some_and(alphanumeric)
        && component
            .split(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            .all(|separator| {
                matches!(separator, "." | "_" | "__") || separator.bytes().all(|b| b == b'-')
            })
}

/// `[a-z0-9]` or `[a-z0-9][a-z0-9-]*[a-z0-9]`, after lower-casing.
fn is_registry_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let alphanumeric = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    bytes.first().is_some_and(alphanumeric)
        && bytes.last().is_some_and(alphanumeric)
        && bytes.iter().all(|b| alphanumeric(b) || *b == b'-')
}

/// `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
fn is_image_tag(tag: &str) -> bool {
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let bytes = tag.as_bytes();
    bytes.len() <= 128
        && bytes.first().is_some_and(word)
        && bytes.iter().all(|b| word(b) || *b == b'.' || *b == b'-')
}

/// `algorithm:hex` with at least 32 hex digits, in lower case.
fn parse_image_digest(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let (algorithm, hex) = lower.split_once(':')?;
    let algorithm_ok = algorithm.split(['+', '.', '_', '-']).all(|component| {
        !component.is_empty()
            && component
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    });
    let hex_ok = hex.len() >= 32 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    (algorithm_ok && hex_ok).then_some(lower)
}

/// A lower-case `host[:port]`; Docker Hub aliases become `docker.io`.
fn normalise_registry(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let (host, port) = if let Some(rest) = lower.strip_prefix('[') {
        let (address, after) = rest.split_once(']')?;
        let address: Ipv6Addr = address.parse().ok()?;
        let port = match after {
            "" => None,
            other => Some(other.strip_prefix(':')?),
        };
        (format!("[{address}]"), port)
    } else {
        let (host, port) = match lower.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (lower.as_str(), None),
        };
        if !host.split('.').all(is_registry_label) {
            return None;
        }
        (host.to_owned(), port)
    };
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return None;
    }
    if DOCKER_HUB_ALIASES.contains(&host.as_str()) && port.is_none_or(|port| port == "443") {
        return Some(DOCKER_HUB.to_owned());
    }
    Some(match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// A container image: registry and repository path, with an optional tag or digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageRef {
    repository: String,
    version: Option<ImageVersion>,
}

impl ImageRef {
    /// Parses `[registry/]path[:tag][@digest]` with the Docker reference
    /// grammar; a digest wins over a tag. Docker Hub names are normalised to
    /// `docker.io/<path>`, and a one-component name to `docker.io/library/<name>`.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        if text.is_empty() {
            return Err(ScopeParseError::Empty("image"));
        }
        let bad = |detail: &str| invalid(TargetKind::Image, text, detail);
        let (name, digest) = match text.split_once('@') {
            Some((name, digest)) => {
                let digest = parse_image_digest(digest)
                    .ok_or_else(|| bad("a digest is algorithm:hex with at least 32 hex digits"))?;
                (name, Some(digest))
            }
            None => (text, None),
        };
        let (path, tag) = match name.rsplit_once(':') {
            Some((path, tag)) if !tag.contains('/') => (path, Some(tag)),
            _ => (name, None),
        };
        if tag.is_some_and(|tag| !is_image_tag(tag)) {
            return Err(bad("a tag is [A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"));
        }
        if path.len() > 255 {
            return Err(bad("an image name has at most 255 characters"));
        }
        let mut components: Vec<&str> = path.split('/').collect();
        let has_registry = components.len() > 1
            && components.first().is_some_and(|first| {
                first.contains(['.', ':'])
                    || *first == "localhost"
                    || first.bytes().any(|b| b.is_ascii_uppercase())
            });
        let registry = if has_registry {
            normalise_registry(components.remove(0))
                .ok_or_else(|| bad("malformed registry host"))?
        } else {
            DOCKER_HUB.to_owned()
        };
        if !components.iter().all(|c| is_image_path_component(c)) {
            return Err(bad(
                "a repository path has lower-case components separated by '/'",
            ));
        }
        if registry == DOCKER_HUB && components.len() == 1 {
            components.insert(0, "library");
        }
        let version = match (tag, digest) {
            (_, Some(digest)) => Some(ImageVersion::Digest(digest)),
            (Some(tag), None) => Some(ImageVersion::Tag(tag.to_owned())),
            (None, None) => None,
        };
        Ok(Self {
            repository: format!("{registry}/{}", components.join("/")),
            version,
        })
    }

    /// The registry host, for host deny entries.
    fn registry_host(&self) -> Option<UrlHost> {
        let registry = self.repository.split('/').next()?;
        let host = match registry.strip_prefix('[') {
            Some(rest) => {
                return rest
                    .split_once(']')?
                    .0
                    .parse()
                    .ok()
                    .map(|ip| UrlHost::Ip(normalise_ip(ip)));
            }
            None => registry.split_once(':').map_or(registry, |(host, _)| host),
        };
        // The URL host parser also reads numeric forms such as `0x7f.1` as IPv4.
        match url::Host::parse(host).ok()? {
            url::Host::Domain(name) => DomainName::parse(&name).ok().map(UrlHost::Domain),
            url::Host::Ipv4(v4) => Some(UrlHost::Ip(IpAddr::V4(v4))),
            url::Host::Ipv6(v6) => Some(UrlHost::Ip(normalise_ip(IpAddr::V6(v6)))),
        }
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.repository)?;
        match &self.version {
            Some(ImageVersion::Tag(tag)) => write!(f, ":{tag}"),
            Some(ImageVersion::Digest(digest)) => write!(f, "@{digest}"),
            None => Ok(()),
        }
    }
}

/// A cloud account, `<provider>:<account-id>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CloudAccount {
    provider: String,
    account: String,
}

impl CloudAccount {
    /// Parses `<provider>:<account-id>`.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        let (provider, account) = text.split_once(':').ok_or_else(|| {
            invalid(
                TargetKind::CloudAccount,
                text,
                "expected provider:account-id",
            )
        })?;
        let valid_provider = !provider.is_empty()
            && provider
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_provider || account.is_empty() || account.chars().any(char::is_whitespace) {
            return Err(invalid(
                TargetKind::CloudAccount,
                text,
                "expected provider:account-id",
            ));
        }
        Ok(Self {
            provider: provider.to_owned(),
            account: account.to_owned(),
        })
    }
}

/// A target an action wants to touch, normalised.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// A DNS name.
    Domain(DomainName),
    /// One IP address.
    Ip(IpAddr),
    /// An IP range.
    Cidr(Cidr),
    /// A URL.
    Url(UrlTarget),
    /// A repository.
    Repository(RepoRef),
    /// A container image.
    Image(ImageRef),
    /// A cloud account.
    CloudAccount(CloudAccount),
    /// An opaque process identifier.
    Process(String),
}

impl Target {
    /// Parses a target of a known kind.
    pub fn parse(kind: TargetKind, text: &str) -> Result<Self, ScopeParseError> {
        Ok(match kind {
            TargetKind::Domain => Self::Domain(DomainName::parse(text)?),
            TargetKind::Ip => Self::Ip(parse_ip(text)?),
            TargetKind::Cidr => Self::Cidr(Cidr::parse(text)?),
            TargetKind::Url => Self::Url(UrlTarget::parse(text)?),
            TargetKind::Repository => Self::Repository(RepoRef::parse(text)?),
            TargetKind::Image => Self::Image(ImageRef::parse(text)?),
            TargetKind::CloudAccount => Self::CloudAccount(CloudAccount::parse(text)?),
            TargetKind::Process => {
                if text.is_empty() {
                    return Err(ScopeParseError::Empty("process"));
                }
                Self::Process(text.to_owned())
            }
        })
    }

    /// Guesses the kind of a command-line target: URL, CIDR, IP, absolute path, then domain.
    pub fn infer(text: &str) -> Result<Self, ScopeParseError> {
        if text.contains("://") {
            return Self::parse(TargetKind::Url, text);
        }
        if text.contains('/') && Cidr::parse(text).is_ok() {
            return Self::parse(TargetKind::Cidr, text);
        }
        if let Ok(ip) = parse_ip(text) {
            return Ok(Self::Ip(ip));
        }
        if RepoRef::parse_local(text).is_ok() {
            return Self::parse(TargetKind::Repository, text);
        }
        Self::parse(TargetKind::Domain, text)
    }

    /// A local repository target.
    pub fn local_repository(path: &str) -> Result<Self, ScopeParseError> {
        RepoRef::parse_local(path).map(Self::Repository)
    }

    /// The kind of this target.
    pub const fn kind(&self) -> TargetKind {
        match self {
            Self::Domain(_) => TargetKind::Domain,
            Self::Ip(_) => TargetKind::Ip,
            Self::Cidr(_) => TargetKind::Cidr,
            Self::Url(_) => TargetKind::Url,
            Self::Repository(_) => TargetKind::Repository,
            Self::Image(_) => TargetKind::Image,
            Self::CloudAccount(_) => TargetKind::CloudAccount,
            Self::Process(_) => TargetKind::Process,
        }
    }

    /// The host this target reaches over the network: a URL's host for every
    /// entry; a remote repository's host and an image's registry for deny
    /// entries only, so that host entries never grant them.
    fn host(&self, deny: bool) -> Option<UrlHost> {
        match self {
            Self::Url(url) => Some(url.host.clone()),
            Self::Repository(RepoRef::Remote(url)) if deny => Some(url.host.clone()),
            Self::Image(image) if deny => image.registry_host(),
            _ => None,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.kind().as_str())?;
        match self {
            Self::Domain(name) => f.write_str(name.as_str()),
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Cidr(cidr) => write!(f, "{cidr}"),
            Self::Url(url) => write!(f, "{url}"),
            Self::Repository(repo) => write!(f, "{repo}"),
            Self::Image(image) => write!(f, "{image}"),
            Self::CloudAccount(account) => write!(f, "{}:{}", account.provider, account.account),
            Self::Process(id) => f.write_str(id),
        }
    }
}

/// A well-formed scope entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    /// A domain, optionally `*.`-prefixed (sub-domains only).
    Domain {
        /// The normalised name after any `*.`.
        name: DomainName,
        /// Whether the entry was `*.name`.
        wildcard: bool,
    },
    /// One address, or a range; a URL target matches through its host.
    Network(Cidr),
    /// A URL prefix.
    Url(UrlTarget),
    /// A repository (local prefix or exact remote).
    Repository(RepoRef),
    /// An image; without tag or digest it matches every version.
    Image(ImageRef),
    /// A cloud account.
    CloudAccount(CloudAccount),
    /// A process identifier.
    Process(String),
}

impl Pattern {
    /// Parses a scope entry of a known kind.
    pub fn parse(kind: TargetKind, text: &str) -> Result<Self, ScopeParseError> {
        if kind == TargetKind::Domain
            && let Some(rest) = text.strip_prefix("*.")
        {
            return Ok(Self::Domain {
                name: DomainName::parse(rest)?,
                wildcard: true,
            });
        }
        if kind == TargetKind::Domain && text.contains('*') {
            return Err(invalid(
                kind,
                text,
                "a wildcard is only allowed as a leading *.",
            ));
        }
        Ok(match Target::parse(kind, text)? {
            Target::Domain(name) => Self::Domain {
                name,
                wildcard: false,
            },
            Target::Ip(ip) => Self::Network(Cidr::single(ip)),
            Target::Cidr(cidr) => Self::Network(cidr),
            Target::Url(url) => Self::Url(url),
            Target::Repository(repo) => Self::Repository(repo),
            Target::Image(image) => Self::Image(image),
            Target::CloudAccount(account) => Self::CloudAccount(account),
            Target::Process(id) => Self::Process(id),
        })
    }

    /// Whether this entry applies to `target`. `deny` selects the deny rules:
    /// intersection instead of containment for ranges, the loose spellings,
    /// and the cross-kind host rules (see the module documentation).
    pub fn matches(&self, target: &Target, deny: bool) -> bool {
        match (self, target) {
            (Self::Domain { name, wildcard }, Target::Domain(domain)) => {
                domain_matches(name, *wildcard, domain)
            }
            (Self::Network(range), Target::Ip(ip)) => network_matches(range, *ip, deny),
            (Self::Network(range), Target::Cidr(cidr)) => {
                if deny {
                    range.intersects(cidr)
                } else {
                    range.contains_range(cidr)
                }
            }
            (Self::Domain { .. } | Self::Network(_), _) => target
                .host(deny)
                .is_some_and(|host| self.matches_host(&host, deny)),
            (Self::Url(prefix), Target::Url(url)) => {
                if deny {
                    url.is_loosely_within(prefix)
                } else {
                    url.is_within(prefix)
                }
            }
            (Self::Url(prefix), Target::Repository(RepoRef::Remote(url))) => {
                deny && url.is_loosely_within(prefix)
            }
            (Self::Repository(prefix), Target::Repository(repo)) => prefix.contains(repo, deny),
            (Self::Image(entry), Target::Image(image)) => {
                entry.repository == image.repository
                    && (entry.version.is_none() || entry.version == image.version)
            }
            (Self::CloudAccount(entry), Target::CloudAccount(account)) => {
                entry == account
                    || (deny
                        && entry.provider == account.provider
                        && entry.account.eq_ignore_ascii_case(&account.account))
            }
            (Self::Process(entry), Target::Process(id)) => entry == id,
            _ => false,
        }
    }

    fn matches_host(&self, host: &UrlHost, deny: bool) -> bool {
        match (self, host) {
            (Self::Domain { name, wildcard }, UrlHost::Domain(domain)) => {
                domain_matches(name, *wildcard, domain)
            }
            (Self::Network(range), UrlHost::Ip(ip)) => network_matches(range, *ip, deny),
            _ => false,
        }
    }
}

fn domain_matches(name: &DomainName, wildcard: bool, domain: &DomainName) -> bool {
    if wildcard {
        domain.is_strict_subdomain_of(name)
    } else {
        domain == name
    }
}

/// Allow entries need the address inside the range; deny entries match when
/// the range intersects it, across address families.
fn network_matches(range: &Cidr, ip: IpAddr, deny: bool) -> bool {
    if deny {
        range.intersects(&Cidr::single(ip))
    } else {
        range.contains(ip)
    }
}

/// One scope entry as written in the engagement policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeEntry {
    /// A well-formed entry.
    Valid(Pattern),
    /// An entry that failed to parse; kept so INV-2 applies to it.
    Malformed {
        /// The entry as written.
        raw: String,
        /// Why it failed.
        error: ScopeParseError,
    },
}

impl ScopeEntry {
    /// Parses `kind = value` from a policy; failures are kept as [`ScopeEntry::Malformed`].
    pub fn from_policy(kind: &str, value: &str) -> Self {
        let parsed = TargetKind::parse(kind)
            .ok_or_else(|| ScopeParseError::UnknownKind(kind.to_owned()))
            .and_then(|kind| Pattern::parse(kind, value));
        match parsed {
            Ok(pattern) => Self::Valid(pattern),
            Err(error) => Self::Malformed {
                raw: format!("{kind} = {value:?}"),
                error,
            },
        }
    }
}

/// In-scope and out-of-scope entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// In-scope entries.
    pub allow: Vec<ScopeEntry>,
    /// Out-of-scope entries; they always win.
    pub deny: Vec<ScopeEntry>,
}

/// The outcome of matching one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeDecision {
    /// Allowed by the allow entry at this index.
    Allowed {
        /// Index into [`Scope::allow`].
        allow_index: usize,
    },
    /// Denied by the deny entry at this index.
    Denied {
        /// Index into [`Scope::deny`].
        deny_index: usize,
    },
    /// No allow entry matched.
    NotAllowed,
}

impl Scope {
    /// Decides `target`; deny entries are checked first, so deny always wins.
    pub fn decide(&self, target: &Target) -> ScopeDecision {
        for (deny_index, entry) in self.deny.iter().enumerate() {
            let matches = match entry {
                ScopeEntry::Valid(pattern) => pattern.matches(target, true),
                ScopeEntry::Malformed { .. } => true,
            };
            if matches {
                return ScopeDecision::Denied { deny_index };
            }
        }
        for (allow_index, entry) in self.allow.iter().enumerate() {
            if matches!(entry, ScopeEntry::Valid(pattern) if pattern.matches(target, false)) {
                return ScopeDecision::Allowed { allow_index };
            }
        }
        ScopeDecision::NotAllowed
    }

    /// Every malformed entry, for warnings at `engagement new`.
    pub fn malformed(&self) -> impl Iterator<Item = (&'static str, &str, &ScopeParseError)> {
        self.deny
            .iter()
            .map(|entry| ("deny", entry))
            .chain(self.allow.iter().map(|entry| ("allow", entry)))
            .filter_map(|(side, entry)| match entry {
                ScopeEntry::Malformed { raw, error } => Some((side, raw.as_str(), error)),
                ScopeEntry::Valid(_) => None,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(kind: TargetKind, text: &str) -> Target {
        Target::parse(kind, text).unwrap()
    }

    fn entry(kind: &str, text: &str) -> ScopeEntry {
        ScopeEntry::from_policy(kind, text)
    }

    fn allows(entries: &[(&str, &str)], t: &Target) -> bool {
        let scope = Scope {
            allow: entries.iter().map(|(k, v)| entry(k, v)).collect(),
            deny: Vec::new(),
        };
        matches!(scope.decide(t), ScopeDecision::Allowed { .. })
    }

    fn denies(entries: &[(&str, &str)], t: &Target) -> bool {
        let scope = Scope {
            allow: Vec::new(),
            deny: entries.iter().map(|(k, v)| entry(k, v)).collect(),
        };
        matches!(scope.decide(t), ScopeDecision::Denied { .. })
    }

    #[test]
    fn domains_normalise_and_wildcards_skip_the_apex() {
        let t = |s| target(TargetKind::Domain, s);
        assert_eq!(t("WWW.Example.COM.").to_string(), "domain:www.example.com");
        assert_eq!(
            t("bücher.example").to_string(),
            "domain:xn--bcher-kva.example"
        );
        let wildcard = [("domain", "*.example.com")];
        assert!(allows(&wildcard, &t("a.example.com")));
        assert!(allows(&wildcard, &t("a.b.example.com")));
        assert!(!allows(&wildcard, &t("example.com")));
        assert!(!allows(&wildcard, &t("badexample.com")));
        assert!(allows(&[("domain", "example.com")], &t("EXAMPLE.com")));
        assert!(!allows(&[("domain", "example.com")], &t("a.example.com")));
        assert!(matches!(
            entry("domain", "a.*.com"),
            ScopeEntry::Malformed { .. }
        ));
        assert!(Target::parse(TargetKind::Domain, "10.0.0.1").is_err());
    }

    #[test]
    fn ip_and_cidr_follow_containment_for_allow_and_intersection_for_deny() {
        let ip = |s| target(TargetKind::Ip, s);
        let cidr = |s| target(TargetKind::Cidr, s);
        assert_eq!(ip("::ffff:10.1.2.3"), ip("10.1.2.3"));
        assert!(allows(&[("cidr", "10.0.0.0/8")], &ip("10.200.0.1")));
        assert!(allows(&[("ip", "10.0.0.1")], &ip("::ffff:10.0.0.1")));
        assert!(allows(&[("cidr", "10.0.0.0/8")], &cidr("10.1.0.0/16")));
        assert!(!allows(&[("cidr", "10.1.0.0/16")], &cidr("10.0.0.0/8")));
        assert!(denies(&[("cidr", "10.1.0.0/16")], &cidr("10.0.0.0/8")));
        assert!(!allows(&[("cidr", "0.0.0.0/0")], &ip("2001:db8::1")));
        assert!(allows(&[("cidr", "2001:db8::/32")], &ip("2001:db8::1")));
        assert_eq!(cidr("10.1.2.3/8").to_string(), "cidr:10.0.0.0/8");
        assert_eq!(cidr("::ffff:10.0.0.0/104").to_string(), "cidr:10.0.0.0/8");
        assert!(Target::parse(TargetKind::Cidr, "10.0.0.0/33").is_err());
    }

    #[test]
    fn urls_match_by_origin_and_segment_prefix() {
        let url = |s| target(TargetKind::Url, s);
        let apple = [("url", "https://shop.example.com/apple")];
        assert!(allows(&apple, &url("https://shop.example.com/apple")));
        assert!(allows(
            &apple,
            &url("https://SHOP.example.com:443/apple/pie?x=1#y")
        ));
        assert!(!allows(&apple, &url("https://shop.example.com/applesauce")));
        assert!(!allows(&apple, &url("http://shop.example.com/apple")));
        assert!(!allows(&apple, &url("https://shop.example.com:8443/apple")));
        assert!(allows(
            &[("domain", "*.example.com")],
            &url("https://shop.example.com/x")
        ));
        assert!(allows(
            &[("cidr", "192.0.2.0/24")],
            &url("http://192.0.2.7:8080/")
        ));
        assert!(denies(&[("ip", "192.0.2.7")], &url("http://192.0.2.7/")));
    }

    #[test]
    fn repositories_match_by_containment_or_exact_remote() {
        let repo = |s| target(TargetKind::Repository, s);
        let work = [("repository", "/work/app")];
        assert!(allows(&work, &repo("/work/app")));
        assert!(allows(&work, &repo("/work/app/sub/dir")));
        assert!(!allows(&work, &repo("/work/application")));
        assert!(!allows(&work, &repo("/work")));
        assert_eq!(
            allows(&work, &repo("/WORK/app")),
            CASE_INSENSITIVE_PATHS,
            "case rule follows the platform"
        );
        assert_eq!(repo(r"\\?\C:\Work\App"), repo(r"c:\Work\App"));
        assert!(allows(
            &[("repository", r"C:\work")],
            &repo(r"\\?\C:\work\app")
        ));
        assert!(Target::parse(TargetKind::Repository, "relative/path").is_err());
        assert!(Target::parse(TargetKind::Repository, "/a/../b").is_err());
        let remote = [("repository", "https://GitHub.com/org/repo.git")];
        assert!(allows(&remote, &repo("https://github.com/org/repo")));
        assert!(allows(&remote, &repo("https://user@github.com/org/repo/")));
        assert!(!allows(&remote, &repo("https://github.com/org/repo2")));
        assert!(Target::parse(TargetKind::Repository, "http://github.com/org/repo").is_err());
    }

    #[test]
    fn images_default_to_docker_hub_and_untagged_entries_match_every_version() {
        fn image(text: &str) -> Target {
            target(TargetKind::Image, text)
        }
        assert_eq!(image("nginx").to_string(), "image:docker.io/library/nginx");
        assert_eq!(
            image("user/app:1").to_string(),
            "image:docker.io/user/app:1"
        );
        assert_eq!(
            image(format!("GHCR.io/org/app@{DIGEST}").as_str()).to_string(),
            format!("image:ghcr.io/org/app@{DIGEST}")
        );
        assert_eq!(
            image("localhost:5000/app:2").to_string(),
            "image:localhost:5000/app:2"
        );
        let any = [("image", "nginx")];
        assert!(allows(&any, &image("docker.io/library/nginx:1.25")));
        assert!(allows(&any, &image(format!("nginx@{DIGEST}").as_str())));
        let pinned = [("image", "nginx:1.25")];
        assert!(allows(&pinned, &image("nginx:1.25")));
        assert!(!allows(&pinned, &image("nginx:1.26")));
        assert!(!allows(&pinned, &image("nginx")));
    }

    #[test]
    fn cloud_accounts_and_processes_match_exactly() {
        let account = |s| target(TargetKind::CloudAccount, s);
        assert!(allows(
            &[("cloud-account", "aws:123456789012")],
            &account("aws:123456789012")
        ));
        assert!(!allows(
            &[("cloud-account", "aws:123456789012")],
            &account("aws:123456789013")
        ));
        assert!(Target::parse(TargetKind::CloudAccount, "AWS:1").is_err());
        let process = target(TargetKind::Process, "pid-42");
        assert!(allows(&[("process", "pid-42")], &process));
        assert!(!allows(&[("process", "pid-4")], &process));
    }

    #[test]
    fn deny_wins_and_malformed_entries_follow_inv_2() {
        let repo = target(TargetKind::Repository, "/work/app");
        let scope = Scope {
            allow: vec![entry("repository", "/work")],
            deny: vec![entry("repository", "/work/app")],
        };
        assert_eq!(scope.decide(&repo), ScopeDecision::Denied { deny_index: 0 });
        let malformed_allow = Scope {
            allow: vec![entry("domain", "*."), entry("nonsense", "x")],
            deny: Vec::new(),
        };
        assert_eq!(malformed_allow.decide(&repo), ScopeDecision::NotAllowed);
        assert_eq!(malformed_allow.malformed().count(), 2);
        let malformed_deny = Scope {
            allow: vec![entry("repository", "/work")],
            deny: vec![entry("cidr", "[::1")],
        };
        assert_eq!(
            malformed_deny.decide(&target(TargetKind::Domain, "example.com")),
            ScopeDecision::Denied { deny_index: 0 }
        );
    }

    #[test]
    fn command_line_targets_infer_their_kind() {
        assert_eq!(
            Target::infer("https://x.example/").unwrap().kind(),
            TargetKind::Url
        );
        assert_eq!(
            Target::infer("10.0.0.0/8").unwrap().kind(),
            TargetKind::Cidr
        );
        assert_eq!(Target::infer("10.0.0.1").unwrap().kind(), TargetKind::Ip);
        assert_eq!(
            Target::infer("/etc").unwrap().kind(),
            TargetKind::Repository
        );
        assert_eq!(
            Target::infer(r"C:\src").unwrap().kind(),
            TargetKind::Repository
        );
        assert_eq!(
            Target::infer("example.com").unwrap().kind(),
            TargetKind::Domain
        );
    }

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_wildcard_is_only_a_leading_label() {
        let domain = |s| target(TargetKind::Domain, s);
        for text in [
            "*.*.example.com",
            "*.exa*mple.com",
            "a.*.example.com",
            "**.example.com",
            "*example.com",
            "a..example.com",
            "ex!ample.com",
        ] {
            assert!(
                matches!(entry("domain", text), ScopeEntry::Malformed { .. }),
                "{text}"
            );
        }
        let star = [("domain", "*.*.example.com")];
        assert!(denies(&star, &domain("a.b.example.com")));
        assert!(denies(&star, &domain("unrelated.example")));
        assert!(!allows(&star, &domain("a.b.example.com")));
        assert!(Target::parse(TargetKind::Domain, "*.example.com").is_err());
        assert!(Target::parse(TargetKind::Url, "https://*.example.com/").is_err());
        assert!(matches!(
            entry("url", "https://*.example.com/admin"),
            ScopeEntry::Malformed { .. }
        ));
    }

    #[test]
    fn url_paths_compare_after_normalisation_and_deny_ignores_params_and_case() {
        let url = |s| target(TargetKind::Url, s);
        let admin = [("url", "https://example.com/admin")];
        for text in [
            "https://example.com/%61dmin",
            "https://example.com/%61%64%6D%69%6E/users",
            "https://example.com/admin;x=1",
            "https://example.com/Admin",
            "https://example.com/ADMIN;jsessionid=1/users",
            "https://example.com/app/..;/admin",
            "https://example.com/admin%2Fusers",
            "https://example.com/admin%3Bx=1",
            "https://example.com//admin",
        ] {
            assert!(denies(&admin, &url(text)), "{text}");
        }
        assert!(!denies(&admin, &url("https://example.com/administrator")));
        assert!(denies(
            &[("url", "https://example.com/Admin")],
            &url("https://example.com/admin")
        ));
        assert!(denies(
            &[("url", "https://example.com/%61dmin;v=1")],
            &url("https://example.com/admin/x")
        ));
        let app = [("url", "https://example.com/app")];
        assert!(allows(&app, &url("https://example.com/%61pp/x")));
        assert!(allows(&app, &url("https://example.com/ap%70")));
        assert!(!allows(&app, &url("https://example.com/App")));
        assert!(!allows(&app, &url("https://example.com/app;x=1")));
        assert_eq!(
            url("https://example.com/%7e%2fx").to_string(),
            "url:https://example.com:443/~%2Fx"
        );
        assert_eq!(
            url("https://example.com/%7E/a%2f"),
            url("https://example.com/~/a%2F")
        );
    }

    #[test]
    fn images_follow_docker_reference_rules() {
        fn image(text: &str) -> Target {
            target(TargetKind::Image, text)
        }
        let nginx = [("image", "nginx")];
        let pinned = format!("docker.io/library/nginx@{DIGEST}");
        for text in [
            "docker.io/nginx:1.25",
            "index.docker.io/library/nginx",
            "index.docker.io/nginx",
            "registry-1.docker.io/nginx:1",
            "Docker.IO/nginx",
            "docker.io:443/nginx",
            pinned.as_str(),
        ] {
            assert!(denies(&nginx, &image(text)), "{text}");
            assert!(
                image(text)
                    .to_string()
                    .starts_with("image:docker.io/library/nginx"),
                "{text}"
            );
        }
        assert!(denies(&[("image", "docker.io/nginx")], &image("nginx:1")));
        assert_eq!(
            image(format!("nginx@{}", DIGEST.to_ascii_uppercase()).as_str()),
            image(format!("nginx@{DIGEST}").as_str())
        );
        assert_eq!(
            image(format!("nginx:1.25@{DIGEST}").as_str()),
            image(format!("nginx@{DIGEST}").as_str())
        );
        for bad in [
            "NGINX",
            "nginx:",
            "nginx@sha256:xyz",
            "nginx@sha256:abc",
            "ghcr.io./org/app",
            "ghcr.io/Org/app",
            "a//b",
            "nginx:-bad",
            "-nginx",
            "ng..inx",
            "ng___inx",
            "nginx/",
            "my_registry:5000/app",
        ] {
            assert!(Target::parse(TargetKind::Image, bad).is_err(), "{bad}");
            assert!(
                matches!(entry("image", bad), ScopeEntry::Malformed { .. }),
                "{bad}"
            );
        }
        assert_eq!(
            image("ng__inx-x--y.z").to_string(),
            "image:docker.io/library/ng__inx-x--y.z"
        );
        assert_eq!(image("[::1]:5000/app").to_string(), "image:[::1]:5000/app");
    }

    #[test]
    fn host_deny_entries_cover_every_target_that_names_the_host() {
        let repo = |s| target(TargetKind::Repository, s);
        let image = |s| target(TargetKind::Image, s);
        assert!(denies(
            &[("domain", "github.com")],
            &repo("https://github.com/org/repo")
        ));
        assert!(denies(
            &[("domain", "*.example.com")],
            &repo("https://git.example.com/org/repo")
        ));
        assert!(denies(
            &[("ip", "192.0.2.7")],
            &repo("https://192.0.2.7/org/repo")
        ));
        assert!(denies(
            &[("url", "https://github.com/org")],
            &repo("https://github.com/org/repo")
        ));
        assert!(denies(&[("domain", "ghcr.io")], &image("ghcr.io/org/app")));
        assert!(denies(&[("domain", "docker.io")], &image("nginx")));
        assert!(denies(
            &[("cidr", "10.0.0.0/8")],
            &image("10.0.0.5:5000/app")
        ));
        assert!(denies(&[("ip", "::1")], &image("[::1]:5000/app")));
        assert!(!denies(&[("domain", "ghcr.io")], &image("nginx")));
        // Host entries do not grant repositories or images.
        assert!(!allows(
            &[("domain", "github.com")],
            &repo("https://github.com/org/repo")
        ));
        assert!(!allows(&[("domain", "ghcr.io")], &image("ghcr.io/org/app")));
        assert!(!allows(
            &[("url", "https://github.com/org")],
            &repo("https://github.com/org/repo")
        ));
    }

    #[test]
    fn remote_repository_deny_entries_fold_case_and_spelling() {
        let repo = |s| target(TargetKind::Repository, s);
        let secret = [("repository", "https://github.com/org/secret")];
        for text in [
            "https://github.com/Org/Secret",
            "https://github.com/org/secret.git",
            "https://github.com/org/SECRET.GIT/",
            "https://github.com/org/%73ecret",
            "https://github.com/org/secret/.git",
            "https://github.com:443/org/secret",
            "https://user@GitHub.com/org/secret/",
        ] {
            assert!(denies(&secret, &repo(text)), "{text}");
        }
        assert!(!denies(&secret, &repo("https://github.com/org/secret2")));
        assert!(!allows(&secret, &repo("https://github.com/Org/Secret")));
        assert!(allows(
            &secret,
            &repo("https://github.com/org/%73ecret.git")
        ));
        assert_eq!(
            repo("https://github.com/org/secret/.git").to_string(),
            "repository:https://github.com/org/secret"
        );
        assert_eq!(
            repo("https://git.example:8443/a/b.git").to_string(),
            "repository:https://git.example:8443/a/b"
        );
    }

    #[test]
    fn local_paths_use_platform_separators_and_need_a_rooted_drive() {
        let repo = |s| target(TargetKind::Repository, s);
        let sibling = repo(r"/work/app\secret");
        assert_eq!(
            allows(&[("repository", "/work/app")], &sibling),
            cfg!(windows),
            "a backslash separates components only on Windows"
        );
        if !cfg!(windows) {
            assert_eq!(sibling.to_string(), r"repository:/work/app\secret");
            assert_eq!(repo("//work/app"), repo("/work/app"));
        }
        for bad in ["C:foo", "C:", r"\\?\C:foo", "c:work"] {
            assert!(Target::parse(TargetKind::Repository, bad).is_err(), "{bad}");
        }
        assert_eq!(repo("C:/work").to_string(), r"repository:C:\work");
        assert_eq!(repo(r"C:\").to_string(), r"repository:C:\");
        assert_eq!(repo(r"\\.\C:\work"), repo(r"C:\work"));
        assert_eq!(repo(r"\\?\UNC\srv\share\x"), repo(r"\\srv\share\x"));
    }

    #[test]
    fn local_path_case_folding_never_widens_allow_and_always_widens_deny() {
        let repo = |s| target(TargetKind::Repository, s);
        // Unicode lower-casing maps the Kelvin sign to `k`; file systems do not.
        assert!(!allows(
            &[("repository", "/work/kit")],
            &repo("/work/\u{212A}it")
        ));
        assert_eq!(
            allows(&[("repository", "/work/kit")], &repo("/work/KIT")),
            CASE_INSENSITIVE_PATHS
        );
        assert!(denies(
            &[("repository", "/work/Secret")],
            &repo("/work/secret/x")
        ));
        assert!(denies(
            &[("repository", "/work/caf\u{e9}")],
            &repo("/work/CAF\u{c9}")
        ));
        assert!(denies(
            &[("repository", r"C:\work\secret")],
            &repo(r"c:\WORK\secret.\x")
        ));
        assert!(denies(
            &[("repository", r"\\srv\share")],
            &repo(r"\\SRV\Share \x")
        ));
        assert!(!denies(
            &[("repository", "/work/secret")],
            &repo("/work/secrets")
        ));
    }

    #[test]
    fn ipv6_deny_ranges_cover_mapped_ipv4_targets() {
        let ip = |s| target(TargetKind::Ip, s);
        let cidr = |s| target(TargetKind::Cidr, s);
        let any6 = [("cidr", "::/0")];
        assert!(denies(&any6, &ip("::ffff:10.0.0.1")));
        assert!(denies(&any6, &ip("10.0.0.1")));
        assert!(denies(&any6, &cidr("10.0.0.0/8")));
        assert!(denies(&any6, &target(TargetKind::Url, "http://10.0.0.1/")));
        assert!(denies(&[("cidr", "::ffff:0:0/95")], &cidr("10.0.0.0/8")));
        assert!(denies(&[("cidr", "10.0.0.0/8")], &cidr("::/0")));
        assert!(denies(&[("ip", "10.0.0.1")], &cidr("::ffff:0:0/96")));
        assert!(!denies(&[("cidr", "2001:db8::/32")], &ip("10.0.0.1")));
        assert!(
            !allows(&any6, &ip("10.0.0.1")),
            "allow keeps the family rule"
        );
    }

    #[test]
    fn cloud_account_deny_entries_ignore_case() {
        let account = target(TargetKind::CloudAccount, "azure:abcd-ef");
        assert!(denies(&[("cloud-account", "azure:ABCD-EF")], &account));
        assert!(!allows(&[("cloud-account", "azure:ABCD-EF")], &account));
    }

    /// The targets the pool entries are checked against.
    const TARGET_POOL: &[(TargetKind, &str)] = &[
        (TargetKind::Domain, "example.com"),
        (TargetKind::Domain, "a.example.com"),
        (TargetKind::Ip, "10.0.0.1"),
        (TargetKind::Cidr, "10.1.0.0/16"),
        (TargetKind::Url, "https://a.example.com/x/y"),
        (TargetKind::Repository, "/work/app/src"),
        (TargetKind::Image, "nginx:1"),
        (TargetKind::CloudAccount, "aws:1"),
        (TargetKind::Process, "p1"),
        (TargetKind::Repository, "https://github.com/org/repo"),
        (TargetKind::Ip, "2001:db8::1"),
        (TargetKind::Url, "http://10.0.0.1/admin"),
        (TargetKind::Image, "ghcr.io/org/app"),
    ];

    /// A scope entry with the `TARGET_POOL` indices it matches, written out by
    /// hand: `(as a deny entry, as an allow entry)`; `None` means malformed.
    struct PoolEntry {
        kind: &'static str,
        value: &'static str,
        hits: Option<(&'static [usize], &'static [usize])>,
    }

    const fn pool(
        kind: &'static str,
        value: &'static str,
        hits: Option<(&'static [usize], &'static [usize])>,
    ) -> PoolEntry {
        PoolEntry { kind, value, hits }
    }

    const UPPER_CASE_WORK_ALLOWS: &[usize] = if CASE_INSENSITIVE_PATHS { &[5] } else { &[] };

    const ENTRY_POOL: &[PoolEntry] = &[
        pool("domain", "example.com", Some((&[0], &[0]))),
        pool("domain", "*.example.com", Some((&[1, 4], &[1, 4]))),
        pool("domain", "*.", None),
        pool("domain", "*.*.example.com", None),
        pool("domain", "github.com", Some((&[9], &[]))),
        pool("domain", "docker.io", Some((&[6], &[]))),
        pool("ip", "10.0.0.1", Some((&[2, 11], &[2, 11]))),
        pool("cidr", "10.0.0.0/8", Some((&[2, 3, 11], &[2, 3, 11]))),
        pool("cidr", "10.0.0.0/99", None),
        pool("cidr", "::/0", Some((&[2, 3, 10, 11], &[10]))),
        pool("url", "https://a.example.com/x", Some((&[4], &[4]))),
        pool("url", "https://A.example.com/X;v=1", Some((&[4], &[]))),
        pool("url", "https://github.com/org", Some((&[9], &[]))),
        pool("repository", "/work", Some((&[5], &[5]))),
        pool("repository", "/work/app", Some((&[5], &[5]))),
        pool(
            "repository",
            "/WORK/App",
            Some((&[5], UPPER_CASE_WORK_ALLOWS)),
        ),
        pool("repository", "relative", None),
        pool(
            "repository",
            "https://GitHub.com/Org/Repo.git",
            Some((&[9], &[])),
        ),
        pool("image", "nginx", Some((&[6], &[6]))),
        pool("image", "docker.io/nginx", Some((&[6], &[6]))),
        pool("image", "NGINX", None),
        pool("cloud-account", "aws:1", Some((&[7], &[7]))),
        pool("process", "p1", Some((&[8], &[8]))),
        pool("bogus", "x", None),
    ];

    fn pool_target(index: usize) -> Target {
        let (kind, text) = TARGET_POOL[index];
        target(kind, text)
    }

    #[test]
    fn every_pool_entry_matches_exactly_its_listed_targets() {
        for pool_entry in ENTRY_POOL {
            let parsed = entry(pool_entry.kind, pool_entry.value);
            let label = format!("{} = {:?}", pool_entry.kind, pool_entry.value);
            match (pool_entry.hits, &parsed) {
                (None, ScopeEntry::Malformed { .. }) => {}
                (Some((deny_hits, allow_hits)), ScopeEntry::Valid(pattern)) => {
                    assert!(
                        allow_hits.iter().all(|hit| deny_hits.contains(hit)),
                        "{label}: an entry denies whatever it allows"
                    );
                    for index in 0..TARGET_POOL.len() {
                        let t = pool_target(index);
                        assert_eq!(
                            pattern.matches(&t, true),
                            deny_hits.contains(&index),
                            "{label} as deny, {t}"
                        );
                        assert_eq!(
                            pattern.matches(&t, false),
                            allow_hits.contains(&index),
                            "{label} as allow, {t}"
                        );
                    }
                }
                _ => panic!("{label} parsed as {parsed:?}"),
            }
        }
    }

    /// The decision the hand-written table predicts.
    fn expected_decision(allow: &[usize], deny: &[usize], target_index: usize) -> ScopeDecision {
        let denied = deny.iter().position(|&e| {
            ENTRY_POOL[e]
                .hits
                .is_none_or(|(deny_hits, _)| deny_hits.contains(&target_index))
        });
        if let Some(deny_index) = denied {
            return ScopeDecision::Denied { deny_index };
        }
        allow
            .iter()
            .position(|&e| {
                ENTRY_POOL[e]
                    .hits
                    .is_some_and(|(_, allow_hits)| allow_hits.contains(&target_index))
            })
            .map_or(ScopeDecision::NotAllowed, |allow_index| {
                ScopeDecision::Allowed { allow_index }
            })
    }

    /// Rewrites `text` one character at a time: kept, case-flipped, or (when
    /// `encode`) percent-encoded with lower- or upper-case hex digits.
    fn respell(text: &str, picks: &[u8], encode: bool) -> String {
        let modulus = if encode { 4 } else { 2 };
        let mut out = String::new();
        for (index, c) in text.chars().enumerate() {
            match picks.get(index).copied().unwrap_or(0) % modulus {
                1 if c.is_ascii_alphabetic() => {
                    out.push(if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    });
                }
                2 if c.is_ascii() => out.push_str(&format!("%{:02x}", u32::from(c))),
                3 if c.is_ascii() => out.push_str(&format!("%{:02X}", u32::from(c))),
                _ => out.push(c),
            }
        }
        out
    }

    use proptest::prelude::*;

    fn picks(len: usize) -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), len)
    }

    proptest! {
        #[test]
        fn deny_always_wins(
            allow in prop::collection::vec(0..ENTRY_POOL.len(), 0..5),
            deny in prop::collection::vec(0..ENTRY_POOL.len(), 0..5),
            target_index in 0..TARGET_POOL.len(),
        ) {
            let to_entries = |indices: &[usize]| -> Vec<ScopeEntry> {
                indices
                    .iter()
                    .map(|&i| entry(ENTRY_POOL[i].kind, ENTRY_POOL[i].value))
                    .collect()
            };
            let scope = Scope { allow: to_entries(&allow), deny: to_entries(&deny) };
            let t = pool_target(target_index);
            prop_assert_eq!(scope.decide(&t), expected_decision(&allow, &deny, target_index));
        }

        #[test]
        fn url_spellings_of_a_denied_path_stay_denied(
            host_picks in picks(18),
            path_picks in picks(11),
            lead in prop::sample::select(vec!["/", "//", "/./", "/x/../", "/%2e/"]),
            port in any::<bool>(),
            trailing_dot in any::<bool>(),
            params in prop::option::of("[a-z]{1,4}=[0-9]{1,3}"),
            tail in "(/[a-z0-9]{1,5}){0,2}",
            query in prop::option::of("[a-z]{1,5}"),
        ) {
            let host = respell("secret.example.com", &host_picks, false);
            let dot = if trailing_dot { "." } else { "" };
            let port = if port { ":443" } else { "" };
            let path = respell("admin/panel", &path_picks, true);
            let params = params.map(|p| format!(";{p}")).unwrap_or_default();
            let query = query.map(|q| format!("?{q}")).unwrap_or_default();
            let spelled = format!("https://{host}{dot}{port}{lead}{path}{params}");
            let text = format!("{spelled}{tail}{query}");
            let t = Target::parse(TargetKind::Url, &text);
            prop_assert!(t.is_ok(), "{text}");
            let t = t.unwrap();
            for deny in [
                ("url", "https://secret.example.com/admin/panel"),
                ("url", "https://secret.example.com/admin"),
                ("domain", "secret.example.com"),
                ("domain", "*.example.com"),
            ] {
                prop_assert!(denies(&[deny], &t), "{deny:?} vs {text}");
            }
            let canonical = target(TargetKind::Url, "https://secret.example.com/admin/panel/x");
            prop_assert!(denies(&[("url", spelled.as_str())], &canonical), "{spelled}");
        }

        #[test]
        fn host_spellings_of_a_denied_domain_stay_denied(
            host_picks in picks(18),
            trailing_dot in any::<bool>(),
            sub in "[a-z][a-z0-9]{0,6}",
        ) {
            let host = respell("secret.example.com", &host_picks, false);
            let dot = if trailing_dot { "." } else { "" };
            let targets = [
                (TargetKind::Domain, format!("{host}{dot}"), true),
                (TargetKind::Domain, format!("{sub}.{host}{dot}"), false),
                (TargetKind::Url, format!("https://{host}{dot}/x"), true),
                (TargetKind::Repository, format!("https://{host}{dot}/org/repo"), true),
                (TargetKind::Image, format!("{host}/org/app:1"), true),
                (TargetKind::Image, format!("{host}:5000/app"), true),
            ];
            for (kind, text, exact) in targets {
                let t = Target::parse(kind, &text);
                prop_assert!(t.is_ok(), "{text}");
                let t = t.unwrap();
                prop_assert_eq!(denies(&[("domain", "secret.example.com")], &t), exact, "{}", text);
                prop_assert!(denies(&[("domain", "*.example.com")], &t), "{text}");
            }
        }

        #[test]
        fn docker_hub_spellings_of_a_denied_image_stay_denied(
            registry in prop::sample::select(vec![
                "", "docker.io/", "index.docker.io/", "registry-1.docker.io/",
                "Docker.IO/", "INDEX.docker.io/", "docker.io:443/",
            ]),
            library in any::<bool>(),
            version in prop::sample::select(vec!["", ":1.25", ":latest", "@digest", "@DIGEST", ":1@digest"]),
        ) {
            let library = if library { "library/" } else { "" };
            let version = version
                .replace("@digest", &format!("@{DIGEST}"))
                .replace("@DIGEST", &format!("@{}", DIGEST.to_ascii_uppercase()));
            let text = format!("{registry}{library}nginx{version}");
            let t = Target::parse(TargetKind::Image, &text);
            prop_assert!(t.is_ok(), "{text}");
            let t = t.unwrap();
            for deny in ["nginx", "docker.io/library/nginx", "index.docker.io/nginx"] {
                prop_assert!(denies(&[("image", deny)], &t), "{deny} vs {text}");
            }
            prop_assert!(denies(&[("domain", "docker.io")], &t), "{text}");
        }

        #[test]
        fn mapped_spellings_of_a_denied_address_stay_denied(
            b in any::<u8>(),
            c in any::<u8>(),
            d in any::<u8>(),
            deny in prop::sample::select(vec![
                ("cidr", "10.0.0.0/8"),
                ("cidr", "::ffff:10.0.0.0/104"),
                ("cidr", "::/0"),
                ("cidr", "::ffff:0:0/96"),
                ("cidr", "::ffff:0:0/95"),
            ]),
        ) {
            let v4 = format!("10.{b}.{c}.{d}");
            let hex = format!("{:x}:{:x}", 0x0a00 | u16::from(b), (u16::from(c) << 8) | u16::from(d));
            let targets = [
                (TargetKind::Ip, v4.clone()),
                (TargetKind::Ip, format!("::ffff:{v4}")),
                (TargetKind::Ip, format!("::ffff:{hex}")),
                (TargetKind::Ip, format!("[::ffff:{v4}]")),
                (TargetKind::Url, format!("http://[::ffff:{hex}]:8080/x")),
                (TargetKind::Url, format!("http://{v4}/x")),
                (TargetKind::Cidr, format!("10.{b}.0.0/16")),
                (TargetKind::Cidr, format!("::ffff:10.{b}.0.0/112")),
                (TargetKind::Repository, format!("https://[::ffff:{v4}]/org/repo")),
                (TargetKind::Image, format!("{v4}:5000/app")),
            ];
            for (kind, text) in targets {
                let t = Target::parse(kind, &text);
                prop_assert!(t.is_ok(), "{text}");
                let t = t.unwrap();
                prop_assert!(denies(&[deny], &t), "{deny:?} vs {text}");
            }
        }

        #[test]
        fn spellings_of_a_denied_local_path_stay_denied(
            work_picks in picks(4),
            secret_picks in picks(6),
            separator in prop::sample::select(vec!["/", "//", "/./"]),
            tail in "(/[a-z0-9]{1,5}){0,2}",
        ) {
            let work = respell("work", &work_picks, false);
            let secret = respell("secret", &secret_picks, false);
            let text = format!("/{work}{separator}{secret}{tail}");
            let t = target(TargetKind::Repository, &text);
            prop_assert!(denies(&[("repository", "/work/secret")], &t), "{text}");
        }

        #[test]
        fn spellings_of_a_denied_windows_path_stay_denied(
            prefix in prop::sample::select(vec!["", r"\\?\", r"\\.\"]),
            drive in prop::sample::select(vec!["C:", "c:"]),
            separator in prop::sample::select(vec![r"\", "/"]),
            work_picks in picks(4),
            secret_picks in picks(6),
            trailer in prop::sample::select(vec!["", ".", " ", ". "]),
            tail in r"(\\[a-z0-9]{1,5}){0,2}",
        ) {
            let work = respell("work", &work_picks, false);
            let secret = respell("secret", &secret_picks, false);
            let text = format!("{prefix}{drive}{separator}{work}{separator}{secret}{trailer}{tail}");
            let t = target(TargetKind::Repository, &text);
            prop_assert!(denies(&[("repository", r"C:\work\secret")], &t), "{text}");
        }

        #[test]
        fn spellings_of_a_denied_remote_repository_stay_denied(
            host_picks in picks(10),
            path_picks in picks(10),
            port in any::<bool>(),
            user in any::<bool>(),
            suffix in prop::sample::select(vec!["", "/", ".git", ".GIT", ".git/", "/.git"]),
        ) {
            let host = respell("github.com", &host_picks, false);
            let path = respell("org/secret", &path_picks, true);
            let port = if port { ":443" } else { "" };
            let user = if user { "someone@" } else { "" };
            let text = format!("https://{user}{host}{port}/{path}{suffix}");
            let t = Target::parse(TargetKind::Repository, &text);
            prop_assert!(t.is_ok(), "{text}");
            let t = t.unwrap();
            prop_assert!(
                denies(&[("repository", "https://github.com/org/secret")], &t),
                "{text}"
            );
            prop_assert!(denies(&[("domain", "github.com")], &t), "{text}");
        }

        #[test]
        fn an_entry_allows_and_denies_the_target_written_the_same_way(
            kind in prop::sample::select(TargetKind::ALL.to_vec()),
            prefix in prop::sample::select(vec![
                "", "https://", "http://h.example/", "/", "C:\\", "\\\\?\\", "10.", "::ffff:", "docker.io/", "aws:",
            ]),
            rest in "[a-zA-Z0-9./:@%;_~*\\\\-]{0,20}",
        ) {
            let text = format!("{prefix}{rest}");
            if let (Ok(t), Ok(_)) = (Target::parse(kind, &text), Pattern::parse(kind, &text)) {
                let one = [(kind.as_str(), text.as_str())];
                prop_assert!(denies(&one, &t), "{text}");
                prop_assert!(allows(&one, &t), "{text}");
            }
        }

        #[test]
        fn parsing_never_panics(
            kind in prop::sample::select(TargetKind::ALL.to_vec()),
            text in "\\PC{0,40}",
        ) {
            let _ = Target::parse(kind, &text);
            let _ = Pattern::parse(kind, &text);
            let _ = Target::infer(&text);
        }
    }
}
