//! Scope matching for the eight target kinds (INV-2, INV-3).
//!
//! Deny entries are checked first, so deny always wins; a malformed deny entry
//! denies every target; a malformed allow entry grants nothing. Every function
//! here is pure and works on normalised data: there is no name resolution or
//! file-system access (path canonicalisation happens at acquisition).
//!
//! Matching rules:
//! - Domain: IDNA to A-label, lower case, no trailing dot; `*.example.com`
//!   matches sub-domains at any depth but not the apex.
//! - IP: IPv4-mapped IPv6 addresses are read as IPv4.
//! - CIDR: an allow entry needs the target inside it and in the same address
//!   family; a deny entry matches when the ranges intersect.
//! - URL: scheme, host, effective port and a segment-wise path prefix
//!   (`/apple` does not match `/applesauce`); query and fragment are ignored.
//!   A URL target also matches domain, IP and CIDR entries through its host.
//! - Repository: local paths by component-wise containment (case-insensitive
//!   on Windows and macOS, case-sensitive elsewhere); HTTPS URLs exactly,
//!   after lower-casing the host and removing `.git`.
//! - Image: a reference without a registry means `docker.io/library/<name>`;
//!   an entry without tag or digest matches every tag and digest.
//! - Cloud account (`<provider>:<account-id>`) and process: exact.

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
    /// Normalises a DNS name (IDNA, lower case); IP literals are rejected.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        let trimmed = text.strip_suffix('.').unwrap_or(text);
        if trimmed.is_empty() {
            return Err(ScopeParseError::Empty("domain"));
        }
        match url::Host::parse(trimmed) {
            Ok(url::Host::Domain(name)) if !name.is_empty() => Ok(Self(name)),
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

    /// Whether `ip` is inside the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (bits, width) = ip_bits(normalise_ip(ip));
        let (network, net_width) = ip_bits(self.network);
        width == net_width && mask(bits, width, self.prefix) == network
    }

    /// Whether `other` lies entirely inside this range (same family).
    pub fn contains_range(&self, other: &Self) -> bool {
        other.prefix >= self.prefix && self.contains(other.network)
    }

    /// Whether the two ranges share an address.
    pub fn intersects(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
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
        let url =
            url::Url::parse(text).map_err(|e| invalid(TargetKind::Url, text, e.to_string()))?;
        let host = match url.host() {
            Some(url::Host::Domain(name)) => UrlHost::Domain(DomainName::parse(name)?),
            Some(url::Host::Ipv4(v4)) => UrlHost::Ip(IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => UrlHost::Ip(normalise_ip(IpAddr::V6(v6))),
            None => return Err(invalid(TargetKind::Url, text, "a URL target needs a host")),
        };
        let path = url
            .path_segments()
            .map(|segments| {
                segments
                    .filter(|segment| !segment.is_empty())
                    .map(str::to_owned)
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

    fn is_within(&self, prefix: &Self) -> bool {
        self.scheme == prefix.scheme
            && self.host == prefix.host
            && self.port == prefix.port
            && self.path.starts_with(&prefix.path)
    }
}

impl fmt::Display for UrlTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.scheme)?;
        match &self.host {
            UrlHost::Domain(name) => f.write_str(name.as_str())?,
            UrlHost::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]")?,
            UrlHost::Ip(ip) => write!(f, "{ip}")?,
        }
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
    /// An HTTPS URL: lower-case host, no userinfo, query, fragment, trailing `/` or `.git`.
    Remote(String),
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
        let url = url::Url::parse(text)
            .map_err(|e| invalid(TargetKind::Repository, text, e.to_string()))?;
        if url.scheme() != "https" {
            return Err(invalid(
                TargetKind::Repository,
                text,
                "remote repositories must use https",
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| invalid(TargetKind::Repository, text, "missing host"))?
            .to_ascii_lowercase();
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = url.path().trim_end_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path);
        Ok(Self::Remote(format!("https://{host}{port}{path}")))
    }

    fn parse_local(text: &str) -> Result<Self, ScopeParseError> {
        // Verbatim Windows prefixes produced by canonicalisation: \\?\C:\x and \\?\UNC\host\share.
        let unprefixed = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = text.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            text.to_owned()
        };
        let bytes = unprefixed.as_bytes();
        let (root, rest) = if unprefixed.starts_with('/') && !unprefixed.starts_with("//") {
            ("/".to_owned(), &unprefixed[1..])
        } else if unprefixed.starts_with(r"\\") || unprefixed.starts_with("//") {
            (r"\\".to_owned(), &unprefixed[2..])
        } else if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            (unprefixed[..2].to_ascii_uppercase(), &unprefixed[2..])
        } else {
            return Err(invalid(
                TargetKind::Repository,
                text,
                "path must be absolute",
            ));
        };
        let mut components = vec![root];
        for part in rest.split(['/', '\\']) {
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

    fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(prefix), Self::Local(path)) => {
                path.len() >= prefix.len()
                    && prefix.iter().zip(path).all(|(a, b)| {
                        if CASE_INSENSITIVE_PATHS {
                            a.to_lowercase() == b.to_lowercase()
                        } else {
                            a == b
                        }
                    })
            }
            (Self::Remote(a), Self::Remote(b)) => a == b,
            _ => false,
        }
    }
}

impl fmt::Display for RepoRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote(url) => f.write_str(url),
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
    /// `@algorithm:hex`.
    Digest(String),
}

/// A container image: registry and repository path, with an optional tag or digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageRef {
    repository: String,
    version: Option<ImageVersion>,
}

impl ImageRef {
    /// Parses `[registry/]path[:tag|@digest]`; no registry means `docker.io/library/<name>`.
    pub fn parse(text: &str) -> Result<Self, ScopeParseError> {
        if text.is_empty() {
            return Err(ScopeParseError::Empty("image"));
        }
        let bad = |detail: &str| invalid(TargetKind::Image, text, detail);
        let (name, digest) = match text.split_once('@') {
            Some((name, digest)) if digest.contains(':') => (name, Some(digest.to_owned())),
            Some(_) => return Err(bad("digest must be algorithm:hex")),
            None => (text, None),
        };
        let (path, tag) = match name.rsplit_once(':') {
            Some((path, tag)) if !tag.contains('/') => (path, Some(tag.to_owned())),
            _ => (name, None),
        };
        if path.is_empty() || path.split('/').any(str::is_empty) || tag.as_deref() == Some("") {
            return Err(bad("malformed image reference"));
        }
        if path.chars().any(char::is_whitespace) {
            return Err(bad("whitespace in image reference"));
        }
        let mut parts: Vec<String> = path.split('/').map(str::to_owned).collect();
        let has_registry = parts.len() > 1
            && (parts[0].contains('.') || parts[0].contains(':') || parts[0] == "localhost");
        if has_registry {
            parts[0] = parts[0].to_ascii_lowercase();
        } else {
            if parts.len() == 1 {
                parts.insert(0, "library".to_owned());
            }
            parts.insert(0, "docker.io".to_owned());
        }
        let version = match (tag, digest) {
            (_, Some(digest)) => Some(ImageVersion::Digest(digest)),
            (Some(tag), None) => Some(ImageVersion::Tag(tag)),
            (None, None) => None,
        };
        Ok(Self {
            repository: parts.join("/"),
            version,
        })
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

    /// Whether this entry applies to `target`. `deny` selects intersection
    /// (deny entries) instead of containment (allow entries) for ranges.
    pub fn matches(&self, target: &Target, deny: bool) -> bool {
        let network_matches = |range: &Cidr, ip: IpAddr| range.contains(ip);
        match (self, target) {
            (Self::Domain { name, wildcard }, Target::Domain(domain)) => {
                domain_matches(name, *wildcard, domain)
            }
            (Self::Domain { name, wildcard }, Target::Url(url)) => match url.host() {
                UrlHost::Domain(domain) => domain_matches(name, *wildcard, domain),
                UrlHost::Ip(_) => false,
            },
            (Self::Network(range), Target::Ip(ip)) => network_matches(range, *ip),
            (Self::Network(range), Target::Url(url)) => match url.host() {
                UrlHost::Ip(ip) => network_matches(range, *ip),
                UrlHost::Domain(_) => false,
            },
            (Self::Network(range), Target::Cidr(cidr)) => {
                if deny {
                    range.intersects(cidr)
                } else {
                    range.contains_range(cidr)
                }
            }
            (Self::Url(prefix), Target::Url(url)) => url.is_within(prefix),
            (Self::Repository(prefix), Target::Repository(repo)) => prefix.contains(repo),
            (Self::Image(entry), Target::Image(image)) => {
                entry.repository == image.repository
                    && (entry.version.is_none() || entry.version == image.version)
            }
            (Self::CloudAccount(entry), Target::CloudAccount(account)) => entry == account,
            (Self::Process(entry), Target::Process(id)) => entry == id,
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
        let image = |s| target(TargetKind::Image, s);
        assert_eq!(image("nginx").to_string(), "image:docker.io/library/nginx");
        assert_eq!(
            image("user/app:1").to_string(),
            "image:docker.io/user/app:1"
        );
        assert_eq!(
            image("GHCR.io/org/app@sha256:abc").to_string(),
            "image:ghcr.io/org/app@sha256:abc"
        );
        assert_eq!(
            image("localhost:5000/app:2").to_string(),
            "image:localhost:5000/app:2"
        );
        let any = [("image", "nginx")];
        assert!(allows(&any, &image("docker.io/library/nginx:1.25")));
        assert!(allows(&any, &image("nginx@sha256:abc")));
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

    const ENTRY_POOL: &[(&str, &str)] = &[
        ("domain", "example.com"),
        ("domain", "*.example.com"),
        ("domain", "*."),
        ("ip", "10.0.0.1"),
        ("cidr", "10.0.0.0/8"),
        ("cidr", "10.0.0.0/99"),
        ("url", "https://a.example.com/x"),
        ("repository", "/work"),
        ("repository", "/work/app"),
        ("repository", "relative"),
        ("image", "nginx"),
        ("cloud-account", "aws:1"),
        ("process", "p1"),
        ("bogus", "x"),
    ];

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
    ];

    use proptest::prelude::*;

    fn arb_entries() -> impl Strategy<Value = Vec<ScopeEntry>> {
        prop::collection::vec(prop::sample::select(ENTRY_POOL.to_vec()), 0..5)
            .prop_map(|items| items.into_iter().map(|(k, v)| entry(k, v)).collect())
    }

    proptest! {
        #[test]
        fn deny_always_wins(
            allow in arb_entries(),
            deny in arb_entries(),
            pick in prop::sample::select(TARGET_POOL.to_vec()),
        ) {
            let t = target(pick.0, pick.1);
            let scope = Scope { allow: allow.clone(), deny: deny.clone() };
            let denied = deny.iter().any(|e| match e {
                ScopeEntry::Valid(p) => p.matches(&t, true),
                ScopeEntry::Malformed { .. } => true,
            });
            let decision = scope.decide(&t);
            let is_denied = matches!(decision, ScopeDecision::Denied { .. });
            prop_assert_eq!(denied, is_denied);
            let has_malformed_deny = deny.iter().any(|e| matches!(e, ScopeEntry::Malformed { .. }));
            prop_assert!(!has_malformed_deny || is_denied);
            // Malformed allow entries grant nothing: dropping them never changes the outcome.
            let valid_only = Scope {
                allow: allow.iter().filter(|e| matches!(e, ScopeEntry::Valid(_))).cloned().collect(),
                deny,
            };
            let allowed = |d: ScopeDecision| matches!(d, ScopeDecision::Allowed { .. });
            prop_assert_eq!(allowed(decision), allowed(valid_only.decide(&t)));
            // The entry that allowed a target denies it when moved to the deny list.
            if let ScopeDecision::Allowed { allow_index } = decision {
                let as_deny = Scope { allow: allow.clone(), deny: vec![allow[allow_index].clone()] };
                let moved_denies = matches!(as_deny.decide(&t), ScopeDecision::Denied { .. });
                prop_assert!(moved_denies);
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
