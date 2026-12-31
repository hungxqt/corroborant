//! `vuln sync` (M6 6.2): downloads the configured sources over HTTPS and imports them exactly as
//! `vuln import` imports the same file.
//!
//! TLS is rustls with the `ring` provider and the platform's trust store. The input digest is
//! recomputed by the importer from the downloaded bytes, so a sync and an import of the same
//! file produce the same sync run (the same `SyncRunId`, a no-op the second time).
//! Download sizes are capped; URLs in errors are redacted.

use std::io::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use corro_model::{Ecosystem, redact_url};
use corro_store::Store;

use crate::catalogue::{
    CatalogueError, ImportContext, ImportOutcome, import_epss, import_kev, import_osv,
};
use crate::osv_ecosystem;

/// Largest OSV archive downloaded, in bytes.
pub const MAX_OSV_ARCHIVE_BYTES: u64 = 2 << 30;
/// Largest KEV feed downloaded, in bytes.
pub const MAX_KEV_BYTES: u64 = 64 << 20;
/// Largest EPSS file downloaded, in bytes (compressed).
pub const MAX_EPSS_BYTES: u64 = 256 << 20;

/// `User-Agent` of every request.
pub const USER_AGENT: &str = concat!("corroborant/", env!("CARGO_PKG_VERSION"));

/// Sync errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    /// The URL is not HTTPS (plain HTTP is accepted only for loopback test servers).
    #[error("{0} is not an HTTPS URL")]
    NotHttps(String),
    /// The request failed.
    #[error("download of {url} failed: {message}")]
    Http {
        /// The redacted URL.
        url: String,
        /// The error.
        message: String,
    },
    /// The server answered with a status other than 200.
    #[error("download of {url} returned HTTP {status}")]
    Status {
        /// The redacted URL.
        url: String,
        /// The status code.
        status: u16,
    },
    /// The body is larger than the cap.
    #[error("download of {url} exceeds {limit} bytes")]
    TooLarge {
        /// The redacted URL.
        url: String,
        /// The cap.
        limit: u64,
    },
    /// The downloaded file could not be written.
    #[error("cannot store the download: {0}")]
    Io(String),
    /// The downloaded body is not a ZIP archive (for example an HTML error page with HTTP 200).
    #[error("download of {url} is not a ZIP archive")]
    NotArchive {
        /// The redacted URL.
        url: String,
    },
    /// The import of the downloaded data failed.
    #[error(transparent)]
    Catalogue(#[from] CatalogueError),
}

/// An HTTP client for advisory sources.
#[derive(Debug, Clone)]
pub struct SyncClient {
    inner: reqwest::Client,
    allow_loopback_http: bool,
}

impl SyncClient {
    /// A client that accepts HTTPS URLs only.
    pub fn new() -> Result<Self, SyncError> {
        Self::build(false)
    }

    /// A client that also accepts plain HTTP to loopback addresses, for local test servers.
    pub fn allowing_loopback_http() -> Result<Self, SyncError> {
        Self::build(true)
    }

    fn build(allow_loopback_http: bool) -> Result<Self, SyncError> {
        // reqwest is built without a crypto provider; ring is installed as the process default.
        // An error means a provider is installed already, which is fine. rustls 0.23.49
        // deprecates the ring provider because it lacks post-quantum key exchange; the plan
        // keeps ring so that builds need no CMake or NASM (plan §5.2).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let inner = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .https_only(!allow_loopback_http)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(30 * 60))
            .build()
            .map_err(|error| SyncError::Http {
                url: String::new(),
                message: error.to_string(),
            })?;
        Ok(Self {
            inner,
            allow_loopback_http,
        })
    }

    fn check_url(&self, url: &str) -> Result<(), SyncError> {
        let parsed = url::Url::parse(url).map_err(|_| SyncError::NotHttps(redact_url(url)))?;
        let loopback = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
            Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
            Some(url::Host::Domain(name)) => name == "localhost",
            None => false,
        };
        match parsed.scheme() {
            "https" => Ok(()),
            "http" if self.allow_loopback_http && loopback => Ok(()),
            _ => Err(SyncError::NotHttps(redact_url(url))),
        }
    }

    /// Downloads `url`, passing each chunk to `sink`, up to `limit` bytes.
    async fn fetch(
        &self,
        url: &str,
        limit: u64,
        mut sink: impl FnMut(&[u8]) -> Result<(), SyncError>,
    ) -> Result<(), SyncError> {
        self.check_url(url)?;
        let shown = redact_url(url);
        let http = |error: reqwest::Error| SyncError::Http {
            url: shown.clone(),
            message: error.without_url().to_string(),
        };
        let mut response = self.inner.get(url).send().await.map_err(http)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(SyncError::Status { url: shown, status });
        }
        let mut total: u64 = 0;
        while let Some(chunk) = response.chunk().await.map_err(http)? {
            total = total.saturating_add(chunk.len() as u64);
            if total > limit {
                return Err(SyncError::TooLarge { url: shown, limit });
            }
            sink(&chunk)?;
        }
        Ok(())
    }

    async fn fetch_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, SyncError> {
        let mut bytes = Vec::new();
        self.fetch(url, limit, |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        Ok(bytes)
    }
}

/// The URL of the OSV archive of `ecosystem` under `base`: `<base>/<OSV ecosystem>/all.zip`.
pub fn osv_archive_url(base: &str, ecosystem: Ecosystem) -> String {
    format!(
        "{}/{}/all.zip",
        base.trim_end_matches('/'),
        osv_ecosystem(ecosystem)
    )
}

/// Downloads the OSV archive of `ecosystem` into a temporary file under `work_dir`, then imports
/// it into the source `osv-<type>`.
pub async fn sync_osv<S: Store>(
    context: &ImportContext<'_, S>,
    client: &SyncClient,
    base_url: &str,
    ecosystem: Ecosystem,
    work_dir: &Path,
) -> Result<ImportOutcome, SyncError> {
    let io = |error: std::io::Error| SyncError::Io(error.to_string());
    let mut file = tempfile::Builder::new()
        .prefix("osv-")
        .suffix(".zip")
        .tempfile_in(work_dir)
        .map_err(io)?;
    let url = osv_archive_url(base_url, ecosystem);
    client
        .fetch(&url, MAX_OSV_ARCHIVE_BYTES, |chunk| {
            file.write_all(chunk)
                .map_err(|error| SyncError::Io(error.to_string()))
        })
        .await?;
    file.flush().map_err(io)?;
    // B1: reject non-archive responses (such as an HTML 200 page) before importing.
    let mut magic = [0_u8; 2];
    let mut check = std::fs::File::open(file.path()).map_err(io)?;
    let read = std::io::Read::read(&mut check, &mut magic).map_err(io)?;
    if read < 2 || magic != *b"PK" {
        return Err(SyncError::NotArchive {
            url: redact_url(&url),
        });
    }
    Ok(import_osv(context, Some(ecosystem), file.path()).await?)
}

/// Downloads and imports the KEV catalogue.
pub async fn sync_kev<S: Store>(
    context: &ImportContext<'_, S>,
    client: &SyncClient,
    url: &str,
) -> Result<ImportOutcome, SyncError> {
    let bytes = client.fetch_bytes(url, MAX_KEV_BYTES).await?;
    Ok(import_kev(context, &bytes).await?)
}

/// Downloads and imports the EPSS scores.
pub async fn sync_epss<S: Store>(
    context: &ImportContext<'_, S>,
    client: &SyncClient,
    url: &str,
) -> Result<ImportOutcome, SyncError> {
    let bytes = client.fetch_bytes(url, MAX_EPSS_BYTES).await?;
    Ok(import_epss(context, &bytes).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_urls_use_the_osv_ecosystem_names() {
        assert_eq!(
            osv_archive_url("https://example.test/osv/", Ecosystem::Cargo),
            "https://example.test/osv/crates.io/all.zip"
        );
        assert_eq!(
            osv_archive_url("https://example.test", Ecosystem::PyPi),
            "https://example.test/PyPI/all.zip"
        );
    }

    #[test]
    fn plain_http_is_refused_except_to_loopback_test_servers() {
        let strict = SyncClient::new().unwrap();
        assert!(strict.check_url("https://example.test/a").is_ok());
        assert_eq!(
            strict.check_url("http://127.0.0.1:8080/a"),
            Err(SyncError::NotHttps("http://127.0.0.1:8080/a".into()))
        );
        let local = SyncClient::allowing_loopback_http().unwrap();
        assert!(local.check_url("http://127.0.0.1:8080/a").is_ok());
        assert!(local.check_url("http://[::1]:8080/a").is_ok());
        assert!(local.check_url("http://example.test/a").is_err());
        assert!(local.check_url("ftp://127.0.0.1/a").is_err());
    }
}
