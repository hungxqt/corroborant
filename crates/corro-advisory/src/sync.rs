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
    CatalogueError, EPSS_SOURCE, ImportContext, ImportOutcome, KEV_SOURCE, import_epss, import_kev,
    import_osv_snapshot, osv_source_id, record_sync_failure,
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
        let mut builder = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .https_only(!allow_loopback_http)
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(60))
            .timeout(Duration::from_secs(30 * 60));
        if allow_loopback_http {
            // m11: a loopback test client must never follow a redirect onto plain HTTP elsewhere.
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        let inner = builder.build().map_err(|error| SyncError::Http {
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

fn sync_failure_code(error: &SyncError) -> &'static str {
    match error {
        SyncError::NotHttps(_) => "not-https",
        SyncError::Http { .. } => "download-failed",
        SyncError::Status { .. } => "download-status",
        SyncError::TooLarge { .. } => "download-too-large",
        SyncError::Io(_) => "download-io",
        SyncError::NotArchive { .. } => "not-archive",
        SyncError::Catalogue(_) => "import-failed",
    }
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
    let work = work_dir.to_path_buf();
    let temp = tokio::task::spawn_blocking(move || {
        tempfile::Builder::new()
            .prefix("osv-")
            .suffix(".zip")
            .tempfile_in(&work)
    })
    .await
    .map_err(|error| SyncError::Io(error.to_string()))?
    .map_err(io)?;
    let url = osv_archive_url(base_url, ecosystem);
    let shown = redact_url(&url);
    let source_id = osv_source_id(ecosystem);
    let mut writer = temp.reopen().map_err(io)?;
    client.check_url(&url).inspect_err(|_| {})?;
    let http = |error: reqwest::Error| SyncError::Http {
        url: shown.clone(),
        message: error.without_url().to_string(),
    };
    let send = client.inner.get(&url).send().await.map_err(http);
    let mut response = match send {
        Ok(resp) => resp,
        Err(err) => {
            record_sync_failure(context, &source_id, sync_failure_code(&err), &shown, None).await;
            return Err(err);
        }
    };
    let status = response.status().as_u16();
    if status != 200 {
        let err = SyncError::Status {
            url: shown.clone(),
            status,
        };
        record_sync_failure(context, &source_id, sync_failure_code(&err), &shown, None).await;
        return Err(err);
    }
    let mut total: u64 = 0;
    let mut head = Vec::with_capacity(2);
    loop {
        let next = match response.chunk().await.map_err(http) {
            Ok(chunk) => chunk,
            Err(err) => {
                record_sync_failure(context, &source_id, sync_failure_code(&err), &shown, None)
                    .await;
                return Err(err);
            }
        };
        let Some(chunk) = next else { break };
        total = total.saturating_add(chunk.len() as u64);
        if total > MAX_OSV_ARCHIVE_BYTES {
            let err = SyncError::TooLarge {
                url: shown.clone(),
                limit: MAX_OSV_ARCHIVE_BYTES,
            };
            record_sync_failure(context, &source_id, sync_failure_code(&err), &shown, None).await;
            return Err(err);
        }
        if head.len() < 2 {
            let take = (2 - head.len()).min(chunk.len());
            head.extend_from_slice(&chunk[..take]);
        }
        let bytes = chunk.to_vec();
        writer = tokio::task::spawn_blocking(move || -> Result<std::fs::File, SyncError> {
            writer
                .write_all(&bytes)
                .map_err(|error| SyncError::Io(error.to_string()))?;
            Ok(writer)
        })
        .await
        .map_err(|error| SyncError::Io(error.to_string()))??;
    }
    let check_path = temp.path().to_path_buf();
    let digest = tokio::task::spawn_blocking(
        move || -> Result<(bool, corro_model::Digest32), SyncError> {
            writer.flush().map_err(io)?;
            let mut check = std::fs::File::open(&check_path).map_err(io)?;
            let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let read = std::io::Read::read(&mut check, &mut buf).map_err(io)?;
                if read == 0 {
                    break;
                }
                sha2::Digest::update(&mut hasher, &buf[..read]);
            }
            let mut out = [0_u8; 32];
            out.copy_from_slice(&sha2::Digest::finalize(hasher)[..]);
            Ok((
                head.as_slice() == b"PK",
                corro_model::Digest32::from_bytes(out),
            ))
        },
    )
    .await
    .map_err(|error| SyncError::Io(error.to_string()))??;
    if !digest.0 {
        let err = SyncError::NotArchive { url: shown.clone() };
        record_sync_failure(
            context,
            &source_id,
            sync_failure_code(&err),
            &shown,
            Some(digest.1),
        )
        .await;
        return Err(err);
    }
    Ok(import_osv_snapshot(context, Some(ecosystem), temp.path()).await?)
}

/// Downloads and imports the KEV catalogue.
pub async fn sync_kev<S: Store>(
    context: &ImportContext<'_, S>,
    client: &SyncClient,
    url: &str,
) -> Result<ImportOutcome, SyncError> {
    let bytes = match client.fetch_bytes(url, MAX_KEV_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            record_sync_failure(
                context,
                KEV_SOURCE,
                sync_failure_code(&err),
                &redact_url(url),
                None,
            )
            .await;
            return Err(err);
        }
    };
    Ok(import_kev(context, &bytes).await?)
}

/// Downloads and imports the EPSS scores.
pub async fn sync_epss<S: Store>(
    context: &ImportContext<'_, S>,
    client: &SyncClient,
    url: &str,
) -> Result<ImportOutcome, SyncError> {
    let bytes = match client.fetch_bytes(url, MAX_EPSS_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            record_sync_failure(
                context,
                EPSS_SOURCE,
                sync_failure_code(&err),
                &redact_url(url),
                None,
            )
            .await;
            return Err(err);
        }
    };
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
