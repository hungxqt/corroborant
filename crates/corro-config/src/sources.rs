//! Advisory sources for `vuln sync` (`[advisory]`).
//!
//! URLs must be HTTPS. OSV dumps are fetched per ecosystem from
//! `<osv.url>/<OSV ecosystem>/all.zip`; `osv.ecosystems` names the ecosystems
//! by their Package-URL type (`cargo`, `npm`, `golang`, `pypi`).

use corro_model::Ecosystem;

use crate::ConfigError;
use crate::raw::RawAdvisory;

/// Default base URL of the OSV data dumps.
pub const DEFAULT_OSV_URL: &str = "https://storage.googleapis.com/osv-vulnerabilities";
/// Default URL of the KEV catalogue (JSON feed).
pub const DEFAULT_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// Default URL of the current EPSS scores (gzip-compressed CSV).
pub const DEFAULT_EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

/// Where `vuln sync` downloads from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorySources {
    /// Base URL of the OSV data dumps.
    pub osv_url: String,
    /// Ecosystems to download OSV dumps for, in ecosystem order, without duplicates.
    pub osv_ecosystems: Vec<Ecosystem>,
    /// URL of the KEV catalogue.
    pub kev_url: String,
    /// URL of the EPSS scores.
    pub epss_url: String,
}

impl Default for AdvisorySources {
    fn default() -> Self {
        Self {
            osv_url: DEFAULT_OSV_URL.to_owned(),
            osv_ecosystems: Ecosystem::ALL.to_vec(),
            kev_url: DEFAULT_KEV_URL.to_owned(),
            epss_url: DEFAULT_EPSS_URL.to_owned(),
        }
    }
}

fn https(key: &'static str, value: Option<&String>, default: &str) -> Result<String, ConfigError> {
    let Some(value) = value else {
        return Ok(default.to_owned());
    };
    match url::Url::parse(value) {
        Ok(parsed) if parsed.scheme() == "https" && parsed.host().is_some() => Ok(value.clone()),
        _ => Err(ConfigError::NotHttps {
            key,
            value: value.clone(),
        }),
    }
}

impl AdvisorySources {
    pub(crate) fn from_raw(raw: Option<&RawAdvisory>) -> Result<Self, ConfigError> {
        let raw = raw.cloned().unwrap_or_default();
        let osv = raw.osv.unwrap_or_default();
        let osv_ecosystems = match &osv.ecosystems {
            None => Ecosystem::ALL.to_vec(),
            Some(names) => {
                let mut ecosystems = Vec::new();
                for name in names {
                    let ecosystem = Ecosystem::ALL
                        .into_iter()
                        .find(|e| e.purl_type() == name)
                        .ok_or_else(|| ConfigError::UnknownEcosystem(name.clone()))?;
                    ecosystems.push(ecosystem);
                }
                ecosystems.sort();
                ecosystems.dedup();
                ecosystems
            }
        };
        Ok(Self {
            osv_url: https("advisory.osv.url", osv.url.as_ref(), DEFAULT_OSV_URL)?,
            osv_ecosystems,
            kev_url: https(
                "advisory.kev.url",
                raw.kev.and_then(|s| s.url).as_ref(),
                DEFAULT_KEV_URL,
            )?,
            epss_url: https(
                "advisory.epss.url",
                raw.epss.and_then(|s| s.url).as_ref(),
                DEFAULT_EPSS_URL,
            )?,
        })
    }
}
