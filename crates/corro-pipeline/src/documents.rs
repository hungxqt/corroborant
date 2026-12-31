//! Canonical provenance and sealed-evidence documents produced by a scan run.
//!
//! All documents are RFC 8785 canonical JSON (`corro-jcs-1`). The run manifest
//! (`corro.run-manifest/v1`) holds the run's inputs, producer provenance and
//! ranking policy, and is intentionally free of output hashes so the SBOM
//! serial number (`urn:uuid:` UUIDv8) can be derived from it without circularity.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use corro_export::{Checksum, HashAlgorithm, Origin};
use corro_model::canon::{CanonError, to_canonical_value_bytes, value_from_slice_strict};
use corro_model::{Digest32, Ecosystem, EngagementId, ScanRunId, UtcTimestamp, sha256};
use corro_plugin_sdk::{
    AnalyzeOutput, Checksum as SdkChecksum, GapReason, HashAlgorithm as SdkHashAlgorithm,
    InputFile, Origin as SdkOrigin,
};
use corro_store::{ProducerManifestRecord, RankingRecord, VulnMatch};
use serde_json::{Value, json};

use crate::acquire::Acquired;
use crate::analyzer::{AnalysisOutput, ProducerInfo};

/// Schema of the sealed input manifest.
pub const INPUT_MANIFEST_SCHEMA: &str = "corro.input-manifest/v1";
/// Schema of the sealed analyzer raw output (matches `corro-plugin-host`).
pub const RAW_OUTPUT_SCHEMA: &str = "corro.sca-output/v1";
/// Schema of the producer manifest.
pub const PRODUCER_MANIFEST_SCHEMA: &str = "corro.producer-manifest/v1";
/// Schema of the sealed matches and ranking document.
pub const MATCHES_RANKING_SCHEMA: &str = "corro.matches-ranking/v1";
/// Schema of the sealed run manifest (free of output hashes).
pub const RUN_MANIFEST_SCHEMA: &str = "corro.run-manifest/v1";

/// Converts a plugin-SDK ecosystem to the domain ecosystem.
pub const fn to_model_ecosystem(ecosystem: corro_plugin_sdk::Ecosystem) -> Ecosystem {
    match ecosystem {
        corro_plugin_sdk::Ecosystem::Cargo => Ecosystem::Cargo,
        corro_plugin_sdk::Ecosystem::Npm => Ecosystem::Npm,
        corro_plugin_sdk::Ecosystem::Go => Ecosystem::Go,
        corro_plugin_sdk::Ecosystem::PyPi => Ecosystem::PyPi,
    }
}

/// Converts a plugin-SDK origin to the export origin.
pub const fn to_export_origin(origin: SdkOrigin) -> Origin {
    match origin {
        SdkOrigin::Registry => Origin::Registry,
        SdkOrigin::Git => Origin::Git,
        SdkOrigin::Path => Origin::Path,
        SdkOrigin::Url => Origin::Url,
    }
}

/// Converts a plugin-SDK hash algorithm to the export hash algorithm.
pub const fn to_export_algorithm(algorithm: SdkHashAlgorithm) -> HashAlgorithm {
    match algorithm {
        SdkHashAlgorithm::Md5 => HashAlgorithm::Md5,
        SdkHashAlgorithm::Sha1 => HashAlgorithm::Sha1,
        SdkHashAlgorithm::Sha256 => HashAlgorithm::Sha256,
        SdkHashAlgorithm::Sha384 => HashAlgorithm::Sha384,
        SdkHashAlgorithm::Sha512 => HashAlgorithm::Sha512,
        SdkHashAlgorithm::GoH1 => HashAlgorithm::GoH1,
    }
}

/// Converts a plugin-SDK checksum to the export checksum.
pub fn to_export_checksum(checksum: &SdkChecksum) -> Checksum {
    Checksum {
        algorithm: to_export_algorithm(checksum.algorithm),
        value: checksum.value.clone(),
    }
}

/// Parses a hash algorithm code.
pub fn parse_algorithm(code: &str) -> Option<HashAlgorithm> {
    match code {
        "md5" => Some(HashAlgorithm::Md5),
        "sha1" => Some(HashAlgorithm::Sha1),
        "sha256" => Some(HashAlgorithm::Sha256),
        "sha384" => Some(HashAlgorithm::Sha384),
        "sha512" => Some(HashAlgorithm::Sha512),
        "go-h1" => Some(HashAlgorithm::GoH1),
        _ => None,
    }
}

/// Parses an origin code.
pub fn parse_origin(code: &str) -> Option<Origin> {
    match code {
        "registry" => Some(Origin::Registry),
        "git" => Some(Origin::Git),
        "path" => Some(Origin::Path),
        "url" => Some(Origin::Url),
        _ => None,
    }
}

/// Formats declared checksums as a single canonical string for `ComponentRecord::checksum`.
pub fn format_checksums(checksums: &[Checksum], withheld: bool) -> Option<String> {
    if withheld || checksums.is_empty() {
        return None;
    }
    let mut sorted = checksums.to_vec();
    sorted.sort();
    sorted.dedup();
    Some(
        sorted
            .into_iter()
            .map(|c| format!("{}:{}", c.algorithm.code(), c.value))
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Parses `ComponentRecord::checksum` back into export checksums.
pub fn parse_checksums(text: Option<&str>) -> Vec<Checksum> {
    let Some(text) = text else {
        return Vec::new();
    };
    text.split(',')
        .filter_map(|entry| {
            let (alg, val) = entry.split_once(':')?;
            let algorithm = parse_algorithm(alg)?;
            Some(Checksum {
                algorithm,
                value: val.to_owned(),
            })
        })
        .collect()
}

/// Safe project name derived from a directory path (never an absolute path).
pub fn project_subject(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !name.contains(['/', '\\']))
        .unwrap_or("project")
        .to_owned()
}

/// Canonical JSON of the acquired input manifest (never includes file contents).
pub fn input_manifest_bytes(acquired: &Acquired) -> Result<Vec<u8>, CanonError> {
    let files: Vec<Value> = acquired
        .manifest
        .iter()
        .map(|entry| {
            json!({
                "path": entry.path,
                "sha256": entry.sha256.to_string(),
                "size": entry.size,
            })
        })
        .collect();
    let gaps: Vec<Value> = acquired
        .gaps
        .iter()
        .map(|gap| json!({"reason": gap.reason, "subject": gap.subject}))
        .collect();
    let doc = json!({
        "exclusions": acquired.exclusions,
        "files": files,
        "gaps": gaps,
        "schema": INPUT_MANIFEST_SCHEMA,
    });
    to_canonical_value_bytes(&doc)
}

/// Canonical JSON of an analyzer output (`corro.sca-output/v1`), matching
/// `corro-plugin-host`.
pub fn raw_output_bytes(output: &AnalyzeOutput) -> Result<Vec<u8>, CanonError> {
    let components: Vec<Value> = output
        .components
        .iter()
        .map(|component| {
            let checksums: Vec<Value> = component
                .checksums
                .iter()
                .map(|checksum| {
                    json!({"algorithm": checksum.algorithm.code(), "value": checksum.value})
                })
                .collect();
            json!({
                "checksum_withheld": component.checksum_withheld,
                "checksums": checksums,
                "ecosystem": component.ecosystem.code(),
                "locations": component.locations,
                "lockfiles": component.lockfiles,
                "name": component.name,
                "origin": component.origin.code(),
                "version": component.version,
            })
        })
        .collect();
    let edges: Vec<Value> = output
        .edges
        .iter()
        .map(|edge| json!({"child": edge.child, "parent": edge.parent}))
        .collect();
    let gaps: Vec<Value> = output
        .gaps
        .iter()
        .map(|gap| json!({"detail": gap.detail, "path": gap.path, "reason": gap.reason.code()}))
        .collect();
    let doc = json!({
        "components": components,
        "edges": edges,
        "gaps": gaps,
        "schema": RAW_OUTPUT_SCHEMA,
    });
    to_canonical_value_bytes(&doc)
}

/// Builds the canonical incomplete result when a resource limit stops an analyzer
/// (one `resource-limit` gap per input file, or `"."` when there are none).
pub fn stopped_output(files: &[InputFile], limit: &str) -> Result<AnalysisOutput, CanonError> {
    let detail = format!("the analyzer stopped at the sandbox {limit} limit");
    let paths: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    let mut gaps: Vec<corro_plugin_sdk::CoverageGap> = paths
        .into_iter()
        .map(|path| corro_plugin_sdk::CoverageGap {
            path: path.to_owned(),
            reason: GapReason::ResourceLimit,
            detail: detail.clone(),
        })
        .collect();
    if gaps.is_empty() {
        gaps.push(corro_plugin_sdk::CoverageGap {
            path: ".".to_owned(),
            reason: GapReason::ResourceLimit,
            detail,
        });
    }
    let output = AnalyzeOutput {
        components: Vec::new(),
        edges: Vec::new(),
        gaps,
    };
    let raw = raw_output_bytes(&output)?;
    Ok(AnalysisOutput {
        output,
        limit: Some(limit.to_owned()),
        fuel_consumed: 0,
        raw,
    })
}

/// Enriched component metadata parsed from an unpurged `raw-output` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawComponentMeta {
    /// Component origin.
    pub origin: Origin,
    /// Declared checksums (empty when withheld).
    pub checksums: Vec<Checksum>,
    /// Whether lockfiles disagreed on checksums (INV-17).
    pub checksum_withheld: bool,
}

/// Extracts per-Package-URL metadata from a canonical `corro.sca-output/v1` blob,
/// merging duplicate Package-URLs with INV-17 checksum withholding.
pub fn parse_raw_component_meta(bytes: &[u8]) -> BTreeMap<corro_model::Purl, RawComponentMeta> {
    let mut out: BTreeMap<corro_model::Purl, (Origin, BTreeSet<BTreeSet<Checksum>>, bool)> =
        BTreeMap::new();
    let Ok(doc) = value_from_slice_strict(bytes) else {
        return BTreeMap::new();
    };
    let Some(components) = doc.get("components").and_then(Value::as_array) else {
        return BTreeMap::new();
    };
    for item in components {
        let Some(eco_str) = item.get("ecosystem").and_then(Value::as_str) else {
            continue;
        };
        let ecosystem = match eco_str {
            "cargo" => Ecosystem::Cargo,
            "npm" => Ecosystem::Npm,
            "go" => Ecosystem::Go,
            "pypi" => Ecosystem::PyPi,
            _ => continue,
        };
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let version = item.get("version").and_then(Value::as_str);
        let Ok(purl) = corro_model::Purl::new(ecosystem, name, version) else {
            continue;
        };
        let origin = item
            .get("origin")
            .and_then(Value::as_str)
            .and_then(parse_origin)
            .unwrap_or(Origin::Registry);
        let withheld = item
            .get("checksum_withheld")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut set = BTreeSet::new();
        if let Some(list) = item.get("checksums").and_then(Value::as_array) {
            for entry in list {
                if let (Some(alg), Some(val)) = (
                    entry
                        .get("algorithm")
                        .and_then(Value::as_str)
                        .and_then(parse_algorithm),
                    entry.get("value").and_then(Value::as_str),
                ) {
                    set.insert(Checksum {
                        algorithm: alg,
                        value: val.to_owned(),
                    });
                }
            }
        }
        let entry = out.entry(purl).or_insert((origin, BTreeSet::new(), false));
        entry.0 = entry.0.min(origin);
        entry.2 |= withheld;
        if !set.is_empty() {
            entry.1.insert(set);
        }
    }
    out.into_iter()
        .map(|(purl, (origin, sets, withheld))| {
            let withheld = withheld || sets.len() > 1;
            let checksums = match (withheld, sets.into_iter().next()) {
                (false, Some(set)) => set.into_iter().collect(),
                _ => Vec::new(),
            };
            (
                purl,
                RawComponentMeta {
                    origin,
                    checksums,
                    checksum_withheld: withheld,
                },
            )
        })
        .collect()
}

/// Builds the producer manifest record (`corro.producer-manifest/v1`).
pub fn producer_manifest_record(
    producer: &ProducerInfo,
) -> Result<ProducerManifestRecord, CanonError> {
    let value = producer_value(producer);
    let bytes = to_canonical_value_bytes(&value)?;
    let sha = sha256(&bytes);
    let manifest_jcs = String::from_utf8_lossy(&bytes).into_owned();
    Ok(ProducerManifestRecord {
        producer: producer.name.clone(),
        manifest_jcs,
        sha256: sha,
    })
}

fn producer_value(producer: &ProducerInfo) -> Value {
    json!({
        "component_sha256": producer.component_sha256.as_ref().map(ToString::to_string),
        "contract": producer.contract,
        "limits": {
            "fuel": producer.limits.fuel,
            "memory_bytes": producer.limits.memory_bytes,
            "output_bytes": producer.limits.output_bytes,
            "wall_clock_ms": producer.limits.wall_clock_ms,
        },
        "name": producer.name,
        "schema": PRODUCER_MANIFEST_SCHEMA,
        "version": producer.version,
    })
}

/// Inputs to the canonical run manifest (`corro.run-manifest/v1`).
/// Contains no output hashes so the SBOM serial number derives from it cleanly.
pub struct RunManifestInput<'a> {
    /// Scan run identifier.
    pub scan_run: &'a ScanRunId,
    /// Engagement identifier.
    pub engagement: &'a EngagementId,
    /// Ordinal within the engagement.
    pub ordinal: u64,
    /// Project name (never an absolute path).
    pub subject: &'a str,
    /// Admission time of the run.
    pub admitted_at: UtcTimestamp,
    /// SHA-256 of the sealed input manifest.
    pub input_manifest_sha256: Digest32,
    /// Producer provenance.
    pub producer: &'a ProducerInfo,
    /// Producing CLI tool name.
    pub tool_name: &'a str,
    /// Producing CLI tool version.
    pub tool_version: &'a str,
    /// Ranking policy identifier.
    pub ranking_policy_id: &'a str,
    /// Ranking policy version.
    pub ranking_policy_version: u32,
    /// Ranking policy descriptor hash.
    pub ranking_policy_sha256: Digest32,
}

/// Canonical JSON bytes of `corro.run-manifest/v1` (free of output hashes).
pub fn run_manifest_bytes(input: &RunManifestInput<'_>) -> Result<Vec<u8>, CanonError> {
    let doc = json!({
        "admitted_at": input.admitted_at,
        "engagement": input.engagement,
        "input_manifest_sha256": input.input_manifest_sha256.to_string(),
        "ordinal": input.ordinal,
        "producer": producer_value(input.producer),
        "ranking_policy": {
            "id": input.ranking_policy_id,
            "sha256": input.ranking_policy_sha256.to_string(),
            "version": input.ranking_policy_version,
        },
        "scan_run": input.scan_run,
        "schema": RUN_MANIFEST_SCHEMA,
        "subject": input.subject,
        "tool": {
            "name": input.tool_name,
            "version": input.tool_version,
        },
    });
    to_canonical_value_bytes(&doc)
}

/// Canonical JSON bytes of a run's matches and ranking (`corro.matches-ranking/v1`).
pub fn matches_ranking_bytes(
    matches: &[VulnMatch],
    ranking: &RankingRecord,
) -> Result<Vec<u8>, CanonError> {
    let mut match_values: Vec<Value> = matches
        .iter()
        .map(|m| {
            let mut aliases = m.withheld_aliases.clone();
            aliases.sort();
            aliases.dedup();
            json!({
                "dedup_key": m.dedup_key,
                "purl": m.purl.as_str(),
                "status": m.status.as_str(),
                "winner_id": m.winner_id,
                "withheld_aliases": aliases,
            })
        })
        .collect();
    match_values.sort_by(|a, b| {
        a["dedup_key"]
            .as_str()
            .unwrap_or("")
            .as_bytes()
            .cmp(b["dedup_key"].as_str().unwrap_or("").as_bytes())
    });
    let ordering_coverage = value_from_slice_strict(ranking.ordering_coverage_jcs.as_bytes())?;
    let mut ranking_items = Vec::with_capacity(ranking.items.len());
    for item in &ranking.items {
        let explanation = value_from_slice_strict(item.explanation_jcs.as_bytes())?;
        ranking_items.push(json!({
            "explanation": explanation,
            "finding": item.finding,
            "position": item.position,
            "tier": item.tier,
        }));
    }
    let doc = json!({
        "matches": match_values,
        "ordering_coverage": ordering_coverage,
        "ranking": ranking_items,
        "ranking_policy": {
            "id": ranking.policy_id,
            "sha256": ranking.policy_sha256.to_string(),
            "version": ranking.policy_version,
        },
        "schema": MATCHES_RANKING_SCHEMA,
    });
    to_canonical_value_bytes(&doc)
}
