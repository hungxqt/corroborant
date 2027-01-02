//! Extended P1.5 inventory and assurance ingestion:
//! - Safe bounded `.tar.gz` (pure-Rust USTAR header parser + `flate2`) and `.zip` extraction
//! - OCI image layout reader (`oci-layout`, `index.json`, `manifest.json`, tar layers, zero subprocesses)
//! - External SBOM importer (CycloneDX JSON, SPDX 2.3 JSON, SPDX 3.0.1 JSON-LD)
//! - SPDX licence classifier (`permissive`, `weak-copyleft`, `strong-copyleft`, `unknown`)
//! - Third-party SARIF 2.1.0 ingestor with explicit coverage disclosure (`INV-35`)

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::Path;

use corro_model::{Digest32, SbomQualityScore, sha256};
use corro_plugin_sdk::InputFile;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Safety limits enforced on untrusted archive and OCI layer ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum number of entries allowed.
    pub max_entries: usize,
    /// Maximum uncompressed bytes per single file.
    pub max_file_bytes: u64,
    /// Maximum total uncompressed bytes across the archive.
    pub max_total_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 4_096,
            max_file_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Errors from archive, OCI, external SBOM, or SARIF ingestion.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InventoryExtError {
    /// Archive path attempted traversal or absolute escape.
    #[error("unsafe archive entry path rejected: {0:?}")]
    PathTraversal(String),
    /// Archive exceeded configured entry or size limit (zip-bomb defense).
    #[error("archive limit exceeded: {0}")]
    LimitExceeded(&'static str),
    /// Archive or document format could not be parsed.
    #[error("malformed input: {0}")]
    Malformed(String),
}

fn validate_entry_path(raw: &str) -> Result<String, InventoryExtError> {
    let normalized = raw.replace('\\', "/");
    let stripped = normalized.strip_prefix("./").unwrap_or(&normalized);
    if stripped.is_empty()
        || stripped.starts_with('/')
        || stripped.contains('\0')
        || (stripped.len() >= 2
            && stripped.as_bytes()[0].is_ascii_alphabetic()
            && stripped.as_bytes()[1] == b':')
        || stripped.split('/').any(|s| s == "..")
    {
        return Err(InventoryExtError::PathTraversal(raw.to_owned()));
    }
    Ok(stripped.to_owned())
}

/// Extracts a bounded `.zip` archive safely into [`InputFile`] entries.
pub fn extract_zip_bounded(
    bytes: &[u8],
    limits: ArchiveLimits,
) -> Result<Vec<InputFile>, InventoryExtError> {
    let cursor = Cursor::new(bytes);
    let mut archive =
        zip::ZipArchive::new(cursor).map_err(|e| InventoryExtError::Malformed(e.to_string()))?;
    if archive.len() > limits.max_entries {
        return Err(InventoryExtError::LimitExceeded("entry count"));
    }
    let mut files = Vec::new();
    let mut total = 0_u64;
    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| InventoryExtError::Malformed(e.to_string()))?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry
            .name()
            .map_err(|e| InventoryExtError::Malformed(e.to_string()))?;
        let path = validate_entry_path(&entry_name)?;
        if entry.size() > limits.max_file_bytes {
            return Err(InventoryExtError::LimitExceeded("single file size"));
        }
        let mut buf = Vec::new();
        entry
            .take(limits.max_file_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| InventoryExtError::Malformed(e.to_string()))?;
        if buf.len() as u64 > limits.max_file_bytes {
            return Err(InventoryExtError::LimitExceeded("decompressed file size"));
        }
        total = total.saturating_add(buf.len() as u64);
        if total > limits.max_total_bytes {
            return Err(InventoryExtError::LimitExceeded("total uncompressed size"));
        }
        files.push(InputFile { path, bytes: buf });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Extracts a bounded uncompressed POSIX USTAR tar stream.
pub fn extract_tar_bounded(
    tar_bytes: &[u8],
    limits: ArchiveLimits,
) -> Result<Vec<InputFile>, InventoryExtError> {
    let mut offset = 0_usize;
    let mut files = Vec::new();
    let mut total = 0_u64;
    let mut entries = 0_usize;

    while offset.saturating_add(512) <= tar_bytes.len() {
        let header = &tar_bytes[offset..offset + 512];
        offset += 512;
        if header.iter().all(|b| *b == 0) {
            break;
        }
        entries += 1;
        if entries > limits.max_entries {
            return Err(InventoryExtError::LimitExceeded("entry count"));
        }
        let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let raw_name = std::str::from_utf8(&header[..name_end])
            .map_err(|_| InventoryExtError::Malformed("non-UTF-8 tar entry name".to_owned()))?;
        let prefix_end = header[345..500].iter().position(|b| *b == 0).unwrap_or(155);
        let prefix = std::str::from_utf8(&header[345..345 + prefix_end])
            .map_err(|_| InventoryExtError::Malformed("non-UTF-8 tar prefix".to_owned()))?;
        let full_name = if prefix.is_empty() {
            raw_name.to_owned()
        } else {
            format!("{prefix}/{raw_name}")
        };

        let size_end = header[124..136]
            .iter()
            .position(|b| *b == 0 || *b == b' ')
            .unwrap_or(12);
        let size_str = std::str::from_utf8(&header[124..124 + size_end])
            .map_err(|_| InventoryExtError::Malformed("invalid tar size field".to_owned()))?
            .trim();
        let size = if size_str.is_empty() {
            0_u64
        } else {
            u64::from_str_radix(size_str, 8)
                .map_err(|_| InventoryExtError::Malformed("invalid octal tar size".to_owned()))?
        };
        if size > limits.max_file_bytes {
            return Err(InventoryExtError::LimitExceeded("single file size"));
        }
        let padded = size.div_ceil(512).saturating_mul(512);
        let end = offset.saturating_add(size as usize);
        let next_offset = offset.saturating_add(padded as usize);
        if next_offset > tar_bytes.len() || end > tar_bytes.len() {
            return Err(InventoryExtError::Malformed(
                "truncated tar entry".to_owned(),
            ));
        }
        let typeflag = header[156];
        // Regular file ('0' or NUL). Directories/symlinks/hardlinks are skipped safely.
        if typeflag == b'0' || typeflag == 0 {
            let path = validate_entry_path(&full_name)?;
            total = total.saturating_add(size);
            if total > limits.max_total_bytes {
                return Err(InventoryExtError::LimitExceeded("total uncompressed size"));
            }
            files.push(InputFile {
                path,
                bytes: tar_bytes[offset..end].to_vec(),
            });
        }
        offset = next_offset;
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Extracts a bounded `.tar.gz` archive safely into [`InputFile`] entries.
pub fn extract_tar_gz_bounded(
    gz_bytes: &[u8],
    limits: ArchiveLimits,
) -> Result<Vec<InputFile>, InventoryExtError> {
    let decoder = GzDecoder::new(Cursor::new(gz_bytes));
    let mut tar_bytes = Vec::new();
    let cap = limits
        .max_total_bytes
        .saturating_add(limits.max_entries as u64 * 1024);
    decoder
        .take(cap.saturating_add(1))
        .read_to_end(&mut tar_bytes)
        .map_err(|e| InventoryExtError::Malformed(format!("gzip decode failed: {e}")))?;
    if tar_bytes.len() as u64 > cap {
        return Err(InventoryExtError::LimitExceeded("gzip expanded stream"));
    }
    extract_tar_bounded(&tar_bytes, limits)
}

/// Summary of an OCI image layout read purely from disk (zero subprocesses, `INV-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciLayoutInventory {
    /// Image layout version (`1.0.0`).
    pub image_layout_version: String,
    /// Number of manifests inspected.
    pub manifest_count: usize,
    /// Number of layer blobs processed.
    pub layer_count: usize,
    /// Extracted candidate files (manifests, lockfiles, configs) from image layers.
    #[serde(skip)]
    pub files: Vec<InputFile>,
}

/// Reads an OCI image layout directory (`oci-layout`, `index.json`, `blobs/sha256/*`).
pub fn read_oci_layout(
    dir: &Path,
    limits: ArchiveLimits,
) -> Result<OciLayoutInventory, InventoryExtError> {
    let layout_raw = std::fs::read(dir.join("oci-layout"))
        .map_err(|e| InventoryExtError::Malformed(format!("missing oci-layout: {e}")))?;
    let layout: Value = serde_json::from_slice(&layout_raw)
        .map_err(|e| InventoryExtError::Malformed(format!("invalid oci-layout: {e}")))?;
    let version = layout
        .get("imageLayoutVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| InventoryExtError::Malformed("missing imageLayoutVersion".to_owned()))?
        .to_owned();

    let index_raw = std::fs::read(dir.join("index.json"))
        .map_err(|e| InventoryExtError::Malformed(format!("missing index.json: {e}")))?;
    let index: Value = serde_json::from_slice(&index_raw)
        .map_err(|e| InventoryExtError::Malformed(format!("invalid index.json: {e}")))?;
    let manifests = index
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or_else(|| InventoryExtError::Malformed("index.json missing manifests".to_owned()))?;

    let mut files = Vec::new();
    let mut layer_count = 0_usize;
    for m_desc in manifests {
        let digest = m_desc
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InventoryExtError::Malformed("manifest descriptor missing digest".to_owned())
            })?;
        let hex = digest
            .strip_prefix("sha256:")
            .ok_or_else(|| InventoryExtError::Malformed(format!("unsupported digest {digest}")))?;
        let manifest_path = dir.join("blobs").join("sha256").join(hex);
        let manifest_bytes = std::fs::read(&manifest_path)
            .map_err(|e| InventoryExtError::Malformed(format!("missing manifest blob: {e}")))?;
        if sha256(&manifest_bytes).to_hex() != hex {
            return Err(InventoryExtError::Malformed(
                "manifest blob digest mismatch".to_owned(),
            ));
        }
        let manifest: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| InventoryExtError::Malformed(format!("invalid manifest JSON: {e}")))?;
        let Some(layers) = manifest.get("layers").and_then(Value::as_array) else {
            continue;
        };
        for layer in layers {
            let l_digest = layer
                .get("digest")
                .and_then(Value::as_str)
                .ok_or_else(|| InventoryExtError::Malformed("layer missing digest".to_owned()))?;
            let l_hex = l_digest.strip_prefix("sha256:").ok_or_else(|| {
                InventoryExtError::Malformed(format!("unsupported layer digest {l_digest}"))
            })?;
            let layer_bytes = std::fs::read(dir.join("blobs").join("sha256").join(l_hex))
                .map_err(|e| InventoryExtError::Malformed(format!("missing layer blob: {e}")))?;
            if sha256(&layer_bytes).to_hex() != l_hex {
                return Err(InventoryExtError::Malformed(
                    "layer blob digest mismatch".to_owned(),
                ));
            }
            let media = layer
                .get("mediaType")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let extracted = if media.contains("gzip") || layer_bytes.starts_with(&[0x1f, 0x8b]) {
                extract_tar_gz_bounded(&layer_bytes, limits)?
            } else {
                extract_tar_bounded(&layer_bytes, limits)?
            };
            files.extend(extracted);
            layer_count += 1;
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(OciLayoutInventory {
        image_layout_version: version,
        manifest_count: manifests.len(),
        layer_count,
        files,
    })
}

/// Summary of an imported external SBOM document (`P1.5`, `C3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportedSbomSummary {
    /// Detected format (`cyclonedx`, `spdx23`, `spdx301`).
    pub format: &'static str,
    /// Detected spec version.
    pub spec_version: String,
    /// SHA-256 digest of the raw document.
    pub doc_sha256: Digest32,
    /// Component count.
    pub component_count: usize,
    /// Informational quality score (`blocks_ci_gate() == false`).
    pub quality_score: SbomQualityScore,
    /// Extracted `(purl_or_name, spdx_licence)` pairs for licence analysis.
    pub licences: Vec<(String, String)>,
}

/// Imports an external CycloneDX JSON, SPDX 2.3 JSON, or SPDX 3.0.1 JSON-LD document.
pub fn import_external_sbom(bytes: &[u8]) -> Result<ImportedSbomSummary, InventoryExtError> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| InventoryExtError::Malformed(format!("invalid SBOM JSON: {e}")))?;
    let doc_sha256 = sha256(bytes);

    if val.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let spec_version = val
            .get("specVersion")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let comps = val
            .get("components")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut with_version = 0;
        let mut with_checksum = 0;
        let mut with_licence = 0;
        let mut with_origin = 0;
        let mut licences = Vec::new();
        for c in comps {
            if c.get("version").and_then(Value::as_str).is_some() {
                with_version += 1;
            }
            if c.get("hashes")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                with_checksum += 1;
            }
            if c.get("supplier").is_some() || c.get("purl").is_some() {
                with_origin += 1;
            }
            let key = c
                .get("purl")
                .or_else(|| c.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            if let Some(lics) = c.get("licenses").and_then(Value::as_array)
                && let Some(first) = lics.first()
            {
                let expr = first
                    .get("expression")
                    .or_else(|| first.get("license").and_then(|l| l.get("id")))
                    .and_then(Value::as_str)
                    .unwrap_or("NOASSERTION");
                if expr != "NOASSERTION" {
                    with_licence += 1;
                }
                licences.push((key, expr.to_owned()));
            }
        }
        let quality_score = SbomQualityScore::compute(
            comps.len(),
            with_version,
            with_checksum,
            with_licence,
            with_origin,
        );
        return Ok(ImportedSbomSummary {
            format: "cyclonedx",
            spec_version,
            doc_sha256,
            component_count: comps.len(),
            quality_score,
            licences,
        });
    }

    if let Some(spdx_ver) = val.get("spdxVersion").and_then(Value::as_str) {
        let pkgs = val
            .get("packages")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut with_version = 0;
        let mut with_checksum = 0;
        let mut with_licence = 0;
        let mut with_origin = 0;
        let mut licences = Vec::new();
        for p in pkgs {
            if p.get("versionInfo").and_then(Value::as_str).is_some() {
                with_version += 1;
            }
            if p.get("checksums")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                with_checksum += 1;
            }
            if p.get("externalRefs")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                with_origin += 1;
            }
            let key = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            if let Some(lic) = p.get("licenseConcluded").and_then(Value::as_str) {
                if lic != "NOASSERTION" && lic != "NONE" {
                    with_licence += 1;
                }
                licences.push((key, lic.to_owned()));
            }
        }
        return Ok(ImportedSbomSummary {
            format: "spdx23",
            spec_version: spdx_ver.to_owned(),
            doc_sha256,
            component_count: pkgs.len(),
            quality_score: SbomQualityScore::compute(
                pkgs.len(),
                with_version,
                with_checksum,
                with_licence,
                with_origin,
            ),
            licences,
        });
    }

    if let Some(graph) = val.get("@graph").and_then(Value::as_array) {
        let pkgs: Vec<&Value> = graph
            .iter()
            .filter(|n| n.get("type").and_then(Value::as_str) == Some("software_Package"))
            .collect();
        let with_version = pkgs
            .iter()
            .filter(|p| p.get("software_packageVersion").is_some())
            .count();
        let with_checksum = pkgs
            .iter()
            .filter(|p| {
                p.get("verifiedUsing")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            })
            .count();
        let with_origin = pkgs
            .iter()
            .filter(|p| p.get("software_packageUrl").is_some())
            .count();
        return Ok(ImportedSbomSummary {
            format: "spdx301",
            spec_version: "3.0.1".to_owned(),
            doc_sha256,
            component_count: pkgs.len(),
            quality_score: SbomQualityScore::compute(
                pkgs.len(),
                with_version,
                with_checksum,
                0,
                with_origin,
            ),
            licences: Vec::new(),
        });
    }

    Err(InventoryExtError::Malformed(
        "unrecognized SBOM format (expected CycloneDX, SPDX 2.3, or SPDX 3.0.1)".to_owned(),
    ))
}

/// Classifies an SPDX licence identifier/expression into a risk category.
pub fn classify_licence_risk(spdx_expr: &str) -> &'static str {
    let upper = spdx_expr.to_ascii_uppercase();
    if upper.contains("AGPL") || upper.contains("GPL-3") || upper.contains("GPL-2") {
        if upper.contains("LGPL") && !upper.contains("AGPL") {
            "weak-copyleft"
        } else {
            "strong-copyleft"
        }
    } else if upper.contains("LGPL") || upper.contains("MPL-2") || upper.contains("EPL-") {
        "weak-copyleft"
    } else if upper.contains("MIT")
        || upper.contains("APACHE-2")
        || upper.contains("BSD-")
        || upper.contains("ISC")
        || upper.contains("ZLIB")
        || upper.contains("0BSD")
        || upper.contains("UNLICENSE")
    {
        "permissive"
    } else {
        "unknown"
    }
}

/// Normalized third-party SARIF result with coverage disclosure (`INV-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestedSarifResult {
    /// Tool driver name.
    pub tool: String,
    /// Rule identifier.
    pub rule_id: String,
    /// Severity level normalized to Corroborant scale.
    pub severity: String,
    /// Relative artifact path.
    pub path: String,
    /// 1-indexed start line.
    pub line: u32,
    /// Concise message.
    pub message: String,
}

/// SARIF 2.1.0 ingestion report with explicit coverage disclosure (`INV-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SarifIngestReport {
    /// Extracted findings.
    pub results: Vec<IngestedSarifResult>,
    /// True ONLY when at least one run exists and zero invocations failed.
    pub coverage_complete: bool,
    /// Explicit reasons when coverage is incomplete.
    pub coverage_gaps: Vec<String>,
    /// Canonical SHA-256 of the ingested document.
    pub source_sha256: Digest32,
}

/// Parses a third-party SARIF 2.1.0 JSON report and discloses coverage honestly (`INV-35`).
pub fn ingest_sarif(bytes: &[u8]) -> Result<SarifIngestReport, InventoryExtError> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| InventoryExtError::Malformed(format!("invalid SARIF JSON: {e}")))?;
    let version = val.get("version").and_then(Value::as_str).unwrap_or("");
    if version != "2.1.0" {
        return Err(InventoryExtError::Malformed(format!(
            "unsupported SARIF version {version:?}"
        )));
    }
    let runs = val
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| InventoryExtError::Malformed("SARIF missing runs array".to_owned()))?;
    let mut results = Vec::new();
    let mut gaps = Vec::new();
    if runs.is_empty() {
        gaps.push("sarif-contains-zero-runs".to_owned());
    }
    for (idx, run) in runs.iter().enumerate() {
        let tool = run
            .pointer("/tool/driver/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown-tool")
            .to_owned();
        if let Some(invs) = run.get("invocations").and_then(Value::as_array) {
            for inv in invs {
                if inv.get("executionSuccessful").and_then(Value::as_bool) == Some(false) {
                    gaps.push(format!("run[{idx}]:{tool}:execution-failed"));
                }
            }
        }
        let Some(run_results) = run.get("results").and_then(Value::as_array) else {
            gaps.push(format!("run[{idx}]:{tool}:missing-results"));
            continue;
        };
        for r in run_results {
            let rule_id = r
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("unnamed-rule")
                .to_owned();
            let level = r.get("level").and_then(Value::as_str).unwrap_or("warning");
            let severity = match level {
                "error" => "high",
                "warning" => "medium",
                "note" => "low",
                _ => "medium",
            }
            .to_owned();
            let message = r
                .pointer("/message/text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let path = r
                .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let line = r
                .pointer("/locations/0/physicalLocation/region/startLine")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1);
            results.push(IngestedSarifResult {
                tool: tool.clone(),
                rule_id,
                severity,
                path,
                line,
                message,
            });
        }
    }
    let _ = BTreeMap::<String, ()>::new();
    Ok(SarifIngestReport {
        results,
        coverage_complete: gaps.is_empty(),
        coverage_gaps: gaps,
        source_sha256: sha256(bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut hdr = [0_u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[156] = b'0';
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            out.extend(std::iter::repeat_n(0_u8, pad));
        }
        out.extend(std::iter::repeat_n(0_u8, 1024));
        out
    }

    #[test]
    fn tar_gz_extracts_valid_entries_and_refuses_traversal_and_limits() {
        let tar = build_tar(&[("Cargo.lock", b"version = 4\n")]);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        let gz = enc.finish().unwrap();
        let files = extract_tar_gz_bounded(&gz, ArchiveLimits::default()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "Cargo.lock");

        let evil_tar = build_tar(&[("../escape.txt", b"boom")]);
        assert!(matches!(
            extract_tar_bounded(&evil_tar, ArchiveLimits::default()),
            Err(InventoryExtError::PathTraversal(_))
        ));

        let tiny_limit = ArchiveLimits {
            max_entries: 1,
            max_file_bytes: 4,
            max_total_bytes: 4,
        };
        assert!(matches!(
            extract_tar_bounded(&tar, tiny_limit),
            Err(InventoryExtError::LimitExceeded(_))
        ));
    }

    #[test]
    fn licence_classifier_and_sarif_coverage_disclosure_work() {
        assert_eq!(classify_licence_risk("MIT OR Apache-2.0"), "permissive");
        assert_eq!(classify_licence_risk("LGPL-2.1-only"), "weak-copyleft");
        assert_eq!(classify_licence_risk("AGPL-3.0-only"), "strong-copyleft");
        assert_eq!(classify_licence_risk("Custom-Commercial"), "unknown");

        let partial = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ext"}},"invocations":[{"executionSuccessful":false}],"results":[{"ruleId":"R1","level":"error","message":{"text":"hit"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.rs"},"region":{"startLine":7}}}]}]}]}"#;
        let rep = ingest_sarif(partial).unwrap();
        assert!(!rep.coverage_complete);
        assert_eq!(rep.results.len(), 1);
        assert_eq!(rep.coverage_gaps, vec!["run[0]:ext:execution-failed"]);
    }

    #[test]
    fn oci_layout_and_external_sbom_import_work() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("blobs/sha256")).unwrap();
        std::fs::write(
            dir.path().join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();

        let layer_tar = build_tar(&[("package-lock.json", b"{}")]);
        let layer_hex = sha256(&layer_tar).to_hex();
        std::fs::write(dir.path().join("blobs/sha256").join(&layer_hex), &layer_tar).unwrap();

        let manifest = serde_json::json!({
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{layer_hex}")}]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_hex = sha256(&manifest_bytes).to_hex();
        std::fs::write(
            dir.path().join("blobs/sha256").join(&manifest_hex),
            &manifest_bytes,
        )
        .unwrap();

        let index = serde_json::json!({
            "manifests": [{"digest": format!("sha256:{manifest_hex}")}]
        });
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();

        let oci = read_oci_layout(dir.path(), ArchiveLimits::default()).unwrap();
        assert_eq!(oci.image_layout_version, "1.0.0");
        assert_eq!(oci.layer_count, 1);
        assert_eq!(oci.files.len(), 1);
        assert_eq!(oci.files[0].path, "package-lock.json");

        let cdx = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"foo","version":"1.0","purl":"pkg:npm/foo@1.0","hashes":[{"alg":"SHA-256","content":"aa"}],"licenses":[{"expression":"MIT"}]}]}"#;
        let imp = import_external_sbom(cdx).unwrap();
        assert_eq!(imp.format, "cyclonedx");
        assert_eq!(imp.component_count, 1);
        assert_eq!(imp.quality_score.total, 100);
        assert!(!imp.quality_score.blocks_ci_gate());
    }
}
