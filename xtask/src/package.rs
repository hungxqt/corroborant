//! `cargo xtask package`: deterministic multi-binary release archive builder
//! (`M8`). Bundles `corro`, `corro-server`, `corro-agent`, BOTH WASM plugins
//! (`corro-engine-sca`, `corro-engine-static`), `web/dist`, `trusted-keys.json`,
//! legal notices, and `sbom/*`, then writes `SHA256SUMS` covering archives and SBOMs.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::GzBuilder;
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

use crate::dist::PRODUCTS;
use crate::plugins::hex;
use crate::trust_verify::REQUIRED_PLUGINS;

const LEGAL_FILES: &[&str] = &["LICENSE", "LICENSE-MIT", "NOTICE", "TRADEMARKS.md"];

#[derive(Debug, Clone)]
struct Entry {
    archive_path: String,
    source_path: PathBuf,
    executable: bool,
}

fn collect_dir_files(base: &Path, prefix: &str, out: &mut Vec<Entry>) -> Result<(), String> {
    if !base.exists() {
        return Ok(());
    }
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut children: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .map(|res| res.map(|e| e.path()).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        children.sort();
        for path in children {
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(Entry {
                    archive_path: format!("{prefix}/{rel}"),
                    source_path: path,
                    executable: false,
                });
            }
        }
    }
    Ok(())
}

/// Converts a Unix timestamp into a deterministic ZIP `DateTime` (clamped to >= 1980-01-01).
fn zip_datetime_from_epoch(epoch_secs: u64) -> Result<DateTime, String> {
    if epoch_secs == 0 {
        return DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
            .map_err(|e| format!("invalid fixed zip time: {e}"));
    }
    let days = (epoch_secs / 86_400) as i64;
    let sod = epoch_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    if year < 1980 {
        return DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
            .map_err(|e| format!("invalid fixed zip time: {e}"));
    }
    let year = u16::try_from(year.min(2107)).unwrap_or(2107);
    let hour = (sod / 3600) as u8;
    let min = ((sod % 3600) / 60) as u8;
    let sec = ((sod % 60) & !1) as u8;
    DateTime::from_date_and_time(year, m as u8, d as u8, hour, min, sec)
        .map_err(|e| format!("invalid zip datetime: {e}"))
}

/// Writes a deterministic POSIX USTAR `.tar.gz` archive (fixed mtime 0, uid/gid 0, OS=255).
pub fn write_deterministic_tar_gz(
    out_path: &Path,
    entries: &[(String, Vec<u8>, bool)],
) -> Result<(), String> {
    write_deterministic_tar_gz_at(out_path, entries, 0)
}

/// Writes a deterministic POSIX USTAR `.tar.gz` archive stamped with `source_date_epoch`.
pub fn write_deterministic_tar_gz_at(
    out_path: &Path,
    entries: &[(String, Vec<u8>, bool)],
    source_date_epoch: u64,
) -> Result<(), String> {
    let file =
        File::create(out_path).map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
    let gz = GzBuilder::new()
        .operating_system(255)
        .mtime(u32::try_from(source_date_epoch).unwrap_or(u32::MAX))
        .write(file, Compression::default());
    let mtime_oct = format!("{source_date_epoch:011o}\0");
    let mut tar = Vec::new();
    for (name, bytes, exec) in entries {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        if name_bytes.len() <= 100 {
            header[..name_bytes.len()].copy_from_slice(name_bytes);
        } else {
            let split = name
                .rfind('/')
                .ok_or_else(|| format!("tar path too long: {name}"))?;
            let (prefix, base) = name.split_at(split);
            let base = &base[1..];
            if base.len() > 100 || prefix.len() > 155 {
                return Err(format!("tar USTAR path exceeds limit: {name}"));
            }
            header[..base.len()].copy_from_slice(base.as_bytes());
            header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        }
        let mode = if *exec { b"0000755\0" } else { b"0000644\0" };
        header[100..108].copy_from_slice(mode);
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", bytes.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(mtime_oct.as_bytes());
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let ck_oct = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(ck_oct.as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(bytes);
        let pad = (512 - (bytes.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    tar.resize(tar.len() + 1024, 0);
    let mut encoder = gz;
    encoder
        .write_all(&tar)
        .map_err(|e| format!("gzip write failed: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("gzip finish failed: {e}"))?;
    Ok(())
}

/// Writes a deterministic `.zip` archive (fixed 1980-01-01 timestamp, sorted entries).
pub fn write_deterministic_zip(
    out_path: &Path,
    entries: &[(String, Vec<u8>, bool)],
) -> Result<(), String> {
    write_deterministic_zip_at(out_path, entries, 0)
}

/// Writes a deterministic `.zip` archive stamped with `source_date_epoch`.
pub fn write_deterministic_zip_at(
    out_path: &Path,
    entries: &[(String, Vec<u8>, bool)],
    source_date_epoch: u64,
) -> Result<(), String> {
    let file =
        File::create(out_path).map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
    let mut zip = ZipWriter::new(file);
    let fixed_time = zip_datetime_from_epoch(source_date_epoch)?;
    for (name, bytes, exec) in entries {
        let mode = if *exec { 0o755 } else { 0o644 };
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(fixed_time)
            .unix_permissions(mode);
        zip.start_file(name, opts)
            .map_err(|e| format!("zip start_file {name}: {e}"))?;
        zip.write_all(bytes)
            .map_err(|e| format!("zip write {name}: {e}"))?;
    }
    zip.finish().map_err(|e| format!("zip finish: {e}"))?;
    Ok(())
}

/// Rewrites `SHA256SUMS` covering every archive and SBOM file directly inside `out_dir`.
pub fn write_sha256sums(out_dir: &Path) -> Result<PathBuf, String> {
    let mut items: Vec<(String, String)> = Vec::new();
    for entry in
        fs::read_dir(out_dir).map_err(|e| format!("cannot read {}: {e}", out_dir.display()))?
    {
        let path = entry.map_err(|e| e.to_string())?.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non-UTF8 artifact filename")?
            .to_owned();
        if name == "SHA256SUMS" || name.ends_with(".sigstore.json") {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        items.push((name, hex(&Sha256::digest(&bytes))));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let mut content = String::new();
    for (name, digest) in items {
        content.push_str(&format!("{digest}  {name}\n"));
    }
    let sums_path = out_dir.join("SHA256SUMS");
    fs::write(&sums_path, content)
        .map_err(|e| format!("cannot write {}: {e}", sums_path.display()))?;
    Ok(sums_path)
}

/// CLI entrypoint for `cargo xtask package`.
pub fn run_cli(root: &Path, args: &[&str]) -> Result<PathBuf, String> {
    let mut version: Option<&str> = None;
    let mut target: Option<&str> = None;
    let mut bin_dir: Option<&str> = None;
    let mut plugins_dir: Option<&str> = None;
    let mut trusted_keys: Option<&str> = None;
    let mut web_dist: Option<&str> = None;
    let mut sbom_dir: Option<&str> = None;
    let mut out_dir: Option<&str> = None;
    let mut source_date_epoch_arg: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--version" => version = Some(iter.next().ok_or("--version needs value")?),
            "--target" => target = Some(iter.next().ok_or("--target needs triple")?),
            "--bin-dir" => bin_dir = Some(iter.next().ok_or("--bin-dir needs path")?),
            "--plugins-dir" => plugins_dir = Some(iter.next().ok_or("--plugins-dir needs path")?),
            "--trusted-keys" => {
                trusted_keys = Some(iter.next().ok_or("--trusted-keys needs path")?)
            }
            "--web-dist" => web_dist = Some(iter.next().ok_or("--web-dist needs path")?),
            "--sbom-dir" => sbom_dir = Some(iter.next().ok_or("--sbom-dir needs path")?),
            "--out" => out_dir = Some(iter.next().ok_or("--out needs path")?),
            "--source-date-epoch" => {
                source_date_epoch_arg =
                    Some(iter.next().ok_or("--source-date-epoch needs integer")?)
            }
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    let epoch: u64 = match source_date_epoch_arg
        .map(str::to_owned)
        .or_else(|| std::env::var("SOURCE_DATE_EPOCH").ok())
    {
        Some(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid SOURCE_DATE_EPOCH `{raw}`"))?,
        _ => 0,
    };
    let ver = version.ok_or("--version is required")?;
    let tgt = target.ok_or("--target is required")?;
    for (label, val) in [("--version", ver), ("--target", tgt)] {
        if val.is_empty()
            || val.contains('/')
            || val.contains('\\')
            || val.contains("..")
            || !val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            return Err(format!("invalid {label} value: {val:?}"));
        }
    }
    let bin_d = Path::new(bin_dir.ok_or("--bin-dir is required")?);
    let plug_d = Path::new(plugins_dir.ok_or("--plugins-dir is required")?);
    let tk_p = Path::new(trusted_keys.ok_or("--trusted-keys is required")?);
    let out_d = Path::new(out_dir.ok_or("--out is required")?);

    // Fail closed if trusted keys or either plugin signature is missing/invalid.
    let _ = crate::trust_verify::verify_all(tk_p, plug_d, None)?;

    let archive_root = format!("corroborant-{ver}-{tgt}");
    let is_windows = tgt.contains("-windows-");
    let mut entries = Vec::new();
    for pkg in PRODUCTS {
        let fname = if is_windows {
            format!("{pkg}.exe")
        } else {
            (*pkg).to_owned()
        };
        let src = bin_d.join(&fname);
        if !src.is_file() {
            return Err(format!("missing product binary {}", src.display()));
        }
        entries.push(Entry {
            archive_path: format!("{archive_root}/bin/{fname}"),
            source_path: src,
            executable: true,
        });
    }
    for plugin in REQUIRED_PLUGINS {
        for file in ["component.wasm", "manifest.json", "manifest.sig"] {
            let src = plug_d.join(plugin).join(file);
            if !src.is_file() {
                return Err(format!("missing plugin file {}", src.display()));
            }
            entries.push(Entry {
                archive_path: format!("{archive_root}/lib/corroborant/plugins/{plugin}/{file}"),
                source_path: src,
                executable: false,
            });
        }
    }
    entries.push(Entry {
        archive_path: format!("{archive_root}/trusted-keys.json"),
        source_path: tk_p.to_path_buf(),
        executable: false,
    });
    for legal in LEGAL_FILES {
        let src = root.join(legal);
        if !src.is_file() {
            return Err(format!("missing required legal file {}", src.display()));
        }
        entries.push(Entry {
            archive_path: format!("{archive_root}/{legal}"),
            source_path: src,
            executable: false,
        });
    }
    if let Some(wd) = web_dist {
        collect_dir_files(
            Path::new(wd),
            &format!("{archive_root}/share/corroborant/web"),
            &mut entries,
        )?;
    }
    fs::create_dir_all(out_d).map_err(|e| format!("cannot create {}: {e}", out_d.display()))?;
    if let Some(sd) = sbom_dir {
        let sbom_path = Path::new(sd);
        collect_dir_files(sbom_path, &format!("{archive_root}/sbom"), &mut entries)?;
        if sbom_path.is_dir() {
            for item in fs::read_dir(sbom_path).map_err(|e| e.to_string())? {
                let p = item.map_err(|e| e.to_string())?.path();
                if p.is_file()
                    && let Some(name) = p.file_name()
                {
                    fs::copy(&p, out_d.join(name))
                        .map_err(|e| format!("cannot copy SBOM {}: {e}", p.display()))?;
                }
            }
        }
    }

    entries.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    let loaded: Vec<(String, Vec<u8>, bool)> = entries
        .into_iter()
        .map(|e| {
            let bytes = fs::read(&e.source_path)
                .map_err(|err| format!("cannot read {}: {err}", e.source_path.display()))?;
            Ok((e.archive_path, bytes, e.executable))
        })
        .collect::<Result<_, String>>()?;

    let archive_path = if is_windows {
        let p = out_d.join(format!("{archive_root}.zip"));
        write_deterministic_zip_at(&p, &loaded, epoch)?;
        p
    } else {
        let p = out_d.join(format!("{archive_root}.tar.gz"));
        write_deterministic_tar_gz_at(&p, &loaded, epoch)?;
        p
    };
    let _ = write_sha256sums(out_d)?;
    Ok(archive_path)
}

/// Writes `release-manifest.json` (`corro.release-manifest/v1`) and updates `SHA256SUMS`
/// without circular references (`SHA256SUMS` covers archives, SBOMs, and `release-manifest.json`).
pub fn write_release_manifest(
    dist_dir: &Path,
    version: &str,
    commit_sha: &str,
) -> Result<PathBuf, String> {
    if commit_sha.len() != 40 || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid 40-char commit SHA: {commit_sha:?}"));
    }
    let mut archives = Vec::new();
    let mut sboms = Vec::new();
    for entry in
        fs::read_dir(dist_dir).map_err(|e| format!("cannot read {}: {e}", dist_dir.display()))?
    {
        let path = entry.map_err(|e| e.to_string())?.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non-UTF8 artifact filename")?
            .to_owned();
        if name == "SHA256SUMS"
            || name == "release-manifest.json"
            || name.ends_with(".sigstore.json")
        {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let digest = hex(&Sha256::digest(&bytes));
        let item = serde_json::json!({
            "file": name,
            "bytes": bytes.len(),
            "sha256": format!("sha256:{digest}"),
        });
        if name.ends_with(".tar.gz") || name.ends_with(".zip") {
            let prefix = format!("corroborant-{version}-");
            let target = name
                .strip_prefix(&prefix)
                .and_then(|s| s.strip_suffix(".tar.gz").or_else(|| s.strip_suffix(".zip")))
                .unwrap_or("unknown")
                .to_owned();
            archives.push((
                name.clone(),
                serde_json::json!({
                    "target": target,
                    "file": name,
                    "bytes": bytes.len(),
                    "sha256": format!("sha256:{digest}"),
                }),
            ));
        } else if name.ends_with(".json") {
            sboms.push((name, item));
        }
    }
    archives.sort_by(|a, b| a.0.cmp(&b.0));
    sboms.sort_by(|a, b| a.0.cmp(&b.0));
    let manifest = serde_json::json!({
        "schema": "corro.release-manifest/v1",
        "product": "corroborant",
        "version": version,
        "commit": commit_sha.to_ascii_lowercase(),
        "archives": archives.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        "sboms": sboms.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
    });
    let manifest_path = dist_dir.join("release-manifest.json");
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    fs::write(&manifest_path, text)
        .map_err(|e| format!("cannot write {}: {e}", manifest_path.display()))?;
    let _ = write_sha256sums(dist_dir)?;
    Ok(manifest_path)
}

/// CLI entrypoint for `cargo xtask release-manifest`.
pub fn run_manifest_cli(args: &[&str]) -> Result<PathBuf, String> {
    let mut dist_dir: Option<&str> = None;
    let mut version: Option<&str> = None;
    let mut commit: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--dist-dir" => dist_dir = Some(iter.next().ok_or("--dist-dir needs path")?),
            "--version" => version = Some(iter.next().ok_or("--version needs value")?),
            "--commit" => commit = Some(iter.next().ok_or("--commit needs SHA")?),
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    write_release_manifest(
        Path::new(dist_dir.ok_or("--dist-dir is required")?),
        version.ok_or("--version is required")?,
        commit.ok_or("--commit is required")?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_gz_and_zip_outputs_are_byte_deterministic() {
        let dir = std::env::temp_dir().join(format!("corro-xtask-pkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let data = vec![
            ("root/a.txt".to_owned(), b"hello".to_vec(), false),
            ("root/bin/tool".to_owned(), b"#!/bin/sh\n".to_vec(), true),
        ];
        let t1 = dir.join("one.tar.gz");
        let t2 = dir.join("two.tar.gz");
        write_deterministic_tar_gz(&t1, &data).unwrap();
        write_deterministic_tar_gz(&t2, &data).unwrap();
        assert_eq!(fs::read(&t1).unwrap(), fs::read(&t2).unwrap());

        let z1 = dir.join("one.zip");
        let z2 = dir.join("two.zip");
        write_deterministic_zip(&z1, &data).unwrap();
        write_deterministic_zip(&z2, &data).unwrap();
        assert_eq!(fs::read(&z1).unwrap(), fs::read(&z2).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_manifest_is_deterministic_and_covered_by_sha256sums() {
        let dir = std::env::temp_dir().join(format!("corro-xtask-man-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz"),
            b"arch",
        )
        .unwrap();
        fs::write(dir.join("corroborant-corro.cdx.json"), b"{}").unwrap();
        let sha = "a".repeat(40);
        let p = write_release_manifest(&dir, "0.1.0-alpha.1", &sha).unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.contains("\"schema\": \"corro.release-manifest/v1\""));
        assert!(text.contains("\"target\": \"x86_64-unknown-linux-musl\""));
        let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        assert!(sums.contains("release-manifest.json"));
        assert!(sums.contains("corroborant-corro.cdx.json"));
        assert!(sums.contains("corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz"));
        let _ = fs::remove_dir_all(&dir);
    }
}
