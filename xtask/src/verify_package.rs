//! `cargo xtask verify-package`: verifies `SHA256SUMS`, safely extracts a
//! release archive (rejecting path traversal and disallowed files), validates
//! ELF/Mach-O/PE architecture headers on all 3 product binaries, verifies
//! `trusted-keys.json` + BOTH plugin signatures, validates bundled SBOMs and
//! `web/index.html`, and (unless `--static-only`) executes out-of-workspace
//! read-only smoke tests under a Unicode + space directory covering:
//! - `corro` (`--version`, `--help`, `exit-codes`, `init`, `aup show`, `config check`,
//!   `engagement new/activate/use`, `scan` exercising BOTH `sca` and `static` plugins)
//! - `corro-server` (`--version`, `--help`, invalid-config exit code 2)
//! - `corro-agent` (`--version`, `--help`, missing-state exit code 2, `verify-update`
//!   valid upgrade / downgrade refusal / tampered-signature refusal)

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::dist::PRODUCTS;
use crate::plugins::{framed_sha256, hex};
use crate::trust_verify::{canonical_json, verify_all};

fn safe_join(base: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    let mut out = base.to_path_buf();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            _ => return Err(format!("unsafe archive entry path: {rel:?}")),
        }
    }
    Ok(out)
}

/// Validates binary executable magic and CPU architecture against the release target triple.
pub fn check_binary_arch(bytes: &[u8], target: &str) -> Result<(), String> {
    if target.starts_with("x86_64-unknown-linux-") {
        if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
            return Err(format!(
                "{target}: expected 64-bit little-endian ELF binary"
            ));
        }
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        if machine != 0x003e {
            return Err(format!(
                "{target}: expected ELF EM_X86_64 (0x003e), got 0x{machine:04x}"
            ));
        }
        return Ok(());
    }
    if target.starts_with("aarch64-unknown-linux-") {
        if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
            return Err(format!(
                "{target}: expected 64-bit little-endian ELF binary"
            ));
        }
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        if machine != 0x00b7 {
            return Err(format!(
                "{target}: expected ELF EM_AARCH64 (0x00b7), got 0x{machine:04x}"
            ));
        }
        return Ok(());
    }
    if target == "x86_64-apple-darwin" || target == "aarch64-apple-darwin" {
        if bytes.len() < 8 || bytes[0..4] != [0xcf, 0xfa, 0xed, 0xfe] {
            return Err(format!(
                "{target}: expected 64-bit little-endian Mach-O binary"
            ));
        }
        let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let expected = if target == "x86_64-apple-darwin" {
            0x0100_0007
        } else {
            0x0100_000c
        };
        if cputype != expected {
            return Err(format!(
                "{target}: expected Mach-O cputype 0x{expected:08x}, got 0x{cputype:08x}"
            ));
        }
        return Ok(());
    }
    if target == "x86_64-pc-windows-msvc" {
        if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
            return Err(format!("{target}: expected PE/MZ executable"));
        }
        let pe_off =
            u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
        if bytes.len() < pe_off + 6 || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err(format!("{target}: missing PE signature"));
        }
        let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
        if machine != 0x8664 {
            return Err(format!(
                "{target}: expected PE AMD64 (0x8664), got 0x{machine:04x}"
            ));
        }
        return Ok(());
    }
    Err(format!(
        "unsupported release target triple for binary header check: {target}"
    ))
}

fn target_from_archive_root(archive_root: &str) -> Result<String, String> {
    for suffix in [
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ] {
        if archive_root.ends_with(&format!("-{suffix}")) {
            return Ok(suffix.to_owned());
        }
    }
    Err(format!(
        "cannot determine target triple from archive root {archive_root:?}"
    ))
}

fn verify_sha256sums(dist_dir: &Path, required_archive: &str) -> Result<(), String> {
    let sums_path = dist_dir.join("SHA256SUMS");
    let text = fs::read_to_string(&sums_path)
        .map_err(|e| format!("cannot read {}: {e}", sums_path.display()))?;
    let mut found_archive = false;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (expected, name) = trimmed
            .split_once("  ")
            .ok_or_else(|| format!("SHA256SUMS line {} malformed", idx + 1))?;
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            return Err(format!(
                "SHA256SUMS line {} has unsafe filename {name:?}",
                idx + 1
            ));
        }
        let path = safe_join(dist_dir, name)?;
        if !path.is_file() {
            return Err(format!("SHA256SUMS references missing file {name}"));
        }
        let bytes = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let actual = hex(&Sha256::digest(&bytes));
        if actual != expected {
            return Err(format!(
                "SHA256SUMS mismatch for {name}: expected {expected}, got {actual}"
            ));
        }
        if name == required_archive {
            found_archive = true;
        }
    }
    if !found_archive {
        return Err(format!(
            "SHA256SUMS does not list archive {required_archive}"
        ));
    }
    Ok(())
}

fn check_archive_allowlist(
    rel_path: &str,
    expected_root: &str,
    is_windows: bool,
) -> Result<(), String> {
    if rel_path.starts_with('/') || rel_path.contains('\\') || rel_path.contains("..") {
        return Err(format!("unsafe archive entry path: {rel_path:?}"));
    }
    let Some(sub) = rel_path.strip_prefix(&format!("{expected_root}/")) else {
        return Err(format!(
            "archive entry {rel_path:?} is outside expected root {expected_root:?}"
        ));
    };
    let lower = sub.to_ascii_lowercase();
    for forbidden in [".rs", ".toml", ".key", ".pem", ".env"] {
        if lower.ends_with(forbidden) {
            return Err(format!(
                "forbidden file inside release archive: {rel_path:?}"
            ));
        }
    }
    if lower.starts_with("dev-keys/") || lower.contains("/dev-keys/") {
        return Err(format!(
            "forbidden dev-keys inside release archive: {rel_path:?}"
        ));
    }
    let ext = if is_windows { ".exe" } else { "" };
    let allowed_bin = PRODUCTS.iter().any(|p| sub == format!("bin/{p}{ext}"));
    let allowed_plugin = ["corro-engine-sca", "corro-engine-static"]
        .iter()
        .any(|plug| {
            ["component.wasm", "manifest.json", "manifest.sig"]
                .iter()
                .any(|f| sub == format!("lib/corroborant/plugins/{plug}/{f}"))
        });
    let allowed_web = sub.starts_with("share/corroborant/web/");
    let allowed_sbom = sub.starts_with("sbom/") && sub.ends_with(".json");
    let allowed_top = matches!(
        sub,
        "trusted-keys.json"
            | "LICENSE"
            | "LICENSE-MIT"
            | "NOTICE"
            | "TRADEMARKS.md"
            | "QUICKSTART.md"
            | "QUICKSTART.en.md"
            | "QUICKSTART.vi.md"
    );
    if allowed_bin || allowed_plugin || allowed_web || allowed_sbom || allowed_top {
        Ok(())
    } else {
        Err(format!(
            "unexpected file outside package allowlist: {rel_path:?}"
        ))
    }
}

fn set_tree_readonly(dir: &Path, readonly: bool) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(meta) = fs::metadata(&path) {
                let mut perms = meta.permissions();
                perms.set_readonly(readonly);
                let _ = fs::set_permissions(&path, perms);
            }
        }
    }
}

fn extract_zip(
    archive: &Path,
    dest: &Path,
    expected_root: &str,
    is_windows: bool,
) -> Result<(), String> {
    let file =
        File::open(archive).map_err(|e| format!("cannot open {}: {e}", archive.display()))?;
    let mut zip = ZipArchive::new(file).map_err(|e| format!("invalid zip: {e}"))?;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        let name = entry
            .name()
            .map_err(|e| format!("zip entry {i} name: {e}"))?
            .into_owned();
        if entry.is_dir() {
            let target = safe_join(dest, &name)?;
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            continue;
        }
        check_archive_allowlist(&name, expected_root, is_windows)?;
        let target = safe_join(dest, &name)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut out = File::create(&target).map_err(|e| e.to_string())?;
        io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
        }
    }
    Ok(())
}

fn parse_octal(field: &[u8]) -> Result<usize, String> {
    let s = std::str::from_utf8(field)
        .map_err(|_| "tar header field non-UTF8")?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8).map_err(|e| format!("invalid tar octal {s:?}: {e}"))
}

const MAX_TAR_BYTES: u64 = 512 * 1024 * 1024;

fn extract_tar_gz(
    archive: &Path,
    dest: &Path,
    expected_root: &str,
    is_windows: bool,
) -> Result<(), String> {
    let file =
        File::open(archive).map_err(|e| format!("cannot open {}: {e}", archive.display()))?;
    let dec = GzDecoder::new(file);
    let mut tar = Vec::new();
    dec.take(MAX_TAR_BYTES + 1)
        .read_to_end(&mut tar)
        .map_err(|e| format!("gzip decode failed: {e}"))?;
    if tar.len() as u64 > MAX_TAR_BYTES {
        return Err(format!(
            "tar archive exceeds {MAX_TAR_BYTES}-byte safety limit"
        ));
    }
    let mut offset = 0_usize;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        offset += 512;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_raw = &header[..100];
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(100);
        let base_name =
            std::str::from_utf8(&name_raw[..name_end]).map_err(|_| "tar name non-UTF8")?;
        let prefix_raw = &header[345..500];
        let prefix_end = prefix_raw.iter().position(|&b| b == 0).unwrap_or(155);
        let prefix =
            std::str::from_utf8(&prefix_raw[..prefix_end]).map_err(|_| "tar prefix non-UTF8")?;
        let full = if prefix.is_empty() {
            base_name.to_owned()
        } else {
            format!("{prefix}/{base_name}")
        };
        let size = parse_octal(&header[124..136])?;
        let mode = parse_octal(&header[100..108])?;
        let kind = header[156];
        if offset + size > tar.len() {
            return Err("truncated tar entry".to_owned());
        }
        let bytes = &tar[offset..offset + size];
        let pad = (512 - (size % 512)) % 512;
        offset += size + pad;
        if kind == b'1' || kind == b'2' {
            return Err(format!("archive contains disallowed link entry {full:?}"));
        }
        if kind == b'5' {
            fs::create_dir_all(safe_join(dest, &full)?).map_err(|e| e.to_string())?;
            continue;
        }
        check_archive_allowlist(&full, expected_root, is_windows)?;
        let target = safe_join(dest, &full)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode as u32));
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
    Ok(())
}

fn write_signed_update_manifest(
    path: &Path,
    key: &SigningKey,
    key_id: &str,
    version: &str,
    artifact_sha256: &str,
    tamper_sig: bool,
) -> Result<(), String> {
    let body = json!({
        "artifact_sha256": artifact_sha256,
        "key_id": key_id,
        "previous_key_id": Value::Null,
        "version": version,
    });
    let canon = canonical_json(&body)?;
    let digest = framed_sha256("corro.agent.update.v1", &canon);
    let mut sig_bytes = key.sign(&digest).to_bytes();
    if tamper_sig {
        sig_bytes[0] ^= 0xff;
    }
    let manifest = json!({
        "version": version,
        "key_id": key_id,
        "artifact_sha256": artifact_sha256,
        "signer_pubkey_hex": hex(&key.verifying_key().to_bytes()),
        "signature_hex": hex(&sig_bytes),
    });
    fs::write(
        path,
        serde_json::to_vec(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

fn smoke_test_agent(agent: &Path, smoke_dir: &Path) -> Result<(), String> {
    for args in [vec!["--version"], vec!["--help"]] {
        let out = Command::new(agent)
            .current_dir(smoke_dir)
            .args(&args)
            .output()
            .map_err(|e| format!("cannot run corro-agent {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!("corro-agent {args:?} failed"));
        }
    }
    let missing_state = smoke_dir.join("absent-state.json");
    let st = Command::new(agent)
        .current_dir(smoke_dir)
        .args([
            "--state",
            missing_state.to_str().ok_or("non-utf8 path")?,
            "status",
        ])
        .output()
        .map_err(|e| format!("cannot run corro-agent status: {e}"))?;
    if st.status.code() != Some(2) {
        return Err(format!(
            "corro-agent status with missing state expected exit 2, got {:?}",
            st.status.code()
        ));
    }

    let mut seed = [0u8; 32];
    seed[0] = 42;
    let key = SigningKey::from_bytes(&seed);
    let key_id = "smoke-key-1";
    let tk_path = smoke_dir.join("agent-trusted-keys.json");
    fs::write(
        &tk_path,
        serde_json::to_vec(&json!({ key_id: hex(&key.verifying_key().to_bytes()) }))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let artifact_path = smoke_dir.join("dummy-agent.bin");
    let artifact_bytes = b"synthetic-agent-payload";
    fs::write(&artifact_path, artifact_bytes).map_err(|e| e.to_string())?;
    let art_sha = format!("sha256:{}", hex(&Sha256::digest(artifact_bytes)));

    let valid_m = smoke_dir.join("update-valid.json");
    let down_m = smoke_dir.join("update-downgrade.json");
    let bad_m = smoke_dir.join("update-tampered.json");
    write_signed_update_manifest(&valid_m, &key, key_id, "0.2.0", &art_sha, false)?;
    write_signed_update_manifest(&down_m, &key, key_id, "0.0.9", &art_sha, false)?;
    write_signed_update_manifest(&bad_m, &key, key_id, "0.2.0", &art_sha, true)?;

    let tk_str = tk_path.to_str().ok_or("non-utf8 path")?;
    let art_str = artifact_path.to_str().ok_or("non-utf8 path")?;
    for (label, m_path, expected_code) in [
        ("valid upgrade", &valid_m, 0),
        ("downgrade", &down_m, 5),
        ("tampered sig", &bad_m, 5),
    ] {
        let out = Command::new(agent)
            .current_dir(smoke_dir)
            .args([
                "verify-update",
                "--manifest",
                m_path.to_str().ok_or("non-utf8 path")?,
                "--trusted-keys",
                tk_str,
                "--artifact",
                art_str,
                "--current-version",
                "0.1.0",
            ])
            .output()
            .map_err(|e| format!("cannot run corro-agent verify-update ({label}): {e}"))?;
        if out.status.code() != Some(expected_code) {
            return Err(format!(
                "corro-agent verify-update ({label}) expected exit {expected_code}, got {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    Ok(())
}

fn smoke_test_server(server: &Path, smoke_dir: &Path) -> Result<(), String> {
    for args in [vec!["--version"], vec!["--help"]] {
        let out = Command::new(server)
            .current_dir(smoke_dir)
            .args(&args)
            .output()
            .map_err(|e| format!("cannot run corro-server {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!("corro-server {args:?} failed"));
        }
    }
    let bad_cfg = smoke_dir.join("invalid-server.toml");
    fs::write(&bad_cfg, "unknown_key_must_fail = true\n").map_err(|e| e.to_string())?;
    let out = Command::new(server)
        .current_dir(smoke_dir)
        .args([
            "--config",
            bad_cfg.to_str().ok_or("non-utf8 path")?,
            "serve",
        ])
        .output()
        .map_err(|e| format!("cannot run corro-server invalid-config check: {e}"))?;
    if out.status.code() != Some(2) {
        return Err(format!(
            "corro-server invalid config expected exit 2, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// CLI entrypoint for `cargo xtask verify-package`.
pub fn run_cli(args: &[&str]) -> Result<(), String> {
    let mut dist_dir: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut work_dir: Option<&str> = None;
    let mut static_only = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--dist-dir" => dist_dir = Some(iter.next().ok_or("--dist-dir needs path")?),
            "--archive" => archive = Some(iter.next().ok_or("--archive needs filename")?),
            "--work-dir" => work_dir = Some(iter.next().ok_or("--work-dir needs path")?),
            "--static-only" => static_only = true,
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    let dist_p = Path::new(dist_dir.ok_or("--dist-dir is required")?);
    let arch_name = archive.ok_or("--archive is required")?;
    verify_sha256sums(dist_p, arch_name)?;

    let arch_path = dist_p.join(arch_name);
    let work = match work_dir {
        Some(w) => PathBuf::from(w),
        None => std::env::temp_dir().join(format!("corro-verify-{}", std::process::id())),
    };
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;

    let expected_root = arch_name
        .strip_suffix(".zip")
        .or_else(|| arch_name.strip_suffix(".tar.gz"))
        .ok_or_else(|| format!("unsupported archive format: {arch_name}"))?
        .to_owned();
    let target = target_from_archive_root(&expected_root)?;
    let is_windows = target.contains("-windows-");
    if arch_name.ends_with(".zip") {
        extract_zip(&arch_path, &work, &expected_root, is_windows)?;
    } else if arch_name.ends_with(".tar.gz") {
        extract_tar_gz(&arch_path, &work, &expected_root, is_windows)?;
    } else {
        return Err(format!("unsupported archive format: {arch_name}"));
    }

    let root_dir = work.join(&expected_root);
    if !root_dir.is_dir() {
        return Err(format!(
            "expected root directory {expected_root} missing in archive"
        ));
    }

    // Verify trust root and BOTH bundled plugin signatures.
    let key_count = verify_all(
        &root_dir.join("trusted-keys.json"),
        &root_dir.join("lib/corroborant/plugins"),
        None,
    )?;

    // Validate bundled SBOM JSON files when present.
    let sbom_dir = root_dir.join("sbom");
    let mut sbom_count = 0usize;
    if sbom_dir.is_dir() {
        for entry in fs::read_dir(&sbom_dir).map_err(|e| e.to_string())? {
            let p = entry.map_err(|e| e.to_string())?.path();
            if p.is_file() {
                let bytes = fs::read(&p).map_err(|e| e.to_string())?;
                let val: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid SBOM JSON {}: {e}", p.display()))?;
                if val.get("bomFormat").is_none() && val.get("spdxVersion").is_none() {
                    return Err(format!(
                        "SBOM {} missing bomFormat/spdxVersion",
                        p.display()
                    ));
                }
                sbom_count += 1;
            }
        }
    }

    // Check web asset index when web bundle is included.
    let web_dir = root_dir.join("share/corroborant/web");
    if web_dir.is_dir() && !web_dir.join("index.html").is_file() {
        return Err("bundled web directory is missing index.html".to_owned());
    }

    // Check executable permissions (Unix) and binary architecture headers for ALL 3 binaries.
    let ext = if is_windows { ".exe" } else { "" };
    for pkg in PRODUCTS {
        let bin = root_dir.join("bin").join(format!("{pkg}{ext}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&bin)
                .map_err(|e| format!("cannot stat {}: {e}", bin.display()))?
                .permissions()
                .mode();
            if mode & 0o111 == 0 {
                return Err(format!(
                    "{} is missing executable permission bit",
                    bin.display()
                ));
            }
        }
        let bin_bytes =
            fs::read(&bin).map_err(|e| format!("cannot read {}: {e}", bin.display()))?;
        check_binary_arch(&bin_bytes, &target)?;
    }

    if static_only {
        println!(
            "verify-package: PASS_STATIC ({arch_name}, target={target}, keys={key_count}, binaries=3, plugins=2, sboms={sbom_count}, runtime-smoke=NOT_RUN)"
        );
        return Ok(());
    }

    // Out-of-workspace smoke test under Unicode + space path with READ-ONLY install dir.
    let smoke_dir = work.join("smoke kiểm thử");
    let data_dir = smoke_dir.join("store");
    let fixture_dir = smoke_dir.join("fixture");
    fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&fixture_dir).map_err(|e| e.to_string())?;
    let data_dir = crate::dist::plain_absolute(&data_dir)?;
    let fixture_dir = crate::dist::plain_absolute(&fixture_dir)?;
    let cfg = smoke_dir.join("corro.toml");
    let data_esc = data_dir.to_string_lossy().replace('\\', "/");
    fs::write(&cfg, format!("data_dir = \"{data_esc}\"\n")).map_err(|e| e.to_string())?;
    fs::write(
        fixture_dir.join("Cargo.toml"),
        "[package]\nname = \"smoke-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        fixture_dir.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"smoke-sample\"\nversion = \"0.1.0\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::create_dir_all(fixture_dir.join("src")).map_err(|e| e.to_string())?;
    fs::write(
        fixture_dir.join("src/lib.rs"),
        "pub fn sample() -> u32 { 42 }\n",
    )
    .map_err(|e| e.to_string())?;
    let fixture_esc = fixture_dir.to_string_lossy().replace('\\', "/");
    let policy_path = smoke_dir.join("policy.toml");
    fs::write(
        &policy_path,
        format!(
            "schema = \"corro.engagement/v1\"\nslug = \"verify-package-smoke\"\n\n[window]\nstart = \"2020-01-01T00:00:00Z\"\nend = \"open\"\n\n[scope]\nallow = [{{ repository = \"{fixture_esc}\" }}]\ndeny = []\n\n[roe]\ntool_families = [\"sca\", \"static\"]\nblackouts = []\n"
        ),
    )
    .map_err(|e| e.to_string())?;

    set_tree_readonly(&root_dir, true);
    let corro = root_dir.join("bin").join(format!("corro{ext}"));
    let server = root_dir.join("bin").join(format!("corro-server{ext}"));
    let agent = root_dir.join("bin").join(format!("corro-agent{ext}"));
    let cfg_str = cfg.to_str().ok_or("non-utf8 cfg")?;
    let policy_str = policy_path.to_str().ok_or("non-utf8 policy")?;
    let fixture_str = fixture_dir.to_str().ok_or("non-utf8 fixture")?;

    let smoke_res = (|| -> Result<(), String> {
        smoke_test_server(&server, &smoke_dir)?;
        smoke_test_agent(&agent, &smoke_dir)?;

        for cmd_args in [
            vec!["--version"],
            vec!["--help"],
            vec!["exit-codes"],
            vec![
                "--config",
                cfg_str,
                "init",
                "--non-interactive",
                "--accept-aup",
                "1",
            ],
            vec!["--config", cfg_str, "aup", "show"],
            vec!["--config", cfg_str, "config", "check"],
        ] {
            let out = Command::new(&corro)
                .current_dir(&smoke_dir)
                .args(&cmd_args)
                .output()
                .map_err(|e| format!("cannot execute corro smoke check: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "corro smoke check {cmd_args:?} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        let eng_out = Command::new(&corro)
            .current_dir(&smoke_dir)
            .args([
                "--config",
                cfg_str,
                "engagement",
                "new",
                "--policy",
                policy_str,
            ])
            .output()
            .map_err(|e| format!("cannot create smoke engagement: {e}"))?;
        if !eng_out.status.success() {
            return Err(format!(
                "corro engagement new failed: {}",
                String::from_utf8_lossy(&eng_out.stderr)
            ));
        }
        let eng_id = String::from_utf8_lossy(&eng_out.stdout).trim().to_owned();
        if eng_id.is_empty() {
            return Err("corro engagement new returned empty engagement id".to_owned());
        }
        for cmd_args in [
            vec!["--config", cfg_str, "engagement", "activate", &eng_id],
            vec!["--config", cfg_str, "engagement", "use", &eng_id],
        ] {
            let out = Command::new(&corro)
                .current_dir(&smoke_dir)
                .args(&cmd_args)
                .output()
                .map_err(|e| format!("cannot execute corro smoke step: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "corro smoke step {cmd_args:?} failed (exit {:?}): {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        let scan_out = Command::new(&corro)
            .current_dir(&smoke_dir)
            .args(["--config", cfg_str, "scan", fixture_str])
            .output()
            .map_err(|e| format!("cannot execute corro smoke scan: {e}"))?;
        if !matches!(scan_out.status.code(), Some(0) | Some(3)) {
            return Err(format!(
                "corro smoke scan failed (exit {:?}): {}",
                scan_out.status.code(),
                String::from_utf8_lossy(&scan_out.stderr)
            ));
        }
        Ok(())
    })();
    set_tree_readonly(&root_dir, false);
    smoke_res?;
    println!(
        "verify-package: PASS ({arch_name}, target={target}, keys={key_count}, binaries=3, plugins=2, sboms={sbom_count}, work={})",
        work.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_entries() {
        let base = Path::new("/tmp/safe");
        assert!(safe_join(base, "../evil").is_err());
        assert!(safe_join(base, "a/../../evil").is_err());
        assert!(safe_join(base, "ok/sub/file.txt").is_ok());
    }

    #[test]
    fn allowlist_accepts_expected_layout_and_rejects_secrets_or_sources() {
        let r = "corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl";
        assert!(check_archive_allowlist(&format!("{r}/bin/corro"), r, false).is_ok());
        assert!(
            check_archive_allowlist(
                &format!("{r}/lib/corroborant/plugins/corro-engine-sca/component.wasm"),
                r,
                false
            )
            .is_ok()
        );
        assert!(check_archive_allowlist(&format!("{r}/trusted-keys.json"), r, false).is_ok());
        assert!(check_archive_allowlist(&format!("{r}/sbom/corro.cdx.json"), r, false).is_ok());
        assert!(check_archive_allowlist(&format!("{r}/src/main.rs"), r, false).is_err());
        assert!(
            check_archive_allowlist(&format!("{r}/dev-keys/plugin-dev.key"), r, false).is_err()
        );
        assert!(check_archive_allowlist(&format!("{r}/corro.toml"), r, false).is_err());
        assert!(check_archive_allowlist("other-root/bin/corro", r, false).is_err());
        assert!(
            check_archive_allowlist(&format!("{r}/share/corroborant/web/secret.key"), r, false)
                .is_err()
        );
    }

    #[test]
    fn binary_arch_headers_accept_matching_and_reject_mismatched() {
        let mut elf_x64 = vec![0u8; 64];
        elf_x64[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf_x64[18..20].copy_from_slice(&0x003eu16.to_le_bytes());
        assert!(check_binary_arch(&elf_x64, "x86_64-unknown-linux-musl").is_ok());
        assert!(check_binary_arch(&elf_x64, "aarch64-unknown-linux-musl").is_err());

        let mut elf_arm = elf_x64.clone();
        elf_arm[18..20].copy_from_slice(&0x00b7u16.to_le_bytes());
        assert!(check_binary_arch(&elf_arm, "aarch64-unknown-linux-musl").is_ok());

        let mut macho_x64 = vec![0u8; 16];
        macho_x64[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        macho_x64[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        assert!(check_binary_arch(&macho_x64, "x86_64-apple-darwin").is_ok());
        assert!(check_binary_arch(&macho_x64, "aarch64-apple-darwin").is_err());

        let mut macho_arm = macho_x64.clone();
        macho_arm[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        assert!(check_binary_arch(&macho_arm, "aarch64-apple-darwin").is_ok());

        let mut pe_x64 = vec![0u8; 0x80];
        pe_x64[0..2].copy_from_slice(b"MZ");
        pe_x64[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe_x64[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe_x64[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        assert!(check_binary_arch(&pe_x64, "x86_64-pc-windows-msvc").is_ok());
        assert!(check_binary_arch(&pe_x64, "x86_64-unknown-linux-musl").is_err());
    }
}
