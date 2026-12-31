//! Reproducible release builds (plan §6.3).
//!
//! `cargo xtask dist --target <triple> [--out <dir>] [--no-auditable]` builds the `corro` binary
//! with the `dist` profile through `cargo auditable` (the dependency list is embedded in the
//! binary) and prints its SHA-256. The build is reproducible: incremental compilation is off,
//! the workspace, target and Cargo home paths are remapped to `/build`, `/target` and `/cargo`,
//! `SOURCE_DATE_EPOCH` is the time of the commit being built, and MSVC links with `/Brepro`.
//!
//! `cargo xtask repro-check --target <triple> [--no-auditable]` builds twice in two separate
//! target directories and fails unless both binaries have the same SHA-256.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::plugins::{hex, target_directory};

/// The package and binary that a release ships.
pub const PRODUCT: &str = "corro";

/// Command-line options of `dist` and `repro-check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Target triple.
    pub target: String,
    /// Build through `cargo auditable`.
    pub auditable: bool,
    /// Where `dist` copies the binary.
    pub out: Option<PathBuf>,
}

impl Options {
    /// Parses `--target <triple> [--out <dir>] [--no-auditable]`.
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        let mut options = Self {
            target: String::new(),
            auditable: true,
            out: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match *arg {
                "--target" => {
                    options.target = args.next().ok_or("--target needs a triple")?.to_string();
                }
                "--out" => {
                    options.out = Some(PathBuf::from(args.next().ok_or("--out needs a path")?));
                }
                "--no-auditable" => options.auditable = false,
                other => return Err(format!("unknown option `{other}`")),
            }
        }
        if options.target.is_empty() {
            return Err("--target <triple> is required".to_owned());
        }
        Ok(options)
    }
}

/// A built release binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// Path of the binary.
    pub binary: PathBuf,
    /// Lowercase hex SHA-256 of the binary.
    pub sha256: String,
}

/// The `--remap-path-prefix` flags and other environment of a reproducible build.
///
/// The flags go into `CARGO_ENCODED_RUSTFLAGS`, so paths with spaces survive. A later remap
/// wins when two prefixes match, so the target directory (often inside the workspace) comes
/// after the workspace.
pub fn reproducible_env(
    root: &Path,
    target_dir: &Path,
    cargo_home: Option<&Path>,
    target: &str,
) -> Vec<(&'static str, String)> {
    let mut flags = vec![remap(root, "/build"), remap(target_dir, "/target")];
    if let Some(home) = cargo_home {
        flags.push(remap(home, "/cargo"));
    }
    if target.ends_with("-windows-msvc") {
        flags.push("-Clink-arg=/Brepro".to_owned());
    }
    vec![
        ("CARGO_INCREMENTAL", "0".to_owned()),
        ("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}")),
    ]
}

fn remap(from: &Path, to: &str) -> String {
    format!("--remap-path-prefix={}={to}", from.display())
}

/// An absolute path without `..` and without the Windows verbatim prefix, as rustc sees it.
pub fn plain_absolute(path: &Path) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(path)
        .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
    let text = canonical.to_string_lossy();
    Ok(match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => canonical,
    })
}

/// Cargo's home directory.
pub fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|home| PathBuf::from(home).join(".cargo"))
        })
}

/// The commit time of `HEAD`, for `SOURCE_DATE_EPOCH` (an existing valid value is kept).
fn source_date_epoch(root: &Path) -> Result<String, String> {
    if let Some(epoch) = std::env::var_os("SOURCE_DATE_EPOCH") {
        let epoch = epoch.to_string_lossy().into_owned();
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "SOURCE_DATE_EPOCH `{epoch}` is not a Unix timestamp"
            ));
        }
        return Ok(epoch);
    }
    let output = Command::new("git")
        .current_dir(root)
        .args(["log", "-1", "--format=%ct"])
        .output()
        .map_err(|error| format!("cannot run git for SOURCE_DATE_EPOCH: {error}"))?;
    let epoch = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() || epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err("cannot read the commit time for SOURCE_DATE_EPOCH".to_owned());
    }
    Ok(epoch)
}

/// Builds the release binary for `options.target` into `target_dir`.
pub fn build(root: &Path, target_dir: &Path, options: &Options) -> Result<Built, String> {
    let root = plain_absolute(root)?;
    fs::create_dir_all(target_dir)
        .map_err(|error| format!("cannot create {}: {error}", target_dir.display()))?;
    let target_dir = plain_absolute(target_dir)?;
    let home = cargo_home().and_then(|home| plain_absolute(&home).ok());
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.current_dir(&root);
    if options.auditable {
        command.arg("auditable");
    }
    command
        .args([
            "build",
            "--profile",
            "dist",
            "--locked",
            "--package",
            PRODUCT,
        ])
        .args([
            "--bin",
            PRODUCT,
            "--target",
            &options.target,
            "--target-dir",
        ])
        .arg(&target_dir)
        .env_remove("RUSTFLAGS")
        .env("SOURCE_DATE_EPOCH", source_date_epoch(&root)?);
    for (name, value) in reproducible_env(&root, &target_dir, home.as_deref(), &options.target) {
        command.env(name, value);
    }
    let status = command
        .status()
        .map_err(|error| format!("cannot run cargo: {error}"))?;
    if !status.success() {
        return Err(format!("the dist build for {} failed", options.target));
    }
    let name = if options.target.contains("-windows-") {
        format!("{PRODUCT}.exe")
    } else {
        PRODUCT.to_owned()
    };
    let binary = target_dir.join(&options.target).join("dist").join(name);
    let bytes =
        fs::read(&binary).map_err(|error| format!("cannot read {}: {error}", binary.display()))?;
    Ok(Built {
        binary,
        sha256: hex(&Sha256::digest(&bytes)),
    })
}

/// `cargo xtask dist`.
pub fn dist(root: &Path, options: &Options) -> Result<Built, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target_dir = target_directory(&cargo, root)?;
    let built = build(root, &target_dir, options)?;
    if let Some(out) = &options.out {
        fs::create_dir_all(out)
            .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
        let name = built
            .binary
            .file_name()
            .ok_or("the binary has no file name")?;
        let copy = out.join(name);
        fs::copy(&built.binary, &copy)
            .map_err(|error| format!("cannot copy to {}: {error}", copy.display()))?;
        return Ok(Built {
            binary: copy,
            sha256: built.sha256,
        });
    }
    Ok(built)
}

/// `cargo xtask repro-check`: two builds in two target directories, one SHA-256.
pub fn repro_check(root: &Path, options: &Options) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let base = target_directory(&cargo, root)?.join("repro");
    let first = build(root, &base.join("a"), options)?;
    let second = build(root, &base.join("b"), options)?;
    if first.sha256 == second.sha256 {
        Ok(first.sha256)
    } else {
        Err(format!(
            "{} is not reproducible: {} has sha256:{}, {} has sha256:{}",
            options.target,
            first.binary.display(),
            first.sha256,
            second.binary.display(),
            second.sha256
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_need_a_target() {
        assert!(Options::parse(&[]).is_err());
        assert!(Options::parse(&["--target"]).is_err());
        assert!(Options::parse(&["--target", "x", "--fast"]).is_err());
        assert_eq!(
            Options::parse(&["--target", "x86_64-unknown-linux-musl", "--no-auditable"]),
            Ok(Options {
                target: "x86_64-unknown-linux-musl".to_owned(),
                auditable: false,
                out: None,
            })
        );
    }

    #[test]
    fn the_environment_remaps_every_build_path() {
        let env = reproducible_env(
            Path::new("/w/my repo"),
            Path::new("/w/my repo/target"),
            Some(Path::new("/home/u/.cargo")),
            "x86_64-pc-windows-msvc",
        );
        let flags = &env
            .iter()
            .find(|(name, _)| *name == "CARGO_ENCODED_RUSTFLAGS")
            .expect("rustflags")
            .1;
        let flags: Vec<&str> = flags.split('\u{1f}').collect();
        assert_eq!(
            flags,
            [
                "--remap-path-prefix=/w/my repo=/build",
                "--remap-path-prefix=/w/my repo/target=/target",
                "--remap-path-prefix=/home/u/.cargo=/cargo",
                "-Clink-arg=/Brepro",
            ]
        );
        assert!(env.contains(&("CARGO_INCREMENTAL", "0".to_owned())));
        let linux = reproducible_env(
            Path::new("/b"),
            Path::new("/t"),
            None,
            "aarch64-unknown-linux-musl",
        );
        assert!(!linux[1].1.contains("Brepro"));
    }
}
