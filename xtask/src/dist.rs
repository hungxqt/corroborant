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

/// All product binaries shipped in a release (`R-19`: 3/4 budget).
pub const PRODUCTS: &[&str] = &["corro", "corro-server", "corro-agent"];

/// Default product binary.
pub const PRODUCT: &str = "corro";

/// Command-line options of `dist` and `repro-check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Target triple.
    pub target: String,
    /// Package/binary names to build (defaults to `["corro"]`).
    pub packages: Vec<String>,
    /// Build through `cargo auditable`.
    pub auditable: bool,
    /// Where `dist` copies the binaries.
    pub out: Option<PathBuf>,
}

impl Options {
    /// Parses `--target <triple> [--package <name> | --all-products] [--out <dir>] [--no-auditable]`.
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        let mut options = Self {
            target: String::new(),
            packages: Vec::new(),
            auditable: true,
            out: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match *arg {
                "--target" => {
                    options.target = args.next().ok_or("--target needs a triple")?.to_string();
                }
                "--package" => {
                    let pkg = args.next().ok_or("--package needs a crate name")?;
                    if !PRODUCTS.contains(pkg) {
                        return Err(format!(
                            "unknown product package `{pkg}`; expected one of {PRODUCTS:?}"
                        ));
                    }
                    if !options.packages.iter().any(|p| p == *pkg) {
                        options.packages.push((*pkg).to_owned());
                    }
                }
                "--all-products" => {
                    options.packages = PRODUCTS.iter().map(|s| (*s).to_owned()).collect();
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
        if options.packages.is_empty() {
            options.packages.push(PRODUCT.to_owned());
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

/// Builds the requested release binaries for `options.target` into `target_dir`.
pub fn build_all(root: &Path, target_dir: &Path, options: &Options) -> Result<Vec<Built>, String> {
    let root = plain_absolute(root)?;
    fs::create_dir_all(target_dir)
        .map_err(|error| format!("cannot create {}: {error}", target_dir.display()))?;
    let target_dir = plain_absolute(target_dir)?;
    let home = cargo_home().and_then(|home| plain_absolute(&home).ok());
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut built = Vec::with_capacity(options.packages.len());
    for pkg in &options.packages {
        let mut command = Command::new(&cargo);
        command.current_dir(&root);
        if options.auditable {
            command.arg("auditable");
        }
        command
            .args(["build", "--profile", "dist", "--locked", "--package", pkg])
            .args(["--bin", pkg, "--target", &options.target, "--target-dir"])
            .arg(&target_dir)
            .env_remove("RUSTFLAGS")
            .env("SOURCE_DATE_EPOCH", source_date_epoch(&root)?);
        for (name, value) in reproducible_env(&root, &target_dir, home.as_deref(), &options.target)
        {
            command.env(name, value);
        }
        let status = command
            .status()
            .map_err(|error| format!("cannot run cargo: {error}"))?;
        if !status.success() {
            return Err(format!(
                "the dist build of {pkg} for {} failed",
                options.target
            ));
        }
        let name = if options.target.contains("-windows-") {
            format!("{pkg}.exe")
        } else {
            pkg.clone()
        };
        let binary = target_dir.join(&options.target).join("dist").join(name);
        let bytes = fs::read(&binary)
            .map_err(|error| format!("cannot read {}: {error}", binary.display()))?;
        built.push(Built {
            binary,
            sha256: hex(&Sha256::digest(&bytes)),
        });
    }
    Ok(built)
}

/// Builds the first release binary in `options` for `options.target` into `target_dir`.
pub fn build(root: &Path, target_dir: &Path, options: &Options) -> Result<Built, String> {
    build_all(root, target_dir, options)?
        .into_iter()
        .next()
        .ok_or_else(|| "no product package selected".to_owned())
}

/// `cargo xtask dist` (supports single or `--all-products`).
pub fn dist_all(root: &Path, options: &Options) -> Result<Vec<Built>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target_dir = target_directory(&cargo, root)?;
    let built = build_all(root, &target_dir, options)?;
    if let Some(out) = &options.out {
        fs::create_dir_all(out)
            .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
        let mut copied = Vec::with_capacity(built.len());
        for item in built {
            let name = item
                .binary
                .file_name()
                .ok_or("the binary has no file name")?;
            let copy = out.join(name);
            fs::copy(&item.binary, &copy)
                .map_err(|error| format!("cannot copy to {}: {error}", copy.display()))?;
            copied.push(Built {
                binary: copy,
                sha256: item.sha256,
            });
        }
        return Ok(copied);
    }
    Ok(built)
}

/// `cargo xtask dist`.
pub fn dist(root: &Path, options: &Options) -> Result<Built, String> {
    dist_all(root, options)?
        .into_iter()
        .next()
        .ok_or_else(|| "no product package selected".to_owned())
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
                packages: vec!["corro".to_owned()],
                auditable: false,
                out: None,
            })
        );
        assert_eq!(
            Options::parse(&["--target", "x86_64-unknown-linux-musl", "--all-products"]),
            Ok(Options {
                target: "x86_64-unknown-linux-musl".to_owned(),
                packages: vec![
                    "corro".to_owned(),
                    "corro-server".to_owned(),
                    "corro-agent".to_owned(),
                ],
                auditable: true,
                out: None,
            })
        );
        assert!(
            Options::parse(&["--target", "x86_64-unknown-linux-musl", "--package", "nope"])
                .is_err()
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
