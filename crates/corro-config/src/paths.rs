//! Default locations of the configuration file and the data directory.
//!
//! | OS | Configuration file | Data directory |
//! | --- | --- | --- |
//! | Linux and other Unix | `$XDG_CONFIG_HOME/corroborant/corro.toml` (else `~/.config/…`) | `$XDG_DATA_HOME/corroborant` (else `~/.local/share/…`) |
//! | macOS | `~/Library/Application Support/corroborant/corro.toml` | `~/Library/Application Support/corroborant` |
//! | Windows | `%APPDATA%\corroborant\corro.toml` | `%LOCALAPPDATA%\corroborant` |
//!
//! Only absolute values of these variables are used, as the XDG specification
//! asks; a relative value is ignored.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Directory name under the platform directories.
pub const APP_DIR: &str = "corroborant";
/// Configuration file name.
pub const CONFIG_FILE: &str = "corro.toml";

/// The platform directories of Corroborant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformDirs {
    /// The configuration file.
    pub config_file: PathBuf,
    /// The data directory (store, keys, plugin cache, logs).
    pub data_dir: PathBuf,
}

fn is_absolute_for(os: &str, path: &Path) -> bool {
    if os == std::env::consts::OS {
        path.is_absolute()
    } else if os == "windows" {
        let bytes = path.as_os_str().as_encoded_bytes();
        bytes.starts_with(br"\\")
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'\\' | b'/'))
    } else {
        path.as_os_str().as_encoded_bytes().starts_with(b"/")
    }
}

/// The platform directories for `os` (as in `std::env::consts::OS`), reading
/// environment variables through `var`; `None` when the needed variables are unset.
pub fn platform_dirs(os: &str, var: impl Fn(&str) -> Option<OsString>) -> Option<PlatformDirs> {
    let absolute = |name: &str| {
        var(name)
            .map(PathBuf::from)
            .filter(|path| is_absolute_for(os, path))
    };
    let (config_dir, data_dir) = match os {
        "windows" => (absolute("APPDATA")?, absolute("LOCALAPPDATA")?),
        "macos" => {
            let support = absolute("HOME")?
                .join("Library")
                .join("Application Support");
            (support.clone(), support)
        }
        _ => {
            let home = absolute("HOME");
            let config =
                absolute("XDG_CONFIG_HOME").or_else(|| home.clone().map(|h| h.join(".config")))?;
            let data = absolute("XDG_DATA_HOME")
                .or_else(|| home.map(|h| h.join(".local").join("share")))?;
            (config, data)
        }
    };
    Some(PlatformDirs {
        config_file: config_dir.join(APP_DIR).join(CONFIG_FILE),
        data_dir: data_dir.join(APP_DIR),
    })
}

/// The platform directories of the running process.
pub fn current() -> Option<PlatformDirs> {
    platform_dirs(std::env::consts::OS, |name| std::env::var_os(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn linux_uses_xdg_then_home() {
        let dirs = platform_dirs("linux", env(&[("HOME", "/home/u")])).unwrap();
        assert_eq!(
            dirs.config_file,
            PathBuf::from("/home/u/.config/corroborant/corro.toml")
        );
        assert_eq!(
            dirs.data_dir,
            PathBuf::from("/home/u/.local/share/corroborant")
        );
        let dirs = platform_dirs(
            "linux",
            env(&[
                ("HOME", "/home/u"),
                ("XDG_CONFIG_HOME", "/cfg"),
                ("XDG_DATA_HOME", "rel"),
            ]),
        )
        .unwrap();
        assert_eq!(
            dirs.config_file,
            PathBuf::from("/cfg/corroborant/corro.toml")
        );
        assert_eq!(
            dirs.data_dir,
            PathBuf::from("/home/u/.local/share/corroborant")
        );
    }

    #[test]
    fn missing_variables_give_no_default() {
        assert_eq!(platform_dirs("linux", env(&[])), None);
        assert_eq!(platform_dirs("macos", env(&[("HOME", "relative")])), None);
    }
}
