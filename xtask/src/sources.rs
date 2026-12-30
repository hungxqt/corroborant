//! Source lint (`cargo xtask lint-sources`, plan §6.2): product crates never
//! resolve names, open sockets or spawn processes (INV-3, INV-11), and only the
//! gate mints permits (INV-96). Comment lines are ignored.

use std::fs;
use std::path::Path;

/// Text that must not appear in product sources, with the rule it enforces.
pub const FORBIDDEN: &[(&str, &str)] = &[
    (
        "process::Command",
        "INV-11: product crates spawn no processes",
    ),
    ("to_socket_addrs", "INV-3: no name resolution"),
    ("lookup_host", "INV-3: no name resolution"),
    ("TcpStream", "INV-3: no direct sockets"),
    ("UdpSocket", "INV-3: no direct sockets"),
];

/// The only file that may call `Permit::new(`.
pub const PERMIT_MINTER: &str = "crates/corro-kernel/src/gate.rs";

/// Checks one source file given its path relative to the workspace root.
pub fn check_file(relative: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        for (needle, rule) in FORBIDDEN {
            if code.contains(needle) {
                problems.push(format!("{relative}:{}: `{needle}` ({rule})", number + 1));
            }
        }
        if code.contains("Permit::new(") && relative != PERMIT_MINTER {
            problems.push(format!(
                "{relative}:{}: `Permit::new(` outside {PERMIT_MINTER} (INV-96)",
                number + 1
            ));
        }
    }
    problems
}

fn walk(root: &Path, dir: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk(root, &path, problems)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            problems.extend(check_file(&relative, &text));
        }
    }
    Ok(())
}

/// Checks `crates/*/src/**/*.rs`.
pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let crates = root.join("crates");
    let mut problems = Vec::new();
    let mut members: Vec<_> = fs::read_dir(&crates)
        .map_err(|e| format!("{}: {e}", crates.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("src"))
        .filter(|src| src.is_dir())
        .collect();
    members.sort();
    for src in members {
        walk(root, &src, &mut problems)?;
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_calls_are_reported_and_comments_ignored() {
        let text = "use std::process::Command;\n// TcpStream in a comment\nlet s = TcpStream::connect(a);\n";
        let problems = check_file("crates/x/src/lib.rs", text);
        assert_eq!(problems.len(), 2);
        assert!(problems[0].starts_with("crates/x/src/lib.rs:1:"));
        assert!(problems[1].starts_with("crates/x/src/lib.rs:3:"));
    }

    #[test]
    fn only_the_gate_mints_permits() {
        let call = "Ok(Permit::new(a, b, c, d))\n";
        assert!(check_file(PERMIT_MINTER, call).is_empty());
        assert_eq!(
            check_file("crates/corro-pipeline/src/lib.rs", call).len(),
            1
        );
        assert!(check_file("crates/x/src/lib.rs", "/// Permit::new(x)\n").is_empty());
    }
}
