//! `cargo xtask traceability`: validates `docs/reports/traceability.md` for ID
//! completeness, duplicates, valid statuses, required evidence/rationale columns,
//! and existence of referenced repository paths.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const ALLOWED_STATUSES: &[&str] = &["PASS", "FAIL", "BLOCKED", "NOT RUN", "EXCLUDED"];
const PATH_PREFIXES: &[&str] = &[
    "crates/", "xtask/", "arch/", "docs/", "release/", ".github/",
];

/// Validates the repository's traceability matrix file at `docs/reports/traceability.md`.
pub fn check(root: &Path) -> Result<String, Vec<String>> {
    let path = root.join("docs/reports/traceability.md");
    let text = fs::read_to_string(&path)
        .map_err(|e| vec![format!("cannot read {}: {e}", path.display())])?;
    check_text(root, &text)
}

/// Validates parsed markdown tables in `text` against workspace files rooted at `root`.
pub fn check_text(root: &Path, text: &str) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    let mut caps = Vec::new();
    let mut invs = Vec::new();
    let mut reqs = Vec::new();

    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cols.is_empty() {
            continue;
        }
        let id = cols[0];
        if id == "ID" || id.chars().all(|c| c == '-' || c == ' ') {
            continue;
        }
        let ln = line_no + 1;
        if is_cap_id(id) {
            if cols.len() < 10 {
                errors.push(format!(
                    "line {ln}: capability row {id} has {} cols (expected 10)",
                    cols.len()
                ));
                continue;
            }
            validate_row(
                root,
                ln,
                id,
                cols[3],
                cols[4],
                cols[5],
                cols[6],
                cols[7],
                cols[8],
                cols[9],
                &mut errors,
            );
            caps.push(id.to_owned());
        } else if is_inv_id(id) {
            if cols.len() < 9 {
                errors.push(format!(
                    "line {ln}: invariant row {id} has {} cols (expected 9)",
                    cols.len()
                ));
                continue;
            }
            validate_row(
                root,
                ln,
                id,
                cols[2],
                cols[3],
                cols[4],
                cols[5],
                cols[6],
                cols[7],
                cols[8],
                &mut errors,
            );
            invs.push(id.to_owned());
        } else if is_req_id(id) {
            if cols.len() < 9 {
                errors.push(format!(
                    "line {ln}: requirement row {id} has {} cols (expected 9)",
                    cols.len()
                ));
                continue;
            }
            validate_row(
                root,
                ln,
                id,
                cols[2],
                cols[3],
                cols[4],
                cols[5],
                cols[6],
                cols[7],
                cols[8],
                &mut errors,
            );
            reqs.push(id.to_owned());
        }
    }

    // 1. Capabilities: exactly 26 rows (C1..C25 with C16 split into C16a and C16b).
    let expected_caps: BTreeSet<String> = (1..=25)
        .flat_map(|n| {
            if n == 16 {
                vec!["C16a".to_owned(), "C16b".to_owned()]
            } else {
                vec![format!("C{n}")]
            }
        })
        .collect();
    check_id_set("capability", &caps, &expected_caps, &mut errors);

    // 2. Invariants: 104 base IDs (INV-1..INV-105 minus INV-74), allowing INV-77a + INV-77b.
    let mut expected_invs = BTreeSet::new();
    for n in 1..=105 {
        if n == 74 {
            continue;
        }
        if n == 77 {
            expected_invs.insert("INV-77a".to_owned());
            expected_invs.insert("INV-77b".to_owned());
        } else {
            expected_invs.insert(format!("INV-{n}"));
        }
    }
    // Accept unsplit INV-77 only if neither split row exists (unit tests or older docs).
    let has_77_unsplit = invs.iter().any(|i| i == "INV-77");
    let has_77_split = invs.iter().any(|i| i == "INV-77a" || i == "INV-77b");
    if has_77_unsplit && !has_77_split {
        expected_invs.remove("INV-77a");
        expected_invs.remove("INV-77b");
        expected_invs.insert("INV-77".to_owned());
    }
    check_id_set("invariant", &invs, &expected_invs, &mut errors);

    // 3. Requirements: exactly R-1..R-20.
    let expected_reqs: BTreeSet<String> = (1..=20).map(|n| format!("R-{n}")).collect();
    check_id_set("requirement", &reqs, &expected_reqs, &mut errors);

    if errors.is_empty() {
        Ok(format!(
            "traceability: {} capability rows, {} invariant rows, {} requirement rows valid",
            caps.len(),
            invs.len(),
            reqs.len()
        ))
    } else {
        Err(errors)
    }
}

fn check_id_set(
    label: &str,
    seen_list: &[String],
    expected: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let mut seen = BTreeSet::new();
    for id in seen_list {
        if !seen.insert(id.clone()) {
            errors.push(format!("duplicate {label} ID: {id}"));
        }
    }
    for missing in expected.difference(&seen) {
        errors.push(format!("missing {label} ID: {missing}"));
    }
    for extra in seen.difference(expected) {
        errors.push(format!("unexpected {label} ID: {extra}"));
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_row(
    root: &Path,
    ln: usize,
    id: &str,
    component: &str,
    files: &str,
    mechanism: &str,
    tests: &str,
    status: &str,
    evidence: &str,
    gaps: &str,
    errors: &mut Vec<String>,
) {
    if !ALLOWED_STATUSES.contains(&status) {
        errors.push(format!("line {ln}: {id} has invalid status {status:?}"));
    }
    if component.is_empty() || files.is_empty() || mechanism.is_empty() || tests.is_empty() {
        errors.push(format!("line {ln}: {id} has empty required column(s)"));
    }
    if status == "PASS" && (evidence.is_empty() || evidence == "—" || evidence == "-") {
        errors.push(format!("line {ln}: {id} is PASS without evidence"));
    }
    if status == "EXCLUDED" && (gaps.is_empty() || gaps == "—" || gaps == "-") {
        errors.push(format!("line {ln}: {id} is EXCLUDED without reason"));
    }
    if status == "BLOCKED" && (gaps.is_empty() || gaps == "—" || gaps == "-") {
        errors.push(format!("line {ln}: {id} is BLOCKED without dependency/gap"));
    }
    // Check backticked repository file paths exist on disk.
    for token in extract_backtick_tokens(files) {
        if !PATH_PREFIXES.iter().any(|p| token.starts_with(p)) {
            continue;
        }
        // Skip wildcard crate globs like `crates/corro-store*/`.
        if token.contains('*') {
            continue;
        }
        for expanded in expand_braces(token) {
            let full = root.join(&expanded);
            if !full.exists() {
                errors.push(format!(
                    "line {ln}: {id} references nonexistent path `{expanded}`"
                ));
            }
        }
    }
}

fn extract_backtick_tokens(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

fn expand_braces(pattern: &str) -> Vec<String> {
    let Some(open) = pattern.find('{') else {
        return vec![pattern.to_owned()];
    };
    let Some(rel_close) = pattern[open..].find('}') else {
        return vec![pattern.to_owned()];
    };
    let close = open + rel_close;
    let prefix = &pattern[..open];
    let suffix = &pattern[close + 1..];
    pattern[open + 1..close]
        .split(',')
        .flat_map(|item| expand_braces(&format!("{prefix}{}{suffix}", item.trim())))
        .collect()
}

fn is_cap_id(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix('C') {
        let digits = rest.trim_end_matches(['a', 'b']);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn is_inv_id(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix("INV-") {
        let digits = rest.trim_end_matches(['a', 'b']);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn is_req_id(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix("R-") {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_doc(
        inv77_rows: &str,
        extra_line: &str,
        status_override: &str,
        file_ref: &str,
    ) -> String {
        let mut s = String::new();
        for n in 1..=25 {
            if n == 16 {
                s.push_str("| C16a | g | P3 | c | `Cargo.toml` | m | t | PASS | ev | - |\n");
                s.push_str("| C16b | x | - | None | None | omitted | None | EXCLUDED | doc | out of scope |\n");
            } else {
                s.push_str(&format!(
                    "| C{n} | x | P0 | c | `{file_ref}` | m | t | {status_override} | ev | gap |\n"
                ));
            }
        }
        for n in 1..=105 {
            if n == 74 {
                continue;
            }
            if n == 77 {
                s.push_str(inv77_rows);
            } else {
                s.push_str(&format!(
                    "| INV-{n} | P0 | c | `Cargo.toml` | m | t | PASS | ev | - |\n"
                ));
            }
        }
        for n in 1..=20 {
            s.push_str(&format!(
                "| R-{n} | P0 | c | `Cargo.toml` | m | t | PASS | ev | - |\n"
            ));
        }
        s.push_str(extra_line);
        s
    }

    #[test]
    fn valid_matrix_with_split_inv77_passes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let inv77 = "| INV-77a | P4 | c | `Cargo.toml` | m | t | PASS | ev | - |\n| INV-77b | P0 | c | `Cargo.toml` | m | t | BLOCKED | ev | hardware key |\n";
        let doc = synthetic_doc(inv77, "", "PASS", "crates/corro-model/src/{lib,hash}.rs");
        assert!(check_text(&root, &doc).is_ok());
    }

    #[test]
    fn catches_missing_duplicate_bad_status_and_missing_path() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let inv77 = "| INV-77a | P4 | c | `Cargo.toml` | m | t | PASS | ev | - |\n";
        let dup = "| R-1 | P0 | c | `Cargo.toml` | m | t | PASS | ev | - |\n";
        let doc = synthetic_doc(inv77, dup, "BOGUS", "crates/does-not-exist/nope.rs");
        let errs = check_text(&root, &doc).expect_err("must fail");
        assert!(errs.iter().any(|e| e.contains("INV-77b")), "{errs:?}");
        assert!(
            errs.iter()
                .any(|e| e.contains("duplicate requirement ID: R-1")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("invalid status")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("nonexistent path")),
            "{errs:?}"
        );
    }

    #[test]
    fn catches_pass_without_evidence() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let inv77 = "| INV-77a | P4 | c | `Cargo.toml` | m | t | PASS | — | - |\n| INV-77b | P0 | c | `Cargo.toml` | m | t | BLOCKED | ev | key |\n";
        let doc = synthetic_doc(inv77, "", "PASS", "Cargo.toml");
        let errs = check_text(&root, &doc).expect_err("must fail");
        assert!(
            errs.iter().any(|e| e.contains("PASS without evidence")),
            "{errs:?}"
        );
    }
}
