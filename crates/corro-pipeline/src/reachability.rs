//! Ecosystem-bounded local dependency reachability analyzer
//! (`P1.6`, `INV-24..INV-29`, `INV-100`).
//!
//! Negative (`NotReachable`) verdicts are emitted **only** when:
//! 1. the ecosystem is supported (`cargo`, `npm`, `golang`, `pypi`, `INV-28`);
//! 2. analysis completed with zero coverage gaps (`INV-24`, `INV-25`);
//! 3. at least one entry point is present; and
//! 4. zero import/use/require/symbol mentions match the package (`INV-29`).

use corro_model::{
    Digest32, ReachabilityCacheKey, ReachabilityVerdictStatus, UndecidedReason, sha256,
};
use corro_plugin_sdk::InputFile;
use serde::Serialize;

/// Engine version included in every [`ReachabilityCacheKey`].
pub const REACHABILITY_ENGINE_VERSION: &str = "corro-reachability/0.1.0";

/// Result of evaluating one dependency against local source files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReachabilityAnalysis {
    /// Complete canonical cache key digest.
    pub cache_key_sha256: Digest32,
    /// Conservative reachability status.
    pub status: ReachabilityVerdictStatus,
    /// Machine-readable reason when status is `Undecided`.
    pub undecided_reason: Option<UndecidedReason>,
    /// Files where the package or symbol was referenced.
    pub matched_files: Vec<String>,
    /// Analyzer engine version.
    pub engine_version: &'static str,
}

fn supported_ecosystem(eco: &str) -> bool {
    matches!(eco, "cargo" | "npm" | "golang" | "pypi")
}

/// Computes the deterministic SHA-256 hash over a sorted slice of input files.
pub fn compute_source_tree_sha256(files: &[InputFile]) -> Digest32 {
    let mut ordered: Vec<&InputFile> = files.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    let mut acc = Vec::new();
    for f in ordered {
        acc.extend_from_slice(f.path.as_bytes());
        acc.push(0);
        acc.extend_from_slice(sha256(&f.bytes).as_bytes());
        acc.push(b'\n');
    }
    sha256(&acc)
}

fn package_import_patterns(ecosystem: &str, package_name: &str) -> Vec<String> {
    let ident = package_name.replace('-', "_");
    match ecosystem {
        "cargo" => vec![
            format!("use {ident}::"),
            format!("use {ident};"),
            format!("{ident}::"),
            format!("extern crate {ident}"),
        ],
        "npm" => vec![
            format!("from '{package_name}'"),
            format!("from \"{package_name}\""),
            format!("from '{package_name}/"),
            format!("from \"{package_name}/"),
            format!("require('{package_name}')"),
            format!("require(\"{package_name}\")"),
            format!("require('{package_name}/"),
            format!("require(\"{package_name}/"),
        ],
        "golang" => vec![format!("\"{package_name}\""), format!("\"{package_name}/")],
        "pypi" => vec![
            format!("import {ident}"),
            format!("from {ident} "),
            format!("from {ident}."),
        ],
        _ => Vec::new(),
    }
}

fn file_matches_ecosystem(ecosystem: &str, path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    match ecosystem {
        "cargo" => lower.ends_with(".rs"),
        "npm" => {
            lower.ends_with(".js")
                || lower.ends_with(".ts")
                || lower.ends_with(".tsx")
                || lower.ends_with(".jsx")
                || lower.ends_with(".mjs")
                || lower.ends_with(".cjs")
        }
        "golang" => lower.ends_with(".go"),
        "pypi" => lower.ends_with(".py"),
        _ => false,
    }
}

/// Evaluates local dependency reachability strictly following `INV-24..INV-29`.
pub fn analyze_reachability(
    purl: &str,
    ecosystem: &str,
    package_name: &str,
    version: &str,
    entry_points: &[String],
    files: &[InputFile],
    coverage_complete: bool,
) -> ReachabilityAnalysis {
    let tree_hash = compute_source_tree_sha256(files);
    let cache_key = ReachabilityCacheKey {
        purl: purl.to_owned(),
        version: version.to_owned(),
        ecosystem: ecosystem.to_owned(),
        source_tree_sha256: tree_hash,
        entry_points: entry_points.to_vec(),
        engine_version: REACHABILITY_ENGINE_VERSION.to_owned(),
    };
    let cache_key_sha256 = cache_key.digest().unwrap_or(tree_hash);

    if !supported_ecosystem(ecosystem) {
        return ReachabilityAnalysis {
            cache_key_sha256,
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::UnsupportedEcosystem),
            matched_files: Vec::new(),
            engine_version: REACHABILITY_ENGINE_VERSION,
        };
    }
    if !coverage_complete {
        return ReachabilityAnalysis {
            cache_key_sha256,
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::IncompleteCoverage),
            matched_files: Vec::new(),
            engine_version: REACHABILITY_ENGINE_VERSION,
        };
    }
    if entry_points.is_empty() {
        return ReachabilityAnalysis {
            cache_key_sha256,
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::MissingEntryPoints),
            matched_files: Vec::new(),
            engine_version: REACHABILITY_ENGINE_VERSION,
        };
    }

    let patterns = package_import_patterns(ecosystem, package_name);
    let ident = package_name.replace('-', "_");
    let mut matched_files = Vec::new();
    let mut saw_direct_import = false;
    let mut saw_symbol_mention = false;
    let mut saw_parse_error = false;
    let mut saw_dynamic = false;

    for f in files {
        if !file_matches_ecosystem(ecosystem, &f.path) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&f.bytes) else {
            saw_parse_error = true;
            continue;
        };
        if (ecosystem == "npm" && text.contains("import("))
            || (ecosystem == "pypi"
                && (text.contains("importlib.import_module") || text.contains("__import__")))
        {
            saw_dynamic = true;
        }
        if patterns.iter().any(|pat| text.contains(pat.as_str())) {
            saw_direct_import = true;
            matched_files.push(f.path.clone());
        } else if text.contains(&ident) || text.contains(package_name) {
            // INV-29: any symbol mention blocks a negative verdict!
            saw_symbol_mention = true;
            matched_files.push(f.path.clone());
        }
    }
    matched_files.sort();
    matched_files.dedup();

    if saw_parse_error {
        return ReachabilityAnalysis {
            cache_key_sha256,
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::ParseError),
            matched_files,
            engine_version: REACHABILITY_ENGINE_VERSION,
        };
    }
    if !matched_files.is_empty() {
        if !saw_direct_import && saw_symbol_mention {
            // Mentioned across one or more files without direct import syntax: conservatively undecided (INV-29).
            return ReachabilityAnalysis {
                cache_key_sha256,
                status: ReachabilityVerdictStatus::Undecided,
                undecided_reason: Some(UndecidedReason::SymbolMentionedNoCallGraph),
                matched_files,
                engine_version: REACHABILITY_ENGINE_VERSION,
            };
        }
        return ReachabilityAnalysis {
            cache_key_sha256,
            status: ReachabilityVerdictStatus::Reachable,
            undecided_reason: None,
            matched_files,
            engine_version: REACHABILITY_ENGINE_VERSION,
        };
    }
    if saw_dynamic {
        return ReachabilityAnalysis {
            cache_key_sha256,
            status: ReachabilityVerdictStatus::Undecided,
            undecided_reason: Some(UndecidedReason::DynamicDispatch),
            matched_files: Vec::new(),
            engine_version: REACHABILITY_ENGINE_VERSION,
        };
    }

    ReachabilityAnalysis {
        cache_key_sha256,
        status: ReachabilityVerdictStatus::NotReachable,
        undecided_reason: None,
        matched_files: Vec::new(),
        engine_version: REACHABILITY_ENGINE_VERSION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_complete_evidence_and_symbol_mention_blocking() {
        let files = vec![InputFile {
            path: "src/main.rs".to_owned(),
            bytes: b"fn main() { println!(\"hello\"); }\n".to_vec(),
        }];
        let ep = vec!["src/main.rs".to_owned()];

        // Complete evidence + supported ecosystem + zero mentions -> NotReachable.
        let neg = analyze_reachability(
            "pkg:cargo/unused@1.0.0",
            "cargo",
            "unused",
            "1.0.0",
            &ep,
            &files,
            true,
        );
        assert_eq!(neg.status, ReachabilityVerdictStatus::NotReachable);

        // Incomplete coverage blocks NotReachable (INV-24).
        let inc = analyze_reachability(
            "pkg:cargo/unused@1.0.0",
            "cargo",
            "unused",
            "1.0.0",
            &ep,
            &files,
            false,
        );
        assert_eq!(inc.status, ReachabilityVerdictStatus::Undecided);
        assert_eq!(
            inc.undecided_reason,
            Some(UndecidedReason::IncompleteCoverage)
        );

        // Unsupported ecosystem blocks NotReachable (INV-28).
        let unsup = analyze_reachability(
            "pkg:maven/org.x/y@1.0.0",
            "maven",
            "y",
            "1.0.0",
            &ep,
            &files,
            true,
        );
        assert_eq!(unsup.status, ReachabilityVerdictStatus::Undecided);
        assert_eq!(
            unsup.undecided_reason,
            Some(UndecidedReason::UnsupportedEcosystem)
        );

        // Missing entry points blocks NotReachable.
        let no_ep = analyze_reachability(
            "pkg:cargo/unused@1.0.0",
            "cargo",
            "unused",
            "1.0.0",
            &[],
            &files,
            true,
        );
        assert_eq!(no_ep.status, ReachabilityVerdictStatus::Undecided);
        assert_eq!(
            no_ep.undecided_reason,
            Some(UndecidedReason::MissingEntryPoints)
        );

        // Symbol mention without direct import blocks NotReachable (INV-29).
        let mention = vec![InputFile {
            path: "src/main.rs".to_owned(),
            bytes: b"// helper references foo_pkg symbol\nfn main() {}\n".to_vec(),
        }];
        let blocked = analyze_reachability(
            "pkg:cargo/foo-pkg@1.0.0",
            "cargo",
            "foo-pkg",
            "1.0.0",
            &ep,
            &mention,
            true,
        );
        assert_ne!(blocked.status, ReachabilityVerdictStatus::NotReachable);
        assert_eq!(
            blocked.undecided_reason,
            Some(UndecidedReason::SymbolMentionedNoCallGraph)
        );
        // Multiple files with symbol mentions and no direct import must stay Undecided (INV-29).
        let multi_mention = vec![
            InputFile {
                path: "src/main.rs".to_owned(),
                bytes: b"// helper references foo_pkg symbol\nfn main() {}\n".to_vec(),
            },
            InputFile {
                path: "src/lib.rs".to_owned(),
                bytes: b"// another mention of foo-pkg\n".to_vec(),
            },
        ];
        let multi_blocked = analyze_reachability(
            "pkg:cargo/foo-pkg@1.0.0",
            "cargo",
            "foo-pkg",
            "1.0.0",
            &ep,
            &multi_mention,
            true,
        );
        assert_eq!(multi_blocked.status, ReachabilityVerdictStatus::Undecided);
        assert_eq!(
            multi_blocked.undecided_reason,
            Some(UndecidedReason::SymbolMentionedNoCallGraph)
        );
        assert_eq!(multi_blocked.matched_files.len(), 2);

        // Cache key changes when entry points or source bytes change (INV-26 / INV-100).
        let ep2 = vec!["src/lib.rs".to_owned()];
        let diff_ep = analyze_reachability(
            "pkg:cargo/unused@1.0.0",
            "cargo",
            "unused",
            "1.0.0",
            &ep2,
            &files,
            true,
        );
        assert_ne!(neg.cache_key_sha256, diff_ep.cache_key_sha256);
    }
}
