//! Guest binding: exports [`crate::analyze`] as the `static-analyzer` world of
//! `corroborant:static-analysis@0.1.0`. Compiled for `wasm32` only.

// The glue that `wit_bindgen::generate!` and `export!` expand to uses `unsafe` for the
// canonical ABI. This module holds nothing else.
#![allow(unsafe_code)]

wit_bindgen::generate!({
    world: "static-analyzer",
    path: "../corro-plugin-sdk/wit-static",
});

use corro_plugin_sdk as sdk;
use corroborant::static_analysis::types as wit;

struct StaticAnalyzerGuest;

impl Guest for StaticAnalyzerGuest {
    fn analyze(files: Vec<wit::InputFile>) -> Result<wit::StaticOutput, String> {
        let input: Vec<sdk::InputFile> = files
            .into_iter()
            .map(|f| sdk::InputFile {
                path: f.path,
                bytes: f.bytes,
            })
            .collect();
        Ok(to_wit(crate::analyze(&input)))
    }
}

export!(StaticAnalyzerGuest);

fn to_wit(out: sdk::StaticOutput) -> wit::StaticOutput {
    wit::StaticOutput {
        findings: out
            .findings
            .into_iter()
            .map(|f| wit::StaticFinding {
                category: match f.category {
                    sdk::StaticCategory::Sast => wit::Category::Sast,
                    sdk::StaticCategory::Secret => wit::Category::Secret,
                    sdk::StaticCategory::Iac => wit::Category::Iac,
                },
                rule_id: f.rule_id,
                severity: match f.severity {
                    sdk::StaticSeverity::Critical => wit::Severity::Critical,
                    sdk::StaticSeverity::High => wit::Severity::High,
                    sdk::StaticSeverity::Medium => wit::Severity::Medium,
                    sdk::StaticSeverity::Low => wit::Severity::Low,
                },
                path: f.path,
                line: f.line,
                message: f.message,
                fingerprint_sha256: f.fingerprint_sha256,
                redacted_preview: f.redacted_preview,
            })
            .collect(),
        gaps: out
            .gaps
            .into_iter()
            .map(|g| wit::CoverageGap {
                path: g.path,
                reason: match g.reason {
                    sdk::StaticGapReason::BinaryFile => wit::GapReason::BinaryFile,
                    sdk::StaticGapReason::ResourceLimit => wit::GapReason::ResourceLimit,
                    sdk::StaticGapReason::UnsupportedExtension => {
                        wit::GapReason::UnsupportedExtension
                    }
                    sdk::StaticGapReason::InvalidUtf8 => wit::GapReason::InvalidUtf8,
                },
                detail: g.detail,
            })
            .collect(),
        files_scanned: out.files_scanned,
    }
}
