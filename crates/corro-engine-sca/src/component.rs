//! Guest binding: exports [`crate::analyze`] as the `sca-analyzer` world of
//! `corroborant:sca@0.1.0`. Compiled for `wasm32` only.

// The glue that `wit_bindgen::generate!` and `export!` expand to uses `unsafe` for the
// canonical ABI. This module holds nothing else.
#![allow(unsafe_code)]

wit_bindgen::generate!({
    world: "sca-analyzer",
    path: "../corro-plugin-sdk/wit",
});

use corro_plugin_sdk as sdk;
use corroborant::sca::types as wit;

struct Analyzer;

impl Guest for Analyzer {
    fn analyze(files: Vec<wit::InputFile>) -> Result<wit::AnalyzeOutput, String> {
        let files: Vec<sdk::InputFile> = files
            .into_iter()
            .map(|file| sdk::InputFile {
                path: file.path,
                bytes: file.bytes,
            })
            .collect();
        Ok(output(crate::analyze(&files)))
    }
}

export!(Analyzer);

fn output(output: sdk::AnalyzeOutput) -> wit::AnalyzeOutput {
    wit::AnalyzeOutput {
        components: output.components.into_iter().map(component).collect(),
        edges: output
            .edges
            .into_iter()
            .map(|edge| wit::Edge {
                parent: edge.parent,
                child: edge.child,
            })
            .collect(),
        gaps: output
            .gaps
            .into_iter()
            .map(|gap| wit::CoverageGap {
                path: gap.path,
                reason: gap_reason(gap.reason),
                detail: gap.detail,
            })
            .collect(),
    }
}

fn component(component: sdk::Component) -> wit::Component {
    wit::Component {
        ecosystem: match component.ecosystem {
            sdk::Ecosystem::Cargo => wit::Ecosystem::Cargo,
            sdk::Ecosystem::Npm => wit::Ecosystem::Npm,
            sdk::Ecosystem::Go => wit::Ecosystem::Go,
            sdk::Ecosystem::PyPi => wit::Ecosystem::Pypi,
        },
        name: component.name,
        version: component.version,
        origin: match component.origin {
            sdk::Origin::Registry => wit::Origin::Registry,
            sdk::Origin::Git => wit::Origin::Git,
            sdk::Origin::Path => wit::Origin::Path,
            sdk::Origin::Url => wit::Origin::Url,
        },
        locations: component.locations,
        checksums: component
            .checksums
            .into_iter()
            .map(|checksum| wit::Checksum {
                algorithm: match checksum.algorithm {
                    sdk::HashAlgorithm::Md5 => wit::HashAlgorithm::Md5,
                    sdk::HashAlgorithm::Sha1 => wit::HashAlgorithm::Sha1,
                    sdk::HashAlgorithm::Sha256 => wit::HashAlgorithm::Sha256,
                    sdk::HashAlgorithm::Sha384 => wit::HashAlgorithm::Sha384,
                    sdk::HashAlgorithm::Sha512 => wit::HashAlgorithm::Sha512,
                    sdk::HashAlgorithm::GoH1 => wit::HashAlgorithm::GoH1,
                },
                value: checksum.value,
            })
            .collect(),
        checksum_withheld: component.checksum_withheld,
        lockfiles: component.lockfiles,
    }
}

fn gap_reason(reason: sdk::GapReason) -> wit::GapReason {
    match reason {
        sdk::GapReason::ParseError => wit::GapReason::ParseError,
        sdk::GapReason::UnsupportedFormat => wit::GapReason::UnsupportedFormat,
        sdk::GapReason::MissingLockfile => wit::GapReason::MissingLockfile,
        sdk::GapReason::UnpinnedVersion => wit::GapReason::UnpinnedVersion,
        sdk::GapReason::ResourceLimit => wit::GapReason::ResourceLimit,
    }
}
