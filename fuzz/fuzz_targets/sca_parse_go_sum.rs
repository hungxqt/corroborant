//! Fuzzes the analyzer on one `go.sum` beside a fixed `go.mod`: it must never panic or loop.

#![no_main]

use corro_engine_sca::analyze;
use corro_plugin_sdk::InputFile;
use libfuzzer_sys::fuzz_target;

const GO_MOD: &str = "module example.com/m\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/sys v0.21.0\n\tgolang.org/x/text v0.16.0\n)\n\nreplace golang.org/x/text => example.com/text v0.16.1\n";

fuzz_target!(|data: &[u8]| {
    let _ = analyze(&[
        InputFile {
            path: "go.mod".to_owned(),
            bytes: GO_MOD.as_bytes().to_vec(),
        },
        InputFile {
            path: "go.sum".to_owned(),
            bytes: data.to_vec(),
        },
    ]);
});
