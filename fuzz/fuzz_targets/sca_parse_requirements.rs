//! Fuzzes the analyzer on one `requirements.txt`: it must never panic or loop.

#![no_main]

use corro_engine_sca::analyze;
use corro_plugin_sdk::InputFile;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = analyze(&[InputFile {
        path: "requirements.txt".to_owned(),
        bytes: data.to_vec(),
    }]);
});
