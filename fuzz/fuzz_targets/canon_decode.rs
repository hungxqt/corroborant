//! Strict canonical JSON decoding never panics, and every accepted input is
//! exactly the canonical encoding of the decoded value.

#![no_main]

use corro_model::canon::{to_canonical_value_bytes, value_from_slice_strict};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = value_from_slice_strict(data) {
        match to_canonical_value_bytes(&value) {
            Ok(bytes) => assert_eq!(bytes, data, "accepted input is not canonical"),
            Err(error) => panic!("accepted value does not re-encode: {error}"),
        }
    }
});
