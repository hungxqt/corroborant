//! Deterministic SBOM serial numbers.
//!
//! The serial number is `urn:uuid:` followed by the first 128 bits of the
//! framed SHA-256 of the pre-SBOM serial seed (domain `corro.sbom.serial.v1`),
//! for example `JCS{"engagement":...,"input_manifest_sha256":...,"run":...}`,
//! with the version and variant bits of a UUIDv8 (RFC 9562). Deriving it from a
//! seed fixed before the SBOM exists avoids any cycle with sealing the final
//! run manifest (m16). The same run always gets the same serial number.

use corro_model::framed_sha256;
use corro_model::hash::{domains, to_hex};

/// The UUIDv8 derived from a canonical pre-SBOM serial seed, in lowercase text form.
pub fn uuid(serial_seed: &[u8]) -> String {
    let digest = framed_sha256(domains::SBOM_SERIAL, serial_seed);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = to_hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// The serial number `urn:uuid:<uuid>` of the SBOM of a run.
pub fn serial_number(serial_seed: &[u8]) -> String {
    format!("urn:uuid:{}", uuid(serial_seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers_are_uuidv8_and_deterministic() {
        let serial = serial_number(br#"{"run":"x"}"#);
        assert_eq!(serial, serial_number(br#"{"run":"x"}"#));
        assert_ne!(serial, serial_number(br#"{"run":"y"}"#));
        let text = serial.strip_prefix("urn:uuid:").unwrap();
        let groups: Vec<&str> = text.split('-').collect();
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(groups[2].starts_with('8'), "version nibble of {text}");
        assert!(
            matches!(groups[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'),
            "variant bits of {text}"
        );
        assert!(
            text.bytes()
                .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }
}
