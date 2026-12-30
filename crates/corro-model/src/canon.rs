//! RFC 8785 (JSON Canonicalization Scheme) encoder owned by Corroborant.
//!
//! Profile `corro-jcs-1`: RFC 8785 restricted to integers in the I-JSON safe
//! range. Non-integer numbers are rejected, so canonical bytes never depend on
//! floating-point formatting. Object members are sorted by their names as
//! UTF-16 code units (RFC 8785, section 3.2.3).

use serde::Serialize;
use serde_json::{Number, Value};

/// Largest integer magnitude allowed in canonical JSON (2^53 - 1).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Maximum nesting depth accepted by the encoder.
pub const MAX_DEPTH: usize = 128;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Errors raised while producing canonical JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonError {
    /// A number with a fraction or an exponent was found.
    #[error("canonical JSON accepts integers only")]
    NonIntegerNumber,
    /// An integer outside the I-JSON safe range was found.
    #[error("integer outside the range -(2^53-1)..=2^53-1")]
    IntegerOutOfRange,
    /// The value nests deeper than 128 levels.
    #[error("value nests deeper than 128 levels")]
    TooDeep,
    /// The value could not be converted to JSON.
    #[error("value cannot be represented as JSON: {0}")]
    NotJson(String),
}

/// Encodes any serialisable value as canonical JSON bytes.
pub fn to_canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonError> {
    let json =
        serde_json::to_value(value).map_err(|error| CanonError::NotJson(error.to_string()))?;
    to_canonical_value_bytes(&json)
}

/// Encodes a JSON value as canonical bytes.
pub fn to_canonical_value_bytes(value: &Value) -> Result<Vec<u8>, CanonError> {
    let mut out = Vec::with_capacity(64);
    write_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CanonError> {
    if depth > MAX_DEPTH {
        return Err(CanonError::TooDeep);
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => write_number(number, out)?,
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (index, (name, member)) in members.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(name, out);
                out.push(b':');
                write_value(member, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_number(number: &Number, out: &mut Vec<u8>) -> Result<(), CanonError> {
    if number.is_f64() {
        return Err(CanonError::NonIntegerNumber);
    }
    match number.as_i64() {
        Some(int) if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&int) => {
            out.extend_from_slice(int.to_string().as_bytes());
            Ok(())
        }
        _ => Err(CanonError::IntegerOutOfRange),
    }
}

fn write_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            control if u32::from(control) < 0x20 => {
                let code = u32::from(control);
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(code >> 4) as usize]);
                out.push(HEX[(code & 0x0f) as usize]);
            }
            other => {
                let mut buffer = [0_u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(value: &Value) -> String {
        String::from_utf8(to_canonical_value_bytes(value).unwrap()).unwrap()
    }

    #[test]
    fn members_are_sorted_and_whitespace_is_removed() {
        let value = json!({"b": 1, "a": [true, null, "x"]});
        assert_eq!(canon(&value), r#"{"a":[true,null,"x"],"b":1}"#);
    }

    #[test]
    fn member_names_sort_by_utf16_code_units() {
        // RFC 8785 section 3.2.3: U+1F600 (surrogate D83D) sorts before U+FB33.
        let value = json!({
            "\u{20ac}": "Euro Sign",
            "\r": "Carriage Return",
            "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\u{1f600}": "Emoji: Grinning Face",
            "\u{80}": "Control",
            "\u{f6}": "Latin Small Letter O With Diaeresis"
        });
        let expected = concat!(
            "{\"\\r\":\"Carriage Return\",",
            "\"1\":\"One\",",
            "\"\u{80}\":\"Control\",",
            "\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",",
            "\"\u{20ac}\":\"Euro Sign\",",
            "\"\u{1f600}\":\"Emoji: Grinning Face\",",
            "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
        assert_eq!(canon(&value), expected);
    }

    #[test]
    fn control_characters_use_lowercase_unicode_escapes() {
        let value = json!("a\u{1}b\"c\\d\u{1f}");
        assert_eq!(canon(&value), "\"a\\u0001b\\\"c\\\\d\\u001f\"");
    }

    #[test]
    fn non_integer_numbers_are_rejected() {
        assert_eq!(
            to_canonical_value_bytes(&json!(1.5)),
            Err(CanonError::NonIntegerNumber)
        );
        assert_eq!(
            to_canonical_value_bytes(&json!(1.0)),
            Err(CanonError::NonIntegerNumber)
        );
    }

    #[test]
    fn integers_outside_the_safe_range_are_rejected() {
        let too_big = json!(9_007_199_254_740_992_i64);
        assert_eq!(
            to_canonical_value_bytes(&too_big),
            Err(CanonError::IntegerOutOfRange)
        );
        assert_eq!(
            canon(&json!(-9_007_199_254_740_991_i64)),
            "-9007199254740991"
        );
    }

    #[test]
    fn serialisable_structs_encode_like_their_json_value() {
        #[derive(Serialize)]
        struct Sample {
            zeta: u32,
            alpha: &'static str,
        }
        let bytes = to_canonical_bytes(&Sample {
            zeta: 7,
            alpha: "x",
        })
        .unwrap();
        assert_eq!(bytes, br#"{"alpha":"x","zeta":7}"#.to_vec());
    }
}
