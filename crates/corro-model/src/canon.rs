//! RFC 8785 (JSON Canonicalization Scheme) encoder and strict decoder owned by Corroborant.
//!
//! Profile `corro-jcs-1`: RFC 8785 restricted to integers in the I-JSON safe
//! range. Non-integer numbers are rejected, so canonical bytes never depend on
//! floating-point formatting. Object members are sorted by their names as
//! UTF-16 code units (RFC 8785, section 3.2.3).
//!
//! The strict decoder ([`value_from_slice_strict`], [`from_slice_strict`])
//! accepts exactly the bytes the encoder produces: no byte-order mark, no
//! whitespace, no duplicate or unsorted member names, no escapes other than
//! the canonical ones, integers only. Decoding then encoding gives the input
//! back byte for byte.

use std::cmp::Ordering;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};

/// Largest integer magnitude allowed in canonical JSON (2^53 - 1).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Maximum nesting depth accepted by the encoder and the strict decoder.
pub const MAX_DEPTH: usize = 128;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Errors raised while producing or strictly decoding canonical JSON.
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
    /// The input starts with a UTF-8 byte-order mark.
    #[error("canonical JSON must not start with a byte-order mark")]
    ByteOrderMark,
    /// An object repeats a member name.
    #[error("duplicate member name {0:?}")]
    DuplicateKey(String),
    /// The input is JSON but not in canonical form.
    #[error("JSON is not canonical at byte {offset}")]
    NotCanonical {
        /// Byte offset of the first non-canonical byte.
        offset: usize,
    },
    /// The input is not valid JSON.
    #[error("invalid JSON at byte {offset}")]
    Syntax {
        /// Byte offset of the first invalid byte.
        offset: usize,
    },
    /// The canonical value does not match the expected record type.
    #[error("canonical JSON does not match the record type: {0}")]
    Schema(String),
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

/// Strictly decodes canonical JSON into a value.
///
/// Accepts only the exact bytes [`to_canonical_value_bytes`] produces for the
/// returned value.
pub fn value_from_slice_strict(bytes: &[u8]) -> Result<Value, CanonError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(CanonError::ByteOrderMark);
    }
    if let Err(error) = std::str::from_utf8(bytes) {
        return Err(CanonError::Syntax {
            offset: error.valid_up_to(),
        });
    }
    let mut parser = StrictParser { bytes, pos: 0 };
    let value = parser.value(0)?;
    if parser.pos != bytes.len() {
        return Err(parser.unexpected());
    }
    // Defence in depth: the grammar above admits only canonical text.
    if to_canonical_value_bytes(&value)? != bytes {
        return Err(CanonError::NotCanonical { offset: 0 });
    }
    Ok(value)
}

/// Strictly decodes canonical JSON into a record type.
///
/// The decoded record is encoded again and must give the input back byte for
/// byte, so a record whose serde form normalises a field (a lenient duration
/// or package URL, an absent optional field written back as `null`, an unknown
/// field that is dropped) is rejected as [`CanonError::NotCanonical`].
pub fn from_slice_strict<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T, CanonError> {
    let value = value_from_slice_strict(bytes)?;
    let record: T =
        serde_json::from_value(value).map_err(|error| CanonError::Schema(error.to_string()))?;
    let encoded = to_canonical_bytes(&record)?;
    if encoded != bytes {
        let offset = encoded
            .iter()
            .zip(bytes)
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| encoded.len().min(bytes.len()));
        return Err(CanonError::NotCanonical { offset });
    }
    Ok(record)
}

/// Recursive-descent parser for the canonical subset of JSON.
struct StrictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl StrictParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Error for the byte at the cursor: whitespace is valid JSON but not canonical.
    fn unexpected(&self) -> CanonError {
        match self.peek() {
            Some(b' ' | b'\t' | b'\n' | b'\r') => CanonError::NotCanonical { offset: self.pos },
            _ => CanonError::Syntax { offset: self.pos },
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), CanonError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }

    fn literal(&mut self, text: &[u8], value: Value) -> Result<Value, CanonError> {
        if self.bytes[self.pos..].starts_with(text) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err(CanonError::Syntax { offset: self.pos })
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, CanonError> {
        if depth > MAX_DEPTH {
            return Err(CanonError::TooDeep);
        }
        match self.peek() {
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            _ => Err(self.unexpected()),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, CanonError> {
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.unexpected()),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, CanonError> {
        self.pos += 1;
        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        let mut previous: Option<String> = None;
        loop {
            let key_offset = self.pos;
            if self.peek() != Some(b'"') {
                return Err(self.unexpected());
            }
            let key = self.string()?;
            if map.contains_key(&key) {
                return Err(CanonError::DuplicateKey(key));
            }
            if let Some(previous) = &previous
                && previous.encode_utf16().cmp(key.encode_utf16()) != Ordering::Less
            {
                return Err(CanonError::NotCanonical { offset: key_offset });
            }
            self.expect(b':')?;
            let member = self.value(depth + 1)?;
            map.insert(key.clone(), member);
            previous = Some(key);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(self.unexpected()),
            }
        }
    }

    fn number(&mut self) -> Result<Value, CanonError> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let digits = &self.bytes[digits_start..self.pos];
        if digits.is_empty() {
            return Err(CanonError::Syntax { offset: self.pos });
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(CanonError::Syntax {
                offset: digits_start,
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(CanonError::NonIntegerNumber);
        }
        if negative && digits == b"0" {
            return Err(CanonError::NotCanonical { offset: start });
        }
        let mut magnitude: i64 = 0;
        for &digit in digits {
            magnitude = magnitude
                .checked_mul(10)
                .and_then(|m| m.checked_add(i64::from(digit - b'0')))
                .filter(|m| *m <= MAX_SAFE_INTEGER)
                .ok_or(CanonError::IntegerOutOfRange)?;
        }
        let value = if negative { -magnitude } else { magnitude };
        Ok(Value::Number(Number::from(value)))
    }

    fn string(&mut self) -> Result<String, CanonError> {
        let start = self.pos;
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(CanonError::Syntax { offset: self.pos });
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => out.push(self.escape()?),
                control if control < 0x20 => {
                    return Err(CanonError::Syntax { offset: self.pos });
                }
                other => {
                    out.push(other);
                    self.pos += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| CanonError::Syntax { offset: start })
    }

    /// Decodes one escape sequence at the cursor; only canonical escapes are accepted.
    fn escape(&mut self) -> Result<u8, CanonError> {
        let offset = self.pos;
        let decoded = match self.bytes.get(offset + 1) {
            Some(b'"') => b'"',
            Some(b'\\') => b'\\',
            Some(b'b') => 0x08,
            Some(b'f') => 0x0c,
            Some(b'n') => b'\n',
            Some(b'r') => b'\r',
            Some(b't') => b'\t',
            Some(b'/') => return Err(CanonError::NotCanonical { offset }),
            Some(b'u') => {
                let hex = self
                    .bytes
                    .get(offset + 2..offset + 6)
                    .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
                    .ok_or(CanonError::Syntax { offset })?;
                let lower_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
                let short_control = hex[0] == b'0'
                    && hex[1] == b'0'
                    && matches!(hex[2], b'0' | b'1')
                    && lower_hex(hex[3]);
                if !short_control {
                    return Err(CanonError::NotCanonical { offset });
                }
                let low = match hex[3] {
                    digit @ b'0'..=b'9' => digit - b'0',
                    letter => letter - b'a' + 10,
                };
                let code = ((hex[2] - b'0') << 4) | low;
                if matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d) {
                    return Err(CanonError::NotCanonical { offset });
                }
                self.pos += 6;
                return Ok(code);
            }
            _ => return Err(CanonError::Syntax { offset }),
        };
        self.pos += 2;
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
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

    fn strict(text: &[u8]) -> Result<Value, CanonError> {
        value_from_slice_strict(text)
    }

    #[test]
    fn strict_decoder_accepts_canonical_text() {
        let samples: [&[u8]; 8] = [
            b"null",
            b"-9007199254740991",
            br#""a\u0001b\"c\\d\n\u001f""#,
            "{\"\\r\":1,\"1\":[],\"\u{e9}\":{},\"\u{20ac}\":true}".as_bytes(),
            "{\"\u{80}\":0,\"\u{1f600}\":1,\"\u{fb33}\":2}".as_bytes(),
            br#"[null,true,false,0,-1,"",[[]],{"a":{"b":[1]}}]"#,
            "\"\u{7f}\u{2028}\"".as_bytes(),
            br#"{}"#,
        ];
        for sample in samples {
            let value = strict(sample).unwrap_or_else(|e| panic!("{e}: {sample:?}"));
            assert_eq!(to_canonical_value_bytes(&value).unwrap(), sample);
        }
    }

    #[test]
    fn strict_decoder_rejects_non_canonical_input() {
        let cases: [(&[u8], CanonError); 22] = [
            (b"\xef\xbb\xbf{}", CanonError::ByteOrderMark),
            (b" {}", CanonError::NotCanonical { offset: 0 }),
            (b"{} ", CanonError::NotCanonical { offset: 2 }),
            (br#"{"a": 1}"#, CanonError::NotCanonical { offset: 5 }),
            (br#"{"a":1,"a":1}"#, CanonError::DuplicateKey("a".into())),
            (br#"{"b":1,"a":2}"#, CanonError::NotCanonical { offset: 7 }),
            (b"1.5", CanonError::NonIntegerNumber),
            (b"1.0", CanonError::NonIntegerNumber),
            (b"1e3", CanonError::NonIntegerNumber),
            (b"-0", CanonError::NotCanonical { offset: 0 }),
            (b"01", CanonError::Syntax { offset: 0 }),
            (b"9007199254740992", CanonError::IntegerOutOfRange),
            (b"-99999999999999999999999", CanonError::IntegerOutOfRange),
            (br#""a\/b""#, CanonError::NotCanonical { offset: 2 }),
            (br#""\u0041""#, CanonError::NotCanonical { offset: 1 }),
            (br#""\u001F""#, CanonError::NotCanonical { offset: 1 }),
            (br#""\u000a""#, CanonError::NotCanonical { offset: 1 }),
            (br#""\x""#, CanonError::Syntax { offset: 1 }),
            (b"\"a\x01\"", CanonError::Syntax { offset: 2 }),
            (b"\"\xff\"", CanonError::Syntax { offset: 1 }),
            (b"[1]x", CanonError::Syntax { offset: 3 }),
            (b"", CanonError::Syntax { offset: 0 }),
        ];
        for (input, expected) in cases {
            assert_eq!(strict(input), Err(expected), "{input:?}");
        }
        let truncated: [&[u8]; 6] = [b"[1,", b"{\"a\"", b"{\"a\":", b"\"abc", b"tru", b"-"];
        for input in truncated {
            assert!(
                matches!(strict(input), Err(CanonError::Syntax { .. })),
                "{input:?}"
            );
        }
    }

    #[test]
    fn encoder_and_decoder_share_the_depth_limit() {
        let nested = |levels: usize| {
            let mut value = json!([]);
            for _ in 1..levels {
                value = Value::Array(vec![value]);
            }
            value
        };
        let deepest = nested(MAX_DEPTH + 1);
        let bytes = to_canonical_value_bytes(&deepest).unwrap();
        assert_eq!(strict(&bytes).unwrap(), deepest);
        assert_eq!(
            to_canonical_value_bytes(&nested(MAX_DEPTH + 2)),
            Err(CanonError::TooDeep)
        );
        let too_deep = [b"[".repeat(MAX_DEPTH + 2), b"]".repeat(MAX_DEPTH + 2)].concat();
        assert_eq!(strict(&too_deep), Err(CanonError::TooDeep));
    }

    #[test]
    fn typed_strict_decoding_reports_schema_mismatches() {
        #[derive(Debug, PartialEq, Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Record {
            alpha: String,
            zeta: u32,
        }
        let record: Record = from_slice_strict(br#"{"alpha":"x","zeta":7}"#).unwrap();
        assert_eq!(
            record,
            Record {
                alpha: "x".into(),
                zeta: 7
            }
        );
        assert!(matches!(
            from_slice_strict::<Record>(br#"{"alpha":"x","extra":1,"zeta":7}"#),
            Err(CanonError::Schema(_))
        ));
        assert!(matches!(
            from_slice_strict::<Record>(br#"{"zeta":7,"alpha":"x"}"#),
            Err(CanonError::NotCanonical { .. })
        ));
    }

    /// A record whose fields normalise when deserialised (plan M1 1.1, INV-99).
    #[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        keep: crate::duration::CanonDuration,
        component: crate::purl::Purl,
        note: Option<String>,
    }

    #[test]
    fn typed_strict_decoding_rejects_records_that_do_not_re_encode() {
        let canonical = br#"{"component":"pkg:npm/%40a/b@1","keep":"P30D","note":null}"#;
        let policy: Policy = from_slice_strict(canonical).unwrap();
        assert_eq!(to_canonical_bytes(&policy).unwrap(), canonical);
        let lenient: [(&[u8], usize); 4] = [
            // `PT720H` is the same duration as `P30D`.
            (
                br#"{"component":"pkg:npm/%40a/b@1","keep":"PT720H","note":null}"#,
                41,
            ),
            // The npm scope must be written `%40`.
            (
                br#"{"component":"pkg:npm/@a/b@1","keep":"P30D","note":null}"#,
                22,
            ),
            // PyPI names are normalised (PEP 503).
            (
                br#"{"component":"pkg:pypi/Django_REST@3.0","keep":"P30D","note":null}"#,
                23,
            ),
            // An absent optional field is written back as `null`.
            (br#"{"component":"pkg:npm/%40a/b@1","keep":"P30D"}"#, 45),
        ];
        for (input, offset) in lenient {
            assert_eq!(
                from_slice_strict::<Policy>(input),
                Err(CanonError::NotCanonical { offset }),
                "{}",
                String::from_utf8_lossy(input)
            );
        }
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).prop_map(|n| Value::Number(n.into())),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 64, 8, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
                prop::collection::btree_map(any::<String>(), inner, 0..8)
                    .prop_map(|members| Value::Object(members.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn encode_decode_encode_is_encode(value in arb_value()) {
            let bytes = to_canonical_value_bytes(&value).unwrap();
            let decoded = value_from_slice_strict(&bytes).unwrap();
            prop_assert_eq!(&decoded, &value);
            prop_assert_eq!(to_canonical_value_bytes(&decoded).unwrap(), bytes);
        }

        #[test]
        fn every_accepted_input_is_canonical(
            value in arb_value(),
            position in any::<prop::sample::Index>(),
            replacement in any::<u8>(),
        ) {
            let mut bytes = to_canonical_value_bytes(&value).unwrap();
            let index = position.index(bytes.len());
            bytes[index] = replacement;
            if let Ok(decoded) = value_from_slice_strict(&bytes) {
                prop_assert_eq!(to_canonical_value_bytes(&decoded).unwrap(), bytes);
            }
        }

        #[test]
        fn arbitrary_bytes_never_decode_to_non_canonical_values(
            bytes in prop::collection::vec(any::<u8>(), 0..32),
        ) {
            if let Ok(decoded) = value_from_slice_strict(&bytes) {
                prop_assert_eq!(to_canonical_value_bytes(&decoded).unwrap(), bytes);
            }
        }

        #[test]
        fn typed_records_round_trip_and_reject_every_other_spelling(
            policy in arb_policy(),
            position in any::<prop::sample::Index>(),
            replacement in any::<u8>(),
        ) {
            let bytes = to_canonical_bytes(&policy).unwrap();
            prop_assert_eq!(from_slice_strict::<Policy>(&bytes).unwrap(), policy);
            let mut mutated = bytes.clone();
            let index = position.index(mutated.len());
            mutated[index] = replacement;
            if let Ok(decoded) = from_slice_strict::<Policy>(&mutated) {
                prop_assert_eq!(to_canonical_bytes(&decoded).unwrap(), mutated);
            }
        }
    }

    fn arb_policy() -> impl Strategy<Value = Policy> {
        use crate::ecosystem::Ecosystem;
        let component = prop_oneof![
            "[A-Za-z0-9_-]{1,8}".prop_map(|n| (Ecosystem::Cargo, n)),
            "[A-Za-z0-9._-]{1,8}".prop_map(|n| (Ecosystem::PyPi, n)),
            ("[a-z0-9]{1,6}", "[A-Za-z0-9.-]{1,6}")
                .prop_map(|(s, n)| (Ecosystem::Npm, format!("@{s}/{n}"))),
            prop::collection::vec("[A-Za-z0-9.]{1,6}", 1..4)
                .prop_map(|s| (Ecosystem::Go, s.join("/"))),
        ];
        (
            0..=crate::duration::CanonDuration::MAX_SECONDS,
            component,
            "[A-Za-z0-9.+-]{1,8}",
            proptest::option::of(any::<String>()),
        )
            .prop_map(|(seconds, (ecosystem, package), version, note)| Policy {
                keep: crate::duration::CanonDuration::from_seconds(seconds)
                    .unwrap_or(crate::duration::CanonDuration::ZERO),
                component: crate::purl::Purl::new(ecosystem, &package, Some(&version))
                    .unwrap_or_else(|_| {
                        crate::purl::Purl::new(Ecosystem::Cargo, "fallback", None).unwrap()
                    }),
                note,
            })
    }
}
