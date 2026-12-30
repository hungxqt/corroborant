//! Decoding helpers whose error messages never quote file content.
//!
//! Parser error texts from TOML and JSON libraries can echo the offending value, and a lockfile
//! value can be a URL with a token in it. Every message here names a position only.

/// UTF-8 text without a leading byte-order mark.
pub(crate) fn utf8(bytes: &[u8]) -> Result<&str, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        format!(
            "not valid UTF-8 at byte {}",
            error.valid_up_to().saturating_add(1)
        )
    })?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

/// 1-based line number of a byte offset.
pub(crate) fn line_of(text: &str, offset: usize) -> usize {
    let end = offset.min(text.len());
    text.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

/// A TOML document as a table.
pub(crate) fn toml_table(bytes: &[u8]) -> Result<toml::Table, String> {
    let text = utf8(bytes)?;
    text.parse::<toml::Table>()
        .map_err(|error| match error.span() {
            Some(span) => format!("invalid TOML at line {}", line_of(text, span.start)),
            None => "invalid TOML".to_owned(),
        })
}

/// A JSON document.
pub(crate) fn json_value(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = utf8(bytes)?;
    serde_json::from_str(text).map_err(|error| {
        format!(
            "invalid JSON at line {}, column {}",
            error.line(),
            error.column()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_name_a_position_and_never_the_content() {
        let secret = "https://user:hunter2@example.com";
        let toml_error =
            toml_table(format!("a = \"ok\"\nb = {secret}\n").as_bytes()).expect_err("invalid TOML");
        assert_eq!(toml_error, "invalid TOML at line 2");
        let json_error =
            json_value(format!("{{\"a\": {secret}}}").as_bytes()).expect_err("invalid JSON");
        assert!(json_error.starts_with("invalid JSON at line 1, column "));
        assert!(!json_error.contains("hunter2"));
    }

    #[test]
    fn a_byte_order_mark_is_ignored() {
        assert_eq!(utf8(b"\xef\xbb\xbf{}"), Ok("{}"));
        assert_eq!(utf8(b"ab\xff"), Err("not valid UTF-8 at byte 3".to_owned()));
    }
}
