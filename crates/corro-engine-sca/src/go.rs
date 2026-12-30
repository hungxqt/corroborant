//! `go.mod` with the `go.sum` beside it.
//!
//! `go.mod` lists the selected version of every required module; `go.sum` supplies their
//! checksums. A `replace` directive moves both the identity and the checksum to the
//! replacement: a module replacement is reported under the replacement's path and version,
//! a directory replacement as a local component without version or checksum.

use std::collections::{BTreeMap, BTreeSet};

use corro_plugin_sdk::{Checksum, Ecosystem, GapReason, Origin};

use crate::checksum;
use crate::inventory::{LockResult, Occurrence};
use crate::redact;

struct Require {
    path: String,
    version: String,
    indirect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Replacement {
    Module { path: String, version: String },
    Directory(String),
}

#[derive(Default)]
struct GoMod {
    module: Option<String>,
    requires: Vec<Require>,
    /// Keyed by the replaced path and, for a version-specific replacement, its version.
    replaces: BTreeMap<(String, Option<String>), Replacement>,
}

/// Parses `go.mod` and, when present, the `go.sum` beside it.
pub(crate) fn parse(mod_path: &str, mod_bytes: &[u8], sum: Option<(&str, &[u8])>) -> LockResult {
    let mut result = LockResult::default();
    let text = match crate::text::utf8(mod_bytes) {
        Ok(text) => text,
        Err(detail) => return LockResult::failed(mod_path, GapReason::ParseError, detail),
    };
    let go_mod = parse_go_mod(mod_path, text, &mut result);
    let sums = sum.map(|(sum_path, sum_bytes)| parse_go_sum(sum_path, sum_bytes, &mut result));

    let main = go_mod.module.as_ref().map(|module| {
        result.push(Occurrence::new(
            Ecosystem::Go,
            module.clone(),
            None,
            Origin::Path,
            mod_path,
        ))
    });
    let mut needs_sum = false;
    for require in &go_mod.requires {
        let replacement = go_mod
            .replaces
            .get(&(require.path.clone(), Some(require.version.clone())))
            .or_else(|| go_mod.replaces.get(&(require.path.clone(), None)));
        let occurrence = match replacement {
            Some(Replacement::Directory(dir)) => {
                let mut occurrence = Occurrence::new(
                    Ecosystem::Go,
                    require.path.clone(),
                    None,
                    Origin::Path,
                    mod_path,
                );
                occurrence.location = Some(redact::location(dir));
                occurrence
            }
            Some(Replacement::Module { path, version }) => {
                needs_sum = true;
                module_occurrence(path, version, sums.as_ref(), mod_path)
            }
            None => {
                needs_sum = true;
                module_occurrence(&require.path, &require.version, sums.as_ref(), mod_path)
            }
        };
        let index = result.push(occurrence);
        if let (Some(main), false) = (main, require.indirect) {
            result.edges.push((main, index));
        }
    }
    if needs_sum && sums.is_none() {
        result.gap(
            mod_path,
            GapReason::MissingLockfile,
            "go.mod requires modules but no go.sum is beside it; checksums are unavailable",
        );
    }
    result
}

fn module_occurrence(
    path: &str,
    version: &str,
    sums: Option<&BTreeMap<(String, String), BTreeSet<Checksum>>>,
    lockfile: &str,
) -> Occurrence {
    let mut occurrence = Occurrence::new(
        Ecosystem::Go,
        path.to_owned(),
        Some(version.to_owned()),
        Origin::Registry,
        lockfile,
    );
    if let Some(declared) = sums.and_then(|sums| sums.get(&(path.to_owned(), version.to_owned()))) {
        // Two different `h1` values for one module version contradict each other (INV-17).
        occurrence.conflicting = declared.len() > 1;
        occurrence.checksums = declared.clone();
    }
    occurrence
}

fn parse_go_mod(path: &str, text: &str, result: &mut LockResult) -> GoMod {
    let mut go_mod = GoMod::default();
    let mut block: Option<(String, usize)> = None;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let Ok((tokens, comment)) = lex(line) else {
            result.gap(
                path,
                GapReason::ParseError,
                format!("line {number}: unterminated string"),
            );
            continue;
        };
        if tokens.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
        if let Some((verb, _)) = &block {
            if tokens == [")"] {
                block = None;
            } else {
                let verb = verb.clone();
                directive(&mut go_mod, &verb, &tokens, comment, path, number, result);
            }
            continue;
        }
        let verb = tokens[0];
        match &tokens[1..] {
            ["("] => block = Some((verb.to_owned(), number)),
            ["(", ")"] => {}
            arguments => directive(&mut go_mod, verb, arguments, comment, path, number, result),
        }
    }
    if let Some((verb, number)) = block {
        result.gap(
            path,
            GapReason::ParseError,
            format!("line {number}: `{verb}` block is not closed"),
        );
    }
    if go_mod.module.is_none() {
        result.gap(
            path,
            GapReason::ParseError,
            "go.mod has no module directive",
        );
    }
    go_mod
}

fn directive(
    go_mod: &mut GoMod,
    verb: &str,
    arguments: &[&str],
    comment: Option<&str>,
    path: &str,
    number: usize,
    result: &mut LockResult,
) {
    match verb {
        "module" => match arguments {
            [module] => go_mod.module = Some((*module).to_owned()),
            _ => result.gap(
                path,
                GapReason::ParseError,
                format!("line {number}: malformed module directive"),
            ),
        },
        "require" => match arguments {
            [module, version] if version.starts_with('v') => go_mod.requires.push(Require {
                path: (*module).to_owned(),
                version: (*version).to_owned(),
                indirect: comment.is_some_and(is_indirect),
            }),
            _ => result.gap(
                path,
                GapReason::ParseError,
                format!("line {number}: malformed require directive"),
            ),
        },
        "replace" => {
            let parsed = match arguments {
                [old, "=>", new] => Some(((*old, None), (*new, None))),
                [old, old_version, "=>", new] => Some(((*old, Some(*old_version)), (*new, None))),
                [old, "=>", new, new_version] => Some(((*old, None), (*new, Some(*new_version)))),
                [old, old_version, "=>", new, new_version] => {
                    Some(((*old, Some(*old_version)), (*new, Some(*new_version))))
                }
                _ => None,
            };
            let replacement = parsed.and_then(|(old, (new, new_version))| {
                let replacement = match new_version {
                    Some(version) => Replacement::Module {
                        path: new.to_owned(),
                        version: version.to_owned(),
                    },
                    None if is_directory_path(new) => Replacement::Directory(new.to_owned()),
                    None => return None,
                };
                Some((old, replacement))
            });
            match replacement {
                Some(((old, old_version), replacement)) => {
                    go_mod.replaces.insert(
                        (old.to_owned(), old_version.map(str::to_owned)),
                        replacement,
                    );
                }
                None => result.gap(
                    path,
                    GapReason::ParseError,
                    format!("line {number}: malformed replace directive"),
                ),
            }
        }
        // `go`, `toolchain`, `exclude`, `retract`, `godebug`, `tool` and later directives do not
        // change which module versions are selected.
        _ => {}
    }
}

/// `// indirect`, possibly followed by `; other text`.
fn is_indirect(comment: &str) -> bool {
    let comment = comment.trim();
    comment == "indirect" || comment.starts_with("indirect;")
}

/// Go treats a replacement without a version as a directory when it looks like a path.
fn is_directory_path(text: &str) -> bool {
    text == "."
        || text == ".."
        || ["./", "../", "/", ".\\", "..\\"]
            .iter()
            .any(|prefix| text.starts_with(prefix))
        || (text.len() >= 3
            && text.as_bytes()[0].is_ascii_alphabetic()
            && text.as_bytes()[1] == b':'
            && matches!(text.as_bytes()[2], b'\\' | b'/'))
}

/// Splits a line into tokens and the text of a trailing `//` comment.
fn lex(line: &str) -> Result<(Vec<String>, Option<&str>), ()> {
    let mut tokens = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Ok((tokens, None));
        }
        if let Some(comment) = rest.strip_prefix("//") {
            return Ok((tokens, Some(comment)));
        }
        if let Some(after) = rest.strip_prefix("=>") {
            tokens.push("=>".to_owned());
            rest = after;
            continue;
        }
        let first = rest.as_bytes()[0];
        match first {
            b'(' | b')' => {
                tokens.push(char::from(first).to_string());
                rest = &rest[1..];
            }
            b'"' => {
                let (token, after) = quoted(&rest[1..])?;
                tokens.push(token);
                rest = after;
            }
            b'`' => {
                let (token, after) = rest[1..].split_once('`').ok_or(())?;
                tokens.push(token.to_owned());
                rest = after;
            }
            _ => {
                let end = rest
                    .char_indices()
                    .find(|&(index, c)| {
                        c.is_whitespace()
                            || matches!(c, '(' | ')' | '"' | '`')
                            || rest[index..].starts_with("//")
                            || rest[index..].starts_with("=>")
                    })
                    .map_or(rest.len(), |(index, _)| index);
                if end == 0 {
                    return Err(());
                }
                tokens.push(rest[..end].to_owned());
                rest = &rest[end..];
            }
        }
    }
}

/// An interpreted string body up to its closing quote, with `\"` and `\\` unescaped.
fn quoted(text: &str) -> Result<(String, &str), ()> {
    let mut token = String::new();
    let mut chars = text.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => return Ok((token, &text[index + 1..])),
            '\\' => match chars.next() {
                Some((_, escaped)) => token.push(escaped),
                None => return Err(()),
            },
            other => token.push(other),
        }
    }
    Err(())
}

fn parse_go_sum(
    path: &str,
    bytes: &[u8],
    result: &mut LockResult,
) -> BTreeMap<(String, String), BTreeSet<Checksum>> {
    let mut sums: BTreeMap<(String, String), BTreeSet<Checksum>> = BTreeMap::new();
    let text = match crate::text::utf8(bytes) {
        Ok(text) => text,
        Err(detail) => {
            result.gap(path, GapReason::ParseError, detail);
            return sums;
        }
    };
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [module, version, hash] = fields.as_slice() else {
            if !fields.is_empty() {
                result.gap(
                    path,
                    GapReason::ParseError,
                    format!("line {number}: malformed go.sum line"),
                );
            }
            continue;
        };
        match checksum::go_sum(hash) {
            // The `/go.mod` hash covers only the module's go.mod file, not its content.
            Ok(Some(_)) if version.ends_with("/go.mod") => {}
            Ok(Some(checksum)) => {
                sums.entry(((*module).to_owned(), (*version).to_owned()))
                    .or_default()
                    .insert(checksum);
            }
            Ok(None) => {}
            Err(checksum::Malformed) => {
                result.gap(
                    path,
                    GapReason::ParseError,
                    format!("line {number}: malformed go.sum hash"),
                );
            }
        }
    }
    sums
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1_A: &str = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    const H1_B: &str = "h1:LCa13hdbtbGLmv1n8QCOXAMHkQIgiyK5Ua1vNjHlY6I=";

    #[test]
    fn requires_replacements_and_checksums() {
        let go_mod = "module example.com/app // the app\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/text v0.14.0\n\t\"example.com/old\" v1.0.0 // indirect\n\texample.com/local v0.0.0\n)\n\nrequire example.com/direct v2.1.0+incompatible\n\nreplace example.com/old v1.0.0 => example.com/new v1.2.0\nreplace example.com/local => ../local\n";
        let go_sum = format!(
            "golang.org/x/text v0.14.0 {H1_A}\ngolang.org/x/text v0.14.0/go.mod {H1_B}\nexample.com/new v1.2.0 {H1_B}\nexample.com/old v1.0.0 {H1_A}\n"
        );
        let result = parse(
            "go.mod",
            go_mod.as_bytes(),
            Some(("go.sum", go_sum.as_bytes())),
        );
        assert!(result.gaps.is_empty(), "{:?}", result.gaps);
        let summary: Vec<_> = result
            .occurrences
            .iter()
            .map(|o| {
                (
                    o.name.as_str(),
                    o.version.as_deref(),
                    o.origin,
                    o.checksums.len(),
                    o.location.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("example.com/app", None, Origin::Path, 0, None),
                (
                    "golang.org/x/text",
                    Some("v0.14.0"),
                    Origin::Registry,
                    1,
                    None
                ),
                ("example.com/new", Some("v1.2.0"), Origin::Registry, 1, None),
                ("example.com/local", None, Origin::Path, 0, Some("../local")),
                (
                    "example.com/direct",
                    Some("v2.1.0+incompatible"),
                    Origin::Registry,
                    0,
                    None
                ),
            ]
        );
        // The indirect requirement has no edge from the main module.
        assert_eq!(result.edges, vec![(0, 1), (0, 3), (0, 4)]);
    }

    #[test]
    fn a_missing_go_sum_and_conflicting_hashes_are_reported() {
        let go_mod = b"module m\nrequire a.example/x v1.0.0\n";
        let result = parse("go.mod", go_mod, None);
        assert_eq!(result.gaps.len(), 1);
        assert_eq!(result.gaps[0].reason, GapReason::MissingLockfile);

        let go_sum = format!("a.example/x v1.0.0 {H1_A}\na.example/x v1.0.0 {H1_B}\n");
        let result = parse("go.mod", go_mod, Some(("go.sum", go_sum.as_bytes())));
        assert!(result.occurrences[1].conflicting);
    }

    #[test]
    fn malformed_lines_are_gaps() {
        let result = parse(
            "go.mod",
            b"require (\n\tx\n\"unterminated\nreplace a => b\n",
            Some(("go.sum", b"x v1 nothash\nonly two\n")),
        );
        let details: Vec<_> = result.gaps.iter().map(|g| g.detail.as_str()).collect();
        assert_eq!(
            details,
            [
                "line 2: malformed require directive",
                "line 3: unterminated string",
                "line 4: malformed require directive",
                "line 1: `require` block is not closed",
                "go.mod has no module directive",
                "line 1: malformed go.sum hash",
                "line 2: malformed go.sum line",
            ]
        );
    }

    #[test]
    fn directory_paths_follow_go_rules() {
        for path in [".", "..", "./x", "../x", "/abs", ".\\x", "C:\\x", "c:/x"] {
            assert!(is_directory_path(path), "{path}");
        }
        for path in ["example.com/x", "x", "C:"] {
            assert!(!is_directory_path(path), "{path}");
        }
    }
}
