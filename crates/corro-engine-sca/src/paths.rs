//! `/`-separated relative paths, as the host hands them to the analyzer.

/// The directory part of `path`: `"a/b/Cargo.lock"` gives `"a/b"`, `"Cargo.lock"` gives `""`.
pub(crate) fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// True when `path` has a segment equal to `segment`.
pub(crate) fn has_segment(path: &str, segment: &str) -> bool {
    path.split('/').any(|part| part == segment)
}

/// True when `dir` is `ancestor` or lies below it.
pub(crate) fn is_within(dir: &str, ancestor: &str) -> bool {
    ancestor.is_empty()
        || dir == ancestor
        || dir
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Joins a relative reference onto `dir` and normalises `.` and `..`.
///
/// Returns `None` for absolute references and for references that leave the scan root.
/// Backslashes count as separators, so a Windows-style reference resolves the same way.
pub(crate) fn join(dir: &str, reference: &str) -> Option<String> {
    let reference = reference.replace('\\', "/");
    if reference.starts_with('/') || reference.as_bytes().get(1) == Some(&b':') {
        return None;
    }
    let mut parts: Vec<&str> = dir.split('/').filter(|part| !part.is_empty()).collect();
    for part in reference.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_dir_of_root_and_nested_files() {
        assert_eq!(parent_dir("Cargo.lock"), "");
        assert_eq!(parent_dir("a/b/Cargo.lock"), "a/b");
    }

    #[test]
    fn within_compares_whole_segments() {
        assert!(is_within("a/b", ""));
        assert!(is_within("a/b", "a"));
        assert!(is_within("a", "a"));
        assert!(!is_within("ab", "a"));
        assert!(!is_within("a", "a/b"));
    }

    #[test]
    fn join_normalises_and_stays_inside_the_root() {
        assert_eq!(join("web", "packages/a").as_deref(), Some("web/packages/a"));
        assert_eq!(join("web/x", "../y/./z").as_deref(), Some("web/y/z"));
        assert_eq!(join("", ".").as_deref(), Some(""));
        assert_eq!(join("a", "..\\b").as_deref(), Some("b"));
        assert_eq!(join("", "../outside"), None);
        assert_eq!(join("a", "/etc"), None);
        assert_eq!(join("a", "C:/x"), None);
    }
}
