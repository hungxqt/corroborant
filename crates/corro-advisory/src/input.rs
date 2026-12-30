//! Reading OSV import inputs (M6 6.1): an ecosystem archive (`all.zip`), a directory of JSON
//! files, or one JSON file.
//!
//! Documents are visited in byte order of their names (paths use `/`), so one input always
//! yields the same sequence. Directory walks do not follow symbolic links. Each document is
//! capped at [`MAX_DOCUMENT_BYTES`]; a larger or unreadable document is reported to the visitor
//! as an error so the importer can quarantine and count it.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Largest OSV document accepted, in bytes.
pub const MAX_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;

/// Most documents read from one input.
pub const MAX_DOCUMENTS: usize = 2_000_000;

/// One document of an input.
#[derive(Debug)]
pub struct Document {
    /// The name inside the archive, or the path relative to the input directory.
    pub name: String,
    /// The bytes, or why they could not be read.
    pub content: Result<Vec<u8>, DocumentError>,
}

/// Why one document could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    /// Larger than [`MAX_DOCUMENT_BYTES`].
    #[error("document is larger than {MAX_DOCUMENT_BYTES} bytes")]
    TooLarge,
    /// An I/O or archive error.
    #[error("document is unreadable: {0}")]
    Unreadable(String),
}

/// Why an input could not be read at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    /// The input path or a directory in it is unreadable.
    #[error("input is unreadable: {0}")]
    Io(String),
    /// The archive structure is invalid.
    #[error("input archive is invalid: {0}")]
    Archive(String),
    /// More than [`MAX_DOCUMENTS`] documents.
    #[error("input holds more than {MAX_DOCUMENTS} documents")]
    TooManyDocuments,
}

fn io_error(error: io::Error) -> InputError {
    InputError::Io(error.to_string())
}

fn read_capped(reader: impl Read) -> Result<Vec<u8>, DocumentError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| DocumentError::Unreadable(error.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_DOCUMENT_BYTES {
        return Err(DocumentError::TooLarge);
    }
    Ok(bytes)
}

fn is_json_name(name: &str) -> bool {
    name.ends_with(".json")
}

/// Visits every JSON document of the input at `path`, in name order. Returns the number of
/// documents visited.
pub fn read_osv_input(path: &Path, mut visit: impl FnMut(Document)) -> Result<usize, InputError> {
    let metadata = std::fs::metadata(path).map_err(io_error)?;
    if metadata.is_dir() {
        let mut files = Vec::new();
        walk(path, path, &mut files)?;
        files.sort();
        let count = files.len();
        for (name, file) in files {
            let content = File::open(&file)
                .map_err(|error| DocumentError::Unreadable(error.to_string()))
                .and_then(read_capped);
            visit(Document { name, content });
        }
        return Ok(count);
    }
    let mut file = File::open(path).map_err(io_error)?;
    let mut magic = [0_u8; 2];
    let is_zip = file.read(&mut magic).map_err(io_error)? == 2 && magic == *b"PK";
    if is_zip {
        return read_zip(File::open(path).map_err(io_error)?, visit);
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let content = File::open(path)
        .map_err(|error| DocumentError::Unreadable(error.to_string()))
        .and_then(read_capped);
    visit(Document { name, content });
    Ok(1)
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), InputError> {
    for entry in std::fs::read_dir(dir).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let kind = entry.file_type().map_err(io_error)?;
        let path = entry.path();
        if kind.is_dir() {
            walk(root, &path, out)?;
        } else if kind.is_file() {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let name = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if is_json_name(&name) {
                if out.len() == MAX_DOCUMENTS {
                    return Err(InputError::TooManyDocuments);
                }
                out.push((name, path));
            }
        }
    }
    Ok(())
}

fn read_zip(file: File, mut visit: impl FnMut(Document)) -> Result<usize, InputError> {
    let archive_error = |error: zip::result::ZipError| InputError::Archive(error.to_string());
    let mut archive = zip::ZipArchive::new(file).map_err(archive_error)?;
    if archive.len() > MAX_DOCUMENTS {
        return Err(InputError::TooManyDocuments);
    }
    let mut names = Vec::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(archive_error)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().map_err(archive_error)?.into_owned();
        if is_json_name(&name) {
            names.push((name, index));
        }
    }
    names.sort();
    let count = names.len();
    for (name, index) in names {
        let content = match archive.by_index(index) {
            Ok(entry) => read_capped(entry),
            Err(error) => Err(DocumentError::Unreadable(error.to_string())),
        };
        visit(Document { name, content });
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn collect(path: &Path) -> Vec<(String, Result<Vec<u8>, DocumentError>)> {
        let mut out = Vec::new();
        let count = read_osv_input(path, |doc| out.push((doc.name, doc.content))).unwrap();
        assert_eq!(count, out.len());
        out
    }

    #[test]
    fn directories_are_walked_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("b.json"), b"{}").unwrap();
        std::fs::write(dir.path().join("a.json"), b"[]").unwrap();
        std::fs::write(dir.path().join("sub/c.json"), b"1").unwrap();
        std::fs::write(dir.path().join("readme.txt"), b"x").unwrap();
        let docs = collect(dir.path());
        let names: Vec<&str> = docs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a.json", "b.json", "sub/c.json"]);
        assert_eq!(docs[0].1, Ok(b"[]".to_vec()));
    }

    #[test]
    fn archives_are_read_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("all.zip");
        let mut writer = zip::ZipWriter::new(File::create(&path).unwrap());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, body) in [("z.json", "{}"), ("GHSA-1.json", "[1]"), ("notes.md", "x")] {
            writer.start_file(name, options).unwrap();
            writer.write_all(body.as_bytes()).unwrap();
        }
        writer.add_directory("dir/", options).unwrap();
        writer.finish().unwrap();
        let docs = collect(&path);
        let names: Vec<&str> = docs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["GHSA-1.json", "z.json"]);
        assert_eq!(docs[0].1, Ok(b"[1]".to_vec()));
    }

    #[test]
    fn a_single_file_is_one_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("GHSA-2.json");
        std::fs::write(&path, b"{\"id\":\"x\"}").unwrap();
        let docs = collect(&path);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].0, "GHSA-2.json");
    }

    #[test]
    fn oversized_documents_are_reported_not_fatal() {
        let big = vec![b' '; usize::try_from(MAX_DOCUMENT_BYTES).unwrap() + 1];
        assert_eq!(read_capped(&big[..]), Err(DocumentError::TooLarge));
        let exact = &big[..big.len() - 1];
        assert_eq!(read_capped(exact).map(|b| b.len()), Ok(exact.len()));
    }

    #[test]
    fn broken_inputs_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_osv_input(&dir.path().join("missing"), |_| {}),
            Err(InputError::Io(_))
        ));
        let path = dir.path().join("broken.zip");
        std::fs::write(&path, b"PK\x03\x04garbage").unwrap();
        assert!(matches!(
            read_osv_input(&path, |_| {}),
            Err(InputError::Archive(_))
        ));
    }
}
