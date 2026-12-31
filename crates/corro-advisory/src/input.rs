//! Reading OSV import inputs (M6 6.1): an ecosystem archive (`all.zip`), a directory of JSON
//! files, or one JSON file.
//!
//! Documents are visited in byte order of their names (paths use `/`), so one input always
//! yields the same sequence. Directory walks do not follow symbolic links. Each document is
//! capped at [`MAX_DOCUMENT_BYTES`]; a larger or unreadable document is reported to the visitor
//! as an error so the importer can quarantine and count it.
//!
//! An import reads its input twice at most. [`survey`] reads every byte once for the input
//! digest and, when asked, the ecosystems the documents name. [`OsvInput`] then yields the
//! documents one at a time, so the importer can commit in bounded batches. Neither pass holds
//! more than one document; the only per-document state is the sorted list of names (and, for an
//! archive, the central directory that the archive reader keeps anyway).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use corro_model::{Digest32, Ecosystem, sha256, to_canonical_value_bytes};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::from_osv_ecosystem;
use crate::osv::OsvRecord;

/// Largest OSV document accepted, in bytes.
pub const MAX_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;

/// Most documents read from one input.
pub const MAX_DOCUMENTS: usize = 2_000_000;

/// Size of the buffer used for sequential reads.
const CHUNK: usize = 64 * 1024;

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

fn archive_error(error: zip::result::ZipError) -> InputError {
    InputError::Archive(error.to_string())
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

fn is_zip(path: &Path) -> Result<bool, InputError> {
    let mut file = File::open(path).map_err(io_error)?;
    let mut magic = [0_u8; 2];
    Ok(file.read(&mut magic).map_err(io_error)? == 2 && magic == *b"PK")
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Where one document of an input is.
#[derive(Debug)]
enum Location {
    /// A file (of a directory, or the input itself).
    Path(PathBuf),
    /// An entry of the archive.
    Entry(usize),
    /// A skipped entry (symlink, non-`.json` file, or unsupported type) reported so the
    /// importer counts it as quarantined rather than silently dropping it (m8, INV-22).
    Unreadable(DocumentError),
}

/// The documents of an input, yielded one at a time in name order.
pub struct OsvInput {
    archive: Option<zip::ZipArchive<File>>,
    entries: std::vec::IntoIter<(String, Location)>,
}

impl std::fmt::Debug for OsvInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsvInput")
            .field("remaining", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl OsvInput {
    /// Opens the input at `path` and lists its documents.
    pub fn open(path: &Path) -> Result<Self, InputError> {
        let metadata = std::fs::metadata(path).map_err(io_error)?;
        if metadata.is_dir() {
            let mut files = Vec::new();
            walk(path, path, &mut files)?;
            files.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(Self {
                archive: None,
                entries: files.into_iter(),
            });
        }
        if is_zip(path)? {
            let mut archive =
                zip::ZipArchive::new(File::open(path).map_err(io_error)?).map_err(archive_error)?;
            let mut names = list_archive(&mut archive)?;
            names.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(Self {
                archive: Some(archive),
                entries: names.into_iter(),
            });
        }
        Ok(Self {
            archive: None,
            entries: vec![(file_name(path), Location::Path(path.to_path_buf()))].into_iter(),
        })
    }

    /// Number of documents not yet yielded.
    pub fn remaining(&self) -> usize {
        self.entries.len()
    }

    /// Skips up to `count` documents without reading them; returns how many were skipped.
    pub fn skip_documents(&mut self, count: u64) -> u64 {
        let mut skipped = 0;
        while skipped < count && self.entries.next().is_some() {
            skipped += 1;
        }
        skipped
    }
}

impl Iterator for OsvInput {
    type Item = Document;

    fn next(&mut self) -> Option<Document> {
        let (name, location) = self.entries.next()?;
        let content = match location {
            Location::Path(file) => File::open(&file)
                .map_err(|error| DocumentError::Unreadable(error.to_string()))
                .and_then(read_capped),
            Location::Entry(index) => match self.archive.as_mut() {
                Some(archive) => match archive.by_index(index) {
                    Ok(entry) => read_capped(entry),
                    Err(error) => Err(DocumentError::Unreadable(error.to_string())),
                },
                None => Err(DocumentError::Unreadable("archive is closed".to_owned())),
            },
            Location::Unreadable(error) => Err(error),
        };
        Some(Document { name, content })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

/// Visits every JSON document of the input at `path`, in name order. Returns the number of
/// documents visited.
pub fn read_osv_input(path: &Path, mut visit: impl FnMut(Document)) -> Result<usize, InputError> {
    let input = OsvInput::open(path)?;
    let count = input.remaining();
    for document in input {
        visit(document);
    }
    Ok(count)
}

fn push_entry(
    out: &mut Vec<(String, Location)>,
    name: String,
    loc: Location,
) -> Result<(), InputError> {
    if out.len() == MAX_DOCUMENTS {
        return Err(InputError::TooManyDocuments);
    }
    out.push((name, loc));
    Ok(())
}

fn relative_name(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Location)>) -> Result<(), InputError> {
    for entry in std::fs::read_dir(dir).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let kind = entry.file_type().map_err(io_error)?;
        let path = entry.path();
        if kind.is_symlink() {
            push_entry(
                out,
                relative_name(root, &path),
                Location::Unreadable(DocumentError::Unreadable("symlink not followed".to_owned())),
            )?;
        } else if kind.is_dir() {
            walk(root, &path, out)?;
        } else if kind.is_file() {
            let name = relative_name(root, &path);
            let loc = if is_json_name(&name) {
                Location::Path(path)
            } else {
                Location::Unreadable(DocumentError::Unreadable("non-json entry".to_owned()))
            };
            push_entry(out, name, loc)?;
        } else {
            push_entry(
                out,
                relative_name(root, &path),
                Location::Unreadable(DocumentError::Unreadable(
                    "unsupported file type".to_owned(),
                )),
            )?;
        }
    }
    Ok(())
}

/// Every non-directory entry of an archive, in archive order. Symlinks and non-`.json` entries
/// are marked unreadable so the importer counts them as quarantined (m8, INV-22).
fn list_archive<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Result<Vec<(String, Location)>, InputError> {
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
        let is_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000);
        let loc = if is_symlink {
            Location::Unreadable(DocumentError::Unreadable("symlink not followed".to_owned()))
        } else if is_json_name(&name) {
            Location::Entry(index)
        } else {
            Location::Unreadable(DocumentError::Unreadable("non-json entry".to_owned()))
        };
        names.push((name, loc));
    }
    Ok(names)
}

/// What one full read of an input found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputSurvey {
    /// The input digest (see [`survey`]).
    pub sha256: Digest32,
    /// P0 ecosystems named by the readable documents; empty unless they were asked for.
    pub ecosystems: BTreeSet<Ecosystem>,
    /// Per-entry digest strings recorded for directory inputs so pass 2 can detect edits (m6).
    pub file_digests: BTreeMap<String, String>,
}

/// Streams a single file into a private temporary snapshot while computing its SHA-256 (m6).
pub(crate) fn snapshot_file(
    path: &Path,
) -> Result<(tempfile::NamedTempFile, Digest32), InputError> {
    use std::io::Write as _;
    let mut src = File::open(path).map_err(io_error)?;
    let mut dst = tempfile::NamedTempFile::new().map_err(io_error)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; CHUNK];
    loop {
        let read = src.read(&mut buffer).map_err(io_error)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        dst.write_all(&buffer[..read]).map_err(io_error)?;
    }
    dst.flush().map_err(io_error)?;
    Ok((dst, digest_of(hasher)))
}

/// Reads the input at `path` once. The digest is the plain SHA-256 of a file (an archive or
/// one JSON file), or for a directory the SHA-256 of the canonical list
/// `[[name, "sha256:…"], …]` of its documents in name order. With `ecosystems`, the readable
/// documents are also parsed for the P0 ecosystems they name.
pub fn survey(path: &Path, ecosystems: bool) -> Result<InputSurvey, InputError> {
    survey_with_digest(path, ecosystems, None)
}

/// [`survey`] reusing an already computed SHA-256 for single-file snapshots (m6).
pub(crate) fn survey_with_digest(
    path: &Path,
    ecosystems: bool,
    known_sha256: Option<Digest32>,
) -> Result<InputSurvey, InputError> {
    let mut found = BTreeSet::new();
    let mut file_digests = BTreeMap::new();
    let mut note = |bytes: &[u8]| {
        if ecosystems && let Ok(record) = OsvRecord::from_json(bytes) {
            for entry in &record.affected {
                if let Some(ecosystem) = entry
                    .package
                    .as_ref()
                    .and_then(|package| from_osv_ecosystem(&package.ecosystem))
                {
                    found.insert(ecosystem);
                }
            }
        }
    };
    let metadata = std::fs::metadata(path).map_err(io_error)?;
    let sha256 = if metadata.is_dir() {
        survey_directory(path, &mut file_digests, &mut note)?
    } else if is_zip(path)? {
        if let (false, Some(digest)) = (ecosystems, known_sha256) {
            digest
        } else {
            survey_archive(path, ecosystems, known_sha256, &mut note)?
        }
    } else if let (false, Some(digest)) = (ecosystems, known_sha256) {
        digest
    } else {
        let (digest, content) = read_hashing(File::open(path).map_err(io_error)?)?;
        if let Ok(bytes) = &content {
            note(bytes);
        }
        known_sha256.unwrap_or(digest)
    };
    Ok(InputSurvey {
        sha256,
        ecosystems: found,
        file_digests,
    })
}

fn survey_directory(
    path: &Path,
    file_digests: &mut BTreeMap<String, String>,
    note: &mut impl FnMut(&[u8]),
) -> Result<Digest32, InputError> {
    let mut files = Vec::new();
    walk(path, path, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    // The canonical JSON of the list, streamed: "[" entry ("," entry)* "]".
    let mut hasher = Sha256::new();
    hasher.update(b"[");
    for (position, (name, loc)) in files.into_iter().enumerate() {
        let digest = match loc {
            Location::Path(file) => {
                let content = File::open(&file)
                    .map_err(|error| DocumentError::Unreadable(error.to_string()))
                    .and_then(read_capped);
                match &content {
                    Ok(bytes) => {
                        note(bytes);
                        sha256(bytes).to_string()
                    }
                    Err(error) => format!("unreadable:{error}"),
                }
            }
            Location::Unreadable(error) => format!("unreadable:{error}"),
            Location::Entry(_) => continue,
        };
        file_digests.insert(name.clone(), digest.clone());
        let entry = to_canonical_value_bytes(&json!([name, digest]))
            .map_err(|error| InputError::Io(error.to_string()))?;
        if position > 0 {
            hasher.update(b",");
        }
        hasher.update(&entry);
    }
    hasher.update(b"]");
    Ok(digest_of(hasher))
}

fn survey_archive(
    path: &Path,
    ecosystems: bool,
    known_sha256: Option<Digest32>,
    note: &mut impl FnMut(&[u8]),
) -> Result<Digest32, InputError> {
    if !ecosystems {
        return match known_sha256 {
            Some(digest) => Ok(digest),
            None => hash_file(File::open(path).map_err(io_error)?),
        };
    }
    if let Some(digest) = known_sha256 {
        let mut archive =
            zip::ZipArchive::new(File::open(path).map_err(io_error)?).map_err(archive_error)?;
        if archive.len() > MAX_DOCUMENTS {
            return Err(InputError::TooManyDocuments);
        }
        for index in 0..archive.len() {
            let entry = archive.by_index(index).map_err(archive_error)?;
            let is_symlink = entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170000) == 0o120000);
            let json = !entry.is_dir()
                && !is_symlink
                && entry.name().is_ok_and(|name| is_json_name(&name));
            if json && let Ok(bytes) = read_capped(entry) {
                note(&bytes);
            }
        }
        return Ok(digest);
    }
    let (file, streaming) = HashingFile::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(archive_error)?;
    if archive.len() > MAX_DOCUMENTS {
        return Err(InputError::TooManyDocuments);
    }
    streaming.set(true);
    // Archive order, so the reads move forward through the file.
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(archive_error)?;
        let is_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000);
        let json =
            !entry.is_dir() && !is_symlink && entry.name().is_ok_and(|name| is_json_name(&name));
        if json && let Ok(bytes) = read_capped(entry) {
            note(&bytes);
        }
    }
    archive.into_inner().finish()
}

fn digest_of(hasher: Sha256) -> Digest32 {
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&hasher.finalize()[..]);
    Digest32::from_bytes(digest)
}

/// The SHA-256 of everything `reader` yields.
fn hash_file(mut reader: impl Read) -> Result<Digest32, InputError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; CHUNK];
    loop {
        let read = reader.read(&mut buffer).map_err(io_error)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(digest_of(hasher))
}

/// Reads a file once: its SHA-256, and its bytes when they fit in [`MAX_DOCUMENT_BYTES`].
fn read_hashing(mut file: File) -> Result<(Digest32, Result<Vec<u8>, DocumentError>), InputError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; CHUNK];
    let mut kept = Some(Vec::new());
    loop {
        let read = file.read(&mut buffer).map_err(io_error)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        if let Some(bytes) = kept.as_mut() {
            bytes.extend_from_slice(&buffer[..read]);
            if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
                kept = None;
            }
        }
    }
    Ok((digest_of(hasher), kept.ok_or(DocumentError::TooLarge)))
}

/// A file read by the archive reader that hashes the whole file from the same reads.
///
/// The hash covers the file in order, up to the `frontier`. While the archive is opened, its
/// reads (the end of the file: central directory and end record) are kept aside. Afterwards
/// every read at or past the frontier is hashed as it happens; bytes the archive reader skips,
/// and the bytes kept aside, are filled in when the frontier reaches them. So every byte is
/// read once, and the digest is always the plain SHA-256 of the file.
struct HashingFile {
    file: File,
    gap: File,
    position: u64,
    length: u64,
    frontier: u64,
    hasher: Sha256,
    ahead: BTreeMap<u64, Vec<u8>>,
    streaming: Rc<Cell<bool>>,
}

impl HashingFile {
    fn open(path: &Path) -> Result<(Self, Rc<Cell<bool>>), InputError> {
        let file = File::open(path).map_err(io_error)?;
        let length = file.metadata().map_err(io_error)?.len();
        let streaming = Rc::new(Cell::new(false));
        Ok((
            Self {
                file,
                gap: File::open(path).map_err(io_error)?,
                position: 0,
                length,
                frontier: 0,
                hasher: Sha256::new(),
                ahead: BTreeMap::new(),
                streaming: Rc::clone(&streaming),
            },
            streaming,
        ))
    }

    /// Hashes the file from the frontier up to `target`, from kept bytes or the second handle.
    fn advance_to(&mut self, target: u64) -> io::Result<()> {
        while self.frontier < target {
            // Drop kept chunks that end at or before the frontier.
            while let Some((&start, chunk)) = self.ahead.first_key_value() {
                if start + chunk.len() as u64 <= self.frontier {
                    self.ahead.pop_first();
                } else {
                    break;
                }
            }
            let covering = self
                .ahead
                .range(..=self.frontier)
                .next_back()
                .filter(|(start, chunk)| **start + chunk.len() as u64 > self.frontier)
                .map(|(start, _)| *start);
            if let Some(start) = covering {
                let chunk = &self.ahead[&start];
                let from = usize::try_from(self.frontier - start).unwrap_or(usize::MAX);
                let until = usize::try_from(target.min(start + chunk.len() as u64) - start)
                    .unwrap_or(usize::MAX);
                self.hasher.update(&chunk[from..until]);
                self.frontier = start + until as u64;
                continue;
            }
            let next_kept = self
                .ahead
                .range(self.frontier + 1..)
                .next()
                .map_or(u64::MAX, |(start, _)| *start);
            let until = target.min(next_kept);
            self.gap.seek(SeekFrom::Start(self.frontier))?;
            let mut buffer = vec![0_u8; CHUNK];
            while self.frontier < until {
                let want =
                    usize::try_from((until - self.frontier).min(CHUNK as u64)).unwrap_or(CHUNK);
                let read = self.gap.read(&mut buffer[..want])?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "input changed while it was read",
                    ));
                }
                self.hasher.update(&buffer[..read]);
                self.frontier += read as u64;
            }
        }
        Ok(())
    }

    fn record(&mut self, start: u64, bytes: &[u8]) -> io::Result<()> {
        let end = start + bytes.len() as u64;
        if end <= self.frontier {
            return Ok(());
        }
        if !self.streaming.get() {
            let keep = self.ahead.entry(start).or_default();
            if keep.len() < bytes.len() {
                *keep = bytes.to_vec();
            }
            return Ok(());
        }
        if start > self.frontier {
            self.advance_to(start)?;
        }
        if end > self.frontier {
            let from = usize::try_from(self.frontier - start).unwrap_or(usize::MAX);
            self.hasher.update(&bytes[from..]);
            self.frontier = end;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Digest32, InputError> {
        self.advance_to(self.length).map_err(io_error)?;
        Ok(digest_of(self.hasher))
    }
}

impl Read for HashingFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read(buffer)?;
        let start = self.position;
        self.position += read as u64;
        self.record(start, &buffer[..read])?;
        Ok(read)
    }
}

impl Seek for HashingFile {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.position = self.file.seek(position)?;
        Ok(self.position)
    }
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

    fn write_zip(path: &Path, entries: &[(&str, &[u8])], comment: Option<&str>) {
        let mut writer = zip::ZipWriter::new(File::create(path).unwrap());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, body) in entries {
            if name.ends_with('/') {
                writer.add_directory(*name, options).unwrap();
            } else {
                writer.start_file(*name, options).unwrap();
                writer.write_all(body).unwrap();
            }
        }
        if let Some(comment) = comment {
            writer.set_comment(comment).unwrap();
        }
        writer.finish().unwrap();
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
        assert_eq!(names, ["a.json", "b.json", "readme.txt", "sub/c.json"]);
        assert_eq!(docs[0].1, Ok(b"[]".to_vec()));
        assert!(matches!(docs[2].1, Err(DocumentError::Unreadable(_))));
    }

    #[test]
    fn archives_are_read_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("all.zip");
        write_zip(
            &path,
            &[
                ("z.json", &b"{}"[..]),
                ("GHSA-1.json", &b"[1]"[..]),
                ("notes.md", &b"x"[..]),
                ("dir/", &[][..]),
            ],
            None,
        );
        let docs = collect(&path);
        let names: Vec<&str> = docs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["GHSA-1.json", "notes.md", "z.json"]);
        assert_eq!(docs[0].1, Ok(b"[1]".to_vec()));
        assert!(matches!(docs[1].1, Err(DocumentError::Unreadable(_))));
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
    fn skipped_documents_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a.json", "b.json", "c.json"] {
            std::fs::write(dir.path().join(name), name.as_bytes()).unwrap();
        }
        let mut input = OsvInput::open(dir.path()).unwrap();
        assert_eq!(input.remaining(), 3);
        assert_eq!(input.skip_documents(2), 2);
        let rest: Vec<String> = input.map(|doc| doc.name).collect();
        assert_eq!(rest, ["c.json"]);
        let mut input = OsvInput::open(dir.path()).unwrap();
        assert_eq!(input.skip_documents(9), 3);
        assert!(input.next().is_none());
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
        assert!(matches!(survey(&path, true), Err(InputError::Archive(_))));
    }

    const RECORD_NPM: &[u8] =
        br#"{"id":"A-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}"#;
    const RECORD_PYPI: &[u8] =
        br#"{"id":"A-2","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"y"}}]}"#;

    /// An archive: its file name, its members and its comment.
    type Case<'a> = (&'a str, Vec<(&'a str, &'a [u8])>, Option<&'a str>);

    #[test]
    fn an_archive_survey_hashes_the_plain_file_from_the_archive_reads() {
        let dir = tempfile::tempdir().unwrap();
        // A large incompressible member that is not JSON is skipped by the reader, so its bytes
        // reach the hash through the gap fill.
        let mut noise = Vec::new();
        let mut state = 0x2545_f491_u32;
        for _ in 0..300_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            noise.push(state.to_le_bytes()[0]);
        }
        let cases: [Case<'_>; 3] = [
            ("one.zip", vec![("A-1.json", RECORD_NPM)], None),
            (
                "mixed.zip",
                vec![
                    ("b/A-2.json", RECORD_PYPI),
                    ("noise.bin", &noise[..]),
                    ("dir/", &[][..]),
                    ("a/A-1.json", RECORD_NPM),
                    ("broken.json", &b"{"[..]),
                ],
                Some("an archive comment"),
            ),
            ("empty.zip", vec![], None),
        ];
        for (name, entries, comment) in cases {
            let path = dir.path().join(name);
            write_zip(&path, &entries, comment);
            let plain = sha256(&std::fs::read(&path).unwrap());
            let with = survey(&path, true).unwrap();
            let without = survey(&path, false).unwrap();
            assert_eq!(with.sha256, plain, "{name}");
            assert_eq!(without.sha256, plain, "{name}");
            assert!(without.ecosystems.is_empty());
            let expected: BTreeSet<Ecosystem> = match name {
                "one.zip" => [Ecosystem::Npm].into(),
                "mixed.zip" => [Ecosystem::Npm, Ecosystem::PyPi].into(),
                _ => BTreeSet::new(),
            };
            assert_eq!(with.ecosystems, expected, "{name}");
        }
    }

    #[test]
    fn file_and_directory_surveys_keep_their_digests() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("A-1.json");
        std::fs::write(&file, RECORD_NPM).unwrap();
        let surveyed = survey(&file, true).unwrap();
        assert_eq!(surveyed.sha256, sha256(RECORD_NPM));
        assert_eq!(surveyed.ecosystems, [Ecosystem::Npm].into());

        let tree = dir.path().join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub/A-2.json"), RECORD_PYPI).unwrap();
        std::fs::write(tree.join("A-1.json"), RECORD_NPM).unwrap();
        let listed = json!([
            ["A-1.json", sha256(RECORD_NPM).to_string()],
            ["sub/A-2.json", sha256(RECORD_PYPI).to_string()],
        ]);
        let expected = sha256(&to_canonical_value_bytes(&listed).unwrap());
        let surveyed = survey(&tree, true).unwrap();
        assert_eq!(surveyed.sha256, expected);
        assert_eq!(
            surveyed.ecosystems,
            [Ecosystem::Npm, Ecosystem::PyPi].into()
        );
    }
}
