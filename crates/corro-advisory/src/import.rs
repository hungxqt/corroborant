//! Planning one OSV catalogue import (M6 6.1), before anything is written.
//!
//! - A source that is not `live` accepts no writes (INV-21).
//! - Each document becomes a new revision, or is skipped (same content as a stored revision,
//!   or older than the newest stored revision: INV-23), quarantined (unreadable, invalid, no
//!   canonical form, or a second content for the same `modified`), or unattached (it names no
//!   package of the source's ecosystem).
//! - The run is `complete` only when nothing was quarantined or left unattached; otherwise it
//!   is `partial` (INV-22).
//!
//! The planner reads stored revisions through a lookup function, so it does not depend on a
//! storage backend. The importer plans the input in batches: it reads a batch, looks up the
//! newest stored revision of each advisory in it, plans it, takes the planned revisions with
//! [`OsvImport::take_revisions`] and writes them with the counts so far in one unit of work.

use std::collections::{BTreeMap, BTreeSet};

use corro_model::{Digest32, Ecosystem, UtcTimestamp};

use crate::document::{OsvDocument, parse_for_import};
use crate::input::Document;
use crate::{from_osv_ecosystem, osv_ecosystem};

/// The state of an advisory source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceState {
    /// Accepts imports and syncs.
    Live,
    /// Kept, but accepts no writes.
    Disabled,
    /// Retired; accepts no writes.
    Archived,
}

impl SourceState {
    /// Stable name (`live`, `disabled`, `archived`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Disabled => "disabled",
            Self::Archived => "archived",
        }
    }
}

/// Why an import was refused before reading any document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportRefusal {
    /// The source is not `live` (INV-21).
    #[error("advisory source is {}, not live", .0.as_str())]
    SourceNotLive(SourceState),
}

/// The newest stored revision of one advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredRevision {
    /// Its `modified` timestamp.
    pub modified: UtcTimestamp,
    /// SHA-256 of its canonical document.
    pub sha256: Digest32,
}

/// What happens to one document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Stored as a new revision.
    Stored,
    /// The same revision is already stored: no-op.
    Unchanged,
    /// Older than the newest stored revision: skipped (INV-23).
    Older,
    /// Rejected, with a stable reason code.
    Quarantined(&'static str),
    /// Names no package of the source's ecosystem.
    Unattached,
}

/// Counts of one import run (`sync_run`).
///
/// For OSV imports, `processed` counts new revisions stored and `skipped` counts unchanged or
/// older revisions. For KEV and EPSS imports, `processed` counts valid entries or scores written
/// to the store and `skipped` counts rows skipped (duplicates folded, or every row when an older
/// catalogue release is skipped).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncCounts {
    /// New revisions (OSV) or valid records (KEV, EPSS) stored.
    pub processed: u64,
    /// Records skipped because they were unchanged, duplicate or older.
    pub skipped: u64,
    /// Records rejected.
    pub quarantined: u64,
    /// Documents that name no package of the source's ecosystem.
    pub unattached: u64,
}

/// The status of an import run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncStatus {
    /// Every document was stored or deliberately skipped.
    Complete,
    /// Some document was quarantined or unattached (INV-22).
    Partial,
    /// The input could not be read at all.
    Failed,
}

impl SyncStatus {
    /// Stable name (`complete`, `partial`, `failed`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

impl SyncCounts {
    /// `failed` when nothing was processed or skipped (so an empty, foreign or fully
    /// quarantined input can never credit an ecosystem: INV-15, INV-100), `complete` when
    /// nothing was quarantined or unattached, and `partial` otherwise (INV-22).
    pub const fn status(&self) -> SyncStatus {
        if self.processed == 0 && self.skipped == 0 {
            SyncStatus::Failed
        } else if self.quarantined == 0 && self.unattached == 0 {
            SyncStatus::Complete
        } else {
            SyncStatus::Partial
        }
    }
}

/// The plan of one OSV import.
pub struct OsvImport<F> {
    ecosystem: Option<Ecosystem>,
    stored: F,
    planned: BTreeMap<String, StoredRevision>,
    revisions: Vec<OsvDocument>,
    counts: SyncCounts,
    partial_documents: u64,
    partial_reasons: BTreeSet<&'static str>,
}

impl<F: Fn(&str) -> Option<StoredRevision>> OsvImport<F> {
    /// Starts a plan for a source in `state`. `ecosystem` is the source's ecosystem (`None`
    /// accepts any P0 ecosystem). `stored` returns the newest stored revision of an advisory.
    pub fn new(
        state: SourceState,
        ecosystem: Option<Ecosystem>,
        stored: F,
    ) -> Result<Self, ImportRefusal> {
        if state != SourceState::Live {
            return Err(ImportRefusal::SourceNotLive(state));
        }
        Ok(Self {
            ecosystem,
            stored,
            planned: BTreeMap::new(),
            revisions: Vec::new(),
            counts: SyncCounts::default(),
            partial_documents: 0,
            partial_reasons: BTreeSet::new(),
        })
    }

    /// Plans one document of the input.
    pub fn add(&mut self, document: Document) -> Disposition {
        match prepare(document) {
            Ok(parsed) => self.add_parsed(parsed),
            Err(disposition) => self.reject(disposition),
        }
    }

    /// Plans one parsed document.
    pub fn add_parsed(&mut self, parsed: OsvDocument) -> Disposition {
        let disposition = self.decide(parsed);
        self.count(disposition);
        disposition
    }

    /// Plans one parsed document that had free-form fields or malformed `affected[]` entries
    /// dropped during import; if it is stored, the run is marked partial (m7, INV-22).
    pub fn add_parsed_with_drops(
        &mut self,
        parsed: OsvDocument,
        dropped: &[&'static str],
    ) -> Disposition {
        let disposition = self.add_parsed(parsed);
        if disposition == Disposition::Stored && !dropped.is_empty() {
            self.partial_documents += 1;
            self.partial_reasons.extend(dropped.iter().copied());
        }
        disposition
    }

    /// Number of stored documents that had fields or `affected[]` entries dropped.
    pub const fn partial_documents(&self) -> u64 {
        self.partial_documents
    }

    /// Reasons why stored documents were partially parsed.
    pub const fn partial_reasons(&self) -> &BTreeSet<&'static str> {
        &self.partial_reasons
    }

    /// Counts a document that [`prepare`] rejected.
    pub fn reject(&mut self, disposition: Disposition) -> Disposition {
        self.count(disposition);
        disposition
    }

    /// Continues the counts of an earlier, interrupted run of the same input.
    #[must_use]
    pub fn starting_from(mut self, counts: SyncCounts) -> Self {
        self.counts = counts;
        self
    }

    fn count(&mut self, disposition: Disposition) {
        let counter = match disposition {
            Disposition::Stored => &mut self.counts.processed,
            Disposition::Unchanged | Disposition::Older => &mut self.counts.skipped,
            Disposition::Quarantined(_) => &mut self.counts.quarantined,
            Disposition::Unattached => &mut self.counts.unattached,
        };
        *counter += 1;
    }

    fn decide(&mut self, parsed: OsvDocument) -> Disposition {
        let record = parsed.record();
        let attached = match self.ecosystem {
            Some(ecosystem) => record.names_ecosystem(osv_ecosystem(ecosystem)),
            None => record.affected.iter().any(|entry| {
                entry
                    .package
                    .as_ref()
                    .is_some_and(|package| from_osv_ecosystem(&package.ecosystem).is_some())
            }),
        };
        if !attached {
            return Disposition::Unattached;
        }
        let incoming = StoredRevision {
            modified: record.modified,
            sha256: parsed.sha256(),
        };
        let newest = self
            .planned
            .get(&record.id)
            .copied()
            .or_else(|| (self.stored)(&record.id));
        if let Some(newest) = newest {
            if incoming.modified < newest.modified {
                return Disposition::Older;
            }
            if incoming.modified == newest.modified {
                return if incoming.sha256 == newest.sha256 {
                    Disposition::Unchanged
                } else {
                    Disposition::Quarantined("revision-conflict")
                };
            }
        }
        self.planned.insert(record.id.clone(), incoming);
        self.revisions.push(parsed);
        Disposition::Stored
    }

    /// The counts so far.
    pub const fn counts(&self) -> SyncCounts {
        self.counts
    }

    /// Takes the revisions planned so far, in input order, once they are about to be written.
    /// Later documents are then compared with the store, which holds them.
    pub fn take_revisions(&mut self) -> Vec<OsvDocument> {
        self.planned.clear();
        std::mem::take(&mut self.revisions)
    }

    /// Ends the plan: the counts and the revisions to store, in input order.
    pub fn finish(self) -> (SyncCounts, Vec<OsvDocument>) {
        (self.counts, self.revisions)
    }
}

/// Reads and parses one document strictly; a document that cannot be stored gives its
/// quarantine disposition.
pub fn prepare(document: Document) -> Result<OsvDocument, Disposition> {
    let bytes = match document.content {
        Ok(bytes) => bytes,
        Err(crate::input::DocumentError::TooLarge) => {
            return Err(Disposition::Quarantined("too-large"));
        }
        Err(crate::input::DocumentError::Unreadable(_)) => {
            return Err(Disposition::Quarantined("unreadable"));
        }
    };
    OsvDocument::parse(&bytes).map_err(|problem| Disposition::Quarantined(problem.code()))
}

/// Reads and parses one document for import, dropping only uncanonicalisable free-form fields
/// or individual malformed `affected[]` entries while returning their reason codes (m7).
pub fn prepare_for_import(
    document: Document,
) -> Result<(OsvDocument, Vec<&'static str>), Disposition> {
    let bytes = match document.content {
        Ok(bytes) => bytes,
        Err(crate::input::DocumentError::TooLarge) => {
            return Err(Disposition::Quarantined("too-large"));
        }
        Err(crate::input::DocumentError::Unreadable(_)) => {
            return Err(Disposition::Quarantined("unreadable"));
        }
    };
    parse_for_import(&bytes)
        .map(|parsed| (parsed.document, parsed.dropped))
        .map_err(|problem| Disposition::Quarantined(problem.code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::DocumentError;

    fn doc(id: &str, modified: &str, summary: &str) -> Document {
        let json = format!(
            r#"{{"id":"{id}","modified":"{modified}","summary":"{summary}",
                "affected":[{{"package":{{"ecosystem":"npm","name":"x"}}}}]}}"#
        );
        Document {
            name: format!("{id}.json"),
            content: Ok(json.into_bytes()),
        }
    }

    fn none(_: &str) -> Option<StoredRevision> {
        None
    }

    #[test]
    fn sources_that_are_not_live_accept_no_writes() {
        for state in [SourceState::Disabled, SourceState::Archived] {
            assert_eq!(
                OsvImport::new(state, Some(Ecosystem::Npm), none).err(),
                Some(ImportRefusal::SourceNotLive(state))
            );
        }
        assert!(OsvImport::new(SourceState::Live, None, none).is_ok());
    }

    #[test]
    fn revisions_are_monotonic_and_reimport_is_a_no_op() {
        let mut plan = OsvImport::new(SourceState::Live, Some(Ecosystem::Npm), none).unwrap();
        assert_eq!(
            plan.add(doc("A-1", "2026-02-01T00:00:00Z", "v2")),
            Disposition::Stored
        );
        assert_eq!(
            plan.add(doc("A-1", "2026-01-01T00:00:00Z", "v1")),
            Disposition::Older
        );
        assert_eq!(
            plan.add(doc("A-1", "2026-02-01T00:00:00Z", "v2")),
            Disposition::Unchanged
        );
        // The same instant with other content is a conflict, whatever offset it is written in.
        assert_eq!(
            plan.add(doc("A-1", "2026-02-01T01:00:00+01:00", "v2")),
            Disposition::Quarantined("revision-conflict")
        );
        assert_eq!(
            plan.add(doc("A-1", "2026-02-01T00:00:00Z", "other")),
            Disposition::Quarantined("revision-conflict")
        );
        assert_eq!(
            plan.add(doc("A-1", "2026-03-01T00:00:00Z", "v3")),
            Disposition::Stored
        );
        let (counts, revisions) = plan.finish();
        assert_eq!(
            counts,
            SyncCounts {
                processed: 2,
                skipped: 2,
                quarantined: 2,
                unattached: 0
            }
        );
        assert_eq!(counts.status(), SyncStatus::Partial);
        assert_eq!(revisions.len(), 2);

        // A second import of the stored revisions changes nothing and is complete.
        let stored = revisions
            .iter()
            .map(|r| StoredRevision {
                modified: r.record().modified,
                sha256: r.sha256(),
            })
            .max_by_key(|r| r.modified);
        let mut again =
            OsvImport::new(SourceState::Live, Some(Ecosystem::Npm), |_| stored).unwrap();
        assert_eq!(
            again.add(doc("A-1", "2026-03-01T00:00:00Z", "v3")),
            Disposition::Unchanged
        );
        assert_eq!(
            again.add(doc("A-1", "2026-02-01T00:00:00Z", "v2")),
            Disposition::Older
        );
        assert_eq!(again.counts().processed, 0);
        assert_eq!(again.counts().status(), SyncStatus::Complete);
    }

    #[test]
    fn bad_and_foreign_documents_are_counted() {
        let mut plan = OsvImport::new(SourceState::Live, Some(Ecosystem::PyPi), none).unwrap();
        assert_eq!(
            plan.add(doc("A-1", "2026-01-01T00:00:00Z", "npm only")),
            Disposition::Unattached
        );
        let broken = Document {
            name: "b.json".into(),
            content: Ok(b"{".to_vec()),
        };
        assert_eq!(plan.add(broken), Disposition::Quarantined("invalid-json"));
        let big = Document {
            name: "c.json".into(),
            content: Err(DocumentError::TooLarge),
        };
        assert_eq!(plan.add(big), Disposition::Quarantined("too-large"));
        let counts = plan.counts();
        assert_eq!((counts.quarantined, counts.unattached), (2, 1));
        assert_eq!(counts.status(), SyncStatus::Failed);

        let mut any = OsvImport::new(SourceState::Live, None, none).unwrap();
        assert_eq!(
            any.add(doc("A-1", "2026-01-01T00:00:00Z", "npm")),
            Disposition::Stored
        );
    }
}
