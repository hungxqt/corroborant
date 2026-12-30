//! Catalogue lookups that keep "no record" apart from "catalogue never imported".
//!
//! Decision 0002: a KEV or EPSS catalogue that was imported but has no record for a CVE means
//! "not listed"; a catalogue that was never imported means "unknown", which ranking treats as
//! not listed and reports as partial ordering coverage.

/// The result of looking up one key in a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<T> {
    /// The catalogue has a record.
    Found(T),
    /// The catalogue was imported and has no record.
    NotListed,
    /// The catalogue was never imported.
    NotImported,
}

impl<T> Lookup<T> {
    /// Builds a lookup from the stored record and whether the catalogue was ever imported. A
    /// stored record implies an import.
    pub fn new(record: Option<T>, imported: bool) -> Self {
        match (record, imported) {
            (Some(record), _) => Self::Found(record),
            (None, true) => Self::NotListed,
            (None, false) => Self::NotImported,
        }
    }

    /// The record, when found.
    pub const fn found(&self) -> Option<&T> {
        match self {
            Self::Found(record) => Some(record),
            Self::NotListed | Self::NotImported => None,
        }
    }

    /// Whether the catalogue was never imported.
    pub const fn is_not_imported(&self) -> bool {
        matches!(self, Self::NotImported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_imported_is_kept_apart_from_not_listed() {
        assert_eq!(Lookup::new(Some(7), false), Lookup::Found(7));
        assert_eq!(Lookup::new(Some(7), true), Lookup::Found(7));
        assert_eq!(Lookup::<u8>::new(None, true), Lookup::NotListed);
        assert_eq!(Lookup::<u8>::new(None, false), Lookup::NotImported);
        assert!(Lookup::<u8>::NotImported.is_not_imported());
        assert!(!Lookup::<u8>::NotListed.is_not_imported());
        assert_eq!(Lookup::Found(3).found(), Some(&3));
        assert_eq!(Lookup::<u8>::NotListed.found(), None);
    }
}
