//! Merges what the parsers found into one deterministic [`AnalyzeOutput`].
//!
//! Every lockfile entry becomes an [`Occurrence`]. Occurrences with the same ecosystem, name,
//! version and origin are one component. When the occurrences of a component declare different
//! checksums, or one occurrence declares contradicting values, the component's checksum is
//! withheld (INV-17): an integrity value the lockfiles disagree on is worse than none.

use std::collections::{BTreeMap, BTreeSet};

use corro_plugin_sdk::{
    AnalyzeOutput, Checksum, Component, CoverageGap, Ecosystem, Edge, GapReason, Origin,
};

/// One lockfile entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Occurrence {
    pub(crate) ecosystem: Ecosystem,
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) origin: Origin,
    /// Redacted location, when the lockfile records one.
    pub(crate) location: Option<String>,
    pub(crate) checksums: BTreeSet<Checksum>,
    /// The entry itself carries contradicting checksums for one artifact.
    pub(crate) conflicting: bool,
    pub(crate) lockfile: String,
}

impl Occurrence {
    pub(crate) fn new(
        ecosystem: Ecosystem,
        name: String,
        version: Option<String>,
        origin: Origin,
        lockfile: &str,
    ) -> Self {
        Self {
            ecosystem,
            name,
            version,
            origin,
            location: None,
            checksums: BTreeSet::new(),
            conflicting: false,
            lockfile: lockfile.to_owned(),
        }
    }
}

/// What one lockfile (or `go.mod` with its `go.sum`) contributed.
#[derive(Debug, Clone, Default)]
pub(crate) struct LockResult {
    pub(crate) occurrences: Vec<Occurrence>,
    /// Edges by index into `occurrences`.
    pub(crate) edges: Vec<(usize, usize)>,
    pub(crate) gaps: Vec<CoverageGap>,
    /// Directories (relative to the scan root) of local packages the lockfile resolves.
    pub(crate) member_dirs: Vec<String>,
    /// Names of local packages the lockfile resolves.
    pub(crate) member_names: Vec<String>,
}

impl LockResult {
    pub(crate) fn gap(&mut self, path: &str, reason: GapReason, detail: impl Into<String>) {
        self.gaps.push(gap(path, reason, detail));
    }

    /// Adds an occurrence and returns its index.
    pub(crate) fn push(&mut self, occurrence: Occurrence) -> usize {
        self.occurrences.push(occurrence);
        self.occurrences.len() - 1
    }

    /// A result that holds only one gap.
    pub(crate) fn failed(path: &str, reason: GapReason, detail: impl Into<String>) -> Self {
        let mut result = Self::default();
        result.gap(path, reason, detail);
        result
    }
}

pub(crate) fn gap(path: &str, reason: GapReason, detail: impl Into<String>) -> CoverageGap {
    CoverageGap {
        path: path.to_owned(),
        reason,
        detail: detail.into(),
    }
}

type ComponentKey = (Ecosystem, String, Option<String>, Origin);

/// Collects occurrences, edges and gaps from every parser.
#[derive(Debug, Default)]
pub(crate) struct Inventory {
    occurrences: Vec<Occurrence>,
    edges: Vec<(usize, usize)>,
    gaps: Vec<CoverageGap>,
}

impl Inventory {
    pub(crate) fn add(&mut self, result: LockResult) {
        let offset = self.occurrences.len();
        self.occurrences.extend(result.occurrences);
        self.edges.extend(
            result
                .edges
                .into_iter()
                .map(|(parent, child)| (parent + offset, child + offset)),
        );
        self.gaps.extend(result.gaps);
    }

    pub(crate) fn gap(&mut self, gap: CoverageGap) {
        self.gaps.push(gap);
    }

    pub(crate) fn finish(self) -> AnalyzeOutput {
        let mut groups: BTreeMap<ComponentKey, Vec<usize>> = BTreeMap::new();
        for (index, occurrence) in self.occurrences.iter().enumerate() {
            let key = (
                occurrence.ecosystem,
                occurrence.name.clone(),
                occurrence.version.clone(),
                occurrence.origin,
            );
            groups.entry(key).or_default().push(index);
        }

        let mut component_of: Vec<Option<u32>> = vec![None; self.occurrences.len()];
        let mut components = Vec::with_capacity(groups.len());
        for ((ecosystem, name, version, origin), members) in groups {
            let Ok(component_index) = u32::try_from(components.len()) else {
                break;
            };
            let mut locations = BTreeSet::new();
            let mut lockfiles = BTreeSet::new();
            let mut declared: BTreeSet<&BTreeSet<Checksum>> = BTreeSet::new();
            let mut conflicting = false;
            for &member in &members {
                let occurrence = &self.occurrences[member];
                component_of[member] = Some(component_index);
                if let Some(location) = &occurrence.location {
                    locations.insert(location.clone());
                }
                lockfiles.insert(occurrence.lockfile.clone());
                conflicting |= occurrence.conflicting;
                if !occurrence.checksums.is_empty() {
                    declared.insert(&occurrence.checksums);
                }
            }
            let checksum_withheld = conflicting || declared.len() > 1;
            let checksums = match declared.first() {
                Some(set) if !checksum_withheld => set.iter().cloned().collect(),
                _ => Vec::new(),
            };
            components.push(Component {
                ecosystem,
                name,
                version,
                origin,
                locations: locations.into_iter().collect(),
                checksums,
                checksum_withheld,
                lockfiles: lockfiles.into_iter().collect(),
            });
        }

        let edges: BTreeSet<Edge> = self
            .edges
            .iter()
            .filter_map(|&(parent, child)| {
                let parent = (*component_of.get(parent)?)?;
                let child = (*component_of.get(child)?)?;
                (parent != child).then_some(Edge { parent, child })
            })
            .collect();

        let gaps: BTreeSet<CoverageGap> = self.gaps.into_iter().collect();
        AnalyzeOutput {
            components,
            edges: edges.into_iter().collect(),
            gaps: gaps.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use corro_plugin_sdk::HashAlgorithm;

    use super::*;

    fn sha256(fill: char) -> Checksum {
        Checksum {
            algorithm: HashAlgorithm::Sha256,
            value: fill.to_string().repeat(64),
        }
    }

    fn occurrence(lockfile: &str, checksums: &[Checksum]) -> Occurrence {
        let mut occurrence = Occurrence::new(
            Ecosystem::Cargo,
            "serde".to_owned(),
            Some("1.0.0".to_owned()),
            Origin::Registry,
            lockfile,
        );
        occurrence.checksums = checksums.iter().cloned().collect();
        occurrence
    }

    fn merged(occurrences: Vec<Occurrence>) -> Component {
        let mut inventory = Inventory::default();
        inventory.add(LockResult {
            occurrences,
            ..LockResult::default()
        });
        let output = inventory.finish();
        assert_eq!(output.components.len(), 1);
        output.components[0].clone()
    }

    #[test]
    fn agreeing_checksums_are_kept() {
        let component = merged(vec![
            occurrence("a/Cargo.lock", &[sha256('a')]),
            occurrence("b/Cargo.lock", &[sha256('a')]),
            occurrence("c/Cargo.lock", &[]),
        ]);
        assert_eq!(component.checksums, vec![sha256('a')]);
        assert!(!component.checksum_withheld);
        assert_eq!(
            component.lockfiles,
            vec!["a/Cargo.lock", "b/Cargo.lock", "c/Cargo.lock"]
        );
    }

    #[test]
    fn disagreeing_checksums_are_withheld() {
        let component = merged(vec![
            occurrence("a/Cargo.lock", &[sha256('a')]),
            occurrence("b/Cargo.lock", &[sha256('b')]),
        ]);
        assert!(component.checksums.is_empty());
        assert!(component.checksum_withheld);
    }

    #[test]
    fn a_self_contradicting_entry_is_withheld() {
        let mut entry = occurrence("Cargo.lock", &[sha256('a')]);
        entry.conflicting = true;
        let component = merged(vec![entry]);
        assert!(component.checksums.is_empty());
        assert!(component.checksum_withheld);
    }

    #[test]
    fn edges_follow_merged_components_and_drop_self_loops() {
        let mut first = LockResult::default();
        let app = first.push(Occurrence::new(
            Ecosystem::Cargo,
            "app".to_owned(),
            Some("0.1.0".to_owned()),
            Origin::Path,
            "Cargo.lock",
        ));
        let serde = first.push(occurrence("Cargo.lock", &[]));
        first.edges.push((app, serde));
        first.edges.push((app, serde));
        let mut second = LockResult::default();
        let serde_again = second.push(occurrence("other/Cargo.lock", &[]));
        second.edges.push((serde_again, serde_again));

        let mut inventory = Inventory::default();
        inventory.add(first);
        inventory.add(second);
        let output = inventory.finish();
        assert_eq!(output.components.len(), 2);
        assert_eq!(output.components[0].name, "app");
        assert_eq!(
            output.edges,
            vec![Edge {
                parent: 0,
                child: 1
            }]
        );
    }
}
