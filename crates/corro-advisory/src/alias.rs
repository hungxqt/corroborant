//! Alias groups and the deterministic winner rule (INV-20, M6 6.4).
//!
//! Identifiers that name the same vulnerability (a record's `id` and its `aliases`, joined
//! transitively) form one group. The winner is the smallest identifier by prefix rank
//! (`CVE-` < `GHSA-` < `RUSTSEC-` < `GO-` < `PYSEC-` < any other), then by bytes. Every other
//! member is kept as a withheld alias and shown next to the winner.

use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Identifier prefixes in winner order; anything else ranks after them.
pub const PREFIX_ORDER: [&str; 5] = ["CVE-", "GHSA-", "RUSTSEC-", "GO-", "PYSEC-"];

fn prefix_rank(id: &str) -> usize {
    PREFIX_ORDER
        .iter()
        .position(|prefix| id.starts_with(prefix))
        .unwrap_or(PREFIX_ORDER.len())
}

/// The winner order: prefix rank, then bytes. A total order on identifiers.
pub fn compare_ids(left: &str, right: &str) -> Ordering {
    prefix_rank(left)
        .cmp(&prefix_rank(right))
        .then_with(|| left.as_bytes().cmp(right.as_bytes()))
}

/// One group of identifiers that name the same vulnerability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasGroup {
    winner: String,
    withheld: Vec<String>,
}

impl AliasGroup {
    /// The winning identifier.
    pub fn winner(&self) -> &str {
        &self.winner
    }

    /// The other identifiers of the group, in winner order.
    pub fn withheld(&self) -> &[String] {
        &self.withheld
    }

    /// Whether `id` belongs to the group.
    pub fn contains(&self, id: &str) -> bool {
        self.winner == id || self.withheld.iter().any(|member| member == id)
    }
}

/// Union-find over identifiers, keyed in byte order so the result does not depend on the
/// order in which records are added.
#[derive(Debug, Default, Clone)]
pub struct AliasGraph {
    index: BTreeMap<String, usize>,
    parent: Vec<usize>,
}

impl AliasGraph {
    /// An empty graph.
    pub fn new() -> Self {
        Self::default()
    }

    fn node(&mut self, id: &str) -> usize {
        if let Some(&node) = self.index.get(id) {
            return node;
        }
        let node = self.parent.len();
        self.parent.push(node);
        self.index.insert(id.to_owned(), node);
        node
    }

    fn root(&mut self, mut node: usize) -> usize {
        while self.parent[node] != node {
            let grandparent = self.parent[self.parent[node]];
            self.parent[node] = grandparent;
            node = grandparent;
        }
        node
    }

    /// Adds a record identifier and its aliases as one connected set.
    pub fn add<S: AsRef<str>>(&mut self, id: &str, aliases: &[S]) {
        let first = self.node(id);
        for alias in aliases {
            let other = self.node(alias.as_ref());
            let (a, b) = (self.root(first), self.root(other));
            if a != b {
                // Link the larger index under the smaller one; any fixed rule works because
                // groups, not roots, are the output.
                let (low, high) = if a < b { (a, b) } else { (b, a) };
                self.parent[high] = low;
            }
        }
    }

    /// The groups, ordered by winner.
    pub fn groups(mut self) -> Vec<AliasGroup> {
        let ids: Vec<(String, usize)> = std::mem::take(&mut self.index).into_iter().collect();
        let mut members: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for (id, node) in ids {
            let root = self.root(node);
            members.entry(root).or_default().push(id);
        }
        let mut groups: Vec<AliasGroup> = members
            .into_values()
            .filter_map(|mut ids| {
                ids.sort_by(|a, b| compare_ids(a, b));
                let mut ids = ids.into_iter();
                let winner = ids.next()?;
                Some(AliasGroup {
                    winner,
                    withheld: ids.collect(),
                })
            })
            .collect();
        groups.sort_by(|a, b| compare_ids(&a.winner, &b.winner));
        groups
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_rank_comes_before_bytes() {
        let mut ids = vec![
            "ZZZ-1",
            "PYSEC-2021-1",
            "GO-2022-0001",
            "RUSTSEC-2021-0001",
            "GHSA-aaaa-bbbb-cccc",
            "CVE-2021-9999",
            "CVE-2021-10000",
            "ABC-1",
        ];
        ids.sort_by(|a, b| compare_ids(a, b));
        assert_eq!(
            ids,
            [
                "CVE-2021-10000",
                "CVE-2021-9999",
                "GHSA-aaaa-bbbb-cccc",
                "RUSTSEC-2021-0001",
                "GO-2022-0001",
                "PYSEC-2021-1",
                "ABC-1",
                "ZZZ-1",
            ]
        );
    }

    #[test]
    fn transitive_aliases_join_one_group() {
        let mut graph = AliasGraph::new();
        graph.add("GHSA-aaaa-bbbb-cccc", &["CVE-2026-0001"]);
        graph.add("RUSTSEC-2026-0001", &["GHSA-aaaa-bbbb-cccc"]);
        graph.add("RUSTSEC-2026-0002", &[] as &[&str]);
        let groups = graph.groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].winner(), "CVE-2026-0001");
        assert_eq!(
            groups[0].withheld(),
            ["GHSA-aaaa-bbbb-cccc", "RUSTSEC-2026-0001"]
        );
        assert!(groups[0].contains("RUSTSEC-2026-0001"));
        assert_eq!(groups[1].winner(), "RUSTSEC-2026-0002");
        assert!(groups[1].withheld().is_empty());
    }

    #[test]
    fn duplicate_and_self_aliases_are_harmless() {
        let mut graph = AliasGraph::new();
        graph.add(
            "GO-2026-0001",
            &["GO-2026-0001", "CVE-2026-0002", "CVE-2026-0002"],
        );
        let groups = graph.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].winner(), "CVE-2026-0002");
        assert_eq!(groups[0].withheld(), ["GO-2026-0001"]);
    }
}
