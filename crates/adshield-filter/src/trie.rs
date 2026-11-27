//! Memory-compact reversed-label domain trie for `O(labels)` DNS rule matching.
//!
//! Designed to stay well within iOS's strict 15 MiB `NEPacketTunnelProvider` memory ceiling
//! while evaluating queries with zero heap allocations on the lookup hot path.

use rustc_hash::FxHashMap;

/// A node in the reversed-label domain trie.
#[derive(Debug, Clone)]
struct TrieNode<T> {
    children: FxHashMap<Box<str>, usize>,
    /// Rules matching this node's exact domain only.
    exact: Vec<T>,
    /// Rules matching this node's domain and any descendant subdomain.
    suffix: Vec<T>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            children: FxHashMap::default(),
            exact: Vec::new(),
            suffix: Vec::new(),
        }
    }
}

/// Reversed-label domain trie storing exact and suffix-matched values.
#[derive(Debug, Clone)]
pub struct DomainTrie<T> {
    nodes: Vec<TrieNode<T>>,
    entry_count: usize,
}

impl<T> Default for DomainTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> DomainTrie<T> {
    /// Creates an empty [`DomainTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
            entry_count: 0,
        }
    }

    /// Inserts a suffix-matching entry (matches `normalized_domain` and all subdomains).
    pub fn insert_suffix(&mut self, normalized_domain: &str, value: T) {
        let idx = self.ensure_path(normalized_domain);
        self.nodes[idx].suffix.push(value);
        self.entry_count += 1;
    }

    /// Inserts an exact-matching entry (matches `normalized_domain` only).
    pub fn insert_exact(&mut self, normalized_domain: &str, value: T) {
        let idx = self.ensure_path(normalized_domain);
        self.nodes[idx].exact.push(value);
        self.entry_count += 1;
    }

    /// Visits every entry matching `normalized_domain` (all ancestor suffix entries plus
    /// exact entries at the final node) without allocating.
    ///
    /// Stops early if `visitor` returns `true`.
    pub fn visit_matches<'a>(
        &'a self,
        normalized_domain: &str,
        mut visitor: impl FnMut(&'a T) -> bool,
    ) {
        let mut cursor = 0usize;
        let mut labels = normalized_domain.rsplit('.').peekable();

        while let Some(label) = labels.next() {
            let Some(&next) = self.nodes[cursor].children.get(label) else {
                return;
            };
            cursor = next;

            for item in &self.nodes[cursor].suffix {
                if visitor(item) {
                    return;
                }
            }

            if labels.peek().is_none() {
                for item in &self.nodes[cursor].exact {
                    if visitor(item) {
                        return;
                    }
                }
            }
        }
    }

    /// Number of entries stored in this trie.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count
    }

    /// Returns `true` when no entries have been inserted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Shrinks internal containers after bulk construction to minimize RAM usage.
    pub fn shrink_to_fit(&mut self) {
        self.nodes.shrink_to_fit();
        for node in &mut self.nodes {
            node.children.shrink_to_fit();
            node.exact.shrink_to_fit();
            node.suffix.shrink_to_fit();
        }
    }

    /// Rough heap footprint estimate in bytes for diagnostics and iOS memory budgeting.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        let base = self.nodes.capacity() * std::mem::size_of::<TrieNode<T>>();
        let per_node: usize = self
            .nodes
            .iter()
            .map(|node| {
                let labels: usize = node.children.keys().map(|k| k.len() + 16).sum();
                let map_buckets = node.children.capacity() * 24;
                let values =
                    (node.exact.capacity() + node.suffix.capacity()) * std::mem::size_of::<T>();
                labels + map_buckets + values
            })
            .sum();
        base + per_node
    }

    fn ensure_path(&mut self, normalized_domain: &str) -> usize {
        let mut cursor = 0usize;
        for label in normalized_domain.rsplit('.') {
            if let Some(&next) = self.nodes[cursor].children.get(label) {
                cursor = next;
            } else {
                let next_idx = self.nodes.len();
                self.nodes.push(TrieNode::default());
                self.nodes[cursor].children.insert(label.into(), next_idx);
                cursor = next_idx;
            }
        }
        cursor
    }
}
