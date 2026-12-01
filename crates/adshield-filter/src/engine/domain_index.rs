use std::hash::{BuildHasher, RandomState};

use super::{DnsRecordType, StoredRule};

/// Each bucket is a contiguous run of rule indices in source order. Domain text lives in the rule.
#[derive(Debug, Clone, Default)]
pub(super) struct DomainIndex {
    hash: RandomState,
    offsets: Box<[usize]>,
    entries: Box<[usize]>,
    tags: Box<[u8]>,
    has_suffix: bool,
    has_exact: bool,
}

impl DomainIndex {
    pub(super) fn new(rules: &[StoredRule], domain_count: usize) -> Self {
        if domain_count == 0 {
            return Self::default();
        }
        let hash = RandomState::new();
        let buckets = domain_count.div_ceil(4).next_power_of_two();
        let bucket = |hash: u64| hash as usize & (buckets - 1);
        let mut offsets = vec![0; buckets + 1];
        let mut has_suffix = false;
        let mut has_exact = false;
        for key in rules.iter().filter_map(StoredRule::domain_key) {
            has_exact |= key.1;
            has_suffix |= !key.1;
            offsets[bucket(hash.hash_one(key))] += 1;
        }
        let mut end = 0;
        for offset in &mut offsets {
            end += *offset;
            *offset = end;
        }
        let mut entries = vec![0; domain_count];
        let mut tags = vec![0; domain_count];
        // Filling backwards turns bucket ends into starts and preserves equal-priority ties.
        for (index, rule) in rules.iter().enumerate().rev() {
            if let Some(key) = rule.domain_key() {
                let hash = hash.hash_one(key);
                let offset = &mut offsets[bucket(hash)];
                *offset -= 1;
                entries[*offset] = index;
                tags[*offset] = (hash >> 56) as u8;
            }
        }
        Self {
            hash,
            offsets: offsets.into_boxed_slice(),
            entries: entries.into_boxed_slice(),
            tags: tags.into_boxed_slice(),
            has_suffix,
            has_exact,
        }
    }

    pub(super) fn best_match<'a>(
        &self,
        rules: &'a [StoredRule],
        domain: &str,
        record_type: DnsRecordType,
    ) -> Option<&'a StoredRule> {
        if self.entries.is_empty() {
            return None;
        }
        let mut best: Option<&StoredRule> = None;
        let mut visit = |key| {
            let hash = self.hash.hash_one(key);
            let bucket = hash as usize & (self.offsets.len() - 2);
            for slot in self.offsets[bucket]..self.offsets[bucket + 1] {
                // Reject most collisions without loading a rule and its domain string.
                if self.tags[slot] != (hash >> 56) as u8 {
                    continue;
                }
                let rule = &rules[self.entries[slot]];
                if best.is_none_or(|prior| rule.priority > prior.priority)
                    && rule.domain_key() == Some(key)
                    && rule.matches(domain, record_type)
                {
                    best = Some(rule);
                }
            }
        };
        if self.has_suffix {
            for (i, _) in domain.rmatch_indices('.') {
                visit((&domain[i + 1..], false));
            }
            visit((domain, false));
        }
        if self.has_exact {
            visit((domain, true));
        }
        best
    }

    pub(super) fn estimated_bytes(&self) -> usize {
        size_of_val(&*self.offsets) + size_of_val(&*self.entries) + self.tags.len()
    }
}
