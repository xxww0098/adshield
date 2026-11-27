//! Bounded, TTL-aware in-memory DNS response cache sized for mobile memory budgets.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use adshield_filter::DnsRecordType;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Default maximum cached DNS responses (~1 MiB worst case, safe inside iOS 15 MiB tunnel).
pub const DEFAULT_CACHE_CAPACITY: usize = 2048;

/// Minimum TTL clamped on cached answers.
pub const DEFAULT_MIN_TTL_SECS: u32 = 30;

/// Maximum TTL clamped on cached answers.
pub const DEFAULT_MAX_TTL_SECS: u32 = 3600;

/// Snapshot of DNS cache performance counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Current number of cached records.
    pub entries: usize,
    /// Total cache hits since startup or last reset.
    pub hits: u64,
    /// Total cache misses since startup or last reset.
    pub misses: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    domain: String,
    record_type: DnsRecordType,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    response_wire: Vec<u8>,
    expires_at: Instant,
    generation: u64,
}

#[derive(Debug)]
struct CacheInner {
    map: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<(CacheKey, u64)>,
    next_generation: u64,
    capacity: usize,
    min_ttl: Duration,
    max_ttl: Duration,
    hits: u64,
    misses: u64,
}

/// Thread-safe bounded TTL DNS response cache.
#[derive(Debug)]
pub struct DnsCache {
    inner: Mutex<CacheInner>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_CACHE_CAPACITY,
            Duration::from_secs(u64::from(DEFAULT_MIN_TTL_SECS)),
            Duration::from_secs(u64::from(DEFAULT_MAX_TTL_SECS)),
        )
    }
}

impl DnsCache {
    /// Creates a new [`DnsCache`] with explicit capacity and TTL clamp bounds.
    #[must_use]
    pub fn new(capacity: usize, min_ttl: Duration, max_ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                map: HashMap::with_capacity(capacity.min(256)),
                order: VecDeque::with_capacity(capacity.min(256)),
                next_generation: 1,
                capacity: capacity.max(1),
                min_ttl,
                max_ttl: max_ttl.max(min_ttl),
                hits: 0,
                misses: 0,
            }),
        }
    }

    /// Looks up a cached wire response for `(normalized_domain, record_type)` at `now`.
    #[must_use]
    pub fn get_at(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let mut inner = self.inner.lock();
        let key = CacheKey {
            domain: normalized_domain.to_owned(),
            record_type,
        };
        if let Some(entry) = inner.map.get(&key) {
            if entry.expires_at > now {
                let bytes = entry.response_wire.clone();
                inner.hits += 1;
                return Some(bytes);
            }
            inner.map.remove(&key);
        }
        inner.misses += 1;
        None
    }

    /// Looks up a cached wire response using [`Instant::now`] (returns `None` on bare `wasm32`).
    #[must_use]
    pub fn get(&self, normalized_domain: &str, record_type: DnsRecordType) -> Option<Vec<u8>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.get_at(normalized_domain, record_type, Instant::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (normalized_domain, record_type);
            let mut inner = self.inner.lock();
            inner.misses += 1;
            None
        }
    }

    /// Inserts a DNS wire response with TTL clamped to `[min_ttl, max_ttl]`.
    pub fn insert_at(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
        response_wire: Vec<u8>,
        ttl_secs: u32,
        now: Instant,
    ) {
        let mut inner = self.inner.lock();
        let clamped_ttl =
            Duration::from_secs(u64::from(ttl_secs)).clamp(inner.min_ttl, inner.max_ttl);
        let key = CacheKey {
            domain: normalized_domain.to_owned(),
            record_type,
        };
        let generation = inner.next_generation;
        inner.next_generation = inner.next_generation.wrapping_add(1);
        let entry = CacheEntry {
            response_wire,
            expires_at: now + clamped_ttl,
            generation,
        };

        inner.map.insert(key.clone(), entry);
        inner.order.push_back((key, generation));

        // Evict oldest live entries until within capacity, ignoring stale queue entries
        // whose keys were already expired or overwritten with a newer generation.
        while inner.map.len() > inner.capacity {
            let Some((oldest_key, queued_gen)) = inner.order.pop_front() else {
                break;
            };
            let should_remove = inner
                .map
                .get(&oldest_key)
                .is_some_and(|cur| cur.generation == queued_gen);
            if should_remove {
                inner.map.remove(&oldest_key);
            }
        }

        // Periodically compact stale tombstones from `order` so its memory stays strictly bounded
        // even when entries expire via `get_at` without hitting capacity.
        let max_order_len = inner.capacity.saturating_mul(2).max(16);
        if inner.order.len() > max_order_len {
            let mut compacted = VecDeque::with_capacity(inner.map.len());
            while let Some((k, gen_id)) = inner.order.pop_front() {
                if inner
                    .map
                    .get(&k)
                    .is_some_and(|cur| cur.generation == gen_id && cur.expires_at > now)
                {
                    compacted.push_back((k, gen_id));
                }
            }
            inner.order = compacted;
        }
    }

    /// Inserts a DNS wire response using [`Instant::now`] (no-op on bare `wasm32`).
    pub fn insert(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
        response_wire: Vec<u8>,
        ttl_secs: u32,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.insert_at(
                normalized_domain,
                record_type,
                response_wire,
                ttl_secs,
                Instant::now(),
            );
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (normalized_domain, record_type, response_wire, ttl_secs);
        }
    }

    /// Evicts entries expired at `now` and compacts stale queue tombstones, returning how many
    /// entries were removed.
    pub fn prune_expired_at(&self, now: Instant) -> usize {
        let mut inner = self.inner.lock();
        let before = inner.map.len();
        inner.map.retain(|_, entry| entry.expires_at > now);
        let removed = before.saturating_sub(inner.map.len());
        if removed > 0 || inner.order.len() > inner.map.len().saturating_add(64) {
            let mut compacted = VecDeque::with_capacity(inner.map.len());
            while let Some((k, gen_id)) = inner.order.pop_front() {
                if inner
                    .map
                    .get(&k)
                    .is_some_and(|cur| cur.generation == gen_id && cur.expires_at > now)
                {
                    compacted.push_back((k, gen_id));
                }
            }
            inner.order = compacted;
        }
        removed
    }

    /// Evicts entries expired at [`Instant::now`] (returns `0` on bare `wasm32`).
    pub fn prune_expired(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.prune_expired_at(Instant::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }

    /// Clears all cached entries while preserving cumulative hit/miss counters.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.map.clear();
        inner.order.clear();
    }

    /// Returns current cache statistics.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let inner = self.inner.lock();
        CacheStats {
            entries: inner.map.len(),
            hits: inner.hits,
            misses: inner.misses,
        }
    }
}
