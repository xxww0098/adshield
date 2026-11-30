//! Bounded, TTL-aware in-memory DNS response cache supporting RFC 2308 negative caching,
//! optimistic stale-while-revalidate lookups, and ECHConfigList caching.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use adshield_filter::DnsRecordType;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Default maximum cached DNS responses (~1 MiB worst case, safe inside iOS 15 MiB tunnel).
pub const DEFAULT_CACHE_CAPACITY: usize = 2048;

/// Minimum TTL clamped on positive cached answers.
pub const DEFAULT_MIN_TTL_SECS: u32 = 30;

/// Maximum TTL clamped on positive cached answers.
pub const DEFAULT_MAX_TTL_SECS: u32 = 3600;

/// Minimum TTL clamped on negative (NXDOMAIN / NODATA) cached answers per RFC 2308.
pub const DEFAULT_MIN_NEGATIVE_TTL_SECS: u32 = 10;

/// Maximum TTL clamped on negative (NXDOMAIN / NODATA) cached answers per RFC 2308.
pub const DEFAULT_MAX_NEGATIVE_TTL_SECS: u32 = 900;

/// Default grace period during which an expired positive cache entry may be returned as `Stale`
/// when optimistic caching (`stale-while-revalidate`) is enabled.
pub const DEFAULT_OPTIMISTIC_STALE_WINDOW: Duration = Duration::from_secs(24 * 3600);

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

/// Outcome of an optimistic cache lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    /// Entry is still within its TTL and can be served directly.
    Fresh(Vec<u8>),
    /// Entry expired within the optimistic grace window; serve immediately and refresh in background.
    Stale(Vec<u8>),
    /// No usable cached entry exists.
    Miss,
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
    is_negative: bool,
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
    stale_window: Duration,
    hits: u64,
    misses: u64,
}

impl CacheInner {
    fn compact_order(&mut self) {
        self.order.retain(|(key, generation)| {
            self.map
                .get(key)
                .is_some_and(|entry| entry.generation == *generation)
        });
    }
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
                stale_window: DEFAULT_OPTIMISTIC_STALE_WINDOW,
                hits: 0,
                misses: 0,
            }),
        }
    }

    /// Looks up a fresh cached wire response for `(normalized_domain, record_type)` at `now`.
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

    /// Looks up a cached wire response with optional optimistic stale-while-revalidate semantics.
    #[must_use]
    pub fn get_optimistic_at(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
        now: Instant,
    ) -> CacheLookup {
        let mut inner = self.inner.lock();
        let key = CacheKey {
            domain: normalized_domain.to_owned(),
            record_type,
        };
        if let Some(entry) = inner.map.get(&key) {
            if entry.expires_at > now {
                let bytes = entry.response_wire.clone();
                inner.hits += 1;
                return CacheLookup::Fresh(bytes);
            }
            if !entry.is_negative
                && now.saturating_duration_since(entry.expires_at) <= inner.stale_window
            {
                let bytes = entry.response_wire.clone();
                inner.hits += 1;
                return CacheLookup::Stale(bytes);
            }
            inner.map.remove(&key);
        }
        inner.misses += 1;
        CacheLookup::Miss
    }

    /// Looks up a fresh cached wire response using [`Instant::now`] (returns `None` on bare `wasm32`).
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

    /// Looks up an entry with optimistic stale-while-revalidate support using [`Instant::now`].
    #[must_use]
    pub fn get_optimistic(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
    ) -> CacheLookup {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.get_optimistic_at(normalized_domain, record_type, Instant::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (normalized_domain, record_type);
            let mut inner = self.inner.lock();
            inner.misses += 1;
            CacheLookup::Miss
        }
    }

    /// Inserts a positive DNS wire response with TTL clamped to `[min_ttl, max_ttl]`.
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
        insert_entry_locked(
            &mut inner,
            normalized_domain,
            record_type,
            response_wire,
            clamped_ttl,
            false,
            now,
        );
    }

    /// Inserts a negative (NXDOMAIN / NODATA) DNS wire response clamped to `[10s, 900s]`.
    pub fn insert_negative_at(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
        response_wire: Vec<u8>,
        ttl_secs: u32,
        now: Instant,
    ) {
        let mut inner = self.inner.lock();
        let min_neg = Duration::from_secs(u64::from(DEFAULT_MIN_NEGATIVE_TTL_SECS));
        let max_neg = Duration::from_secs(u64::from(DEFAULT_MAX_NEGATIVE_TTL_SECS));
        let clamped_ttl = Duration::from_secs(u64::from(ttl_secs)).clamp(min_neg, max_neg);
        insert_entry_locked(
            &mut inner,
            normalized_domain,
            record_type,
            response_wire,
            clamped_ttl,
            true,
            now,
        );
    }

    /// Inserts a positive DNS wire response using [`Instant::now`] (no-op on bare `wasm32`).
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

    /// Inserts a negative (NXDOMAIN / NODATA) wire response using [`Instant::now`].
    pub fn insert_negative(
        &self,
        normalized_domain: &str,
        record_type: DnsRecordType,
        response_wire: Vec<u8>,
        ttl_secs: u32,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.insert_negative_at(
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
            inner.compact_order();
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

    /// Clears all cached entries and releases backing buffers while preserving cumulative hit/miss counters.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.map.clear();
        inner.map.shrink_to_fit();
        inner.order.clear();
        inner.order.shrink_to_fit();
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

fn insert_entry_locked(
    inner: &mut CacheInner,
    normalized_domain: &str,
    record_type: DnsRecordType,
    response_wire: Vec<u8>,
    ttl: Duration,
    is_negative: bool,
    now: Instant,
) {
    let key = CacheKey {
        domain: normalized_domain.to_owned(),
        record_type,
    };
    let generation = inner.next_generation;
    inner.next_generation = inner.next_generation.wrapping_add(1);
    let entry = CacheEntry {
        response_wire,
        expires_at: now + ttl,
        is_negative,
        generation,
    };

    inner.map.insert(key.clone(), entry);
    inner.order.push_back((key, generation));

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

    let max_order_len = inner.capacity.saturating_mul(2).max(16);
    if inner.order.len() > max_order_len {
        inner.compact_order();
    }
}

/// Bounded in-memory cache of raw `ECHConfigList` bytes extracted from Type 65 HTTPS records.
///
/// Consumed in-process by `adshield-tls` for dual-leg ECH (strip `ech` toward local clients,
/// inject real `ECHConfigList` toward upstream TLS servers).
#[derive(Debug)]
pub struct EchConfigCache {
    inner: Mutex<EchCacheInner>,
}

#[derive(Debug)]
struct EchCacheInner {
    map: HashMap<String, (Vec<u8>, Instant)>,
    order: VecDeque<String>,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    capacity: usize,
}

impl Default for EchConfigCache {
    fn default() -> Self {
        Self::new(512)
    }
}

impl EchConfigCache {
    /// Creates an [`EchConfigCache`] holding up to `capacity` domains.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(EchCacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                capacity: capacity.max(16),
            }),
        }
    }

    /// Stores an `ECHConfigList` for `normalized_domain` with clamped TTL.
    pub fn insert(&self, normalized_domain: &str, ech_config_list: Vec<u8>, ttl_secs: u32) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut inner = self.inner.lock();
            let ttl = Duration::from_secs(u64::from(ttl_secs.clamp(30, 3600)));
            let key = normalized_domain.to_owned();
            if !inner.map.contains_key(&key) {
                inner.order.push_back(key.clone());
            }
            inner
                .map
                .insert(key, (ech_config_list, Instant::now() + ttl));
            while inner.map.len() > inner.capacity {
                if let Some(oldest) = inner.order.pop_front() {
                    inner.map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (normalized_domain, ech_config_list, ttl_secs);
        }
    }

    /// Returns a fresh cached `ECHConfigList` for `normalized_domain`, if available.
    #[must_use]
    pub fn get(&self, normalized_domain: &str) -> Option<Vec<u8>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut inner = self.inner.lock();
            let now = Instant::now();
            if let Some((bytes, exp)) = inner.map.get(normalized_domain) {
                if *exp > now {
                    return Some(bytes.clone());
                }
                inner.map.remove(normalized_domain);
                inner.order.retain(|key| key != normalized_domain);
            }
            None
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = normalized_domain;
            None
        }
    }

    /// Clears all cached ECH configurations.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.map.clear();
        inner.order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_keeps_stale_answers_evictable() {
        let cache = DnsCache::new(2, Duration::from_secs(1), Duration::from_secs(60));
        let start = Instant::now();
        let later = start + Duration::from_secs(2);
        let ty = DnsRecordType::A;
        cache.insert_at("old.test", ty, vec![1], 1, start);
        for _ in 0..17 {
            cache.insert_at("hot.test", ty, vec![2], 60, later);
        }
        assert_eq!(
            cache.get_optimistic_at("old.test", ty, later),
            CacheLookup::Stale(vec![1])
        );
        cache.insert_at("new.test", ty, vec![3], 60, later);
        assert_eq!(cache.get_at("hot.test", ty, later), Some(vec![2]));
        assert_eq!(
            cache.get_optimistic_at("old.test", ty, later),
            CacheLookup::Miss
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn ech_reinsertion_after_expiry_gets_a_new_fifo_position() {
        let cache = EchConfigCache::new(16);
        cache.insert("renewed.test", vec![1], 30);
        cache.inner.lock().map.get_mut("renewed.test").unwrap().1 = Instant::now();
        assert!(cache.get("renewed.test").is_none());
        for index in 0..15 {
            cache.insert(&format!("other-{index}.test"), vec![0], 60);
        }
        cache.insert("renewed.test", vec![2], 60);
        cache.insert("new.test", vec![3], 60);
        assert_eq!(cache.get("renewed.test"), Some(vec![2]));
        assert!(cache.get("other-0.test").is_none());
    }
}
