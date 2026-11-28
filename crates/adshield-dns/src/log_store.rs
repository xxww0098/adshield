//! Bounded ring-buffer DNS query log and real-time blocking statistics store.

use std::collections::{HashMap, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

use adshield_filter::DnsRecordType;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Default maximum query log entries retained in memory.
pub const DEFAULT_MAX_LOG_ENTRIES: usize = 500;

/// Maximum distinct blocked domains tracked for "Top Blocked" aggregation (bounds mobile RAM).
const MAX_TRACKED_BLOCKED_DOMAINS: usize = 2048;

/// Conservative estimated payload bytes avoided per blocked ad/tracker request (~28 KiB).
const ESTIMATED_BYTES_PER_BLOCKED_REQUEST: u64 = 28_672;

/// Final resolution outcome recorded in the query log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QueryOutcome {
    /// Query was permitted and resolved (or evaluated clean).
    Allowed,
    /// Query was blocked directly by a filter rule.
    Blocked,
    /// Query was blocked after CNAME uncloaking revealed a tracker alias.
    CnameBlocked,
    /// Resolution failed due to upstream/network error.
    Error,
}

impl QueryOutcome {
    /// Returns `true` for direct blocks and CNAME-cloaking blocks.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked | Self::CnameBlocked)
    }

    /// Short uppercase status badge for UI rows.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Allowed => "ALLOWED",
            Self::Blocked => "BLOCKED",
            Self::CnameBlocked => "CNAME BLOCKED",
            Self::Error => "ERROR",
        }
    }
}

/// One recorded DNS query event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryLogEntry {
    /// Monotonic identifier unique within this session.
    pub id: u64,
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Normalized queried domain name.
    pub domain: String,
    /// DNS record type (`A`, `AAAA`, `HTTPS`, etc.).
    pub record_type: DnsRecordType,
    /// Final outcome.
    pub outcome: QueryOutcome,
    /// Raw filter rule that matched, if any.
    pub matched_rule: Option<String>,
    /// Source list ID (e.g. `"custom-privacy"`, `"user"`), if a rule matched.
    pub list_id: Option<String>,
    /// Blocked CNAME target domain, when `outcome == QueryOutcome::CnameBlocked`.
    pub cname_target: Option<String>,
    /// End-to-end processing latency in microseconds.
    pub latency_us: u64,
    /// Whether the answer was served from the local DNS cache.
    pub cached: bool,
    /// Upstream resolver label (or `"Local Engine"` for blocked/cached replies).
    pub upstream_label: String,
}

/// Cumulative traffic and protection counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStats {
    /// Total queries processed.
    pub total_queries: u64,
    /// Total blocked queries (direct + CNAME cloaking).
    pub blocked_queries: u64,
    /// Total allowed queries.
    pub allowed_queries: u64,
    /// Subset of blocked queries caught specifically by CNAME uncloaking.
    pub cname_blocked: u64,
    /// Responses served directly from the local DNS cache.
    pub cache_hits: u64,
    /// Estimated mobile data bytes saved by blocking ad/tracker connections.
    pub estimated_bytes_saved: u64,
}

impl TrafficStats {
    /// Blocked percentage in `[0.0, 100.0]`.
    #[must_use]
    pub fn block_rate_percent(&self) -> f64 {
        if self.total_queries == 0 {
            return 0.0;
        }
        (self.blocked_queries as f64 / self.total_queries as f64) * 100.0
    }
}

/// Frequency counter for top blocked domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainHitCount {
    /// Blocked domain name.
    pub domain: String,
    /// Number of times blocked in the current session.
    pub count: u64,
}

#[derive(Debug)]
struct LogInner {
    next_id: u64,
    max_entries: usize,
    entries: VecDeque<QueryLogEntry>,
    stats: TrafficStats,
    blocked_domain_counts: HashMap<String, u64>,
}

/// Thread-safe bounded ring buffer storing recent DNS query logs and aggregate metrics.
#[derive(Debug)]
pub struct QueryLogStore {
    inner: Mutex<LogInner>,
}

impl Default for QueryLogStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_LOG_ENTRIES)
    }
}

impl QueryLogStore {
    /// Creates a new [`QueryLogStore`] retaining at most `max_entries` recent queries.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(LogInner {
                next_id: 1,
                max_entries: max_entries.max(1),
                entries: VecDeque::with_capacity(max_entries.min(256)),
                stats: TrafficStats::default(),
                blocked_domain_counts: HashMap::new(),
            }),
        }
    }

    /// Appends a query event (newest first) and updates cumulative counters.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        domain: String,
        record_type: DnsRecordType,
        outcome: QueryOutcome,
        matched_rule: Option<String>,
        list_id: Option<String>,
        cname_target: Option<String>,
        latency_us: u64,
        cached: bool,
        upstream_label: String,
    ) -> QueryLogEntry {
        #[cfg(not(target_arch = "wasm32"))]
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        #[cfg(target_arch = "wasm32")]
        let timestamp_ms = 0u64;

        let mut inner = self.inner.lock();
        let id = inner.next_id;
        inner.next_id += 1;

        inner.stats.total_queries += 1;
        if cached {
            inner.stats.cache_hits += 1;
        }
        match outcome {
            QueryOutcome::Blocked => {
                inner.stats.blocked_queries += 1;
                inner.stats.estimated_bytes_saved += ESTIMATED_BYTES_PER_BLOCKED_REQUEST;
                record_blocked_domain(&mut inner.blocked_domain_counts, &domain);
            }
            QueryOutcome::CnameBlocked => {
                inner.stats.blocked_queries += 1;
                inner.stats.cname_blocked += 1;
                inner.stats.estimated_bytes_saved += ESTIMATED_BYTES_PER_BLOCKED_REQUEST;
                record_blocked_domain(&mut inner.blocked_domain_counts, &domain);
            }
            QueryOutcome::Allowed => {
                inner.stats.allowed_queries += 1;
            }
            QueryOutcome::Error => {}
        }

        let entry = QueryLogEntry {
            id,
            timestamp_ms,
            domain,
            record_type,
            outcome,
            matched_rule,
            list_id,
            cname_target,
            latency_us,
            cached,
            upstream_label,
        };

        inner.entries.push_front(entry.clone());
        while inner.entries.len() > inner.max_entries {
            inner.entries.pop_back();
        }

        entry
    }

    /// Updates only anonymous aggregate traffic counters without retaining any queried domain
    /// names in memory (used when `ResolverConfig::query_logging_enabled` is `false`).
    pub fn record_stats_only(&self, outcome: QueryOutcome, cached: bool) {
        let mut inner = self.inner.lock();
        inner.stats.total_queries += 1;
        if cached {
            inner.stats.cache_hits += 1;
        }
        match outcome {
            QueryOutcome::Blocked => {
                inner.stats.blocked_queries += 1;
                inner.stats.estimated_bytes_saved += ESTIMATED_BYTES_PER_BLOCKED_REQUEST;
            }
            QueryOutcome::CnameBlocked => {
                inner.stats.blocked_queries += 1;
                inner.stats.cname_blocked += 1;
                inner.stats.estimated_bytes_saved += ESTIMATED_BYTES_PER_BLOCKED_REQUEST;
            }
            QueryOutcome::Allowed => {
                inner.stats.allowed_queries += 1;
            }
            QueryOutcome::Error => {}
        }
    }

    /// Returns a snapshot of recent query log entries, newest first.
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<QueryLogEntry> {
        let inner = self.inner.lock();
        inner.entries.iter().take(limit).cloned().collect()
    }

    /// Returns cumulative traffic statistics.
    #[must_use]
    pub fn stats(&self) -> TrafficStats {
        self.inner.lock().stats
    }

    /// Returns the top blocked domains sorted by hit count descending, then name ascending.
    #[must_use]
    pub fn top_blocked(&self, limit: usize) -> Vec<DomainHitCount> {
        let inner = self.inner.lock();
        let mut counts: Vec<DomainHitCount> = inner
            .blocked_domain_counts
            .iter()
            .map(|(domain, &count)| DomainHitCount {
                domain: domain.clone(),
                count,
            })
            .collect();
        counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
        counts.truncate(limit);
        counts
    }

    /// Inspects up to `window` newest entries in place (zero cloning) for at least `threshold`
    /// upstream/resolution errors newer than `last_seen_id`, returning `(newest_error_id, domain)`.
    #[must_use]
    pub fn check_error_burst_since(
        &self,
        last_seen_id: u64,
        window: usize,
        threshold: usize,
    ) -> Option<(u64, String)> {
        let inner = self.inner.lock();
        let mut error_count = 0usize;
        let mut newest_error: Option<(u64, &str)> = None;
        for entry in inner.entries.iter().take(window) {
            if entry.id <= last_seen_id {
                break;
            }
            if entry.outcome == QueryOutcome::Error {
                error_count += 1;
                if newest_error.is_none() {
                    newest_error = Some((entry.id, entry.domain.as_str()));
                }
            }
        }
        if error_count >= threshold {
            newest_error.map(|(id, domain)| (id, domain.to_owned()))
        } else {
            None
        }
    }

    /// Clears stored query log entries, wipes per-domain blocked counters, releases backing buffers,
    /// and resets aggregate stats.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.entries.clear();
        inner.entries.shrink_to_fit();
        inner.blocked_domain_counts.clear();
        inner.blocked_domain_counts.shrink_to_fit();
        inner.stats = TrafficStats::default();
    }
}

fn record_blocked_domain(counts: &mut HashMap<String, u64>, domain: &str) {
    if let Some(existing) = counts.get_mut(domain) {
        *existing += 1;
        return;
    }
    if counts.len() >= MAX_TRACKED_BLOCKED_DOMAINS
        && let Some(evict_key) = counts
            .iter()
            .min_by(|(a_dom, a_cnt), (b_dom, b_cnt)| {
                a_cnt.cmp(b_cnt).then_with(|| a_dom.cmp(b_dom))
            })
            .map(|(dom, _)| dom.clone())
    {
        counts.remove(&evict_key);
    }
    counts.insert(domain.to_owned(), 1);
}
