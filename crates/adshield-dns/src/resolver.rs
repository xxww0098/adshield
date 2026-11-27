//! End-to-end DNS filtering resolver integrating [`FilterEngine`], [`DnsCache`],
//! CNAME uncloaking, [`UpstreamTransport`], TUN packet handling, and [`QueryLogStore`].

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[cfg(not(target_arch = "wasm32"))]
struct Stopwatch(std::time::Instant);

#[cfg(target_arch = "wasm32")]
struct Stopwatch;

impl Stopwatch {
    fn start() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self(std::time::Instant::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self
        }
    }

    fn elapsed_us(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.0.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }
}

use adshield_filter::{BlockReason, Decision, DnsRecordType, FilterEngine, normalize_domain};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::{
    cache::{CacheStats, DnsCache},
    error::DnsError,
    log_store::{DomainHitCount, QueryLogEntry, QueryLogStore, QueryOutcome, TrafficStats},
    packet::{DNS_PORT, build_tun_udp_reply, parse_tun_udp_packet},
    upstream::{NetworkUpstream, UPSTREAM_PRESETS, UpstreamTransport},
    wire::{
        BlockMode, DNS_HEADER_LEN, parse_message, rewrite_transaction_id,
        synthesize_blocked_response,
    },
};

/// Runtime settings controlling [`DnsResolver`] behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverConfig {
    /// Master switch: when `false`, all queries pass through unblocked.
    pub protection_enabled: bool,
    /// Wire-format synthesis policy for blocked domains.
    pub block_mode: BlockMode,
    /// Inspect DNS answer CNAME chains for disguised trackers.
    pub cname_uncloaking: bool,
    /// Cache upstream DNS answers respecting TTL bounds.
    pub cache_enabled: bool,
    /// Display label for the active upstream resolver.
    pub upstream_label: String,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            protection_enabled: true,
            block_mode: BlockMode::NullIp,
            cname_uncloaking: true,
            cache_enabled: true,
            upstream_label: UPSTREAM_PRESETS[0].name.to_owned(),
        }
    }
}

/// Output of resolving a wire-format DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPacket {
    /// Wire-format DNS response ready to return to the client.
    pub wire: Vec<u8>,
    /// Recorded log entry describing the decision and timing.
    pub entry: QueryLogEntry,
}

/// Result of inspecting a domain directly against the filter engine (offline-capable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainInspection {
    /// Normalized domain name.
    pub domain: String,
    /// Record type tested.
    pub record_type: DnsRecordType,
    /// Evaluation verdict.
    pub outcome: QueryOutcome,
    /// Matched rule text, if any.
    pub matched_rule: Option<String>,
    /// Source list ID, if any.
    pub list_id: Option<String>,
    /// Evaluation latency in microseconds.
    pub latency_us: u64,
}

/// Result of evaluating a system-proxy HTTP/HTTPS/SOCKS target against the live [`FilterEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyVerdict {
    /// Whether the connection should be blocked.
    pub blocked: bool,
    /// Matched rule text, if any.
    pub matched_rule: Option<String>,
    /// Source list ID, if any.
    pub list_id: Option<String>,
}

/// Central thread-safe DNS filtering resolver shared by the NSH UI, desktop proxies,
/// Android `VpnService`, and iOS `NEPacketTunnelProvider`.
#[derive(Debug)]
pub struct DnsResolver {
    engine: RwLock<Arc<FilterEngine>>,
    upstream: RwLock<Arc<dyn UpstreamTransport>>,
    config: RwLock<ResolverConfig>,
    cache: DnsCache,
    logs: QueryLogStore,
    query_seq: AtomicU64,
    query_events_tx: watch::Sender<u64>,
}

impl DnsResolver {
    /// Creates a new [`DnsResolver`] with the given filter engine, upstream transport, and config.
    #[must_use]
    pub fn new(
        engine: Arc<FilterEngine>,
        upstream: Arc<dyn UpstreamTransport>,
        config: ResolverConfig,
    ) -> Self {
        let (query_events_tx, _) = watch::channel(0);
        Self {
            engine: RwLock::new(engine),
            upstream: RwLock::new(upstream),
            config: RwLock::new(config),
            cache: DnsCache::default(),
            logs: QueryLogStore::default(),
            query_seq: AtomicU64::new(0),
            query_events_tx,
        }
    }

    /// Subscribes to live notifications whenever a DNS query is recorded (e.g. via [`crate::LocalDnsServer`]).
    #[must_use]
    pub fn subscribe_query_events(&self) -> watch::Receiver<u64> {
        self.query_events_tx.subscribe()
    }

    fn notify_query_recorded(&self) {
        let next = self.query_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.query_events_tx.send(next);
    }

    /// Creates a [`DnsResolver`] configured with the default Cloudflare DoH upstream.
    #[must_use]
    pub fn with_default_upstream(engine: Arc<FilterEngine>, config: ResolverConfig) -> Self {
        let upstream = Arc::new(NetworkUpstream::new(UPSTREAM_PRESETS[0].to_protocol()));
        Self::new(engine, upstream, config)
    }

    /// Atomically swaps in a newly compiled [`FilterEngine`] and flushes stale cached replies.
    pub fn replace_engine(&self, new_engine: Arc<FilterEngine>) {
        *self.engine.write() = new_engine;
        self.cache.clear();
    }

    /// Returns a cloned [`Arc`] snapshot of the active [`FilterEngine`].
    #[must_use]
    pub fn engine(&self) -> Arc<FilterEngine> {
        Arc::clone(&self.engine.read())
    }

    /// Atomically replaces the active upstream transport and clears the cache.
    pub fn replace_upstream(&self, label: String, new_upstream: Arc<dyn UpstreamTransport>) {
        *self.upstream.write() = new_upstream;
        self.config.write().upstream_label = label;
        self.cache.clear();
    }

    /// Updates resolver configuration in place, flushing stale cached entries whenever
    /// filtering security policies (`protection_enabled`, `cname_uncloaking`, `block_mode`) change.
    pub fn update_config(&self, mutate: impl FnOnce(&mut ResolverConfig)) {
        let should_flush = {
            let mut cfg = self.config.write();
            let prev_protection = cfg.protection_enabled;
            let prev_cname = cfg.cname_uncloaking;
            let prev_block_mode = cfg.block_mode;
            mutate(&mut cfg);
            cfg.protection_enabled != prev_protection
                || cfg.cname_uncloaking != prev_cname
                || cfg.block_mode != prev_block_mode
        };
        if should_flush {
            self.cache.clear();
        }
    }

    /// Returns a snapshot of the current [`ResolverConfig`].
    #[must_use]
    pub fn config(&self) -> ResolverConfig {
        self.config.read().clone()
    }

    /// Evicts expired DNS cache entries and compacts stale queue tombstones.
    pub fn prune_expired_cache(&self) -> usize {
        self.cache.prune_expired()
    }

    /// Clears the DNS cache.
    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    /// Returns DNS cache statistics.
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Returns recent DNS query log entries (newest first).
    #[must_use]
    pub fn recent_logs(&self, limit: usize) -> Vec<QueryLogEntry> {
        self.logs.recent(limit)
    }

    /// Checks the newest `window` log entries in place (without cloning entries) for an upstream
    /// error burst newer than `last_seen_id`.
    #[must_use]
    pub fn check_error_burst_since(
        &self,
        last_seen_id: u64,
        window: usize,
        threshold: usize,
    ) -> Option<(u64, String)> {
        self.logs
            .check_error_burst_since(last_seen_id, window, threshold)
    }

    /// Returns cumulative traffic statistics.
    #[must_use]
    pub fn traffic_stats(&self) -> TrafficStats {
        self.logs.stats()
    }

    /// Returns the most frequently blocked domains in this session.
    #[must_use]
    pub fn top_blocked_domains(&self, limit: usize) -> Vec<DomainHitCount> {
        self.logs.top_blocked(limit)
    }

    /// Clears the query log and traffic statistics.
    pub fn clear_logs(&self) {
        self.logs.clear();
    }

    /// Evaluates a domain locally against the active [`FilterEngine`], records the result
    /// in the query log, and returns a [`DomainInspection`] summary.
    ///
    /// Useful for instant offline rule diagnostics inside the mobile app UI.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidDomain`] if `domain` is empty or fails RFC 1035 validation.
    pub fn inspect_domain(
        &self,
        domain: &str,
        record_type: DnsRecordType,
    ) -> Result<DomainInspection, DnsError> {
        let normalized =
            normalize_domain(domain).ok_or_else(|| DnsError::InvalidDomain(domain.to_owned()))?;
        let started = Stopwatch::start();
        let cfg = self.config();
        let engine = self.engine();

        let (outcome, matched_rule, list_id) = if cfg.protection_enabled {
            match engine.evaluate(&normalized, record_type) {
                Decision::Blocked { matched_rule } => (
                    QueryOutcome::Blocked,
                    Some(matched_rule.raw),
                    Some(matched_rule.list_id),
                ),
                Decision::Allowed { matched_rule } => (
                    QueryOutcome::Allowed,
                    matched_rule.as_ref().map(|r| r.raw.clone()),
                    matched_rule.map(|r| r.list_id),
                ),
            }
        } else {
            (QueryOutcome::Allowed, None, None)
        };

        let latency_us = started.elapsed_us();
        self.logs.record(
            normalized.clone(),
            record_type,
            outcome,
            matched_rule.clone(),
            list_id.clone(),
            None,
            latency_us,
            false,
            if outcome.is_blocked() {
                "Local Shield".to_owned()
            } else {
                cfg.upstream_label
            },
        );
        self.notify_query_recorded();

        Ok(DomainInspection {
            domain: normalized,
            record_type,
            outcome,
            matched_rule,
            list_id,
            latency_us,
        })
    }

    /// Evaluates an HTTP / HTTPS `CONNECT` / SOCKS5 proxy connection target against the live
    /// [`FilterEngine`], records the result into the query log, and notifies live UI subscribers.
    ///
    /// Loopback and private LAN hosts are always permitted without blocking so local dev servers
    /// and router consoles never break.
    #[must_use]
    pub fn evaluate_proxy_target(
        &self,
        host: &str,
        full_url: Option<&str>,
        record_type: DnsRecordType,
        upstream_route_label: &str,
    ) -> ProxyVerdict {
        let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
        let started = Stopwatch::start();
        let cfg = self.config();

        if trimmed.is_empty() || is_local_or_private_host(trimmed) {
            return ProxyVerdict {
                blocked: false,
                matched_rule: None,
                list_id: None,
            };
        }

        let display_domain = normalize_domain(trimmed).unwrap_or_else(|| trimmed.to_ascii_lowercase());
        let engine = self.engine();

        let (outcome, matched_rule, list_id) = if !cfg.protection_enabled {
            (QueryOutcome::Allowed, None, None)
        } else if let Some(url) = full_url
            && let Some(url_decision) = engine.try_evaluate_url(url)
        {
            match url_decision {
                Decision::Blocked { matched_rule } => (
                    QueryOutcome::Blocked,
                    Some(matched_rule.raw),
                    Some(matched_rule.list_id),
                ),
                Decision::Allowed { matched_rule } => (
                    QueryOutcome::Allowed,
                    matched_rule.as_ref().map(|r| r.raw.clone()),
                    matched_rule.map(|r| r.list_id),
                ),
            }
        } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
            // Raw public IP literals (no hostname) pass through cleanly.
            (QueryOutcome::Allowed, None, None)
        } else {
            match engine.evaluate(&display_domain, record_type) {
                Decision::Blocked { matched_rule } => (
                    QueryOutcome::Blocked,
                    Some(matched_rule.raw),
                    Some(matched_rule.list_id),
                ),
                Decision::Allowed { matched_rule } => (
                    QueryOutcome::Allowed,
                    matched_rule.as_ref().map(|r| r.raw.clone()),
                    matched_rule.map(|r| r.list_id),
                ),
            }
        };

        let latency_us = started.elapsed_us();
        let blocked = outcome.is_blocked();
        self.logs.record(
            display_domain,
            record_type,
            outcome,
            matched_rule.clone(),
            list_id.clone(),
            None,
            latency_us,
            false,
            if blocked {
                "Local Shield".to_owned()
            } else {
                upstream_route_label.to_owned()
            },
        );
        self.notify_query_recorded();

        ProxyVerdict {
            blocked,
            matched_rule,
            list_id,
        }
    }

    /// Resolves a wire-format DNS query through filtering, caching, upstream forwarding,
    /// and optional CNAME cloaking inspection.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if the incoming wire query is malformed or upstream resolution fails.
    pub async fn resolve_wire(&self, query_wire: &[u8]) -> Result<ResolvedPacket, DnsError> {
        let started = Stopwatch::start();
        let parsed = parse_message(query_wire)?;
        if parsed.header.is_response() {
            return Err(DnsError::MalformedPacket(
                "incoming DNS packet has QR=1 response bit set",
            ));
        }
        let question = parsed
            .question
            .ok_or(DnsError::MalformedPacket("DNS query missing question"))?;
        let cfg = self.config();
        let engine = self.engine();

        // 1. Pre-resolution domain filtering (preserve any explicit allowlist match for logging).
        let mut allow_rule_raw: Option<String> = None;
        let mut allow_list_id: Option<String> = None;
        if cfg.protection_enabled {
            match engine.evaluate(&question.name, question.record_type) {
                Decision::Blocked { matched_rule } => {
                    let wire = synthesize_blocked_response(query_wire, cfg.block_mode)?;
                    let latency_us = started.elapsed_us();
                    let entry = self.logs.record(
                        question.name,
                        question.record_type,
                        QueryOutcome::Blocked,
                        Some(matched_rule.raw),
                        Some(matched_rule.list_id),
                        None,
                        latency_us,
                        false,
                        "Local Shield".to_owned(),
                    );
                    self.notify_query_recorded();
                    return Ok(ResolvedPacket { wire, entry });
                }
                Decision::Allowed {
                    matched_rule: Some(matched),
                } => {
                    allow_rule_raw = Some(matched.raw);
                    allow_list_id = Some(matched.list_id);
                }
                Decision::Allowed { matched_rule: None } => {}
            }
        }

        // 2. TTL-aware local DNS cache lookup.
        if cfg.cache_enabled
            && let Some(mut cached_wire) = self.cache.get(&question.name, question.record_type)
        {
            rewrite_transaction_id(&mut cached_wire, parsed.header.id)?;
            let latency_us = started.elapsed_us();
            let entry = self.logs.record(
                question.name,
                question.record_type,
                QueryOutcome::Allowed,
                allow_rule_raw,
                allow_list_id,
                None,
                latency_us,
                true,
                "Cache".to_owned(),
            );
            self.notify_query_recorded();
            return Ok(ResolvedPacket {
                wire: cached_wire,
                entry,
            });
        }

        // 3. Forward to upstream resolver (DoH / DoT / UDP).
        let upstream = Arc::clone(&self.upstream.read());
        let mut upstream_response = match upstream.exchange(query_wire).await {
            Ok(resp) => resp,
            Err(err) => {
                let latency_us = started.elapsed_us();
                self.logs.record(
                    question.name,
                    question.record_type,
                    QueryOutcome::Error,
                    None,
                    None,
                    None,
                    latency_us,
                    false,
                    cfg.upstream_label,
                );
                self.notify_query_recorded();
                return Err(err);
            }
        };

        // Validate that upstream returned at least a 12-byte DNS header with QR=1 set,
        // then normalize returned TXID to match the incoming query's TXID (RFC 8484 DoH
        // servers may return TXID 0, and clients reject replies with mismatched transaction IDs).
        if upstream_response.len() < DNS_HEADER_LEN || (upstream_response[2] & 0x80) == 0 {
            let latency_us = started.elapsed_us();
            self.logs.record(
                question.name,
                question.record_type,
                QueryOutcome::Error,
                None,
                None,
                None,
                latency_us,
                false,
                cfg.upstream_label,
            );
            self.notify_query_recorded();
            return Err(DnsError::MalformedPacket(
                "upstream returned truncated or non-response DNS packet",
            ));
        }
        rewrite_transaction_id(&mut upstream_response, parsed.header.id)?;

        // 4. Parse upstream answer for CNAME cloaking inspection & TTL caching.
        let parsed_resp = parse_message(&upstream_response).ok();

        if cfg.protection_enabled
            && cfg.cname_uncloaking
            && let Some(resp_msg) = &parsed_resp
            && !resp_msg.cname_targets.is_empty()
            && let Decision::Blocked { matched_rule } = engine.evaluate_cname_chain(
                &question.name,
                &resp_msg.cname_targets,
                question.record_type,
            )
        {
            let cname_target = match &matched_rule.reason {
                BlockReason::CnameCloaking { target_domain } => Some(target_domain.clone()),
                _ => resp_msg.cname_targets.first().cloned(),
            };
            let wire = synthesize_blocked_response(query_wire, cfg.block_mode)?;
            let latency_us = started.elapsed_us();
            let entry = self.logs.record(
                question.name,
                question.record_type,
                QueryOutcome::CnameBlocked,
                Some(matched_rule.raw),
                Some(matched_rule.list_id),
                cname_target,
                latency_us,
                false,
                "CNAME Shield".to_owned(),
            );
            self.notify_query_recorded();
            return Ok(ResolvedPacket { wire, entry });
        }

        // 5. Cache valid, non-truncated NOERROR response.
        if cfg.cache_enabled
            && let Some(resp_msg) = &parsed_resp
            && resp_msg.header.rcode() == 0
            && !resp_msg.header.is_truncated()
        {
            let ttl = resp_msg.min_ttl.unwrap_or(60);
            self.cache.insert(
                &question.name,
                question.record_type,
                upstream_response.clone(),
                ttl,
            );
        }

        let latency_us = started.elapsed_us();
        let entry = self.logs.record(
            question.name,
            question.record_type,
            QueryOutcome::Allowed,
            allow_rule_raw,
            allow_list_id,
            None,
            latency_us,
            false,
            cfg.upstream_label,
        );
        self.notify_query_recorded();

        Ok(ResolvedPacket {
            wire: upstream_response,
            entry,
        })
    }

    /// Processes a raw IPv4/IPv6 TUN packet from Android `VpnService` or iOS `NEPacketTunnelProvider`.
    ///
    /// Returns `Ok(Some(reply_ip_packet))` when the packet was a UDP/53 DNS query, or
    /// `Ok(None)` for non-DNS/non-UDP packets that the tunnel should ignore.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if the TUN packet is malformed or DNS resolution fails.
    pub async fn process_tun_packet(&self, ip_packet: &[u8]) -> Result<Option<Vec<u8>>, DnsError> {
        let Some(udp) = parse_tun_udp_packet(ip_packet)? else {
            return Ok(None);
        };
        if udp.dst_port != DNS_PORT {
            return Ok(None);
        }

        let resolved = self.resolve_wire(udp.payload).await?;
        let reply = build_tun_udp_reply(&udp, &resolved.wire)?;
        Ok(Some(reply))
    }
}

fn is_local_or_private_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return true;
    }
    match lower.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}
