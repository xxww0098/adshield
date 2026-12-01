//! End-to-end DNS filtering resolver integrating [`FilterEngine`], [`DnsCache`] (positive,
//! RFC 2308 negative, and optimistic stale-while-revalidate), [`EchConfigCache`], SVCB/HTTPS
//! parameter rewriting, CNAME uncloaking, `$dnsrewrite`, `$network` IP rules, Sequoia Private
//! Relay workaround, editable fallback domains, and [`UpstreamTransport`].

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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

use adshield_filter::{
    BlockReason, Decision, DnsRecordType, FilterEngine, domain_matches_suffix, normalize_domain,
};
use adshield_proto::{
    ServiceConfig, is_local_or_private_host, is_loopback_host, wildcard_star_matches,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;

#[cfg(not(target_arch = "wasm32"))]
use crate::upstream::{MultiUpstream, UpstreamStrategy};
use crate::{
    cache::{CacheLookup, CacheStats, DnsCache, EchConfigCache},
    error::DnsError,
    log_store::{DomainHitCount, QueryLogEntry, QueryLogStore, QueryOutcome, TrafficStats},
    packet::{DNS_PORT, build_tun_udp_reply, parse_tun_udp_packet},
    svcb::rewrite_svcb_https_response,
    upstream::{NetworkUpstream, UPSTREAM_PRESETS, UpstreamTransport, resolve_upstream_from_spec},
    wire::{
        BlockMode, DEFAULT_BLOCKED_ANSWER_TTL_SECS, DNS_HEADER_LEN, DnsRewriteAction,
        build_query_packet, ensure_edns0_do_bit, extract_answer_ips, parse_message,
        rewrite_transaction_id, synthesize_blocked_response_with_ttl,
        synthesize_dnsrewrite_response,
    },
};

const fn default_true() -> bool {
    true
}

const fn default_blocked_ttl() -> u32 {
    DEFAULT_BLOCKED_ANSWER_TTL_SECS
}

/// Active `$dnsrewrite` rule registered with [`DnsResolver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRewriteRule {
    /// Normalized domain suffix matched by this rewrite rule.
    pub domain_suffix: String,
    /// Optional record type filter (`None` applies to any QTYPE).
    pub record_type: Option<DnsRecordType>,
    /// Synthesis action returned to the client.
    pub action: DnsRewriteAction,
    /// Originating list ID for logging.
    pub list_id: String,
    /// Original rule text for logging.
    pub raw: String,
}

/// Runtime settings controlling [`DnsResolver`] behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResolverConfig {
    /// Master switch: when `false`, all queries pass through unblocked.
    pub protection_enabled: bool,
    /// Wire-format synthesis policy for blocked Adblock-syntax domains.
    pub block_mode: BlockMode,
    /// Optional separate synthesis policy for `/etc/hosts` blocked domains (`None` = inherit `block_mode`).
    pub hosts_block_mode: Option<BlockMode>,
    /// TTL (seconds) stamped onto synthesized blocked answers.
    #[serde(default = "default_blocked_ttl")]
    pub blocked_response_ttl_secs: u32,
    /// Inspect DNS answer CNAME/HTTPS/SVCB chains for disguised trackers.
    pub cname_uncloaking: bool,
    /// Cache upstream DNS answers respecting TTL bounds.
    pub cache_enabled: bool,
    /// Cache RFC 2308 negative answers (`NXDOMAIN` and `NODATA`).
    #[serde(default = "default_true")]
    pub negative_cache_enabled: bool,
    /// Serve slightly expired positive cache entries immediately while refreshing in background.
    pub optimistic_cache: bool,
    /// Strip SvcParam `ech` (key 5) from HTTPS DNS answers toward local clients.
    pub strip_ech_param: bool,
    /// Strip `"h3"` / `"h3-*"` from HTTPS ALPN SvcParam when HTTP/3 MITM is disabled.
    pub strip_h3_alpn: bool,
    /// Return empty NOERROR NODATA for all `AAAA` queries.
    pub block_ipv6: bool,
    /// Stamp EDNS0 `DO` (DNSSEC OK) bit onto outgoing upstream queries.
    pub enable_dnssec_ok: bool,
    /// Return `NXDOMAIN`+SOA for Apple Private Relay canary domains (`mask.icloud.com`, `mask-h2.icloud.com`).
    pub sequoia_private_relay_workaround: bool,
    /// User-editable local/router/VoWiFi domains routed directly to fallback upstream without filtering.
    pub fallback_domains: Vec<String>,
    /// Retain recent queried domains and per-domain blocked counters in memory.
    #[serde(default = "default_true")]
    pub query_logging_enabled: bool,
    /// Display label for the active upstream resolver.
    pub upstream_label: String,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            protection_enabled: true,
            block_mode: BlockMode::NullIp,
            hosts_block_mode: None,
            blocked_response_ttl_secs: DEFAULT_BLOCKED_ANSWER_TTL_SECS,
            cname_uncloaking: true,
            cache_enabled: true,
            negative_cache_enabled: true,
            optimistic_cache: false,
            strip_ech_param: false,
            strip_h3_alpn: false,
            block_ipv6: false,
            enable_dnssec_ok: false,
            sequoia_private_relay_workaround: false,
            fallback_domains: Vec::new(),
            query_logging_enabled: true,
            upstream_label: UPSTREAM_PRESETS[0].name.to_owned(),
        }
    }
}

impl ResolverConfig {
    /// Constructs a [`ResolverConfig`] initialized from [`ServiceConfig`].
    #[must_use]
    pub fn from_service_config(cfg: &ServiceConfig) -> Self {
        let mut out = Self::default();
        out.apply_service_config(cfg);
        out
    }

    /// Synchronizes all shared DNS/filtering settings from [`ServiceConfig`] without overwriting
    /// runtime-only fields (such as `upstream_label` or `negative_cache_enabled`).
    pub fn apply_service_config(&mut self, cfg: &ServiceConfig) {
        self.protection_enabled = cfg.protection_enabled;
        self.block_mode = BlockMode::from(&cfg.dns.adblock_block_mode);
        self.hosts_block_mode = Some(BlockMode::from(&cfg.dns.hosts_block_mode));
        self.blocked_response_ttl_secs = cfg.dns.blocked_response_ttl_secs;
        self.cname_uncloaking = cfg.dns.cname_uncloaking;
        self.cache_enabled = cfg.dns.cache_enabled;
        self.optimistic_cache = cfg.dns.optimistic_cache;
        self.strip_ech_param = cfg.dns.strip_ech_param;
        self.strip_h3_alpn = cfg.dns.strip_h3_alpn;
        self.block_ipv6 = cfg.dns.block_ipv6;
        self.enable_dnssec_ok = cfg.dns.enable_dnssec_ok;
        self.sequoia_private_relay_workaround = cfg.dns.sequoia_private_relay_workaround;
        self.fallback_domains.clone_from(&cfg.dns.fallback_domains);
        self.query_logging_enabled = cfg.diagnostics.query_logging_enabled;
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

impl DomainInspection {
    /// Projects a filter decision into the inspection format without recording a query.
    #[must_use]
    pub fn from_decision(
        domain: String,
        record_type: DnsRecordType,
        decision: Decision,
        latency_us: u64,
    ) -> Self {
        let (outcome, matched_rule, list_id) = decision_parts(decision);
        Self {
            domain,
            record_type,
            outcome,
            matched_rule,
            list_id,
            latency_us,
        }
    }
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

/// Errors returned by [`DnsResolver::resolve_host_ips`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HostResolveError {
    /// Hostname (or its CNAME/HTTPS alias chain) was blocked by active DNS filtering rules.
    #[error(
        "host `{domain}` blocked by DNS rule{}",
        matched_rule.as_deref().map(|r| format!(" ({r})")).unwrap_or_default()
    )]
    Blocked {
        /// Normalized blocked domain name.
        domain: String,
        /// Matched filter rule text, if available.
        matched_rule: Option<String>,
        /// Originating list ID, if available.
        list_id: Option<String>,
        /// Cloaked CNAME/HTTPS target domain when blocked via CNAME uncloaking.
        cname_target: Option<String>,
    },
    /// Input host string was empty or failed RFC 1035 domain/IP validation.
    #[error("invalid host `{0}`")]
    InvalidHost(String),
    /// Upstream DNS exchange failed (timeout, transport error, or malformed wire response).
    #[error("DNS lookup failed for `{domain}`: {reason}")]
    LookupFailed {
        /// Normalized domain name.
        domain: String,
        /// Human-readable error summary.
        reason: String,
    },
    /// Upstream DNS returned `NXDOMAIN` or `NODATA` with zero usable `A`/`AAAA` records.
    #[error("no A/AAAA records found for `{domain}`")]
    NoAddresses {
        /// Normalized domain name.
        domain: String,
    },
}

impl HostResolveError {
    /// Returns `true` when resolution was denied by active filtering or CNAME-uncloaking rules.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }
}

/// Central thread-safe DNS filtering resolver shared by the NSH UI, desktop proxies,
/// macOS NetworkExtension SysExt, Android `VpnService`, and iOS `NEPacketTunnelProvider`.
#[derive(Debug)]
pub struct DnsResolver {
    engine: RwLock<Arc<FilterEngine>>,
    #[cfg(feature = "full-http")]
    network_rules: RwLock<Option<Arc<adshield_filter::NetworkRuleEngine>>>,
    dns_rewrites: RwLock<Vec<DnsRewriteRule>>,
    upstream: RwLock<Arc<dyn UpstreamTransport>>,
    fallback_upstream: RwLock<Option<Arc<dyn UpstreamTransport>>>,
    config: RwLock<ResolverConfig>,
    cache: Arc<DnsCache>,
    ech_cache: EchConfigCache,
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
            #[cfg(feature = "full-http")]
            network_rules: RwLock::new(None),
            dns_rewrites: RwLock::new(Vec::new()),
            upstream: RwLock::new(upstream),
            fallback_upstream: RwLock::new(None),
            config: RwLock::new(config),
            cache: Arc::new(DnsCache::default()),
            ech_cache: EchConfigCache::default(),
            logs: QueryLogStore::default(),
            query_seq: AtomicU64::new(0),
            query_events_tx,
        }
    }

    /// Subscribes to live notifications whenever a DNS query is recorded.
    #[must_use]
    pub fn subscribe_query_events(&self) -> watch::Receiver<u64> {
        self.query_events_tx.subscribe()
    }

    fn notify_query_recorded(&self) {
        let next = self.query_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.query_events_tx.send(next);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_query(
        &self,
        logging_enabled: bool,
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
        let entry = if logging_enabled {
            self.logs.record(
                domain,
                record_type,
                outcome,
                matched_rule,
                list_id,
                cname_target,
                latency_us,
                cached,
                upstream_label,
            )
        } else {
            self.logs.record_stats_only(outcome, cached);
            QueryLogEntry {
                id: 0,
                timestamp_ms: 0,
                domain,
                record_type,
                outcome,
                matched_rule,
                list_id,
                cname_target,
                latency_us,
                cached,
                upstream_label,
            }
        };
        self.notify_query_recorded();
        entry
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

    /// Attaches an optional compiled `$network` IP/CIDR rule matcher for public IP literal filtering.
    #[cfg(feature = "full-http")]
    pub fn set_network_rules(&self, rules: Option<Arc<adshield_filter::NetworkRuleEngine>>) {
        *self.network_rules.write() = rules;
    }

    /// Replaces active `$dnsrewrite` rules and flushes stale cache entries.
    pub fn set_dns_rewrites(&self, rules: Vec<DnsRewriteRule>) {
        *self.dns_rewrites.write() = rules;
        self.cache.clear();
    }

    /// Configures a dedicated fallback upstream for `fallback_domains` and upstream failures.
    pub fn set_fallback_upstream(&self, fallback: Option<Arc<dyn UpstreamTransport>>) {
        *self.fallback_upstream.write() = fallback;
    }

    /// Returns a cloned [`Arc`] snapshot of the active [`FilterEngine`].
    #[must_use]
    pub fn engine(&self) -> Arc<FilterEngine> {
        Arc::clone(&self.engine.read())
    }

    /// Returns the most recently cached real `ECHConfigList` bytes extracted from Type 65 HTTPS
    /// responses for `domain` (for in-process dual-leg ECH in `adshield-tls`).
    #[must_use]
    pub fn cached_ech_config(&self, domain: &str) -> Option<Vec<u8>> {
        let norm = normalize_domain(domain)?;
        self.ech_cache.get(&norm)
    }

    /// Atomically replaces the active upstream transport and clears the cache.
    pub fn replace_upstream(&self, label: String, new_upstream: Arc<dyn UpstreamTransport>) {
        *self.upstream.write() = new_upstream;
        self.config.write().upstream_label = label;
        self.cache.clear();
    }

    /// Rebuilds and atomically replaces the live primary and fallback upstream transports
    /// from [`ServiceConfig::dns`] (supporting built-in preset IDs, `system`, `sdns://` stamps,
    /// and `https://` / `tls://` / `quic://` / `tcp://` / `udp://` / IP URIs).
    ///
    /// Returns the applied primary display label on success. If no valid primary upstream can
    /// be constructed, the existing active upstream is left unchanged and an error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Upstream`] if `cfg.dns.upstreams` contains no valid supported upstream.
    pub fn apply_upstream_from_service_config(
        &self,
        cfg: &ServiceConfig,
    ) -> Result<String, DnsError> {
        let bootstrap_ips: Vec<IpAddr> = cfg
            .dns
            .bootstrap_ips
            .iter()
            .filter_map(|raw| {
                raw.trim()
                    .trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>()
                    .ok()
            })
            .collect();

        let mut primary_transports: Vec<Arc<dyn UpstreamTransport>> = Vec::new();
        let mut primary_labels: Vec<String> = Vec::new();
        let mut first_err: Option<DnsError> = None;

        for spec in &cfg.dns.upstreams {
            let trimmed = spec.trim();
            if trimmed.is_empty() {
                continue;
            }
            match resolve_upstream_from_spec(trimmed, &bootstrap_ips) {
                Ok((label, proto)) => {
                    primary_labels.push(label);
                    primary_transports.push(Arc::new(NetworkUpstream::new(proto)));
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        if primary_transports.is_empty() {
            return Err(first_err.unwrap_or_else(|| {
                DnsError::Upstream("no valid DNS upstreams configured in ServiceConfig".into())
            }));
        }

        let mut fallback_transports: Vec<Arc<dyn UpstreamTransport>> = Vec::new();
        for spec in &cfg.dns.fallback_upstreams {
            let trimmed = spec.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok((_, proto)) = resolve_upstream_from_spec(trimmed, &bootstrap_ips) {
                fallback_transports.push(Arc::new(NetworkUpstream::new(proto)));
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        let domain_fallback: Option<Arc<dyn UpstreamTransport>> = match fallback_transports.len() {
            0 => None,
            1 => Some(Arc::clone(&fallback_transports[0])),
            _ => Some(Arc::new(MultiUpstream::new(
                fallback_transports.clone(),
                Vec::new(),
                UpstreamStrategy::Sequential,
                false,
            ))),
        };
        #[cfg(target_arch = "wasm32")]
        let domain_fallback: Option<Arc<dyn UpstreamTransport>> =
            fallback_transports.first().cloned();
        self.set_fallback_upstream(domain_fallback);

        let label = if primary_labels.len() == 1 {
            primary_labels.remove(0)
        } else {
            format!("{} (+{})", primary_labels[0], primary_labels.len() - 1)
        };

        #[cfg(not(target_arch = "wasm32"))]
        let active_transport: Arc<dyn UpstreamTransport> = if primary_transports.len() == 1
            && (!cfg.dns.fallback_on_upstream_failure || fallback_transports.is_empty())
        {
            primary_transports.remove(0)
        } else {
            let strategy = if cfg.dns.parallel_upstream_queries {
                UpstreamStrategy::ParallelRace
            } else {
                UpstreamStrategy::Sequential
            };
            Arc::new(MultiUpstream::new(
                primary_transports,
                fallback_transports,
                strategy,
                cfg.dns.fallback_on_upstream_failure,
            ))
        };
        #[cfg(target_arch = "wasm32")]
        let active_transport: Arc<dyn UpstreamTransport> = primary_transports.remove(0);

        self.replace_upstream(label.clone(), active_transport);
        Ok(label)
    }

    /// Updates resolver configuration in place, flushing stale cached entries whenever
    /// filtering or protocol rewriting policies change.
    pub fn update_config(&self, mutate: impl FnOnce(&mut ResolverConfig)) {
        let should_flush = {
            let mut cfg = self.config.write();
            let prev = (
                cfg.protection_enabled,
                cfg.cname_uncloaking,
                cfg.block_mode,
                cfg.hosts_block_mode,
                cfg.strip_ech_param,
                cfg.strip_h3_alpn,
                cfg.block_ipv6,
                cfg.sequoia_private_relay_workaround,
            );
            mutate(&mut cfg);
            let next = (
                cfg.protection_enabled,
                cfg.cname_uncloaking,
                cfg.block_mode,
                cfg.hosts_block_mode,
                cfg.strip_ech_param,
                cfg.strip_h3_alpn,
                cfg.block_ipv6,
                cfg.sequoia_private_relay_workaround,
            );
            prev != next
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

    /// Clears both the DNS cache and the ECH configuration cache.
    pub fn clear_cache(&self) {
        self.cache.clear();
        self.ech_cache.clear();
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

    /// Checks the newest `window` log entries in place for an upstream error burst.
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

    /// Evaluates a domain locally against the active [`FilterEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidDomain`] if `domain` is empty or fails RFC 1035 validation.
    pub fn inspect_domain(
        &self,
        domain: &str,
        record_type: DnsRecordType,
    ) -> Result<DomainInspection, DnsError> {
        let active = self.config().protection_enabled;
        self.inspect_domain_with_active(domain, record_type, active)
    }

    /// Evaluates a domain locally against the [`FilterEngine`] using an explicit filtering-active
    /// flag (for example, when mobile VPN compatibility mode is actively serving rules while the
    /// local TUN tunnel is yielded to another VPN).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidDomain`] if `domain` is empty or fails RFC 1035 validation.
    pub fn inspect_domain_with_active(
        &self,
        domain: &str,
        record_type: DnsRecordType,
        filtering_active: bool,
    ) -> Result<DomainInspection, DnsError> {
        let normalized =
            normalize_domain(domain).ok_or_else(|| DnsError::InvalidDomain(domain.to_owned()))?;
        let started = Stopwatch::start();
        let cfg = self.config();
        let engine = self.engine();

        let decision = if filtering_active {
            engine.evaluate(&normalized, record_type)
        } else {
            Decision::Allowed { matched_rule: None }
        };
        let inspection = DomainInspection::from_decision(
            normalized,
            record_type,
            decision,
            started.elapsed_us(),
        );
        self.record_query(
            cfg.query_logging_enabled,
            inspection.domain.clone(),
            record_type,
            inspection.outcome,
            inspection.matched_rule.clone(),
            inspection.list_id.clone(),
            None,
            inspection.latency_us,
            false,
            if inspection.outcome.is_blocked() {
                "Local Shield".to_owned()
            } else {
                cfg.upstream_label
            },
        );
        Ok(inspection)
    }

    /// Evaluates an HTTP / HTTPS `CONNECT` / SOCKS5 proxy connection target against the live
    /// [`FilterEngine`] (and compiled `$network` IP/CIDR rules when `full-http` is enabled).
    #[must_use]
    pub fn evaluate_proxy_target(
        &self,
        host: &str,
        full_url: Option<&str>,
        record_type: DnsRecordType,
        upstream_route_label: &str,
    ) -> ProxyVerdict {
        self.evaluate_proxy_target_with_port(host, 443, full_url, record_type, upstream_route_label)
    }

    /// Evaluates a proxy target `(host, port)` against URL rules, `$network` IP rules, and domain rules.
    #[must_use]
    pub fn evaluate_proxy_target_with_port(
        &self,
        host: &str,
        port: u16,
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

        let display_domain =
            normalize_domain(trimmed).unwrap_or_else(|| trimmed.to_ascii_lowercase());
        let engine = self.engine();

        let (outcome, matched_rule, list_id) = if !cfg.protection_enabled {
            (QueryOutcome::Allowed, None, None)
        } else if let Some(url) = full_url
            && let Some(url_decision) = engine.try_evaluate_url(url)
        {
            decision_parts(url_decision)
        } else if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            // Check compiled `$network` IP/CIDR rules first (Phase 2 fix for public IP literals),
            // then fall back to exact/domain IP rules (e.g. `||1.2.3.4^`) in FilterEngine.
            #[cfg(feature = "full-http")]
            let net_verdict = self
                .network_rules
                .read()
                .as_ref()
                .map(|nr| nr.evaluate(ip, port, None));
            #[cfg(not(feature = "full-http"))]
            let _ = (ip, port);

            #[cfg(feature = "full-http")]
            if let Some(adshield_filter::NetworkDecision::Blocked { raw, list_id, .. }) =
                net_verdict
            {
                (QueryOutcome::Blocked, Some(raw), Some(list_id))
            } else if let Some(adshield_filter::NetworkDecision::Allowed { raw, list_id, .. }) =
                net_verdict
            {
                (QueryOutcome::Allowed, Some(raw), Some(list_id))
            } else {
                decision_parts(engine.evaluate(&display_domain, record_type))
            }

            #[cfg(not(feature = "full-http"))]
            {
                decision_parts(engine.evaluate(&display_domain, record_type))
            }
        } else {
            decision_parts(engine.evaluate(&display_domain, record_type))
        };

        let latency_us = started.elapsed_us();
        let blocked = outcome.is_blocked();
        self.record_query(
            cfg.query_logging_enabled,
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

        ProxyVerdict {
            blocked,
            matched_rule,
            list_id,
        }
    }

    /// Resolves a hostname (or IP literal) to unique IP addresses through the full [`DnsResolver`]
    /// pipeline: block/allow filtering, positive & RFC 2308 negative caching, CNAME uncloaking,
    /// `$dnsrewrite`, fallback domains, and the configured encrypted upstream (DoH/DoT/DoQ/DNSCrypt)
    /// without leaking lookups to OS DNS.
    ///
    /// Queries `A` and `AAAA` concurrently (omitting `AAAA` when `protection_enabled && block_ipv6`),
    /// returning unique IPv4-first addresses. Returns [`HostResolveError::Blocked`] when denied by
    /// filter or CNAME-uncloaking rules, distinguishing blocks from upstream lookup failures.
    ///
    /// # Errors
    ///
    /// Returns [`HostResolveError::Blocked`], [`HostResolveError::InvalidHost`],
    /// [`HostResolveError::LookupFailed`], or [`HostResolveError::NoAddresses`].
    pub async fn resolve_host_ips(&self, host: &str) -> Result<Vec<IpAddr>, HostResolveError> {
        let trimmed = host
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.');
        if trimmed.is_empty() {
            return Err(HostResolveError::InvalidHost(host.to_owned()));
        }

        let cfg = self.config();

        // Direct IP literal: honor active public-IP `$network` / domain rules without sending DNS queries.
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if cfg.protection_enabled && !is_local_or_private_host(trimmed) {
                let domain_key = trimmed.to_ascii_lowercase();
                #[cfg(feature = "full-http")]
                {
                    let net_verdict = self
                        .network_rules
                        .read()
                        .as_ref()
                        .map(|nr| nr.evaluate(ip, 0, None));
                    if let Some(adshield_filter::NetworkDecision::Blocked {
                        raw, list_id, ..
                    }) = net_verdict
                    {
                        return Err(HostResolveError::Blocked {
                            domain: domain_key,
                            matched_rule: Some(raw),
                            list_id: Some(list_id),
                            cname_target: None,
                        });
                    }
                    if let Some(adshield_filter::NetworkDecision::Allowed { .. }) = net_verdict {
                        return Ok(vec![ip]);
                    }
                }
                let engine = self.engine();
                if let Decision::Blocked { matched_rule } =
                    engine.evaluate(&domain_key, DnsRecordType::A)
                {
                    return Err(HostResolveError::Blocked {
                        domain: domain_key,
                        matched_rule: Some(matched_rule.raw),
                        list_id: Some(matched_rule.list_id),
                        cname_target: None,
                    });
                }
            }
            return Ok(vec![ip]);
        }

        // RFC 6761 §6.3: resolve `localhost` and `*.localhost` locally rather than leaking to upstream DNS.
        if is_loopback_host(trimmed) {
            if cfg.protection_enabled && cfg.block_ipv6 {
                return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
            }
            return Ok(vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]);
        }

        let normalized = normalize_domain(trimmed)
            .ok_or_else(|| HostResolveError::InvalidHost(host.to_owned()))?;
        let query_aaaa = !(cfg.protection_enabled && cfg.block_ipv6);

        let seq = self.query_seq.fetch_add(2, Ordering::Relaxed);
        let txid_a = ((seq & 0xffff) as u16).max(1);
        let txid_aaaa = txid_a.wrapping_add(1).max(1);

        let a_query = build_query_packet(txid_a, &normalized, DnsRecordType::A)
            .map_err(|_| HostResolveError::InvalidHost(host.to_owned()))?;

        let (a_res, aaaa_res) = if query_aaaa {
            let aaaa_query = build_query_packet(txid_aaaa, &normalized, DnsRecordType::Aaaa)
                .map_err(|_| HostResolveError::InvalidHost(host.to_owned()))?;
            #[cfg(not(target_arch = "wasm32"))]
            let (a_r, aaaa_r) =
                tokio::join!(self.resolve_wire(&a_query), self.resolve_wire(&aaaa_query));
            #[cfg(target_arch = "wasm32")]
            let (a_r, aaaa_r) = (
                self.resolve_wire(&a_query).await,
                self.resolve_wire(&aaaa_query).await,
            );
            (a_r, Some(aaaa_r))
        } else {
            (self.resolve_wire(&a_query).await, None)
        };

        let mut ips: Vec<IpAddr> = Vec::new();
        let mut cname_blocked: Option<HostResolveError> = None;
        let mut blocked_err: Option<HostResolveError> = None;
        let mut lookup_err: Option<String> = None;

        for res in [Some(a_res), aaaa_res].into_iter().flatten() {
            match res {
                Ok(resolved) => match resolved.entry.outcome {
                    QueryOutcome::CnameBlocked => {
                        if cname_blocked.is_none() {
                            cname_blocked = Some(HostResolveError::Blocked {
                                domain: normalized.clone(),
                                matched_rule: resolved.entry.matched_rule,
                                list_id: resolved.entry.list_id,
                                cname_target: resolved.entry.cname_target,
                            });
                        }
                    }
                    QueryOutcome::Blocked => {
                        // `$dnsrewrite` IP rules synthesize a target IP while recording
                        // `upstream_label == "DNS Rewrite"`. Honor rewritten IP answers,
                        // while treating all normal/RCODE blocks as blocked.
                        if resolved.entry.upstream_label == "DNS Rewrite"
                            && let Ok(rewritten) = extract_answer_ips(&resolved.wire)
                            && !rewritten.is_empty()
                        {
                            for ip in rewritten {
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        } else if blocked_err.is_none() {
                            blocked_err = Some(HostResolveError::Blocked {
                                domain: normalized.clone(),
                                matched_rule: resolved.entry.matched_rule,
                                list_id: resolved.entry.list_id,
                                cname_target: resolved.entry.cname_target,
                            });
                        }
                    }
                    QueryOutcome::Allowed | QueryOutcome::Error => {
                        match extract_answer_ips(&resolved.wire) {
                            Ok(answer_ips) => {
                                for ip in answer_ips {
                                    if !ips.contains(&ip) {
                                        ips.push(ip);
                                    }
                                }
                            }
                            Err(err) => {
                                if lookup_err.is_none() {
                                    lookup_err = Some(err.to_string());
                                }
                            }
                        }
                    }
                },
                Err(err) => {
                    if lookup_err.is_none() {
                        lookup_err = Some(err.to_string());
                    }
                }
            }
        }

        if let Some(err) = cname_blocked {
            return Err(err);
        }
        if !ips.is_empty() {
            return Ok(ips);
        }
        if let Some(err) = blocked_err {
            return Err(err);
        }
        if let Some(reason) = lookup_err {
            return Err(HostResolveError::LookupFailed {
                domain: normalized,
                reason,
            });
        }
        Err(HostResolveError::NoAddresses { domain: normalized })
    }

    /// Resolves a wire-format DNS query through filtering, caching, upstream forwarding,
    /// SVCB/HTTPS rewriting, and CNAME cloaking inspection.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if the incoming wire query is malformed or upstream resolution fails.
    pub async fn resolve_wire(&self, query_wire: &[u8]) -> Result<ResolvedPacket, DnsError> {
        self.resolve_wire_with_origin(query_wire, None).await
    }

    /// Resolves a wire-format DNS query with an optional original destination socket address
    /// (for zero-loopback in-process dispatch inside macOS NetworkExtension SysExt).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if the incoming wire query is malformed or upstream resolution fails.
    pub async fn resolve_wire_with_origin(
        &self,
        query_wire: &[u8],
        original_dst: Option<SocketAddr>,
    ) -> Result<ResolvedPacket, DnsError> {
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

        // 0. Fallback domains (local / router / VoWiFi compatibility list): bypass blocklists
        //    and route directly to fallback upstream (or main upstream when no separate fallback is set).
        if matches_fallback_domain(&question.name, &cfg.fallback_domains) {
            let up = self
                .fallback_upstream
                .read()
                .clone()
                .unwrap_or_else(|| Arc::clone(&self.upstream.read()));
            let mut resp = up.exchange_with_origin(query_wire, original_dst).await?;
            if resp.len() < DNS_HEADER_LEN || (resp[2] & 0x80) == 0 {
                return Err(DnsError::MalformedPacket(
                    "fallback upstream returned invalid DNS packet",
                ));
            }
            rewrite_transaction_id(&mut resp, parsed.header.id)?;
            let latency_us = started.elapsed_us();
            let entry = self.record_query(
                cfg.query_logging_enabled,
                question.name,
                question.record_type,
                QueryOutcome::Allowed,
                None,
                None,
                None,
                latency_us,
                false,
                "Fallback DNS".to_owned(),
            );
            return Ok(ResolvedPacket { wire: resp, entry });
        }

        // 1a. macOS Sequoia iCloud Private Relay canary workaround: return NXDOMAIN+SOA so Safari
        //     gracefully falls back instead of stalling on 0.0.0.0.
        if cfg.protection_enabled
            && cfg.sequoia_private_relay_workaround
            && is_private_relay_canary(&question.name)
        {
            let wire = synthesize_blocked_response_with_ttl(
                query_wire,
                BlockMode::NxDomain,
                cfg.blocked_response_ttl_secs,
            )?;
            let latency_us = started.elapsed_us();
            let entry = self.record_query(
                cfg.query_logging_enabled,
                question.name,
                question.record_type,
                QueryOutcome::Blocked,
                Some("||mask.icloud.com^$nxdomain".to_owned()),
                Some("sequoia-private-relay".to_owned()),
                None,
                latency_us,
                false,
                "Local Shield".to_owned(),
            );
            return Ok(ResolvedPacket { wire, entry });
        }

        // 1b. Optional IPv6 (`AAAA`) blocking: return empty NOERROR NODATA immediately.
        if cfg.protection_enabled && cfg.block_ipv6 && question.record_type == DnsRecordType::Aaaa {
            let wire = synthesize_dnsrewrite_response(
                query_wire,
                &DnsRewriteAction::Rcode(0),
                cfg.blocked_response_ttl_secs,
            )?;
            let latency_us = started.elapsed_us();
            let entry = self.record_query(
                cfg.query_logging_enabled,
                question.name,
                question.record_type,
                QueryOutcome::Blocked,
                Some("block-ipv6".to_owned()),
                Some("dns-policy".to_owned()),
                None,
                latency_us,
                false,
                "Local Shield".to_owned(),
            );
            return Ok(ResolvedPacket { wire, entry });
        }

        // 1c. `$dnsrewrite` rule match.
        if cfg.protection_enabled
            && let Some(rw) = self.match_dns_rewrite(&question.name, question.record_type)
        {
            let wire = synthesize_dnsrewrite_response(
                query_wire,
                &rw.action,
                cfg.blocked_response_ttl_secs,
            )?;
            let latency_us = started.elapsed_us();
            let entry = self.record_query(
                cfg.query_logging_enabled,
                question.name,
                question.record_type,
                QueryOutcome::Blocked,
                Some(rw.raw),
                Some(rw.list_id),
                None,
                latency_us,
                false,
                "DNS Rewrite".to_owned(),
            );
            return Ok(ResolvedPacket { wire, entry });
        }

        // 1d. Pre-resolution domain filtering (with separate Adblock vs Hosts block mode).
        let mut allow_rule_raw: Option<String> = None;
        let mut allow_list_id: Option<String> = None;
        if cfg.protection_enabled {
            match engine.evaluate(&question.name, question.record_type) {
                Decision::Blocked { matched_rule } => {
                    let effective_mode = select_block_mode(&cfg, &matched_rule.raw);
                    let wire = synthesize_blocked_response_with_ttl(
                        query_wire,
                        effective_mode,
                        cfg.blocked_response_ttl_secs,
                    )?;
                    let latency_us = started.elapsed_us();
                    let entry = self.record_query(
                        cfg.query_logging_enabled,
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

        // 2. TTL-aware local DNS cache lookup (supporting optimistic stale-while-revalidate).
        if cfg.cache_enabled {
            let lookup = if cfg.optimistic_cache {
                self.cache
                    .get_optimistic(&question.name, question.record_type)
            } else {
                match self.cache.get(&question.name, question.record_type) {
                    Some(bytes) => CacheLookup::Fresh(bytes),
                    None => CacheLookup::Miss,
                }
            };

            match lookup {
                CacheLookup::Fresh(mut cached_wire) => {
                    rewrite_transaction_id(&mut cached_wire, parsed.header.id)?;
                    let latency_us = started.elapsed_us();
                    let entry = self.record_query(
                        cfg.query_logging_enabled,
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
                    return Ok(ResolvedPacket {
                        wire: cached_wire,
                        entry,
                    });
                }
                CacheLookup::Stale(mut stale_wire) => {
                    rewrite_transaction_id(&mut stale_wire, parsed.header.id)?;
                    // Refresh asynchronously in the background without delaying the client.
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let bg_upstream = Arc::clone(&self.upstream.read());
                        let bg_cache = Arc::clone(&self.cache);
                        let bg_query = if cfg.enable_dnssec_ok {
                            ensure_edns0_do_bit(query_wire)
                        } else {
                            query_wire.to_vec()
                        };
                        let bg_domain = question.name.clone();
                        let bg_qtype = question.record_type;
                        let bg_strip_ech = cfg.strip_ech_param;
                        let bg_strip_h3 = cfg.strip_h3_alpn;
                        tokio::spawn(async move {
                            if let Ok(resp) = bg_upstream
                                .exchange_with_origin(&bg_query, original_dst)
                                .await
                                && let Ok(rewritten) =
                                    rewrite_svcb_https_response(&resp, bg_strip_ech, bg_strip_h3)
                                && let Ok(parsed_bg) = parse_message(&rewritten.wire)
                                && parsed_bg.header.rcode() == 0
                                && !parsed_bg.header.is_truncated()
                                && parsed_bg.header.ancount > 0
                            {
                                let ttl = parsed_bg.min_ttl.unwrap_or(60);
                                bg_cache.insert(&bg_domain, bg_qtype, rewritten.wire, ttl);
                            }
                        });
                    }

                    let latency_us = started.elapsed_us();
                    let entry = self.record_query(
                        cfg.query_logging_enabled,
                        question.name,
                        question.record_type,
                        QueryOutcome::Allowed,
                        allow_rule_raw,
                        allow_list_id,
                        None,
                        latency_us,
                        true,
                        "Cache (Optimistic)".to_owned(),
                    );
                    return Ok(ResolvedPacket {
                        wire: stale_wire,
                        entry,
                    });
                }
                CacheLookup::Miss => {}
            }
        }

        // 3. Forward to upstream resolver (with optional EDNS0 DO bit).
        let outgoing_query;
        let query_to_send = if cfg.enable_dnssec_ok {
            outgoing_query = ensure_edns0_do_bit(query_wire);
            outgoing_query.as_slice()
        } else {
            query_wire
        };

        let upstream = Arc::clone(&self.upstream.read());
        let mut upstream_response = match upstream
            .exchange_with_origin(query_to_send, original_dst)
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let latency_us = started.elapsed_us();
                self.record_query(
                    cfg.query_logging_enabled,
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
                return Err(err);
            }
        };

        if upstream_response.len() < DNS_HEADER_LEN || (upstream_response[2] & 0x80) == 0 {
            let latency_us = started.elapsed_us();
            self.record_query(
                cfg.query_logging_enabled,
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
            return Err(DnsError::MalformedPacket(
                "upstream returned truncated or non-response DNS packet",
            ));
        }
        rewrite_transaction_id(&mut upstream_response, parsed.header.id)?;

        // 4. Inspect & optionally rewrite SVCB/HTTPS records (extracting real ECHConfigList).
        if let Ok(svcb) =
            rewrite_svcb_https_response(&upstream_response, cfg.strip_ech_param, cfg.strip_h3_alpn)
        {
            if let Some(ech_bytes) = svcb.extracted_ech_config {
                let ech_ttl = parse_message(&upstream_response)
                    .ok()
                    .and_then(|m| m.min_ttl)
                    .unwrap_or(300);
                self.ech_cache.insert(&question.name, ech_bytes, ech_ttl);
            }
            if svcb.modified {
                upstream_response = svcb.wire;
            }
        }

        // 5. Parse upstream answer for CNAME cloaking inspection & positive/negative caching.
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
            let effective_mode = select_block_mode(&cfg, &matched_rule.raw);
            let wire = synthesize_blocked_response_with_ttl(
                query_wire,
                effective_mode,
                cfg.blocked_response_ttl_secs,
            )?;
            let latency_us = started.elapsed_us();
            let entry = self.record_query(
                cfg.query_logging_enabled,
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
            return Ok(ResolvedPacket { wire, entry });
        }

        // 6. Cache valid, non-truncated positive (NOERROR + answers) and negative (NXDOMAIN / NODATA) replies.
        if cfg.cache_enabled
            && let Some(resp_msg) = &parsed_resp
            && !resp_msg.header.is_truncated()
        {
            let rcode = resp_msg.header.rcode();
            if rcode == 0 && resp_msg.header.ancount > 0 {
                let ttl = resp_msg.min_ttl.unwrap_or(60);
                self.cache.insert(
                    &question.name,
                    question.record_type,
                    upstream_response.clone(),
                    ttl,
                );
            } else if cfg.negative_cache_enabled
                && (rcode == 3 || (rcode == 0 && resp_msg.header.ancount == 0))
            {
                let neg_ttl = resp_msg.negative_ttl.unwrap_or(60);
                self.cache.insert_negative(
                    &question.name,
                    question.record_type,
                    upstream_response.clone(),
                    neg_ttl,
                );
            }
        }

        let latency_us = started.elapsed_us();
        let entry = self.record_query(
            cfg.query_logging_enabled,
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

        Ok(ResolvedPacket {
            wire: upstream_response,
            entry,
        })
    }

    fn match_dns_rewrite(
        &self,
        domain: &str,
        record_type: DnsRecordType,
    ) -> Option<DnsRewriteRule> {
        let guard = self.dns_rewrites.read();
        for rule in guard.iter() {
            if let Some(req_type) = rule.record_type
                && req_type != record_type
            {
                continue;
            }
            if domain_matches_suffix(domain, &rule.domain_suffix) {
                return Some(rule.clone());
            }
        }
        None
    }

    /// Processes a raw IPv4/IPv6 TUN packet from Android `VpnService` or iOS `NEPacketTunnelProvider`.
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

fn decision_parts(decision: Decision) -> (QueryOutcome, Option<String>, Option<String>) {
    let (outcome, matched) = match decision {
        Decision::Blocked { matched_rule } => (QueryOutcome::Blocked, Some(matched_rule)),
        Decision::Allowed { matched_rule } => (QueryOutcome::Allowed, matched_rule),
    };
    let (raw, list_id) = matched.map(|rule| (rule.raw, rule.list_id)).unzip();
    (outcome, raw, list_id)
}

fn select_block_mode(cfg: &ResolverConfig, matched_rule_raw: &str) -> BlockMode {
    if let Some(hosts_mode) = cfg.hosts_block_mode
        && is_hosts_format_rule(matched_rule_raw)
    {
        return hosts_mode;
    }
    cfg.block_mode
}

fn is_hosts_format_rule(raw: &str) -> bool {
    let first = raw.split_whitespace().next().unwrap_or("");
    first.parse::<std::net::IpAddr>().is_ok()
}

fn is_private_relay_canary(domain: &str) -> bool {
    domain == "mask.icloud.com" || domain == "mask-h2.icloud.com"
}

fn matches_fallback_domain(domain: &str, patterns: &[String]) -> bool {
    for raw in patterns {
        let pat = raw.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if domain_matches_suffix(domain, suffix) {
                return true;
            }
        } else if pat.contains('*') {
            if wildcard_star_matches(&pat, domain) {
                return true;
            }
        } else if domain == pat {
            return true;
        }
    }
    false
}
