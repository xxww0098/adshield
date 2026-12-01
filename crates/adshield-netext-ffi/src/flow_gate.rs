//! Lock-free Three-Gate `FlowGate` (TCP & UDP) and per-datagram UDP router for macOS
//! `NETransparentProxyProvider` (aligned with Ch 5.1 / 5.2 / 17.4).
//!
//! Gate order:
//! - **Gate 0 (Null-IP & Fail-Closed)**: Immediately intercepts connections to `0.0.0.0` / `::`
//!   (DNS `NullIp` block artifacts) and returns `ECONNREFUSED`, preventing Host/SNI leaks to
//!   local `:80`/`:443` dev servers (Ch 17.4).
//! - **Gate 1 (System-Wide Port 53 DNS)**: Intercepts TCP/UDP port 53 for ALL processes
//!   (including `dig`/`curl`) unless excluded by `dns_exclude_bundle_ids` (VPN clients).
//! - **Gate 2 (App Allowlist + `$network`/`$app` Rules)**: Non-DNS traffic passes through
//!   zero-copy (`BypassNative`) unless the source app matches the user's editable `filtered_apps`
//!   allowlist; matched apps are checked against immutable `mmap` `$network` IP/CIDR/port rules.

use std::{net::IpAddr, sync::Arc};

use adshield_filter::{OwnedSnapshot, SnapshotVerdict, domain_matches_suffix, normalize_domain};
use adshield_proto::{FilteredAppEntry, ServiceConfig, wildcard_glob_matches};
use adshield_tls::{QuicInitialReassembler, QuicReassemblyOutcome, SslExclusionPolicy};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

/// Parsed destination target from a macOS `NEAppProxyFlow` remote endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowTarget {
    /// Concrete IPv4 or IPv6 literal (with any IPv6 `%zone` scope index stripped).
    Ip(IpAddr),
    /// Normalized domain hostname (e.g. from `URLSession` / `Network.framework` endpoints).
    Domain(String),
}

/// Parses a raw endpoint host string from `NEAppProxyFlow` into an IP literal (stripping
/// brackets `[...]` and IPv6 `%zone` suffixes like `fe80::1%en0`) or a normalized domain name.
#[must_use]
pub fn parse_endpoint_target(raw: &str) -> Option<FlowTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim();
    if unbracketed.is_empty() {
        return None;
    }

    // Strip IPv6 zone index (`fe80::1%en0` -> `fe80::1`) before IP parsing.
    let ip_candidate = if unbracketed.contains(':') {
        unbracketed.split('%').next().unwrap_or(unbracketed)
    } else {
        unbracketed
    };
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return Some(FlowTarget::Ip(ip));
    }

    normalize_domain(unbracketed).map(FlowTarget::Domain)
}

/// Process identity metadata extracted synchronously from `NEAppProxyFlow.metaData`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowAppMeta {
    pub bundle_id: Option<String>,
    pub executable_path: Option<String>,
    pub pid: Option<i32>,
}

/// Synchronous Gate decision returned to `NETransparentProxyProvider.handleNewFlow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum FlowGateDecision {
    /// Return `false` from `handleNewFlow`: OS passes flow directly without touching SysExt.
    BypassNative = 0,
    /// Return `true`: dispatch DNS wire payload directly in-process to `DnsResolver`.
    InterceptDnsInProcess = 1,
    /// Return `true`: route stream through `ProxyPeelStage -> Peel -> Filter -> Wrap`.
    InterceptProxyPipeline = 2,
    /// Return `true`, then immediately close with `ECONNREFUSED` (`$network` rule or fail-closed).
    BlockAndReset = 3,
    /// Return `true`, then immediately close with `ECONNREFUSED` (`0.0.0.0` / `::` Null-IP guard).
    NullIpReset = 4,
}

/// Per-datagram decision returned for every datagram on an unconnected `NEAppProxyUDPFlow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpDatagramAction {
    /// Port 53 DNS query: answer directly in-process via `DnsResolver::resolve_wire_with_origin`.
    DispatchDnsInProcess,
    /// Destination `0.0.0.0` / `::`: silently drop / reject.
    DropNullIp,
    /// Blocked by `$network` IP/CIDR/port rule.
    DropBlocked,
    /// Legacy gQUIC packet (`Q0[2-9][0-9]`): drop to force IQUIC / TCP fallback.
    DropGquic,
    /// Fragmented PQ QUIC Initial datagram buffered; wait for remaining fragments.
    BufferQuicInitialMore,
    /// Complete QUIC Initial assembled, but HTTPS/HTTP3 MITM is disabled or SNI is SSL-excluded:
    /// replay `buffered_datagrams` directly to upstream raw UDP socket.
    PassThroughReplay { buffered_datagrams: Vec<Vec<u8>> },
    /// Complete QUIC Initial assembled and eligible for two-leg `quinn` + `h3` HTTP/3 MITM.
    MitmHttp3 {
        sni: Option<String>,
        alpns: Vec<String>,
        buffered_datagrams: Vec<Vec<u8>>,
    },
    /// Non-DNS, non-QUIC-Initial UDP datagram: forward directly via raw UDP socket.
    PassThroughRaw,
}

/// Lock-free snapshot + config evaluator shared across `handleNewFlow` and `handleNewUDPFlow`.
pub struct FlowGate {
    config: RwLock<Arc<ServiceConfig>>,
    snapshot: RwLock<Option<Arc<OwnedSnapshot>>>,
    ssl_exclusions: RwLock<Arc<SslExclusionPolicy>>,
    quic_reassembler: Mutex<QuicInitialReassembler>,
    fail_closed_when_unready: bool,
}

impl std::fmt::Debug for FlowGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowGate")
            .field("snapshot_gen", &self.active_snapshot_generation())
            .field("fail_closed_when_unready", &self.fail_closed_when_unready)
            .finish()
    }
}

impl Default for FlowGate {
    fn default() -> Self {
        Self::new(ServiceConfig::default(), false)
    }
}

impl FlowGate {
    /// Creates a new [`FlowGate`].
    #[must_use]
    pub fn new(config: ServiceConfig, fail_closed_when_unready: bool) -> Self {
        let ssl_policy = build_ssl_policy(&config);
        Self {
            config: RwLock::new(Arc::new(config)),
            snapshot: RwLock::new(None),
            ssl_exclusions: RwLock::new(Arc::new(ssl_policy)),
            quic_reassembler: Mutex::new(QuicInitialReassembler::new()),
            fail_closed_when_unready,
        }
    }

    /// Atomically swaps the active [`ServiceConfig`] and refreshes SSL exclusions.
    pub fn set_config(&self, config: ServiceConfig) {
        let ssl_policy = build_ssl_policy(&config);
        *self.ssl_exclusions.write() = Arc::new(ssl_policy);
        *self.config.write() = Arc::new(config);
    }

    /// Atomically swaps the verified immutable `mmap` [`OwnedSnapshot`] (zero connection drops).
    pub fn set_snapshot(&self, snapshot: Arc<OwnedSnapshot>) {
        *self.snapshot.write() = Some(snapshot);
    }

    /// Returns the currently loaded snapshot generation (or `0` when none loaded yet).
    #[must_use]
    pub fn active_snapshot_generation(&self) -> u64 {
        self.snapshot
            .read()
            .as_ref()
            .map_or(0, |s| s.header().generation)
    }

    /// Runs the Three-Gate evaluation for an incoming TCP flow `(dst_ip, dst_port, app)`.
    #[must_use]
    pub fn evaluate_tcp_flow(
        &self,
        dst_ip: IpAddr,
        dst_port: u16,
        app: &FlowAppMeta,
    ) -> FlowGateDecision {
        // Gate 0: Null-IP (`0.0.0.0` / `::`) interception & reset (Ch 17.4).
        if dst_ip.is_unspecified() {
            return FlowGateDecision::NullIpReset;
        }

        let cfg = Arc::clone(&self.config.read());
        if !filters_port(&cfg, dst_port) {
            return FlowGateDecision::BypassNative;
        }

        // Gate 0b: Optional fail-closed guard if snapshot has not yet finished booting.
        let snap_opt = self.snapshot.read().clone();
        if self.fail_closed_when_unready && snap_opt.is_none() {
            return FlowGateDecision::BlockAndReset;
        }

        // Gate 1: System-wide port 53 DNS exception (all apps except VPN/tunnel exclusions).
        if dst_port == 53 && cfg.dns.enabled {
            if is_app_dns_excluded(app, &cfg.apps.dns_exclude_bundle_ids) {
                return FlowGateDecision::BypassNative;
            }
            return FlowGateDecision::InterceptDnsInProcess;
        }

        // Gate 2: Application allowlist check — non-allowlisted processes bypass zero-copy.
        if !is_app_in_filter_allowlist(app, &cfg.apps.filtered_apps) {
            return FlowGateDecision::BypassNative;
        }

        // Gate 2b: `$network` IP/CIDR/port evaluation against the immutable mmap snapshot.
        if let Some(ref snap) = snap_opt {
            match snap.view().evaluate_network_ip(dst_ip, dst_port) {
                SnapshotVerdict::Allowed { .. } => return FlowGateDecision::BypassNative,
                SnapshotVerdict::Blocked { .. } => return FlowGateDecision::BlockAndReset,
                SnapshotVerdict::NoMatch => {}
            }
        }

        FlowGateDecision::InterceptProxyPipeline
    }

    /// Evaluates an incoming TCP flow given a raw endpoint host string (IPv4, IPv6, zone-scoped
    /// IPv6 such as `fe80::1%en0`, or domain hostname from `URLSession`/`Network.framework`).
    #[must_use]
    pub fn evaluate_tcp_endpoint(
        &self,
        raw_host: &str,
        dst_port: u16,
        app: &FlowAppMeta,
    ) -> FlowGateDecision {
        let Some(target) = parse_endpoint_target(raw_host) else {
            return FlowGateDecision::BypassNative;
        };
        match target {
            FlowTarget::Ip(ip) => self.evaluate_tcp_flow(ip, dst_port, app),
            FlowTarget::Domain(domain) => self.evaluate_tcp_domain(&domain, dst_port, app),
        }
    }

    /// Runs the Three-Gate evaluation for a hostname-addressed TCP flow (e.g. `URLSession` /
    /// `NWConnection` domain endpoints).
    #[must_use]
    pub fn evaluate_tcp_domain(
        &self,
        domain: &str,
        dst_port: u16,
        app: &FlowAppMeta,
    ) -> FlowGateDecision {
        let cfg = Arc::clone(&self.config.read());
        if !filters_port(&cfg, dst_port) {
            return FlowGateDecision::BypassNative;
        }

        let snap_opt = self.snapshot.read().clone();
        if self.fail_closed_when_unready && snap_opt.is_none() {
            return FlowGateDecision::BlockAndReset;
        }

        // Gate 1: System-wide port 53 DNS exception.
        if dst_port == 53 && cfg.dns.enabled {
            if is_app_dns_excluded(app, &cfg.apps.dns_exclude_bundle_ids) {
                return FlowGateDecision::BypassNative;
            }
            return FlowGateDecision::InterceptDnsInProcess;
        }

        // Honor configured NetworkExtension excluded domains before intercepting.
        if is_domain_excluded(domain, &cfg.network.exclude_domains) {
            return FlowGateDecision::BypassNative;
        }

        // Gate 2: Application allowlist check.
        if !is_app_in_filter_allowlist(app, &cfg.apps.filtered_apps) {
            return FlowGateDecision::BypassNative;
        }

        // Gate 2b: Domain rule evaluation against the immutable mmap snapshot.
        if let Some(ref snap) = snap_opt
            && snap.view().evaluate_domain(domain).is_blocked()
        {
            return FlowGateDecision::BlockAndReset;
        }

        FlowGateDecision::InterceptProxyPipeline
    }

    /// Evaluates EVERY individual datagram received on an unconnected `NEAppProxyUDPFlow`
    /// (`handleNewUDPFlow`), since subsequent datagrams can target arbitrary `(ip, port)` endpoints.
    pub fn route_udp_datagram(
        &self,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: &[u8],
        app: &FlowAppMeta,
    ) -> UdpDatagramAction {
        if dst_ip.is_unspecified() {
            return UdpDatagramAction::DropNullIp;
        }

        let cfg = Arc::clone(&self.config.read());
        if !filters_port(&cfg, dst_port) {
            return UdpDatagramAction::PassThroughRaw;
        }

        // Gate 1 (UDP): Port 53 DNS applies system-wide (all apps outside `dns_exclude_bundle_ids`).
        if dst_port == 53 && cfg.dns.enabled {
            if is_app_dns_excluded(app, &cfg.apps.dns_exclude_bundle_ids) {
                return UdpDatagramAction::PassThroughRaw;
            }
            return UdpDatagramAction::DispatchDnsInProcess;
        }

        // Gate 2 (UDP): Non-DNS datagrams respect app allowlist & `$network` IP/CIDR rules.
        if !is_app_in_filter_allowlist(app, &cfg.apps.filtered_apps) {
            return UdpDatagramAction::PassThroughRaw;
        }

        if let Some(ref snap) = *self.snapshot.read() {
            match snap.view().evaluate_network_ip(dst_ip, dst_port) {
                SnapshotVerdict::Allowed { .. } => return UdpDatagramAction::PassThroughRaw,
                SnapshotVerdict::Blocked { .. } => return UdpDatagramAction::DropBlocked,
                SnapshotVerdict::NoMatch => {}
            }
        }

        self.route_udp_quic_or_passthrough(&cfg, None, dst_port, payload, app)
    }

    /// Evaluates a UDP datagram targeting a raw endpoint host string (IPv4, IPv6, zone-scoped
    /// IPv6 like `fe80::1%en0`, or domain hostname).
    pub fn route_udp_endpoint(
        &self,
        raw_host: &str,
        dst_port: u16,
        payload: &[u8],
        app: &FlowAppMeta,
    ) -> UdpDatagramAction {
        let Some(target) = parse_endpoint_target(raw_host) else {
            return UdpDatagramAction::PassThroughRaw;
        };
        match target {
            FlowTarget::Ip(ip) => self.route_udp_datagram(ip, dst_port, payload, app),
            FlowTarget::Domain(domain) => self.route_udp_domain(&domain, dst_port, payload, app),
        }
    }

    /// Evaluates a UDP datagram addressed by domain hostname against Gates 1-2, snapshot domain
    /// rules, and QUIC/HTTP3 pre-reassembly.
    pub fn route_udp_domain(
        &self,
        domain: &str,
        dst_port: u16,
        payload: &[u8],
        app: &FlowAppMeta,
    ) -> UdpDatagramAction {
        let cfg = Arc::clone(&self.config.read());
        if !filters_port(&cfg, dst_port) {
            return UdpDatagramAction::PassThroughRaw;
        }

        if dst_port == 53 && cfg.dns.enabled {
            if is_app_dns_excluded(app, &cfg.apps.dns_exclude_bundle_ids) {
                return UdpDatagramAction::PassThroughRaw;
            }
            return UdpDatagramAction::DispatchDnsInProcess;
        }

        if is_domain_excluded(domain, &cfg.network.exclude_domains) {
            return UdpDatagramAction::PassThroughRaw;
        }

        if !is_app_in_filter_allowlist(app, &cfg.apps.filtered_apps) {
            return UdpDatagramAction::PassThroughRaw;
        }

        if let Some(ref snap) = *self.snapshot.read()
            && snap.view().evaluate_domain(domain).is_blocked()
        {
            return UdpDatagramAction::DropBlocked;
        }

        self.route_udp_quic_or_passthrough(&cfg, Some(domain), dst_port, payload, app)
    }

    fn route_udp_quic_or_passthrough(
        &self,
        cfg: &ServiceConfig,
        fallback_domain: Option<&str>,
        dst_port: u16,
        payload: &[u8],
        app: &FlowAppMeta,
    ) -> UdpDatagramAction {
        // Legacy gQUIC block + bounded RFC 9001 PQ QUIC Initial pre-reassembler on UDP/443 (or force_udp).
        if dst_port == 443 || cfg.network.force_udp {
            let outcome = self.quic_reassembler.lock().ingest(payload);
            return match outcome {
                QuicReassemblyOutcome::GquicBlocked => UdpDatagramAction::DropGquic,
                QuicReassemblyOutcome::NeedMore => UdpDatagramAction::BufferQuicInitialMore,
                QuicReassemblyOutcome::PassThrough => UdpDatagramAction::PassThroughRaw,
                QuicReassemblyOutcome::Complete {
                    sni,
                    alpns,
                    buffered_datagrams,
                    ..
                } => {
                    let effective_sni = sni.or_else(|| fallback_domain.map(str::to_owned));
                    let h3_mitm_enabled = cfg.https.enabled && cfg.https.filter_http3;
                    let excluded = effective_sni.as_deref().is_some_and(|h| {
                        self.ssl_exclusions
                            .read()
                            .is_excluded(h, app.bundle_id.as_deref())
                    });
                    if h3_mitm_enabled && !excluded {
                        UdpDatagramAction::MitmHttp3 {
                            sni: effective_sni,
                            alpns,
                            buffered_datagrams,
                        }
                    } else {
                        UdpDatagramAction::PassThroughReplay { buffered_datagrams }
                    }
                }
            };
        }

        UdpDatagramAction::PassThroughRaw
    }

    /// Evicts stale incomplete QUIC Initial buffers during reconfiguration or periodic cleanup.
    pub fn prune_quic_buffers(&self) {
        self.quic_reassembler.lock().prune_expired();
    }
}

fn build_ssl_policy(cfg: &ServiceConfig) -> SslExclusionPolicy {
    if cfg.https.ssl_exclusions.is_empty() {
        SslExclusionPolicy::with_defaults()
    } else {
        SslExclusionPolicy::from_rules(
            cfg.https.ssl_exclusions.iter().cloned(),
            cfg.https.always_filter_ev_domains.iter().cloned(),
        )
    }
}

fn filters_port(cfg: &ServiceConfig, port: u16) -> bool {
    // macOS enforces the other port exclusions before delivering the flow.
    cfg.protection_enabled && (port != 53 || !cfg.network.exclude_ports.contains(&53))
}

fn is_domain_excluded(normalized_domain: &str, excluded_domains: &[String]) -> bool {
    excluded_domains.iter().any(|raw| {
        normalize_domain(raw).is_some_and(|ex| domain_matches_suffix(normalized_domain, &ex))
    })
}

fn is_app_dns_excluded(app: &FlowAppMeta, excluded_ids: &[String]) -> bool {
    let Some(ref bid) = app.bundle_id else {
        return false;
    };
    let lower = bid.to_ascii_lowercase();
    excluded_ids
        .iter()
        .any(|ex| lower == ex.to_ascii_lowercase())
}

fn is_app_in_filter_allowlist(app: &FlowAppMeta, allowlist: &[FilteredAppEntry]) -> bool {
    // WebKit XPC networking helper inherits Safari/browser filtering when Safari is enabled.
    let bid_lower = app.bundle_id.as_deref().map(str::to_ascii_lowercase);
    let path_lower = app.executable_path.as_deref().map(str::to_ascii_lowercase);

    for entry in allowlist {
        if !entry.enabled {
            continue;
        }
        let entry_bid = entry.bundle_id.to_ascii_lowercase();
        if let Some(ref bid) = bid_lower
            && (*bid == entry_bid
                || (*bid == "com.apple.webkit.networking" && entry_bid == "com.apple.safari"))
        {
            return true;
        }
        if let Some(ref p) = path_lower
            && entry
                .path_globs
                .iter()
                .any(|glob| wildcard_glob_matches(&glob.to_ascii_lowercase(), p))
        {
            return true;
        }
    }
    false
}
