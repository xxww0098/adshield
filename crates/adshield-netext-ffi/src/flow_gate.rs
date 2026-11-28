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

use adshield_filter::{OwnedSnapshot, SnapshotVerdict};
use adshield_proto::{FilteredAppEntry, ServiceConfig};
use adshield_tls::{QuicInitialReassembler, QuicReassemblyOutcome, SslExclusionPolicy};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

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
        if !cfg.protection_enabled {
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
        if !cfg.protection_enabled {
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
                    let h3_mitm_enabled = cfg.https.enabled && cfg.https.filter_http3;
                    let excluded = sni.as_deref().is_some_and(|h| {
                        self.ssl_exclusions
                            .read()
                            .is_excluded(h, app.bundle_id.as_deref())
                    });
                    if h3_mitm_enabled && !excluded {
                        UdpDatagramAction::MitmHttp3 {
                            sni,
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
                .any(|glob| path_glob_matches(&glob.to_ascii_lowercase(), p))
        {
            return true;
        }
    }
    false
}

fn path_glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
