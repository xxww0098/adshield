//! Shared runtime configuration contracts synchronized between the NSH UI control plane
//! and platform backends (macOS NetworkExtension SysExt, desktop proxy/TUN, mobile VPN).

use serde::{Deserialize, Serialize};

/// Current schema version for [`ServiceConfig`].
pub const SERVICE_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default preferred local port for AdShield's mixed HTTP/HTTPS/SOCKS5 system proxy.
pub const DEFAULT_SYSTEM_PROXY_PORT: u16 = 17890;

/// Default macOS NetworkExtension domain exclusions (user-editable).
pub const DEFAULT_NE_EXCLUDE_DOMAINS: &[&str] = &["apple.com", "icloud.com"];

/// Default applications excluded from transparent port-53 DNS interception (VPN/tunnel clients).
pub const DEFAULT_DNS_EXCLUDE_APPS: &[&str] = &[
    "com.cisco.anyconnect.macos.acsockext",
    "com.cloudflare.1dot1dot1dot1.macos",
    "net.tunnelblick.tunnelblick",
];

/// Default local/router/VoWiFi fallback domains routed directly to system/fallback DNS.
///
/// Unlike hardcoded binary tables, AdShield exposes this list in plain editable configuration
/// so users can audit, extend, or clear any entry (addressing Ch 17.13).
pub const DEFAULT_FALLBACK_DOMAINS: &[&str] = &[
    // Local networks & mDNS / DNS-SD service discovery
    "*.local",
    "*.lan",
    "*.home.arpa",
    "*.internal",
    "*.localdomain",
    "*.service.arpa",
    "b._dns-sd._udp.*.in-addr.arpa",
    "lb._dns-sd._udp.*.in-addr.arpa",
    "*.home",
    "*.corp",
    "*.intranet",
    // Domestic & international router / repeater admin portals
    "*.fritz.box",
    "fritz.box",
    "dlinkap",
    "dlinkrouter",
    "edimax.setup",
    "gateway.2wire.net",
    "miwifi.com",
    "my.firewall",
    "my.keenetic.net",
    "myrepeater.net",
    "mywifi.net",
    "netis.cc",
    "oppowifi.com",
    "orbilogin.com",
    "pocket.wifi",
    "repeater.asus.com",
    "router.asus.com",
    "routerlogin.com",
    "routerlogin.net",
    "setup.pix-link.net",
    "tendawifi.com",
    "tendawifi.net",
    "tplinkdeco.net",
    "tplinkextender.net",
    "tplinklogin.net",
    "tplinkrepeater.net",
    "tplinkwifi.net",
    "linksyssmartwifi.com",
    "www.asusrouter.com",
    // Carrier VoWiFi / EPDG endpoints
    "epdg.epc.mnc*.mcc*.pub.3gppnetwork.org",
    "ss.epdg.epc.mnc*.mcc*.pub.3gppnetwork.org",
    "wo.vzwwo.com",
    "epdg.epc.att.net",
    "dengon.docomo.ne.jp",
    // OS captive portal detection endpoints
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "msftconnecttest.com",
];

/// Top-level runtime configuration sent from the control plane to the active data-plane engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    pub schema_version: u32,
    pub protection_enabled: bool,
    pub dns: DnsServiceConfig,
    pub https: HttpsServiceConfig,
    pub apps: AppFilterConfig,
    pub network: NetworkScopeConfig,
    pub stealth: StealthAndAntiDpiConfig,
    pub parental: LocalParentalConfig,
    pub diagnostics: DiagnosticsConfig,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            schema_version: SERVICE_CONFIG_SCHEMA_VERSION,
            protection_enabled: false,
            dns: DnsServiceConfig::default(),
            https: HttpsServiceConfig::default(),
            apps: AppFilterConfig::default(),
            network: NetworkScopeConfig::default(),
            stealth: StealthAndAntiDpiConfig::default(),
            parental: LocalParentalConfig::default(),
            diagnostics: DiagnosticsConfig::default(),
        }
    }
}

/// DNS blocking response synthesis mode.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DnsBlockModeConfig {
    #[default]
    NullIp,
    NxDomain,
    Refused,
    CustomIp {
        ipv4: String,
        ipv6: String,
    },
}

/// DNS filtering, upstream protocol, SVCB/HTTPS rewriting, and fallback configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsServiceConfig {
    pub enabled: bool,
    /// Upstream URI or preset id (`system`, `https://...`, `tls://...`, `quic://...`, `sdns://...`).
    pub upstreams: Vec<String>,
    pub bootstrap_ips: Vec<String>,
    pub fallback_upstreams: Vec<String>,
    pub fallback_domains: Vec<String>,
    pub detect_search_domains: bool,
    pub adblock_block_mode: DnsBlockModeConfig,
    pub hosts_block_mode: DnsBlockModeConfig,
    pub blocked_response_ttl_secs: u32,
    pub cache_enabled: bool,
    pub cache_size: usize,
    pub optimistic_cache: bool,
    pub cname_uncloaking: bool,
    pub parallel_upstream_queries: bool,
    pub fallback_on_upstream_failure: bool,
    pub servfail_on_upstream_failure: bool,
    pub enable_dnssec_ok: bool,
    pub enable_http3_upstream: bool,
    pub block_ipv6: bool,
    /// Intercept browser-initiated DoH requests on TCP/443 and answer in-process.
    pub filter_browser_doh: bool,
    /// Strip SvcParam `ech` (key 5) from HTTPS DNS answers when HTTPS MITM is enabled.
    pub strip_ech_param: bool,
    /// Strip `h3` from HTTPS ALPN when HTTP/3 MITM is disabled.
    pub strip_h3_alpn: bool,
    /// Return NXDOMAIN for Apple Private Relay canary domains (`mask.icloud.com`, `mask-h2.icloud.com`).
    pub sequoia_private_relay_workaround: bool,
    /// Optional local UDP+TCP DNS listener port (0 = disabled in Tier 1 in-process dispatch mode).
    pub local_listener_port: u16,
}

impl Default for DnsServiceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            upstreams: vec!["system".to_owned()],
            bootstrap_ips: vec!["1.1.1.1".to_owned(), "9.9.9.9".to_owned()],
            fallback_upstreams: vec!["tls://1.1.1.1".to_owned(), "tls://8.8.8.8".to_owned()],
            fallback_domains: DEFAULT_FALLBACK_DOMAINS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            detect_search_domains: true,
            adblock_block_mode: DnsBlockModeConfig::NullIp,
            hosts_block_mode: DnsBlockModeConfig::NullIp,
            blocked_response_ttl_secs: 3600,
            cache_enabled: true,
            cache_size: 4096,
            optimistic_cache: true,
            cname_uncloaking: true,
            parallel_upstream_queries: false,
            fallback_on_upstream_failure: true,
            servfail_on_upstream_failure: true,
            enable_dnssec_ok: false,
            enable_http3_upstream: false,
            block_ipv6: false,
            filter_browser_doh: true,
            strip_ech_param: false,
            strip_h3_alpn: false,
            sequoia_private_relay_workaround: true,
            local_listener_port: 0,
        }
    }
}

/// HTTPS / TLS / QUIC MITM configuration.
///
/// Defaults to `enabled: false` to uphold AdShield's Layer 1 zero-certificate privacy baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpsServiceConfig {
    pub enabled: bool,
    pub filter_http3: bool,
    pub enable_tls13: bool,
    pub enable_upstream_ech: bool,
    pub ocsp_check_enabled: bool,
    pub enforce_certificate_transparency: bool,
    pub crlite_enabled: bool,
    pub filter_ev_certificates: bool,
    pub always_filter_ev_domains: Vec<String>,
    /// Domains or `$app=` rules exempted from TLS MITM (user-editable compatibility list).
    pub ssl_exclusions: Vec<String>,
    pub user_allowlist_domains: Vec<String>,
    pub user_blocklist_domains: Vec<String>,
}

impl Default for HttpsServiceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            filter_http3: false,
            enable_tls13: true,
            enable_upstream_ech: true,
            ocsp_check_enabled: true,
            enforce_certificate_transparency: false,
            crlite_enabled: true,
            filter_ev_certificates: false,
            always_filter_ev_domains: Vec::new(),
            ssl_exclusions: Vec::new(),
            user_allowlist_domains: Vec::new(),
            user_blocklist_domains: Vec::new(),
        }
    }
}

/// Single entry in the desktop "applications to filter" allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteredAppEntry {
    pub bundle_id: String,
    pub display_name: String,
    pub enabled: bool,
    pub path_globs: Vec<String>,
}

/// Per-application filtering allowlist and DNS interception exclusions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppFilterConfig {
    pub filtered_apps: Vec<FilteredAppEntry>,
    pub dns_exclude_bundle_ids: Vec<String>,
    pub bypass_packages: Vec<String>,
}

impl Default for AppFilterConfig {
    fn default() -> Self {
        Self {
            filtered_apps: Vec::new(),
            dns_exclude_bundle_ids: DEFAULT_DNS_EXCLUDE_APPS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            bypass_packages: Vec::new(),
        }
    }
}

/// Supported outbound proxy transport protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OutboundProxyKind {
    #[default]
    Http,
    Https,
    Socks4,
    Socks5,
}

/// Existing upstream proxy detected before taking over system proxy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpstreamProxy {
    /// Upstream HTTP / HTTPS `CONNECT` proxy (including local mixed-port listeners).
    Http { host: String, port: u16 },
    /// Upstream SOCKS5-only proxy.
    Socks5 { host: String, port: u16 },
}

impl UpstreamProxy {
    /// Human-readable `host:port` display label.
    #[must_use]
    pub fn display_addr(&self) -> String {
        match self {
            Self::Http { host, port } | Self::Socks5 { host, port } => format!("{host}:{port}"),
        }
    }

    /// Returns `true` when this upstream points to `local_port` on loopback.
    #[must_use]
    pub fn matches_local_port(&self, local_port: u16) -> bool {
        let (host, port) = match self {
            Self::Http { host, port } | Self::Socks5 { host, port } => (host.as_str(), *port),
        };
        port == local_port && crate::util::is_loopback_host(host)
    }
}

impl From<UpstreamProxy> for OutboundProxyConfig {
    fn from(up: UpstreamProxy) -> Self {
        match up {
            UpstreamProxy::Http { host, port } => Self {
                enabled: true,
                kind: OutboundProxyKind::Http,
                host,
                port,
                username: None,
                password: None,
            },
            UpstreamProxy::Socks5 { host, port } => Self {
                enabled: true,
                kind: OutboundProxyKind::Socks5,
                host,
                port,
                username: None,
                password: None,
            },
        }
    }
}

/// Optional user-configured outbound proxy chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundProxyConfig {
    pub enabled: bool,
    pub kind: OutboundProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// TCP keepalive parameters for upstream sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpKeepaliveConfig {
    pub enabled: bool,
    pub interval_secs: u32,
    pub timeout_secs: u32,
}

impl Default for TcpKeepaliveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 60,
            timeout_secs: 20,
        }
    }
}

/// Network capture scope, exclusions, outbound proxy, and coexistence settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkScopeConfig {
    pub filter_local_networks: bool,
    pub filter_loopback_connections: bool,
    pub force_udp: bool,
    pub force_split_tunnel: bool,
    pub exclude_domains: Vec<String>,
    pub exclude_ports: Vec<u16>,
    pub exclude_routes: Vec<String>,
    pub forcibly_filtered_endpoints: Vec<String>,
    pub manual_proxy_port: u16,
    pub outbound_proxy: Option<OutboundProxyConfig>,
    pub tcp_keepalive: TcpKeepaliveConfig,
    /// Optional Fake-DNS CIDR for Tier 2 TUN mode (default `100.127.0.0/16` inside RFC 6598 CGNAT space,
    /// cleanly disjoint from Clash's `198.18.0.0/15` = `198.18.0.0..=198.19.255.255` pool).
    pub tun_fake_dns_cidr: String,
}

impl Default for NetworkScopeConfig {
    fn default() -> Self {
        Self {
            filter_local_networks: false,
            filter_loopback_connections: false,
            force_udp: false,
            force_split_tunnel: false,
            exclude_domains: DEFAULT_NE_EXCLUDE_DOMAINS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            exclude_ports: Vec::new(),
            exclude_routes: Vec::new(),
            forcibly_filtered_endpoints: Vec::new(),
            manual_proxy_port: 0,
            outbound_proxy: None,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            tun_fake_dns_cidr: "100.127.0.0/16".to_owned(),
        }
    }
}

/// TLS ClientHello SNI split placement strategy for AntiDPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AntiDpiSplitStrategy {
    #[default]
    MiddleOfSni,
    BeforeSniHeader,
    EndOfSni,
    RandomInSni,
    FixedOffset,
}

/// AntiDPI packet fragmentation / obfuscation parameters (applied on upstream outer writer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiDpiConfig {
    pub enabled: bool,
    pub split_strategy: AntiDpiSplitStrategy,
    pub client_hello_split_fragment_size: u16,
    pub http_split_fragment_size: u16,
    pub split_delay_ms: u16,
    pub http_space_juggling: bool,
    pub increase_first_packet_size: bool,
}

impl Default for AntiDpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
            client_hello_split_fragment_size: 40,
            http_split_fragment_size: 0,
            split_delay_ms: 0,
            http_space_juggling: false,
            increase_first_packet_size: false,
        }
    }
}

/// Privacy / Stealth Mode options and AntiDPI configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StealthAndAntiDpiConfig {
    pub enabled: bool,
    pub strip_tracking_params: bool,
    pub hide_search_queries: bool,
    pub send_do_not_track: bool,
    pub send_gpc: bool,
    pub remove_x_client_data: bool,
    pub hide_referrer_from_third_parties: bool,
    pub block_third_party_cookies_ttl_mins: Option<u32>,
    pub block_first_party_cookies_ttl_mins: Option<u32>,
    pub block_webrtc: bool,
    pub block_push_api: bool,
    pub block_location_api: bool,
    pub custom_user_agent: Option<String>,
    pub anti_dpi: AntiDpiConfig,
}

impl Default for StealthAndAntiDpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            strip_tracking_params: false,
            hide_search_queries: true,
            send_do_not_track: true,
            send_gpc: true,
            remove_x_client_data: true,
            hide_referrer_from_third_parties: true,
            block_third_party_cookies_ttl_mins: Some(180),
            block_first_party_cookies_ttl_mins: None,
            block_webrtc: false,
            block_push_api: false,
            block_location_api: false,
            custom_user_agent: None,
            anti_dpi: AntiDpiConfig::default(),
        }
    }
}

/// Purely local parental control settings (zero cloud accounts or remote APIs).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalParentalConfig {
    pub enabled: bool,
    pub enforce_safe_search: bool,
    /// Optional Argon2 password hash stored locally when lock is configured.
    pub password_hash: Option<String>,
}

/// Diagnostics and opt-in traffic inspection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticsConfig {
    pub query_logging_enabled: bool,
    /// Explicit opt-in HAR capture (0600 file permissions, strictly disabled by default).
    pub har_recording_enabled: bool,
    pub log_level: String,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self {
            query_logging_enabled: true,
            har_recording_enabled: false,
            log_level: "info".to_owned(),
        }
    }
}
