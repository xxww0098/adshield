//! Encrypted and plain DNS upstream transports:
//! - DoH (RFC 8484 over HTTP/2 `h2` when `doh-h2` is enabled, with automatic HTTP/1.1 keep-alive fallback)
//! - DoT (RFC 7858 over pooled TLS port 853)
//! - DoQ (RFC 9250 over QUIC via `quinn` when `doq` is enabled)
//! - DNSCrypt v2 (X25519 + Ed25519 + XChaCha20/XSalsa20-Poly1305 when `dnscrypt` is enabled)
//! - Plain UDP/53, TCP/53, `SystemDefault` OS DNS discovery, and `MultiUpstream` parallel racing/fallback.

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    time::Duration,
};

use adshield_filter::normalize_domain;
use adshield_proto::{parse_authority_host_port, parse_socket_with_default_port};
use serde::{Deserialize, Serialize};

use crate::{error::DnsError, stamp::DnsStamp};

#[cfg(not(target_arch = "wasm32"))]
mod http_framing;
pub mod multi;
pub mod presets;
#[cfg(not(target_arch = "wasm32"))]
mod transport;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use self::http_framing::{
    HttpParseStatus, parse_http_dns_response, try_parse_http_dns_response,
};
#[cfg(not(target_arch = "wasm32"))]
pub use self::multi::MultiUpstream;
#[cfg(not(target_arch = "wasm32"))]
pub use self::transport::NetworkUpstream;
pub use self::{
    multi::UpstreamStrategy,
    presets::{UPSTREAM_PRESETS, UpstreamPreset, UpstreamPresetKind, upstream_preset_by_id},
};

/// Default network exchange timeout for upstream DNS queries.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);

/// Maximum wire DNS response size accepted over TCP/TLS/HTTPS/QUIC (64 KiB).
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
const MAX_DNS_RESPONSE_BYTES: usize = 65_535;

/// Maximum number of idle persistent TLS streams retained per [`NetworkUpstream`] pool.
#[cfg(not(target_arch = "wasm32"))]
const MAX_POOLED_TLS_CONNECTIONS: usize = 4;

/// Idle expiry for pooled persistent DoH / DoT TLS connections.
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_TLS_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const fn default_dot_port() -> u16 {
    853
}

/// Transport protocol used to reach an upstream recursive DNS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpstreamProtocol {
    /// Standard UDP/53 upstream.
    Udp {
        /// Primary remote socket address (e.g. `1.1.1.1:53`).
        addr: SocketAddr,
        /// Optional fallback socket addresses (e.g. IPv6 for IPv6-only mobile networks).
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
    },
    /// Standard RFC 1035 TCP/53 upstream (2-byte length-prefixed framing).
    Tcp {
        /// Primary remote socket address (e.g. `1.1.1.1:53`).
        addr: SocketAddr,
        /// Optional fallback socket addresses.
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
    },
    /// DNS-over-HTTPS (RFC 8484 binary POST `application/dns-message`, H2 + H1.1 ALPN).
    Doh {
        /// Display URL (e.g. `https://cloudflare-dns.com/dns-query`).
        url: String,
        /// TLS SNI / HTTP `Host` header.
        server_name: String,
        /// Optional pinned server IP address (avoids bootstrap lookup when known).
        /// When `None`, `server_name` is resolved dynamically via `bootstrap_resolvers` or OS DNS.
        bootstrap_ip: Option<IpAddr>,
        /// Fallback server IP addresses (e.g. IPv6 for IPv6-only cellular networks).
        #[serde(default)]
        fallback_ips: Vec<IpAddr>,
        /// Optional bootstrap DNS servers (UDP/53) used to resolve `server_name` when `bootstrap_ip` is `None`.
        #[serde(default)]
        bootstrap_resolvers: Vec<SocketAddr>,
        /// HTTPS port (usually `443`).
        port: u16,
        /// Request path (usually `"/dns-query"`).
        path: String,
        /// Optional SHA-256 `TBSCertificate` pins from an `sdns://` stamp.
        #[serde(default)]
        cert_hashes: Vec<[u8; 32]>,
    },
    /// DNS-over-TLS (RFC 7858 2-byte length-prefixed frames over TLS port 853).
    Dot {
        /// TLS SNI / certificate hostname.
        server_name: String,
        /// Optional pinned primary remote socket address (e.g. `1.1.1.1:853`).
        /// When `None`, `server_name:port` is resolved dynamically via `bootstrap_resolvers` or OS DNS.
        addr: Option<SocketAddr>,
        /// TCP port (usually `853`).
        #[serde(default = "default_dot_port")]
        port: u16,
        /// Optional fallback socket addresses (e.g. IPv6 `[2606:4700:4700::1111]:853`).
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
        /// Optional bootstrap DNS servers (UDP/53) used to resolve `server_name` when `addr` is `None`.
        #[serde(default)]
        bootstrap_resolvers: Vec<SocketAddr>,
        /// Optional SHA-256 `TBSCertificate` pins from an `sdns://` stamp.
        #[serde(default)]
        cert_hashes: Vec<[u8; 32]>,
    },
    /// DNS-over-QUIC (RFC 9250 over UDP port 853, enabled with the `doq` feature).
    Doq {
        /// TLS SNI / certificate hostname.
        server_name: String,
        /// Optional pinned primary remote socket address (e.g. `94.140.14.14:853`).
        /// When `None`, `server_name:port` is resolved dynamically via `bootstrap_resolvers` or OS DNS.
        addr: Option<SocketAddr>,
        /// UDP port (usually `853`).
        #[serde(default = "default_dot_port")]
        port: u16,
        /// Optional fallback socket addresses.
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
        /// Optional bootstrap DNS servers (UDP/53) used to resolve `server_name` when `addr` is `None`.
        #[serde(default)]
        bootstrap_resolvers: Vec<SocketAddr>,
        /// Optional SHA-256 `TBSCertificate` pins from an `sdns://` stamp.
        #[serde(default)]
        cert_hashes: Vec<[u8; 32]>,
    },
    /// DNSCrypt v2 (X25519 + Ed25519 + XChaCha20/XSalsa20-Poly1305, enabled with `dnscrypt` feature).
    Dnscrypt {
        /// Remote DNSCrypt resolver socket address.
        addr: SocketAddr,
        /// Provider TXT certificate name (e.g. `2.dnscrypt-cert.quad9.net`).
        provider_name: String,
        /// 32-byte Ed25519 provider public key.
        provider_pk: [u8; 32],
    },
    /// Follow OS system DNS servers (excluding loopback/self), falling back to `fallback_addrs`.
    SystemDefault {
        /// Fallback plain DNS addresses used if OS discovery yields no non-loopback servers.
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
    },
}

impl UpstreamProtocol {
    /// Short protocol badge (`DoH`, `DoT`, `DoQ`, `DNSCrypt`, `System`, `TCP`, or `UDP`).
    #[must_use]
    pub const fn badge(&self) -> &'static str {
        match self {
            Self::Udp { .. } => "UDP",
            Self::Tcp { .. } => "TCP",
            Self::Doh { .. } => "DoH",
            Self::Dot { .. } => "DoT",
            Self::Doq { .. } => "DoQ",
            Self::Dnscrypt { .. } => "DNSCrypt",
            Self::SystemDefault { .. } => "System",
        }
    }

    /// Returns `true` when the transport implementation for this protocol is compiled into the
    /// active binary (respecting slim mobile/WASM Cargo feature flags).
    #[must_use]
    pub const fn is_supported_in_this_build(&self) -> bool {
        match self {
            Self::Doq { .. } => cfg!(all(feature = "doq", not(target_arch = "wasm32"))),
            Self::Dnscrypt { .. } => cfg!(all(feature = "dnscrypt", not(target_arch = "wasm32"))),
            Self::Udp { .. }
            | Self::Tcp { .. }
            | Self::Doh { .. }
            | Self::Dot { .. }
            | Self::SystemDefault { .. } => true,
        }
    }

    /// Returns any SHA-256 `TBSCertificate` pins associated with this upstream protocol.
    #[must_use]
    pub fn cert_hashes(&self) -> &[[u8; 32]] {
        match self {
            Self::Doh { cert_hashes, .. }
            | Self::Dot { cert_hashes, .. }
            | Self::Doq { cert_hashes, .. } => cert_hashes.as_slice(),
            Self::Udp { .. }
            | Self::Tcp { .. }
            | Self::Dnscrypt { .. }
            | Self::SystemDefault { .. } => &[],
        }
    }

    /// Returns the configured remote port when applicable.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        match self {
            Self::Udp { addr, .. } | Self::Tcp { addr, .. } | Self::Dnscrypt { addr, .. } => {
                Some(addr.port())
            }
            Self::Doh { port, .. } | Self::Dot { port, .. } | Self::Doq { port, .. } => Some(*port),
            Self::SystemDefault { .. } => None,
        }
    }

    /// Returns `(server_name, port, bootstrap_resolvers)` for encrypted hostname-capable protocols.
    #[must_use]
    pub fn hostname_target(&self) -> Option<(&str, u16, &[SocketAddr])> {
        match self {
            Self::Doh {
                server_name,
                port,
                bootstrap_resolvers,
                ..
            }
            | Self::Dot {
                server_name,
                port,
                bootstrap_resolvers,
                ..
            }
            | Self::Doq {
                server_name,
                port,
                bootstrap_resolvers,
                ..
            } => Some((server_name.as_str(), *port, bootstrap_resolvers.as_slice())),
            Self::Udp { .. }
            | Self::Tcp { .. }
            | Self::Dnscrypt { .. }
            | Self::SystemDefault { .. } => None,
        }
    }

    /// Returns all statically configured socket addresses (primary followed by dual-stack fallbacks).
    ///
    /// For hostname-only `Doh`/`Dot`/`Doq` configurations where no static server IP is pinned,
    /// this returns an empty `Vec`; [`NetworkUpstream`] resolves `server_name` dynamically via
    /// `bootstrap_resolvers` or the system resolver.
    #[must_use]
    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        match self {
            Self::Udp {
                addr,
                fallback_addrs,
            }
            | Self::Tcp {
                addr,
                fallback_addrs,
            } => {
                let mut out = Vec::with_capacity(1 + fallback_addrs.len());
                out.push(*addr);
                out.extend(fallback_addrs.iter().copied());
                out
            }
            Self::Dot {
                addr,
                fallback_addrs,
                ..
            }
            | Self::Doq {
                addr,
                fallback_addrs,
                ..
            } => {
                let mut out =
                    Vec::with_capacity(usize::from(addr.is_some()) + fallback_addrs.len());
                if let Some(primary) = addr {
                    out.push(*primary);
                }
                out.extend(fallback_addrs.iter().copied());
                out
            }
            Self::Doh {
                bootstrap_ip,
                fallback_ips,
                port,
                ..
            } => {
                let mut out =
                    Vec::with_capacity(usize::from(bootstrap_ip.is_some()) + fallback_ips.len());
                if let Some(ip) = bootstrap_ip {
                    out.push(SocketAddr::new(*ip, *port));
                }
                out.extend(fallback_ips.iter().map(|ip| SocketAddr::new(*ip, *port)));
                out
            }
            Self::Dnscrypt { addr, .. } => vec![*addr],
            Self::SystemDefault { fallback_addrs } => {
                let discovered = discover_system_dns_servers();
                if !discovered.is_empty() {
                    discovered
                } else if !fallback_addrs.is_empty() {
                    fallback_addrs.clone()
                } else {
                    vec![
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
                    ]
                }
            }
        }
    }
}

/// Resolves an upstream specification — built-in preset ID (e.g. `"quad9-doh"`),
/// `"system"`, `sdns://...` stamp, or URI (`https://`, `tls://`, `quic://`, `tcp://`,
/// `udp://`, bare IP) — into `(display_label, UpstreamProtocol)`, verifying that the
/// protocol is supported in the active Cargo build.
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] if the specification is invalid or requires an
/// uncompiled protocol feature.
pub fn resolve_upstream_from_spec(
    spec: &str,
    bootstrap_ips: &[IpAddr],
) -> Result<(String, UpstreamProtocol), DnsError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(DnsError::Upstream("empty upstream specification".into()));
    }
    if let Some(preset) = upstream_preset_by_id(trimmed) {
        let proto = preset.to_protocol();
        if !proto.is_supported_in_this_build() {
            return Err(DnsError::Upstream(format!(
                "upstream preset `{trimmed}` ({}) is not enabled in this build",
                proto.badge()
            )));
        }
        return Ok((preset.name.to_owned(), proto));
    }
    if trimmed.starts_with("sdns://") || trimmed.starts_with("SDNS://") {
        let stamp = DnsStamp::parse(trimmed)
            .map_err(|e| DnsError::Upstream(format!("invalid sdns stamp: {e}")))?;
        let proto = stamp
            .to_upstream_protocol(bootstrap_ips)
            .map_err(|e| DnsError::Upstream(format!("unsupported sdns stamp: {e}")))?;
        if !proto.is_supported_in_this_build() {
            return Err(DnsError::Upstream(format!(
                "upstream protocol {} is not enabled in this build",
                proto.badge()
            )));
        }
        return Ok((stamp.summary_label(), proto));
    }

    let proto = parse_upstream_uri(trimmed, bootstrap_ips)?;
    if !proto.is_supported_in_this_build() {
        return Err(DnsError::Upstream(format!(
            "upstream protocol {} is not enabled in this build",
            proto.badge()
        )));
    }
    let label = match &proto {
        UpstreamProtocol::SystemDefault { .. } => "System DNS".to_owned(),
        _ => format!("{} · {trimmed}", proto.badge()),
    };
    Ok((label, proto))
}

/// Parses a user-supplied upstream specification (`system`, `sdns://...`, `https://...`,
/// `tls://...`, `quic://...`, `tcp://...`, `udp://...`, or bare `ip[:port]`) into an
/// [`UpstreamProtocol`].
///
/// When a hostname URI (`https://dns.quad9.net/dns-query`, `tls://dns.quad9.net`, etc.)
/// is supplied, `bootstrap_ips` are recorded as bootstrap DNS resolvers (UDP/53) rather
/// than hijacking the TLS dial IP to `bootstrap_ips[0]`.
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] if the URI or stamp is invalid.
pub fn parse_upstream_uri(
    raw: &str,
    bootstrap_ips: &[IpAddr],
) -> Result<UpstreamProtocol, DnsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DnsError::Upstream("empty upstream URI".into()));
    }
    if trimmed.eq_ignore_ascii_case("system") || trimmed.eq_ignore_ascii_case("system-default") {
        let fallbacks = bootstrap_ips
            .iter()
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect();
        return Ok(UpstreamProtocol::SystemDefault {
            fallback_addrs: fallbacks,
        });
    }
    if trimmed.starts_with("sdns://") || trimmed.starts_with("SDNS://") {
        let stamp = DnsStamp::parse(trimmed)
            .map_err(|e| DnsError::Upstream(format!("invalid sdns stamp: {e}")))?;
        return stamp
            .to_upstream_protocol(bootstrap_ips)
            .map_err(|e| DnsError::Upstream(format!("unsupported sdns stamp: {e}")));
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        let (host, port) = split_authority(authority, 443)?;
        let (norm_host, server_ip, bootstrap_resolvers) =
            resolve_uri_host_target(&host, bootstrap_ips)?;
        return Ok(UpstreamProtocol::Doh {
            url: trimmed.to_owned(),
            server_name: norm_host,
            bootstrap_ip: server_ip,
            fallback_ips: Vec::new(),
            bootstrap_resolvers,
            port,
            path: path.to_owned(),
            cert_hashes: Vec::new(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (host, port) = split_authority(rest.trim_end_matches('/'), 853)?;
        let (norm_host, server_ip, bootstrap_resolvers) =
            resolve_uri_host_target(&host, bootstrap_ips)?;
        return Ok(UpstreamProtocol::Dot {
            server_name: norm_host,
            addr: server_ip.map(|ip| SocketAddr::new(ip, port)),
            port,
            fallback_addrs: Vec::new(),
            bootstrap_resolvers,
            cert_hashes: Vec::new(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        let (host, port) = split_authority(rest.trim_end_matches('/'), 853)?;
        let (norm_host, server_ip, bootstrap_resolvers) =
            resolve_uri_host_target(&host, bootstrap_ips)?;
        return Ok(UpstreamProtocol::Doq {
            server_name: norm_host,
            addr: server_ip.map(|ip| SocketAddr::new(ip, port)),
            port,
            fallback_addrs: Vec::new(),
            bootstrap_resolvers,
            cert_hashes: Vec::new(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        let sock = parse_socket_with_default(rest.trim_end_matches('/'), 53)?;
        return Ok(UpstreamProtocol::Tcp {
            addr: sock,
            fallback_addrs: Vec::new(),
        });
    }
    let udp_raw = trimmed.strip_prefix("udp://").unwrap_or(trimmed);
    let sock = parse_socket_with_default(udp_raw.trim_end_matches('/'), 53)?;
    Ok(UpstreamProtocol::Udp {
        addr: sock,
        fallback_addrs: Vec::new(),
    })
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), DnsError> {
    parse_authority_host_port(authority, default_port).map_err(|e| DnsError::Upstream(e.into()))
}

fn parse_socket_with_default(raw: &str, default_port: u16) -> Result<SocketAddr, DnsError> {
    parse_socket_with_default_port(raw, default_port)
        .ok_or_else(|| DnsError::Upstream(format!("invalid IP address `{raw}`")))
}

fn resolve_uri_host_target(
    host: &str,
    bootstrap_ips: &[IpAddr],
) -> Result<(String, Option<IpAddr>, Vec<SocketAddr>), DnsError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((ip.to_string(), Some(ip), Vec::new()));
    }
    let normalized = normalize_domain(host)
        .ok_or_else(|| DnsError::Upstream(format!("invalid upstream hostname `{host}`")))?;
    let mut resolvers = Vec::with_capacity(bootstrap_ips.len());
    for &ip in bootstrap_ips {
        let sock = SocketAddr::new(ip, 53);
        if !resolvers.contains(&sock) {
            resolvers.push(sock);
        }
    }
    Ok((normalized, None, resolvers))
}

/// Discovers non-loopback OS system DNS servers (reads `/etc/resolv.conf` on Unix/macOS).
#[must_use]
pub fn discover_system_dns_servers() -> Vec<SocketAddr> {
    #[cfg(unix)]
    {
        let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
            return Vec::new();
        };
        parse_resolv_conf_nameservers(&content)
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Parses `nameserver <ip>` lines from `/etc/resolv.conf`, filtering out loopback and unspecified IPs.
#[must_use]
pub fn parse_resolv_conf_nameservers(content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(raw_ip) = parts.next() else {
            continue;
        };
        // Strip IPv6 zone index (`fe80::1%en0`) before parsing.
        let ip_clean = raw_ip.split('%').next().unwrap_or(raw_ip);
        if let Ok(ip) = ip_clean.parse::<IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            let sock = SocketAddr::new(ip, 53);
            if !out.contains(&sock) {
                out.push(sock);
            }
        }
    }
    out
}

/// Boxed async result returned by [`UpstreamTransport::exchange`].
pub type ExchangeFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, DnsError>> + Send + 'a>>;

/// Object-safe DNS upstream transport trait (mockable in tests without network access).
pub trait UpstreamTransport: Send + Sync + std::fmt::Debug {
    /// Sends a wire-format DNS query and returns the wire-format DNS response.
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a>;

    /// Sends a wire-format DNS query with an optional intercepted original destination socket
    /// (used by macOS Tier 1 SysExt transparent `SystemDefault` DNS dispatch).
    fn exchange_with_origin<'a>(
        &'a self,
        query_wire: &'a [u8],
        _original_dst: Option<SocketAddr>,
    ) -> ExchangeFuture<'a> {
        self.exchange(query_wire)
    }
}

/// WebAssembly stub for [`NetworkUpstream`].
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone)]
pub struct NetworkUpstream {
    protocol: UpstreamProtocol,
    timeout_duration: Duration,
}

#[cfg(target_arch = "wasm32")]
impl NetworkUpstream {
    /// Creates a new [`NetworkUpstream`] descriptor on WebAssembly targets.
    #[must_use]
    pub fn new(protocol: UpstreamProtocol) -> Self {
        Self::with_timeout(protocol, DEFAULT_UPSTREAM_TIMEOUT)
    }

    /// Creates a new [`NetworkUpstream`] descriptor with a custom timeout.
    #[must_use]
    pub const fn with_timeout(protocol: UpstreamProtocol, timeout_duration: Duration) -> Self {
        Self {
            protocol,
            timeout_duration,
        }
    }

    /// Returns the configured protocol.
    #[must_use]
    pub const fn protocol(&self) -> &UpstreamProtocol {
        &self.protocol
    }
}

#[cfg(target_arch = "wasm32")]
impl UpstreamTransport for NetworkUpstream {
    fn exchange<'a>(&'a self, _query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        let _ = self.timeout_duration;
        Box::pin(async {
            Err(DnsError::Upstream(
                "raw DNS sockets are unavailable in WebAssembly; use native iOS/Android/Desktop builds"
                    .into(),
            ))
        })
    }
}
