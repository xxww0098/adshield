//! Encrypted and plain DNS upstream transports:
//! - DoH (RFC 8484 over HTTP/2 `h2` when `doh-h2` is enabled, with automatic HTTP/1.1 keep-alive fallback)
//! - DoT (RFC 7858 over pooled TLS port 853)
//! - DoQ (RFC 9250 over QUIC via `quinn` when `doq` is enabled)
//! - DNSCrypt v2 (X25519 + Ed25519 + XChaCha20/XSalsa20-Poly1305 when `dnscrypt` is enabled)
//! - Plain UDP/53, TCP/53, `SystemDefault` OS DNS discovery, and `MultiUpstream` parallel racing/fallback.

#[cfg(not(target_arch = "wasm32"))]
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    time::Duration,
};

#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;
#[cfg(not(target_arch = "wasm32"))]
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
#[cfg(not(target_arch = "wasm32"))]
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{error::DnsError, stamp::DnsStamp};
#[cfg(not(target_arch = "wasm32"))]
use crate::wire::DNS_HEADER_LEN;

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
        /// Primary bootstrap IP address so queries do not trigger circular DNS lookups.
        bootstrap_ip: IpAddr,
        /// Fallback bootstrap IP addresses (e.g. IPv6 for IPv6-only cellular networks).
        #[serde(default)]
        fallback_ips: Vec<IpAddr>,
        /// HTTPS port (usually `443`).
        port: u16,
        /// Request path (usually `"/dns-query"`).
        path: String,
    },
    /// DNS-over-TLS (RFC 7858 2-byte length-prefixed frames over TLS port 853).
    Dot {
        /// TLS SNI / certificate hostname.
        server_name: String,
        /// Primary remote socket address (e.g. `1.1.1.1:853`).
        addr: SocketAddr,
        /// Optional fallback socket addresses (e.g. IPv6 `[2606:4700:4700::1111]:853`).
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
    },
    /// DNS-over-QUIC (RFC 9250 over UDP port 853, enabled with the `doq` feature).
    Doq {
        /// TLS SNI / certificate hostname.
        server_name: String,
        /// Primary remote socket address (e.g. `94.140.14.14:853`).
        addr: SocketAddr,
        /// Optional fallback socket addresses.
        #[serde(default)]
        fallback_addrs: Vec<SocketAddr>,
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

    /// Returns all configured socket addresses (primary followed by dual-stack fallbacks).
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
            }
            | Self::Dot {
                addr,
                fallback_addrs,
                ..
            }
            | Self::Doq {
                addr,
                fallback_addrs,
                ..
            } => {
                let mut out = Vec::with_capacity(1 + fallback_addrs.len());
                out.push(*addr);
                out.extend(fallback_addrs.iter().copied());
                out
            }
            Self::Doh {
                bootstrap_ip,
                fallback_ips,
                port,
                ..
            } => {
                let mut out = Vec::with_capacity(1 + fallback_ips.len());
                out.push(SocketAddr::new(*bootstrap_ip, *port));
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

/// Parses a user-supplied upstream specification (`system`, `sdns://...`, `https://...`,
/// `tls://...`, `quic://...`, `tcp://...`, `udp://...`, or bare `ip[:port]`) into an
/// [`UpstreamProtocol`].
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] if the URI or stamp is invalid or lacks bootstrap IPs when needed.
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
        let (primary_ip, fallback_ips) = resolve_bootstrap(&host, bootstrap_ips)?;
        return Ok(UpstreamProtocol::Doh {
            url: trimmed.to_owned(),
            server_name: host,
            bootstrap_ip: primary_ip,
            fallback_ips,
            port,
            path: path.to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (host, port) = split_authority(rest.trim_end_matches('/'), 853)?;
        let (primary_ip, fallback_ips) = resolve_bootstrap(&host, bootstrap_ips)?;
        return Ok(UpstreamProtocol::Dot {
            server_name: host,
            addr: SocketAddr::new(primary_ip, port),
            fallback_addrs: fallback_ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        let (host, port) = split_authority(rest.trim_end_matches('/'), 853)?;
        let (primary_ip, fallback_ips) = resolve_bootstrap(&host, bootstrap_ips)?;
        return Ok(UpstreamProtocol::Doq {
            server_name: host,
            addr: SocketAddr::new(primary_ip, port),
            fallback_addrs: fallback_ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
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
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(DnsError::Upstream("missing upstream host".into()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| DnsError::Upstream("unclosed IPv6 bracket".into()))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| DnsError::Upstream("invalid upstream port".into()))?
        } else {
            default_port
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_owned(), port));
    }
    Ok((trimmed.to_owned(), default_port))
}

fn parse_socket_with_default(raw: &str, default_port: u16) -> Result<SocketAddr, DnsError> {
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let clean = raw.trim_matches(|c| c == '[' || c == ']');
    let ip: IpAddr = clean
        .parse()
        .map_err(|_| DnsError::Upstream(format!("invalid IP address `{raw}`")))?;
    Ok(SocketAddr::new(ip, default_port))
}

fn resolve_bootstrap(host: &str, bootstrap_ips: &[IpAddr]) -> Result<(IpAddr, Vec<IpAddr>), DnsError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((ip, Vec::new()));
    }
    if let Some((&first, rest)) = bootstrap_ips.split_first() {
        return Ok((first, rest.to_vec()));
    }
    Err(DnsError::Upstream(format!(
        "hostname upstream `{host}` requires at least one bootstrap IP"
    )))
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

/// Curated public DNS upstream preset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamPreset {
    /// Stable identifier (e.g. `"cloudflare-doh"`).
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Short subtitle describing privacy/speed profile.
    pub subtitle: &'static str,
    /// Endpoint string displayed in UI and exported to `.mobileconfig`.
    pub endpoint: &'static str,
    /// Bootstrap IPv4 address.
    pub bootstrap_ipv4: Ipv4Addr,
    /// Optional bootstrap IPv6 address (critical for IPv6-only cellular networks).
    pub bootstrap_ipv6: Option<Ipv6Addr>,
    /// Protocol kind.
    pub kind: UpstreamPresetKind,
}

/// Protocol discriminator for static [`UpstreamPreset`] definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamPresetKind {
    /// DNS-over-HTTPS with server hostname and path.
    Doh {
        /// TLS SNI & HTTP Host.
        host: &'static str,
        /// HTTP path.
        path: &'static str,
    },
    /// DNS-over-TLS with server hostname on port 853.
    Dot {
        /// TLS SNI.
        host: &'static str,
    },
    /// DNS-over-QUIC with server hostname on UDP port 853.
    Doq {
        /// TLS SNI.
        host: &'static str,
    },
    /// Plain UDP on port 53.
    Udp,
}

impl UpstreamPreset {
    /// Converts this preset into an executable [`UpstreamProtocol`] preserving both IPv4
    /// and optional IPv6 bootstrap fallback addresses for dual-stack / IPv6-only mobile networks.
    #[must_use]
    pub fn to_protocol(&self) -> UpstreamProtocol {
        match self.kind {
            UpstreamPresetKind::Doh { host, path } => UpstreamProtocol::Doh {
                url: self.endpoint.to_owned(),
                server_name: host.to_owned(),
                bootstrap_ip: IpAddr::V4(self.bootstrap_ipv4),
                fallback_ips: self.bootstrap_ipv6.into_iter().map(IpAddr::V6).collect(),
                port: 443,
                path: path.to_owned(),
            },
            UpstreamPresetKind::Dot { host } => UpstreamProtocol::Dot {
                server_name: host.to_owned(),
                addr: SocketAddr::new(IpAddr::V4(self.bootstrap_ipv4), 853),
                fallback_addrs: self
                    .bootstrap_ipv6
                    .into_iter()
                    .map(|v6| SocketAddr::new(IpAddr::V6(v6), 853))
                    .collect(),
            },
            UpstreamPresetKind::Doq { host } => UpstreamProtocol::Doq {
                server_name: host.to_owned(),
                addr: SocketAddr::new(IpAddr::V4(self.bootstrap_ipv4), 853),
                fallback_addrs: self
                    .bootstrap_ipv6
                    .into_iter()
                    .map(|v6| SocketAddr::new(IpAddr::V6(v6), 853))
                    .collect(),
            },
            UpstreamPresetKind::Udp => UpstreamProtocol::Udp {
                addr: SocketAddr::new(IpAddr::V4(self.bootstrap_ipv4), 53),
                fallback_addrs: self
                    .bootstrap_ipv6
                    .into_iter()
                    .map(|v6| SocketAddr::new(IpAddr::V6(v6), 53))
                    .collect(),
            },
        }
    }
}

/// Built-in encrypted upstream DNS presets (DoH and DoT — zero extra binary footprint,
/// works uniformly across iOS, Android, macOS, Windows, Linux, Web, and `.mobileconfig`).
///
/// `UPSTREAM_PRESETS[0]` is always the global privacy-first encrypted default (`cloudflare-doh`).
pub const UPSTREAM_PRESETS: &[UpstreamPreset] = &[
    UpstreamPreset {
        id: "cloudflare-doh",
        name: "Cloudflare DoH",
        subtitle: "Fast global Anycast · DNS-over-HTTPS (1.1.1.1)",
        endpoint: "https://cloudflare-dns.com/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(1, 1, 1, 1),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        kind: UpstreamPresetKind::Doh {
            host: "cloudflare-dns.com",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "cloudflare-security-doh",
        name: "Cloudflare Security DoH",
        subtitle: "Global Anycast + malware blocking (1.1.1.2)",
        endpoint: "https://security.cloudflare-dns.com/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(1, 1, 1, 2),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112)),
        kind: UpstreamPresetKind::Doh {
            host: "security.cloudflare-dns.com",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "quad9-doh",
        name: "Quad9 Security DoH",
        subtitle: "Swiss privacy & threat-blocking DNS-over-HTTPS",
        endpoint: "https://dns.quad9.net/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(9, 9, 9, 9),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe)),
        kind: UpstreamPresetKind::Doh {
            host: "dns.quad9.net",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "google-doh",
        name: "Google Public DoH",
        subtitle: "Global DNS-over-HTTPS (8.8.8.8)",
        endpoint: "https://dns.google/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(8, 8, 8, 8),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        kind: UpstreamPresetKind::Doh {
            host: "dns.google",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "mullvad-doh",
        name: "Mullvad Privacy DoH",
        subtitle: "Swedish no-log DNS-over-HTTPS (194.242.2.2)",
        endpoint: "https://dns.mullvad.net/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(194, 242, 2, 2),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 2)),
        kind: UpstreamPresetKind::Doh {
            host: "dns.mullvad.net",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "cloudflare-dot",
        name: "Cloudflare DoT",
        subtitle: "Encrypted TLS port 853 (RFC 7858)",
        endpoint: "tls://cloudflare-dns.com:853",
        bootstrap_ipv4: Ipv4Addr::new(1, 1, 1, 1),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        kind: UpstreamPresetKind::Dot {
            host: "cloudflare-dns.com",
        },
    },
    UpstreamPreset {
        id: "quad9-dot",
        name: "Quad9 Security DoT",
        subtitle: "Swiss privacy DNS-over-TLS port 853 (9.9.9.9)",
        endpoint: "tls://dns.quad9.net:853",
        bootstrap_ipv4: Ipv4Addr::new(9, 9, 9, 9),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe)),
        kind: UpstreamPresetKind::Dot {
            host: "dns.quad9.net",
        },
    },
    UpstreamPreset {
        id: "alidns-doh",
        name: "AliDNS DoH (CN)",
        subtitle: "Optional mainland China encrypted resolver (223.5.5.5)",
        endpoint: "https://dns.alidns.com/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(223, 5, 5, 5),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1)),
        kind: UpstreamPresetKind::Doh {
            host: "dns.alidns.com",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "dnspod-doh",
        name: "DNSPod DoH (CN)",
        subtitle: "Optional mainland China encrypted DoH (1.12.12.12)",
        endpoint: "https://doh.pub/dns-query",
        bootstrap_ipv4: Ipv4Addr::new(1, 12, 12, 12),
        bootstrap_ipv6: None,
        kind: UpstreamPresetKind::Doh {
            host: "doh.pub",
            path: "/dns-query",
        },
    },
    UpstreamPreset {
        id: "alidns-dot",
        name: "AliDNS DoT (CN)",
        subtitle: "Optional mainland China DNS-over-TLS port 853 (223.5.5.5)",
        endpoint: "tls://dns.alidns.com:853",
        bootstrap_ipv4: Ipv4Addr::new(223, 5, 5, 5),
        bootstrap_ipv6: Some(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1)),
        kind: UpstreamPresetKind::Dot {
            host: "dns.alidns.com",
        },
    },
];

/// Looks up a built-in upstream preset by id.
#[must_use]
pub fn upstream_preset_by_id(id: &str) -> Option<&'static UpstreamPreset> {
    UPSTREAM_PRESETS.iter().find(|preset| preset.id == id)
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

/// Strategy used by [`MultiUpstream`] when multiple primary upstreams are configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpstreamStrategy {
    /// Try primary upstreams in order until one succeeds.
    #[default]
    Sequential,
    /// Race all primary upstreams concurrently and return the fastest valid response.
    ParallelRace,
}

/// Composite upstream supporting parallel racing, primary-to-fallback failover, and SERVFAIL handling.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct MultiUpstream {
    primaries: Vec<Arc<dyn UpstreamTransport>>,
    fallbacks: Vec<Arc<dyn UpstreamTransport>>,
    strategy: UpstreamStrategy,
    fallback_on_failure: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl MultiUpstream {
    /// Creates a [`MultiUpstream`] combining primary and fallback upstream transports.
    #[must_use]
    pub fn new(
        primaries: Vec<Arc<dyn UpstreamTransport>>,
        fallbacks: Vec<Arc<dyn UpstreamTransport>>,
        strategy: UpstreamStrategy,
        fallback_on_failure: bool,
    ) -> Self {
        Self {
            primaries,
            fallbacks,
            strategy,
            fallback_on_failure,
        }
    }

    async fn exchange_list(
        list: &[Arc<dyn UpstreamTransport>],
        strategy: UpstreamStrategy,
        query_wire: &[u8],
        original_dst: Option<SocketAddr>,
    ) -> Result<Vec<u8>, DnsError> {
        if list.is_empty() {
            return Err(DnsError::Upstream("no upstreams configured".into()));
        }
        if strategy == UpstreamStrategy::ParallelRace && list.len() > 1 {
            let mut set = tokio::task::JoinSet::new();
            for up in list {
                let u = Arc::clone(up);
                let q = query_wire.to_vec();
                set.spawn(async move { u.exchange_with_origin(&q, original_dst).await });
            }
            let mut last_err = None;
            while let Some(res) = set.join_next().await {
                match res {
                    Ok(Ok(resp)) => {
                        set.abort_all();
                        return Ok(resp);
                    }
                    Ok(Err(err)) => last_err = Some(err),
                    Err(join_err) => {
                        last_err = Some(DnsError::Upstream(format!("upstream task failed: {join_err}")));
                    }
                }
            }
            return Err(last_err.unwrap_or_else(|| DnsError::Upstream("all parallel upstreams failed".into())));
        }

        let mut last_err = None;
        for up in list {
            match up.exchange_with_origin(query_wire, original_dst).await {
                Ok(resp) => return Ok(resp),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| DnsError::Upstream("all upstreams failed".into())))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl UpstreamTransport for MultiUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        self.exchange_with_origin(query_wire, None)
    }

    fn exchange_with_origin<'a>(
        &'a self,
        query_wire: &'a [u8],
        original_dst: Option<SocketAddr>,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            match Self::exchange_list(&self.primaries, self.strategy, query_wire, original_dst).await
            {
                Ok(resp) => Ok(resp),
                Err(primary_err) => {
                    if self.fallback_on_failure && !self.fallbacks.is_empty() {
                        Self::exchange_list(
                            &self.fallbacks,
                            UpstreamStrategy::Sequential,
                            query_wire,
                            original_dst,
                        )
                        .await
                        .or(Err(primary_err))
                    } else {
                        Err(primary_err)
                    }
                }
            }
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_transport {
    use super::*;

    struct PooledTlsStream {
        stream: TlsStream<TcpStream>,
        last_used: Instant,
    }

    struct TlsPool {
        entries: Mutex<VecDeque<PooledTlsStream>>,
        idle_timeout: Duration,
    }

    impl TlsPool {
        fn new(idle_timeout: Duration) -> Self {
            Self {
                entries: Mutex::new(VecDeque::with_capacity(MAX_POOLED_TLS_CONNECTIONS)),
                idle_timeout,
            }
        }

        fn pop_fresh(&self) -> Option<TlsStream<TcpStream>> {
            let now = Instant::now();
            let mut guard = self.entries.lock();
            while let Some(entry) = guard.pop_back() {
                if now.saturating_duration_since(entry.last_used) < self.idle_timeout {
                    return Some(entry.stream);
                }
            }
            None
        }

        fn push(&self, stream: TlsStream<TcpStream>) {
            let now = Instant::now();
            let mut guard = self.entries.lock();
            guard.retain(|e| now.saturating_duration_since(e.last_used) < self.idle_timeout);
            while guard.len() >= MAX_POOLED_TLS_CONNECTIONS {
                guard.pop_front();
            }
            guard.push_back(PooledTlsStream {
                stream,
                last_used: now,
            });
        }
    }

    enum DohAttemptError {
        /// Transport failed before any response bytes arrived (typical stale keep-alive socket).
        StaleTransport(DnsError),
        /// Server responded with an HTTP error, malformed payload, or mid-body failure.
        Protocol(DnsError),
    }

    impl DohAttemptError {
        fn into_dns_error(self) -> DnsError {
            match self {
                Self::StaleTransport(err) | Self::Protocol(err) => err,
            }
        }
    }

    /// Production network upstream supporting UDP, TCP, DoH (H2 + H1.1), DoT, DoQ, DNSCrypt,
    /// and `SystemDefault` with dual-stack fallback and persistent connection pooling.
    #[derive(Clone)]
    pub struct NetworkUpstream {
        protocol: UpstreamProtocol,
        timeout_duration: Duration,
        tls_connector: TlsConnector,
        tls_pool: Arc<TlsPool>,
        preferred_addr_idx: Arc<AtomicUsize>,
        #[cfg(feature = "doh-h2")]
        h2_sender: Arc<tokio::sync::Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>>,
        #[cfg(feature = "doq")]
        doq_root_store: Arc<RootCertStore>,
        #[cfg(feature = "dnscrypt")]
        dnscrypt_client: Option<Arc<crate::dnscrypt::DnscryptClient>>,
    }

    impl std::fmt::Debug for NetworkUpstream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NetworkUpstream")
                .field("protocol", &self.protocol)
                .field("timeout_duration", &self.timeout_duration)
                .finish_non_exhaustive()
        }
    }

    impl NetworkUpstream {
        /// Creates a new [`NetworkUpstream`] with standard Mozilla WebPKI root certificates.
        #[must_use]
        pub fn new(protocol: UpstreamProtocol) -> Self {
            Self::with_timeout(protocol, DEFAULT_UPSTREAM_TIMEOUT)
        }

        /// Creates a new [`NetworkUpstream`] with a custom per-query timeout.
        #[must_use]
        pub fn with_timeout(protocol: UpstreamProtocol, timeout_duration: Duration) -> Self {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Self::with_root_store_and_idle_timeout(
                protocol,
                timeout_duration,
                root_store,
                DEFAULT_TLS_POOL_IDLE_TIMEOUT,
            )
        }

        #[cfg(test)]
        pub(crate) fn with_custom_root_store(
            protocol: UpstreamProtocol,
            timeout_duration: Duration,
            root_store: RootCertStore,
            idle_timeout: Duration,
        ) -> Self {
            Self::with_root_store_and_idle_timeout(
                protocol,
                timeout_duration,
                root_store,
                idle_timeout,
            )
        }

        fn with_root_store_and_idle_timeout(
            protocol: UpstreamProtocol,
            timeout_duration: Duration,
            root_store: RootCertStore,
            idle_timeout: Duration,
        ) -> Self {
            #[cfg(feature = "doq")]
            let doq_root_store = Arc::new(root_store.clone());

            let mut config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("ring TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
            config.alpn_protocols = match &protocol {
                UpstreamProtocol::Doh { .. } => {
                    #[cfg(feature = "doh-h2")]
                    {
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                    }
                    #[cfg(not(feature = "doh-h2"))]
                    {
                        vec![b"http/1.1".to_vec()]
                    }
                }
                UpstreamProtocol::Dot { .. } => vec![b"dot".to_vec()],
                UpstreamProtocol::Doq { .. } => vec![b"doq".to_vec()],
                UpstreamProtocol::Udp { .. }
                | UpstreamProtocol::Tcp { .. }
                | UpstreamProtocol::Dnscrypt { .. }
                | UpstreamProtocol::SystemDefault { .. } => Vec::new(),
            };
            let tls_connector = TlsConnector::from(Arc::new(config));

            #[cfg(feature = "dnscrypt")]
            let dnscrypt_client = match &protocol {
                UpstreamProtocol::Dnscrypt {
                    addr,
                    provider_name,
                    provider_pk,
                } => Some(Arc::new(crate::dnscrypt::DnscryptClient::new(
                    *addr,
                    provider_name.clone(),
                    *provider_pk,
                ))),
                _ => None,
            };

            Self {
                protocol,
                timeout_duration,
                tls_connector,
                tls_pool: Arc::new(TlsPool::new(idle_timeout)),
                preferred_addr_idx: Arc::new(AtomicUsize::new(0)),
                #[cfg(feature = "doh-h2")]
                h2_sender: Arc::new(tokio::sync::Mutex::new(None)),
                #[cfg(feature = "doq")]
                doq_root_store,
                #[cfg(feature = "dnscrypt")]
                dnscrypt_client,
            }
        }

        /// Returns the configured protocol.
        #[must_use]
        pub const fn protocol(&self) -> &UpstreamProtocol {
            &self.protocol
        }

        fn ordered_addrs(&self) -> Vec<(usize, SocketAddr)> {
            let addrs = self.protocol.socket_addrs();
            if addrs.is_empty() {
                return Vec::new();
            }
            let start = self.preferred_addr_idx.load(Ordering::Relaxed) % addrs.len();
            (0..addrs.len())
                .map(|offset| {
                    let idx = (start + offset) % addrs.len();
                    (idx, addrs[idx])
                })
                .collect()
        }

        async fn connect_tls(&self, server_name: &str) -> Result<TlsStream<TcpStream>, DnsError> {
            let ordered = self.ordered_addrs();
            if ordered.is_empty() {
                return Err(DnsError::Upstream(
                    "no upstream socket addresses configured".into(),
                ));
            }

            let per_attempt_cap = if ordered.len() > 1 {
                let divisor = u32::try_from(ordered.len()).unwrap_or(u32::MAX);
                (self.timeout_duration / divisor)
                    .max(Duration::from_millis(50).min(self.timeout_duration))
            } else {
                self.timeout_duration
            };

            let mut last_err: Option<DnsError> = None;
            for (pos, (idx, addr)) in ordered.iter().enumerate() {
                let sni = ServerName::try_from(server_name.to_owned()).map_err(|err| {
                    DnsError::Upstream(format!("invalid TLS SNI `{server_name}`: {err}"))
                })?;

                let connect_fut = async {
                    let tcp = TcpStream::connect(*addr).await?;
                    let _ = tcp.set_nodelay(true);
                    self.tls_connector
                        .connect(sni, tcp)
                        .await
                        .map_err(|err| DnsError::Upstream(format!("TLS handshake failed: {err}")))
                };

                let attempt = if pos + 1 < ordered.len() {
                    match timeout(per_attempt_cap, connect_fut).await {
                        Ok(res) => res,
                        Err(_) => Err(DnsError::Timeout),
                    }
                } else {
                    connect_fut.await
                };

                match attempt {
                    Ok(stream) => {
                        self.preferred_addr_idx.store(*idx, Ordering::Relaxed);
                        return Ok(stream);
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| DnsError::Upstream("TLS connection failed".into())))
        }

        async fn exchange_udp_single(
            addr: SocketAddr,
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            let expected_txid = [query_wire[0], query_wire[1]];

            let bind_addr: SocketAddr = if addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(addr).await?;
            sock.send(query_wire).await?;

            let mut buf = vec![0u8; 4096];
            loop {
                let n = sock.recv(&mut buf).await?;
                if n >= DNS_HEADER_LEN
                    && buf[0] == expected_txid[0]
                    && buf[1] == expected_txid[1]
                    && (buf[2] & 0x80) != 0
                {
                    buf.truncate(n);
                    return Ok(buf);
                }
            }
        }

        async fn exchange_udp(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
            if query_wire.len() < 2 {
                return Err(DnsError::MalformedPacket("DNS query shorter than 2 bytes"));
            }
            let ordered = self.ordered_addrs();
            if ordered.is_empty() {
                return Err(DnsError::Upstream(
                    "no UDP upstream addresses configured".into(),
                ));
            }
            self.exchange_udp_over_list(&ordered, query_wire).await
        }

        async fn exchange_udp_over_list(
            &self,
            ordered: &[(usize, SocketAddr)],
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            let per_attempt_cap = if ordered.len() > 1 {
                let divisor = u32::try_from(ordered.len()).unwrap_or(u32::MAX);
                (self.timeout_duration / divisor)
                    .max(Duration::from_millis(50).min(self.timeout_duration))
            } else {
                self.timeout_duration
            };

            let mut last_err: Option<DnsError> = None;
            for (pos, (idx, addr)) in ordered.iter().enumerate() {
                let attempt = if pos + 1 < ordered.len() {
                    match timeout(
                        per_attempt_cap,
                        Self::exchange_udp_single(*addr, query_wire),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(DnsError::Timeout),
                    }
                } else {
                    Self::exchange_udp_single(*addr, query_wire).await
                };

                match attempt {
                    Ok(resp) => {
                        self.preferred_addr_idx.store(*idx, Ordering::Relaxed);
                        return Ok(resp);
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| DnsError::Upstream("UDP exchange failed".into())))
        }

        async fn exchange_tcp(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
            let len = u16::try_from(query_wire.len())
                .map_err(|_| DnsError::MalformedPacket("DNS query exceeds 64 KiB"))?;
            let ordered = self.ordered_addrs();
            if ordered.is_empty() {
                return Err(DnsError::Upstream(
                    "no TCP upstream addresses configured".into(),
                ));
            }
            let mut last_err = None;
            for (idx, addr) in ordered {
                let res: Result<Vec<u8>, DnsError> = async {
                    let mut stream = TcpStream::connect(addr).await?;
                    let _ = stream.set_nodelay(true);
                    stream.write_all(&len.to_be_bytes()).await?;
                    stream.write_all(query_wire).await?;
                    stream.flush().await?;
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await?;
                    let resp_len = usize::from(u16::from_be_bytes(len_buf));
                    if resp_len == 0 || resp_len > MAX_DNS_RESPONSE_BYTES {
                        return Err(DnsError::MalformedPacket("invalid TCP DNS frame length"));
                    }
                    let mut resp = vec![0u8; resp_len];
                    stream.read_exact(&mut resp).await?;
                    Ok(resp)
                }
                .await;
                match res {
                    Ok(resp) => {
                        self.preferred_addr_idx.store(idx, Ordering::Relaxed);
                        return Ok(resp);
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| DnsError::Upstream("TCP exchange failed".into())))
        }

        async fn dot_roundtrip(
            tls: &mut TlsStream<TcpStream>,
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            let len = u16::try_from(query_wire.len())
                .map_err(|_| DnsError::MalformedPacket("DNS query exceeds 64 KiB"))?;

            tls.write_all(&len.to_be_bytes()).await?;
            tls.write_all(query_wire).await?;
            tls.flush().await?;

            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).await?;
            let resp_len = usize::from(u16::from_be_bytes(len_buf));
            if resp_len == 0 || resp_len > MAX_DNS_RESPONSE_BYTES {
                return Err(DnsError::MalformedPacket(
                    "invalid DoT response frame length",
                ));
            }

            let mut resp = vec![0u8; resp_len];
            tls.read_exact(&mut resp).await?;
            Ok(resp)
        }

        async fn exchange_dot(
            &self,
            server_name: &str,
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            if u16::try_from(query_wire.len()).is_err() {
                return Err(DnsError::MalformedPacket("DNS query exceeds 64 KiB"));
            }

            if let Some(mut pooled) = self.tls_pool.pop_fresh() {
                match Self::dot_roundtrip(&mut pooled, query_wire).await {
                    Ok(resp) => {
                        self.tls_pool.push(pooled);
                        return Ok(resp);
                    }
                    Err(_) => {
                        drop(pooled);
                    }
                }
            }

            let mut tls = self.connect_tls(server_name).await?;
            let resp = Self::dot_roundtrip(&mut tls, query_wire).await?;
            self.tls_pool.push(tls);
            Ok(resp)
        }

        #[cfg(feature = "doh-h2")]
        async fn doh_h2_roundtrip(
            sender: &mut h2::client::SendRequest<bytes::Bytes>,
            server_name: &str,
            port: u16,
            path: &str,
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            let authority = if port == 443 {
                server_name.to_owned()
            } else {
                format!("{server_name}:{port}")
            };
            let uri = http::Uri::builder()
                .scheme("https")
                .authority(authority.as_str())
                .path_and_query(path)
                .build()
                .map_err(|e| DnsError::Upstream(format!("invalid DoH H2 URI: {e}")))?;
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(uri)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .body(())
                .map_err(|e| DnsError::Upstream(format!("failed building H2 request: {e}")))?;

            let mut ready = sender
                .clone()
                .ready()
                .await
                .map_err(|e| DnsError::Upstream(format!("DoH H2 sender not ready: {e}")))?;
            let (resp_fut, mut send_stream) = ready
                .send_request(req, false)
                .map_err(|e| DnsError::Upstream(format!("DoH H2 send failed: {e}")))?;
            send_stream
                .send_data(bytes::Bytes::copy_from_slice(query_wire), true)
                .map_err(|e| DnsError::Upstream(format!("DoH H2 body send failed: {e}")))?;

            let response = resp_fut
                .await
                .map_err(|e| DnsError::Upstream(format!("DoH H2 response failed: {e}")))?;
            let status = response.status();
            if !status.is_success() {
                return Err(DnsError::Upstream(format!(
                    "DoH H2 upstream returned HTTP {}",
                    status.as_u16()
                )));
            }

            let mut body_stream = response.into_body();
            let mut body = Vec::with_capacity(512);
            while let Some(chunk_res) = body_stream.data().await {
                let chunk = chunk_res
                    .map_err(|e| DnsError::Upstream(format!("DoH H2 body read error: {e}")))?;
                if body.len().saturating_add(chunk.len()) > MAX_DNS_RESPONSE_BYTES {
                    return Err(DnsError::Upstream(
                        "DoH H2 response exceeded maximum DNS size".into(),
                    ));
                }
                body.extend_from_slice(&chunk);
                let _ = body_stream.flow_control().release_capacity(chunk.len());
            }
            Ok(body)
        }

        async fn doh_roundtrip(
            tls: &mut TlsStream<TcpStream>,
            server_name: &str,
            port: u16,
            path: &str,
            query_wire: &[u8],
        ) -> Result<(Vec<u8>, bool), DohAttemptError> {
            let host_header = if port == 443 {
                server_name.to_owned()
            } else {
                format!("{server_name}:{port}")
            };
            let request_head = format!(
                "POST {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Content-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\r\n",
                query_wire.len()
            );
            tls.write_all(request_head.as_bytes())
                .await
                .map_err(|err| DohAttemptError::StaleTransport(DnsError::Io(err)))?;
            tls.write_all(query_wire)
                .await
                .map_err(|err| DohAttemptError::StaleTransport(DnsError::Io(err)))?;
            tls.flush()
                .await
                .map_err(|err| DohAttemptError::StaleTransport(DnsError::Io(err)))?;

            let mut raw = Vec::with_capacity(1024);
            let mut chunk = [0u8; 4096];
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) => {
                        if raw.is_empty() {
                            return Err(DohAttemptError::StaleTransport(DnsError::Upstream(
                                "DoH connection closed before response".into(),
                            )));
                        }
                        break;
                    }
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if raw.len() > MAX_DNS_RESPONSE_BYTES + 8192 {
                            return Err(DohAttemptError::Protocol(DnsError::Upstream(
                                "DoH HTTP response exceeded size limit".into(),
                            )));
                        }
                        match try_parse_http_dns_response_detailed(&raw)
                            .map_err(DohAttemptError::Protocol)?
                        {
                            HttpDetailedStatus::Complete(parsed) => {
                                let reusable = parsed.keep_alive && raw.len() == parsed.consumed;
                                return Ok((parsed.body, reusable));
                            }
                            HttpDetailedStatus::Incomplete => {}
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                        break;
                    }
                    Err(err) => {
                        return if raw.is_empty() {
                            Err(DohAttemptError::StaleTransport(DnsError::Io(err)))
                        } else {
                            Err(DohAttemptError::Protocol(DnsError::Io(err)))
                        };
                    }
                }
            }

            let body = parse_http_dns_response(&raw).map_err(DohAttemptError::Protocol)?;
            Ok((body, false))
        }

        async fn exchange_doh(
            &self,
            server_name: &str,
            port: u16,
            path: &str,
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            // Fast path: reuse multiplexed HTTP/2 connection if already established.
            #[cfg(feature = "doh-h2")]
            {
                let existing = self.h2_sender.lock().await.clone();
                if let Some(mut sender) = existing {
                    match Self::doh_h2_roundtrip(&mut sender, server_name, port, path, query_wire)
                        .await
                    {
                        Ok(body) => return Ok(body),
                        Err(_) => {
                            *self.h2_sender.lock().await = None;
                        }
                    }
                }
            }

            if let Some(mut pooled) = self.tls_pool.pop_fresh() {
                match Self::doh_roundtrip(&mut pooled, server_name, port, path, query_wire).await {
                    Ok((body, reusable)) => {
                        if reusable {
                            self.tls_pool.push(pooled);
                        }
                        return Ok(body);
                    }
                    Err(DohAttemptError::StaleTransport(_)) => {
                        drop(pooled);
                    }
                    Err(DohAttemptError::Protocol(err)) => {
                        return Err(err);
                    }
                }
            }

            let mut tls = self.connect_tls(server_name).await?;

            #[cfg(feature = "doh-h2")]
            if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                let (mut sender, conn) = h2::client::handshake(tls)
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoH H2 handshake failed: {e}")))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                *self.h2_sender.lock().await = Some(sender.clone());
                return Self::doh_h2_roundtrip(&mut sender, server_name, port, path, query_wire)
                    .await;
            }

            let (body, reusable) =
                Self::doh_roundtrip(&mut tls, server_name, port, path, query_wire)
                    .await
                    .map_err(DohAttemptError::into_dns_error)?;
            if reusable {
                self.tls_pool.push(tls);
            }
            Ok(body)
        }

        #[cfg(feature = "doq")]
        async fn exchange_doq(
            &self,
            server_name: &str,
            query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            if query_wire.len() < DNS_HEADER_LEN || u16::try_from(query_wire.len()).is_err() {
                return Err(DnsError::MalformedPacket("invalid DNS query size for DoQ"));
            }
            let ordered = self.ordered_addrs();
            if ordered.is_empty() {
                return Err(DnsError::Upstream("no DoQ upstream addresses configured".into()));
            }

            let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| DnsError::Upstream(format!("DoQ TLS provider error: {e}")))?
            .with_root_certificates((*self.doq_root_store).clone())
            .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"doq".to_vec()];
            let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
                .map_err(|e| DnsError::Upstream(format!("DoQ TLS config error: {e}")))?;
            let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

            // RFC 9250 §4.2.1: clients MUST set DNS Message ID to 0 on DoQ queries.
            let orig_txid = [query_wire[0], query_wire[1]];
            let mut zeroed_query = query_wire.to_vec();
            zeroed_query[0] = 0;
            zeroed_query[1] = 0;
            let frame_len = (zeroed_query.len() as u16).to_be_bytes();

            let mut last_err = None;
            for (idx, addr) in ordered {
                let bind_addr: SocketAddr = if addr.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                let attempt: Result<Vec<u8>, DnsError> = async {
                    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
                    endpoint.set_default_client_config(client_cfg.clone());
                    let conn = endpoint
                        .connect(addr, server_name)
                        .map_err(|e| DnsError::Upstream(format!("DoQ connect setup failed: {e}")))?
                        .await
                        .map_err(|e| DnsError::Upstream(format!("DoQ handshake failed: {e}")))?;
                    let (mut send, mut recv) = conn
                        .open_bi()
                        .await
                        .map_err(|e| DnsError::Upstream(format!("DoQ open_bi failed: {e}")))?;
                    send.write_all(&frame_len)
                        .await
                        .map_err(|e| DnsError::Upstream(format!("DoQ write failed: {e}")))?;
                    send.write_all(&zeroed_query)
                        .await
                        .map_err(|e| DnsError::Upstream(format!("DoQ write failed: {e}")))?;
                    send.finish()
                        .map_err(|e| DnsError::Upstream(format!("DoQ finish failed: {e}")))?;

                    let mut len_buf = [0u8; 2];
                    recv.read_exact(&mut len_buf)
                        .await
                        .map_err(|e| DnsError::Upstream(format!("DoQ read length failed: {e}")))?;
                    let resp_len = usize::from(u16::from_be_bytes(len_buf));
                    if !(DNS_HEADER_LEN..=MAX_DNS_RESPONSE_BYTES).contains(&resp_len) {
                        return Err(DnsError::MalformedPacket("invalid DoQ response length"));
                    }
                    let mut resp = vec![0u8; resp_len];
                    recv.read_exact(&mut resp)
                        .await
                        .map_err(|e| DnsError::Upstream(format!("DoQ read body failed: {e}")))?;
                    resp[0] = orig_txid[0];
                    resp[1] = orig_txid[1];
                    conn.close(0u32.into(), b"done");
                    Ok(resp)
                }
                .await;

                match attempt {
                    Ok(resp) => {
                        self.preferred_addr_idx.store(idx, Ordering::Relaxed);
                        return Ok(resp);
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| DnsError::Upstream("DoQ exchange failed".into())))
        }

        #[cfg(not(feature = "doq"))]
        async fn exchange_doq(
            &self,
            _server_name: &str,
            _query_wire: &[u8],
        ) -> Result<Vec<u8>, DnsError> {
            Err(DnsError::Upstream(
                "DoQ upstream requires the `adshield-dns/doq` feature".into(),
            ))
        }

        async fn exchange_dnscrypt(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
            #[cfg(feature = "dnscrypt")]
            {
                let client = self
                    .dnscrypt_client
                    .as_ref()
                    .ok_or_else(|| DnsError::Upstream("missing DNSCrypt client".into()))?;
                client.exchange(query_wire).await
            }
            #[cfg(not(feature = "dnscrypt"))]
            {
                let _ = query_wire;
                Err(DnsError::Upstream(
                    "DNSCrypt upstream requires the `adshield-dns/dnscrypt` feature".into(),
                ))
            }
        }

        async fn exchange_system_default(
            &self,
            query_wire: &[u8],
            original_dst: Option<SocketAddr>,
        ) -> Result<Vec<u8>, DnsError> {
            if let Some(dst) = original_dst
                && !dst.ip().is_loopback()
                && !dst.ip().is_unspecified()
            {
                return Self::exchange_udp_single(dst, query_wire).await;
            }
            let ordered = self.ordered_addrs();
            if ordered.is_empty() {
                return Err(DnsError::Upstream("no system DNS servers discovered".into()));
            }
            self.exchange_udp_over_list(&ordered, query_wire).await
        }
    }

    impl UpstreamTransport for NetworkUpstream {
        fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
            self.exchange_with_origin(query_wire, None)
        }

        fn exchange_with_origin<'a>(
            &'a self,
            query_wire: &'a [u8],
            original_dst: Option<SocketAddr>,
        ) -> ExchangeFuture<'a> {
            Box::pin(async move {
                let fut = async {
                    match &self.protocol {
                        UpstreamProtocol::Udp { .. } => self.exchange_udp(query_wire).await,
                        UpstreamProtocol::Tcp { .. } => self.exchange_tcp(query_wire).await,
                        UpstreamProtocol::Dot { server_name, .. } => {
                            self.exchange_dot(server_name, query_wire).await
                        }
                        UpstreamProtocol::Doh {
                            server_name,
                            port,
                            path,
                            ..
                        } => {
                            self.exchange_doh(server_name, *port, path, query_wire)
                                .await
                        }
                        UpstreamProtocol::Doq { server_name, .. } => {
                            self.exchange_doq(server_name, query_wire).await
                        }
                        UpstreamProtocol::Dnscrypt { .. } => {
                            self.exchange_dnscrypt(query_wire).await
                        }
                        UpstreamProtocol::SystemDefault { .. } => {
                            self.exchange_system_default(query_wire, original_dst).await
                        }
                    }
                };

                timeout(self.timeout_duration, fut)
                    .await
                    .map_err(|_| DnsError::Timeout)?
            })
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use self::native_transport::NetworkUpstream;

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

#[cfg(not(target_arch = "wasm32"))]
mod http_framing {
    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum HttpParseStatus {
        Complete(Vec<u8>),
        Incomplete,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct ParsedHttpResponse {
        pub(super) body: Vec<u8>,
        pub(super) consumed: usize,
        pub(super) keep_alive: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum HttpDetailedStatus {
        Complete(ParsedHttpResponse),
        Incomplete,
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn try_parse_http_dns_response(raw: &[u8]) -> Result<HttpParseStatus, DnsError> {
        match try_parse_http_dns_response_detailed(raw)? {
            HttpDetailedStatus::Complete(parsed) => Ok(HttpParseStatus::Complete(parsed.body)),
            HttpDetailedStatus::Incomplete => Ok(HttpParseStatus::Incomplete),
        }
    }

    pub(super) fn try_parse_http_dns_response_detailed(
        raw: &[u8],
    ) -> Result<HttpDetailedStatus, DnsError> {
        let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Ok(HttpDetailedStatus::Incomplete);
        };

        let header_text = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| DnsError::Upstream("non-UTF8 DoH HTTP headers".into()))?;
        let body_start = header_end + 4;
        let body = &raw[body_start..];

        validate_http_status(header_text)?;

        let mut keep_alive = is_http_1_1(header_text) && !header_has_connection_close(header_text);
        let content_length = parse_content_length(header_text)?;

        if header_is_chunked(header_text) {
            if content_length.is_some() {
                keep_alive = false;
            }
            return match try_decode_chunked_body_detailed(body)? {
                Some((decoded, body_consumed)) => {
                    Ok(HttpDetailedStatus::Complete(ParsedHttpResponse {
                        body: decoded,
                        consumed: body_start + body_consumed,
                        keep_alive,
                    }))
                }
                None => Ok(HttpDetailedStatus::Incomplete),
            };
        }

        if let Some(content_length) = content_length {
            if content_length > MAX_DNS_RESPONSE_BYTES {
                return Err(DnsError::Upstream(
                    "DoH Content-Length exceeded maximum DNS response size".into(),
                ));
            }
            if body.len() < content_length {
                return Ok(HttpDetailedStatus::Incomplete);
            }
            return Ok(HttpDetailedStatus::Complete(ParsedHttpResponse {
                body: body[..content_length].to_vec(),
                consumed: body_start + content_length,
                keep_alive,
            }));
        }

        Ok(HttpDetailedStatus::Incomplete)
    }

    pub(crate) fn parse_http_dns_response(raw: &[u8]) -> Result<Vec<u8>, DnsError> {
        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| DnsError::Upstream("malformed DoH HTTP response headers".into()))?;

        let header_text = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| DnsError::Upstream("non-UTF8 DoH HTTP headers".into()))?;
        let body = &raw[header_end + 4..];

        validate_http_status(header_text)?;

        if header_is_chunked(header_text) {
            return match try_decode_chunked_body_detailed(body)? {
                Some((decoded, _)) => Ok(decoded),
                None => Err(DnsError::Upstream(
                    "truncated chunked DoH response body".into(),
                )),
            };
        }

        if let Some(content_length) = parse_content_length(header_text)? {
            if content_length > MAX_DNS_RESPONSE_BYTES {
                return Err(DnsError::Upstream(
                    "DoH Content-Length exceeded maximum DNS response size".into(),
                ));
            }
            if body.len() < content_length {
                return Err(DnsError::Upstream(
                    "DoH response body shorter than Content-Length".into(),
                ));
            }
            return Ok(body[..content_length].to_vec());
        }

        if body.len() > MAX_DNS_RESPONSE_BYTES {
            return Err(DnsError::Upstream(
                "DoH response body exceeded maximum DNS response size".into(),
            ));
        }
        Ok(body.to_vec())
    }

    fn is_http_1_1(header_text: &str) -> bool {
        header_text
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("HTTP/1.1 "))
    }

    fn header_is_chunked(header_text: &str) -> bool {
        header_text.lines().skip(1).any(|line| {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("transfer-encoding")
            {
                val.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            } else {
                false
            }
        })
    }

    fn header_has_connection_close(header_text: &str) -> bool {
        header_text.lines().skip(1).any(|line| {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("connection")
            {
                val.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            } else {
                false
            }
        })
    }

    fn validate_http_status(header_text: &str) -> Result<(), DnsError> {
        let status_line = header_text
            .lines()
            .next()
            .ok_or_else(|| DnsError::Upstream("empty DoH HTTP status line".into()))?;
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                DnsError::Upstream(format!("unparseable HTTP status `{status_line}`"))
            })?;

        if !(200..300).contains(&status_code) {
            return Err(DnsError::Upstream(format!(
                "DoH upstream returned HTTP {status_code}"
            )));
        }
        Ok(())
    }

    fn parse_content_length(header_text: &str) -> Result<Option<usize>, DnsError> {
        let mut parsed_len: Option<usize> = None;
        for line in header_text.lines().skip(1) {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                for part in val.split(',') {
                    let len = part.trim().parse::<usize>().map_err(|_| {
                        DnsError::Upstream(format!("invalid Content-Length `{val}`"))
                    })?;
                    if let Some(existing) = parsed_len {
                        if existing != len {
                            return Err(DnsError::Upstream(format!(
                                "conflicting Content-Length headers ({existing} vs {len})"
                            )));
                        }
                    } else {
                        parsed_len = Some(len);
                    }
                }
            }
        }
        Ok(parsed_len)
    }

    fn try_decode_chunked_body_detailed(data: &[u8]) -> Result<Option<(Vec<u8>, usize)>, DnsError> {
        let mut out = Vec::new();
        let mut cursor = 0usize;
        loop {
            let rest = &data[cursor..];
            let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
                return Ok(None);
            };
            let size_str = std::str::from_utf8(&rest[..crlf])
                .map_err(|_| DnsError::Upstream("invalid chunk size encoding".into()))?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_len = usize::from_str_radix(size_str, 16)
                .map_err(|_| DnsError::Upstream(format!("invalid hex chunk size `{size_str}`")))?;
            cursor += crlf + 2;
            let after_size = &data[cursor..];
            if chunk_len == 0 {
                if after_size.starts_with(b"\r\n") {
                    return Ok(Some((out, cursor + 2)));
                }
                if let Some(trailer_end) = after_size.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(Some((out, cursor + trailer_end + 4)));
                }
                return Ok(None);
            }
            let next_total = out
                .len()
                .checked_add(chunk_len)
                .ok_or_else(|| DnsError::Upstream("chunked DoH payload size overflow".into()))?;
            if next_total > MAX_DNS_RESPONSE_BYTES {
                return Err(DnsError::Upstream(
                    "chunked DoH payload exceeded maximum DNS response size".into(),
                ));
            }
            let needed = chunk_len
                .checked_add(2)
                .ok_or_else(|| DnsError::Upstream("chunked DoH length overflow".into()))?;
            if after_size.len() < needed {
                return Ok(None);
            }
            if &after_size[chunk_len..needed] != b"\r\n" {
                return Err(DnsError::Upstream(
                    "missing CRLF delimiter after chunked DoH payload".into(),
                ));
            }
            out.extend_from_slice(&after_size[..chunk_len]);
            cursor += needed;
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
use self::http_framing::{HttpDetailedStatus, try_parse_http_dns_response_detailed};
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use self::http_framing::{
    HttpParseStatus, parse_http_dns_response, try_parse_http_dns_response,
};
