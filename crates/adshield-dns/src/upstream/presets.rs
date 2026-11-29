//! Built-in curated encrypted DNS upstream presets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::UpstreamProtocol;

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
                bootstrap_ip: Some(IpAddr::V4(self.bootstrap_ipv4)),
                fallback_ips: self.bootstrap_ipv6.into_iter().map(IpAddr::V6).collect(),
                bootstrap_resolvers: Vec::new(),
                port: 443,
                path: path.to_owned(),
                cert_hashes: Vec::new(),
            },
            UpstreamPresetKind::Dot { host } => UpstreamProtocol::Dot {
                server_name: host.to_owned(),
                addr: Some(SocketAddr::new(IpAddr::V4(self.bootstrap_ipv4), 853)),
                port: 853,
                fallback_addrs: self
                    .bootstrap_ipv6
                    .into_iter()
                    .map(|v6| SocketAddr::new(IpAddr::V6(v6), 853))
                    .collect(),
                bootstrap_resolvers: Vec::new(),
                cert_hashes: Vec::new(),
            },
            UpstreamPresetKind::Doq { host } => UpstreamProtocol::Doq {
                server_name: host.to_owned(),
                addr: Some(SocketAddr::new(IpAddr::V4(self.bootstrap_ipv4), 853)),
                port: 853,
                fallback_addrs: self
                    .bootstrap_ipv6
                    .into_iter()
                    .map(|v6| SocketAddr::new(IpAddr::V6(v6), 853))
                    .collect(),
                bootstrap_resolvers: Vec::new(),
                cert_hashes: Vec::new(),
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

