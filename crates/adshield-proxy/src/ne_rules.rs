//! Dynamic macOS `NETransparentProxyNetworkSettings` A/B/C rule calculator (aligned with Ch 5.1 / 6.1).
//!
//! Computes exact included/excluded CIDR, port, protocol, and loopback rules from [`ServiceConfig`]
//! plus live OS network snapshots (system DNS servers, active LAN subnets, detected local proxy
//! endpoints such as FlClash `127.0.0.1:7890`). Pure Rust — fully unit-tested on all platforms
//! and consumed directly by Phase 4's `adshield-netext-ffi` Swift bridge.

use std::net::{IpAddr, SocketAddr};

use adshield_proto::ServiceConfig;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Transport protocol filter for an NE network rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NeRuleProtocol {
    Any,
    Tcp,
    Udp,
}

/// Single abstract NE network rule (translated to `NENetworkRule` by the macOS Swift shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeNetworkRuleSpec {
    pub cidr: IpNet,
    pub port: Option<u16>,
    pub protocol: NeRuleProtocol,
    /// `true` when matching loopback endpoints (`127.0.0.1:7890`, `127.0.0.1:53`) requiring
    /// defensive `_appliesToLoopback` ivar handling on Developer ID builds.
    pub applies_to_loopback: bool,
    pub label: String,
}

/// Live OS network snapshot gathered from `SCDynamicStore` + `getifaddrs`.
#[derive(Debug, Clone, Default)]
pub struct HostNetworkContext {
    pub system_dns_servers: Vec<IpAddr>,
    pub active_lan_subnets: Vec<IpNet>,
    pub detected_system_proxies: Vec<SocketAddr>,
}

/// Complete A/B/C rule bundle applied to `NETransparentProxyNetworkSettings`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputedNeRuleSet {
    pub included: Vec<NeNetworkRuleSpec>,
    pub excluded: Vec<NeNetworkRuleSpec>,
    pub excluded_domains: Vec<String>,
}

/// Computes the deterministic A/B/C NetworkExtension ruleset from `cfg` and `host_ctx`.
#[must_use]
pub fn compute_ne_rules(
    cfg: &ServiceConfig,
    host_ctx: &HostNetworkContext,
) -> ComputedNeRuleSet {
    let mut out = ComputedNeRuleSet {
        excluded_domains: cfg.network.exclude_domains.clone(),
        ..ComputedNeRuleSet::default()
    };

    if !cfg.protection_enabled {
        return out;
    }

    // ---- Group A: Included baseline traffic (IPv4 + IPv6 unicast/NAT64 + optional ULA) ----
    let v4_all: IpNet = "0.0.0.0/0".parse().expect("valid v4 CIDR");
    let v6_global: IpNet = "2000::/3".parse().expect("valid v6 global CIDR");
    let v6_nat64: IpNet = "64:ff9b::/96".parse().expect("valid NAT64 CIDR");
    let v6_ula: IpNet = "fc00::/7".parse().expect("valid ULA CIDR");

    let mut base_cidrs = vec![v4_all, v6_global, v6_nat64];
    if cfg.network.filter_local_networks {
        base_cidrs.push(v6_ula);
    }

    for cidr in &base_cidrs {
        out.included.push(NeNetworkRuleSpec {
            cidr: *cidr,
            port: None,
            protocol: NeRuleProtocol::Tcp,
            applies_to_loopback: false,
            label: "group-a-tcp".to_owned(),
        });
        if cfg.network.force_udp {
            out.included.push(NeNetworkRuleSpec {
                cidr: *cidr,
                port: None,
                protocol: NeRuleProtocol::Udp,
                applies_to_loopback: false,
                label: "group-a-udp-all".to_owned(),
            });
        } else if cfg.https.filter_http3 || cfg.https.enabled {
            out.included.push(NeNetworkRuleSpec {
                cidr: *cidr,
                port: Some(443),
                protocol: NeRuleProtocol::Udp,
                applies_to_loopback: false,
                label: "group-a-udp-443".to_owned(),
            });
        }
    }

    // ---- Group B: `catchMoreTraffic` (system DNS servers + local/outbound proxies) ----
    if cfg.dns.enabled {
        for &dns_ip in &host_ctx.system_dns_servers {
            let is_lo = dns_ip.is_loopback();
            if is_lo && !cfg.network.filter_loopback_connections {
                continue;
            }
            out.included.push(NeNetworkRuleSpec {
                cidr: IpNet::from(dns_ip),
                port: Some(53),
                protocol: NeRuleProtocol::Any,
                applies_to_loopback: is_lo,
                label: "group-b-system-dns".to_owned(),
            });
        }
    }

    for &proxy_addr in &host_ctx.detected_system_proxies {
        out.included.push(NeNetworkRuleSpec {
            cidr: IpNet::from(proxy_addr.ip()),
            port: Some(proxy_addr.port()),
            protocol: NeRuleProtocol::Tcp,
            applies_to_loopback: proxy_addr.ip().is_loopback(),
            label: "group-b-local-proxy".to_owned(),
        });
    }

    if let Some(ref up) = cfg.network.outbound_proxy
        && up.enabled
        && let Ok(ip) = up.host.parse::<IpAddr>()
    {
        out.included.push(NeNetworkRuleSpec {
            cidr: IpNet::from(ip),
            port: Some(up.port),
            protocol: NeRuleProtocol::Tcp,
            applies_to_loopback: ip.is_loopback(),
            label: "group-b-outbound-proxy".to_owned(),
        });
    }

    for raw_ep in &cfg.network.forcibly_filtered_endpoints {
        if let Ok(sock) = raw_ep.parse::<SocketAddr>() {
            out.included.push(NeNetworkRuleSpec {
                cidr: IpNet::from(sock.ip()),
                port: Some(sock.port()),
                protocol: NeRuleProtocol::Any,
                applies_to_loopback: sock.ip().is_loopback(),
                label: "group-b-forced-endpoint".to_owned(),
            });
        }
    }

    // ---- Group C: Excluded ranges (unspecified, multicast, link-local, LAN, user routes/ports) ----
    const STATIC_EXCLUDES: &[&str] = &[
        "0.0.0.0/8",
        "::/16",
        "224.0.0.0/3",
        "ff00::/8",
        "fe80::/10",
    ];
    for raw in STATIC_EXCLUDES {
        if let Ok(cidr) = raw.parse::<IpNet>() {
            out.excluded.push(NeNetworkRuleSpec {
                cidr,
                port: None,
                protocol: NeRuleProtocol::Any,
                applies_to_loopback: false,
                label: "group-c-system-reserved".to_owned(),
            });
        }
    }

    if !cfg.network.filter_local_networks {
        for &lan in &host_ctx.active_lan_subnets {
            out.excluded.push(NeNetworkRuleSpec {
                cidr: lan,
                port: None,
                protocol: NeRuleProtocol::Any,
                applies_to_loopback: false,
                label: "group-c-active-lan".to_owned(),
            });
        }
    }

    for raw_route in &cfg.network.exclude_routes {
        if let Ok(cidr) = raw_route.trim().parse::<IpNet>() {
            out.excluded.push(NeNetworkRuleSpec {
                cidr,
                port: None,
                protocol: NeRuleProtocol::Any,
                applies_to_loopback: false,
                label: "group-c-user-route".to_owned(),
            });
        }
    }

    for &port in &cfg.network.exclude_ports {
        if port == 0 {
            continue;
        }
        out.excluded.push(NeNetworkRuleSpec {
            cidr: v4_all,
            port: Some(port),
            protocol: NeRuleProtocol::Any,
            applies_to_loopback: false,
            label: "group-c-user-port-v4".to_owned(),
        });
        out.excluded.push(NeNetworkRuleSpec {
            cidr: v6_global,
            port: Some(port),
            protocol: NeRuleProtocol::Any,
            applies_to_loopback: false,
            label: "group-c-user-port-v6".to_owned(),
        });
    }

    out
}
