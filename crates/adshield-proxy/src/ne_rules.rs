//! Dynamic macOS `NETransparentProxyNetworkSettings` A/B/C rule calculator (aligned with Ch 5.1 / 6.1).
//!
//! Computes exact included/excluded CIDR, port, protocol, and loopback rules from [`ServiceConfig`]
//! plus live OS network snapshots (system DNS servers, active LAN subnets, detected local proxy
//! endpoints such as FlClash `127.0.0.1:7890`). Pure Rust — fully unit-tested on all platforms
//! and consumed directly by Phase 4's `adshield-netext-ffi` Swift bridge.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use adshield_proto::ServiceConfig;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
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
pub fn compute_ne_rules(cfg: &ServiceConfig, host_ctx: &HostNetworkContext) -> ComputedNeRuleSet {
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

    // Split around the already excluded 0/8 so all-port IPv4 rules have concrete addresses.
    let v4_reserved = "0.0.0.0/8".parse().expect("valid v4 CIDR");
    let mut base_cidrs = subtract_cidrs(v4_all, &[v4_reserved]);
    base_cidrs.extend([v6_global, v6_nat64]);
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

    // ---- Group A (Gate 0): Null-IP fast-reset endpoints (`0.0.0.0/32` & `::/128`) ----
    let v4_null_ip = IpNet::from(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let v6_null_ip = IpNet::from(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    // NE treats a literal zero address as a wildcard even with a host prefix. Match the
    // enclosing subnet using a non-loopback address. Group C excludes its other addresses.
    for network in ["0.0.0.1/31", "::2/126"] {
        out.included.push(NeNetworkRuleSpec {
            cidr: network.parse().expect("valid null address subnet"),
            port: None,
            protocol: NeRuleProtocol::Any,
            applies_to_loopback: false,
            label: "group-a-gate0-null-ip".to_owned(),
        });
    }

    // Track every Gate 0 + Group B host CIDR that Group C (`excludedNetworkRules`) MUST NOT
    // shadow, because Apple's `NETransparentProxyNetworkSettings` lets `excludedNetworkRules`
    // override `includedNetworkRules`.
    let mut protected_cidrs: Vec<IpNet> = vec![v4_null_ip, v6_null_ip];

    // ---- Group B: `catchMoreTraffic` (system DNS servers + local/outbound proxies) ----
    let mut include_endpoint = |addr: SocketAddr, protocol, label: &str| {
        if addr.ip().is_unspecified() {
            return;
        }
        let cidr = IpNet::from(addr.ip());
        protected_cidrs.push(cidr);
        out.included.push(NeNetworkRuleSpec {
            cidr,
            // NE forbids explicit port 53. The flow gate identifies DNS on these hosts.
            port: (!matches!(addr.port(), 0 | 53)).then_some(addr.port()),
            protocol,
            applies_to_loopback: addr.ip().is_loopback(),
            label: label.to_owned(),
        });
    };
    if cfg.dns.enabled && !cfg.network.exclude_ports.contains(&53) {
        for &dns_ip in &host_ctx.system_dns_servers {
            if dns_ip.is_loopback() && !cfg.network.filter_loopback_connections {
                continue;
            }
            include_endpoint(
                SocketAddr::new(dns_ip, 53),
                NeRuleProtocol::Any,
                "group-b-system-dns",
            );
        }
    }

    for &proxy_addr in &host_ctx.detected_system_proxies {
        include_endpoint(proxy_addr, NeRuleProtocol::Tcp, "group-b-local-proxy");
    }

    if let Some(ref up) = cfg.network.outbound_proxy
        && up.enabled
        && let Ok(ip) = up.host.parse::<IpAddr>()
    {
        include_endpoint(
            SocketAddr::new(ip, up.port),
            NeRuleProtocol::Tcp,
            "group-b-outbound-proxy",
        );
    }

    for raw_ep in &cfg.network.forcibly_filtered_endpoints {
        if let Ok(sock) = raw_ep.parse::<SocketAddr>() {
            include_endpoint(sock, NeRuleProtocol::Any, "group-b-forced-endpoint");
        }
    }

    protected_cidrs.sort_unstable();
    protected_cidrs.dedup();

    // ---- Group C: Excluded ranges (unspecified, multicast, link-local, LAN, user routes/ports) ----
    // Carve out Gate 0 (`0.0.0.0/32`, `::/128`) and all Group B IPs via exact CIDR subtraction
    // so Apple's `excludedNetworkRules` precedence never swallows Gate 0 or LAN DNS servers.
    const STATIC_EXCLUDES: &[&str] =
        &["0.0.0.0/8", "::/16", "224.0.0.0/3", "ff00::/8", "fe80::/10"];
    for raw in STATIC_EXCLUDES {
        if let Ok(cidr) = raw.parse::<IpNet>() {
            for carved in subtract_cidrs(cidr, &protected_cidrs) {
                out.excluded.push(NeNetworkRuleSpec {
                    cidr: carved,
                    port: None,
                    protocol: NeRuleProtocol::Any,
                    applies_to_loopback: false,
                    label: "group-c-system-reserved".to_owned(),
                });
            }
        }
    }

    if !cfg.network.filter_local_networks {
        for &lan in &host_ctx.active_lan_subnets {
            for carved in subtract_cidrs(lan, &protected_cidrs) {
                out.excluded.push(NeNetworkRuleSpec {
                    cidr: carved,
                    port: None,
                    protocol: NeRuleProtocol::Any,
                    applies_to_loopback: false,
                    label: "group-c-active-lan".to_owned(),
                });
            }
        }
    }

    for raw_route in &cfg.network.exclude_routes {
        if let Ok(cidr) = raw_route.trim().parse::<IpNet>() {
            for carved in subtract_cidrs(cidr, &protected_cidrs) {
                out.excluded.push(NeNetworkRuleSpec {
                    cidr: carved,
                    port: None,
                    protocol: NeRuleProtocol::Any,
                    applies_to_loopback: false,
                    label: "group-c-user-route".to_owned(),
                });
            }
        }
    }

    for &port in &cfg.network.exclude_ports {
        if matches!(port, 0 | 53) {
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

/// Exact CIDR set subtraction: returns the minimal disjoint cover of `base \ holes`.
#[must_use]
pub fn subtract_cidrs(base: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    let mut current = vec![base.trunc()];
    for &hole in holes {
        let hole = hole.trunc();
        if matches!(
            (base, hole),
            (IpNet::V4(_), IpNet::V6(_)) | (IpNet::V6(_), IpNet::V4(_))
        ) {
            continue;
        }
        let mut next = Vec::with_capacity(current.len());
        for net in current {
            subtract_single_cidr(net, hole, &mut next);
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current.sort_unstable();
    current
}

fn subtract_single_cidr(base: IpNet, hole: IpNet, out: &mut Vec<IpNet>) {
    match (base, hole) {
        (IpNet::V4(b), IpNet::V4(h)) => subtract_v4(b, h, out),
        (IpNet::V6(b), IpNet::V6(h)) => subtract_v6(b, h, out),
        _ => out.push(base),
    }
}

fn subtract_v4(base: Ipv4Net, hole: Ipv4Net, out: &mut Vec<IpNet>) {
    if hole.contains(&base) {
        return;
    }
    if !base.contains(&hole) {
        out.push(IpNet::V4(base));
        return;
    }

    let mut cur = base;
    while cur.prefix_len() < hole.prefix_len() {
        let next_prefix = cur.prefix_len() + 1;
        let base_bits = u32::from(cur.network());
        let bit = 1u32 << (32 - next_prefix);
        let left = Ipv4Net::new(Ipv4Addr::from(base_bits), next_prefix).expect("valid v4 prefix");
        let right =
            Ipv4Net::new(Ipv4Addr::from(base_bits | bit), next_prefix).expect("valid v4 prefix");
        if left.contains(&hole) {
            out.push(IpNet::V4(right));
            cur = left;
        } else {
            out.push(IpNet::V4(left));
            cur = right;
        }
    }
}

fn subtract_v6(base: Ipv6Net, hole: Ipv6Net, out: &mut Vec<IpNet>) {
    if hole.contains(&base) {
        return;
    }
    if !base.contains(&hole) {
        out.push(IpNet::V6(base));
        return;
    }

    let mut cur = base;
    while cur.prefix_len() < hole.prefix_len() {
        let next_prefix = cur.prefix_len() + 1;
        let base_bits = u128::from(cur.network());
        let bit = 1u128 << (128 - next_prefix);
        let left = Ipv6Net::new(Ipv6Addr::from(base_bits), next_prefix).expect("valid v6 prefix");
        let right =
            Ipv6Net::new(Ipv6Addr::from(base_bits | bit), next_prefix).expect("valid v6 prefix");
        if left.contains(&hole) {
            out.push(IpNet::V6(right));
            cur = left;
        } else {
            out.push(IpNet::V6(left));
            cur = right;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_shadowed_by_group_c(
        rules: &ComputedNeRuleSet,
        ip: IpAddr,
        port: Option<u16>,
        proto: NeRuleProtocol,
    ) -> bool {
        rules.excluded.iter().any(|ex| {
            let ip_matches = ex.cidr.contains(&ip);
            let port_matches = ex.port.is_none() || ex.port == port;
            let proto_matches = ex.protocol == NeRuleProtocol::Any || ex.protocol == proto;
            ip_matches && port_matches && proto_matches
        })
    }

    #[test]
    fn subtract_cidrs_v4_exact_coverage_and_disjointness() {
        let lan: IpNet = "192.168.1.0/24".parse().unwrap();
        let dns1: IpNet = "192.168.1.1/32".parse().unwrap();
        let dns2: IpNet = "192.168.1.53/32".parse().unwrap();
        let carved = subtract_cidrs(lan, &[dns1, dns2]);

        for last_octet in 0u8..=255 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, last_octet));
            let hits = carved.iter().filter(|c| c.contains(&ip)).count();
            if last_octet == 1 || last_octet == 53 {
                assert_eq!(hits, 0, "carved DNS IP {ip} must not be excluded");
            } else {
                assert_eq!(
                    hits, 1,
                    "remaining LAN IP {ip} must be covered exactly once"
                );
            }
        }
    }

    #[test]
    fn vpn_dns_and_mixed_proxy_produce_valid_transparent_proxy_rules() {
        let mut cfg = ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        };
        let ctx = HostNetworkContext {
            system_dns_servers: vec![
                "198.18.0.2".parse().unwrap(),
                "fdfe:dcba:9876::2".parse().unwrap(),
            ],
            active_lan_subnets: vec!["198.18.0.0/30".parse().unwrap()],
            detected_system_proxies: vec!["127.0.0.1:7890".parse().unwrap()],
        };
        for (dns_enabled, exclude_dns) in [(true, false), (false, false), (true, true)] {
            cfg.dns.enabled = dns_enabled;
            cfg.network.exclude_ports = if exclude_dns { vec![53] } else { Vec::new() };
            let rules = compute_ne_rules(&cfg, &ctx);
            for rule in rules.included.iter().chain(&rules.excluded) {
                assert_ne!(rule.port, Some(53), "{rule:?}");
                assert!(
                    rule.port.is_some() || !rule.cidr.addr().is_unspecified(),
                    "{rule:?}"
                );
            }
            for &ip in &ctx.system_dns_servers {
                assert_eq!(
                    rules
                        .included
                        .iter()
                        .any(|rule| rule.label == "group-b-system-dns"
                            && rule.cidr == IpNet::from(ip)
                            && rule.port.is_none()),
                    dns_enabled && !exclude_dns
                );
            }
            assert!(rules.included.iter().any(|rule| rule.applies_to_loopback
                && rule.cidr == IpNet::from(ctx.detected_system_proxies[0].ip())
                && rule.port == Some(7890)));
        }
    }

    #[test]
    fn gate0_null_ips_and_group_b_dns_and_proxies_are_never_shadowed_by_group_c() {
        let mut cfg = ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        };
        cfg.dns.enabled = true;
        cfg.network.filter_local_networks = false;
        cfg.network.filter_loopback_connections = true;
        cfg.network.exclude_routes = vec!["192.168.0.0/16".to_owned()];

        let host_ctx = HostNetworkContext {
            system_dns_servers: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
                IpAddr::V6("fe80::1".parse().unwrap()),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            active_lan_subnets: vec!["192.168.1.0/24".parse().unwrap()],
            detected_system_proxies: vec![
                SocketAddr::from(([192, 168, 1, 10], 7890)),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7890),
            ],
        };

        let rules = compute_ne_rules(&cfg, &host_ctx);

        // 1. Gate 0 null IPs (`0.0.0.0` & `::`) MUST be included AND NOT shadowed by Group C.
        let v4_null = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v6_null = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        assert!(rules.included.iter().any(|r| r.cidr.contains(&v4_null)));
        assert!(rules.included.iter().any(|r| r.cidr.contains(&v6_null)));
        assert!(!is_shadowed_by_group_c(
            &rules,
            v4_null,
            Some(443),
            NeRuleProtocol::Tcp
        ));
        assert!(!is_shadowed_by_group_c(
            &rules,
            v6_null,
            Some(443),
            NeRuleProtocol::Tcp
        ));
        assert!(!is_shadowed_by_group_c(
            &rules,
            v4_null,
            Some(443),
            NeRuleProtocol::Udp
        ));
        assert!(!is_shadowed_by_group_c(
            &rules,
            v6_null,
            Some(443),
            NeRuleProtocol::Udp
        ));

        // 2. Other addresses in `0.0.0.0/8` and `::/16` remain excluded!
        assert!(is_shadowed_by_group_c(
            &rules,
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)),
            Some(443),
            NeRuleProtocol::Tcp
        ));
        assert!(is_shadowed_by_group_c(
            &rules,
            IpAddr::V4(Ipv4Addr::new(0, 127, 255, 254)),
            Some(80),
            NeRuleProtocol::Tcp
        ));
        assert!(is_shadowed_by_group_c(
            &rules,
            IpAddr::V6("::2".parse().unwrap()),
            Some(443),
            NeRuleProtocol::Tcp
        ));

        // 3. No Group B rule (LAN DNS, link-local DNS, IPv6 loopback DNS/proxy, LAN proxy) is shadowed.
        for inc in rules
            .included
            .iter()
            .filter(|r| r.label.starts_with("group-b-"))
        {
            let ip = inc.cidr.addr();
            assert!(
                !is_shadowed_by_group_c(&rules, ip, inc.port, inc.protocol),
                "Group B rule {:?} must NOT be shadowed by Group C",
                inc
            );
        }

        // 4. Other LAN & link-local peers remain excluded!
        assert!(is_shadowed_by_group_c(
            &rules,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)),
            Some(443),
            NeRuleProtocol::Tcp
        ));
        assert!(is_shadowed_by_group_c(
            &rules,
            IpAddr::V6("fe80::2".parse().unwrap()),
            Some(443),
            NeRuleProtocol::Tcp
        ));
    }
}
