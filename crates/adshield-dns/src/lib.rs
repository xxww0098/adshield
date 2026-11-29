//! `adshield-dns`: RFC 1035 DNS wire codec, IPv4/IPv6 TUN packet processor,
//! DoH/DoT/UDP encrypted upstreams, TTL cache, query log store, and local DNS server.

pub mod cache;
#[cfg(all(feature = "dnscrypt", not(target_arch = "wasm32")))]
pub mod dnscrypt;
pub mod error;
pub mod log_store;
pub mod packet;
pub mod resolver;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
pub mod stamp;
pub mod svcb;
pub mod upstream;
pub mod wire;

pub use crate::{
    cache::{
        CacheLookup, CacheStats, DEFAULT_CACHE_CAPACITY, DnsCache, EchConfigCache,
    },
    error::DnsError,
    log_store::{
        DEFAULT_MAX_LOG_ENTRIES, DomainHitCount, QueryLogEntry, QueryLogStore, QueryOutcome,
        TrafficStats,
    },
    packet::{
        DNS_PORT, IpTuple, ParsedTunUdpPacket, build_ipv4_udp_packet, build_ipv6_udp_packet,
        build_tun_udp_reply, internet_checksum, parse_tun_udp_packet, udp_checksum_v4,
        udp_checksum_v6,
    },
    resolver::{
        DnsResolver, DnsRewriteRule, DomainInspection, HostResolveError, ProxyVerdict,
        ResolvedPacket, ResolverConfig,
    },
    stamp::{DnsStamp, StampError, StampProps, cert_tbs_sha256},
    svcb::{SVCPARAM_ALPN, SVCPARAM_ECH, SvcbRewriteOutcome, rewrite_svcb_https_response},
    upstream::{
        DEFAULT_UPSTREAM_TIMEOUT, ExchangeFuture, NetworkUpstream, UPSTREAM_PRESETS,
        UpstreamPreset, UpstreamPresetKind, UpstreamProtocol, UpstreamStrategy, UpstreamTransport,
        discover_system_dns_servers, parse_resolv_conf_nameservers, parse_upstream_uri,
        resolve_upstream_from_spec, upstream_preset_by_id,
    },
    wire::{
        BlockMode, DEFAULT_BLOCKED_ANSWER_TTL_SECS, DNS_HEADER_LEN, DnsHeader, DnsQuestion,
        DnsRewriteAction, ParsedDnsMessage, build_query_packet, ensure_edns0_do_bit,
        extract_answer_ips, parse_message, rewrite_transaction_id, synthesize_blocked_response,
        synthesize_blocked_response_with_ttl, synthesize_dnsrewrite_response,
    },
};
#[cfg(not(target_arch = "wasm32"))]
pub use crate::{
    server::{DEFAULT_MAX_INFLIGHT_QUERIES, LocalDnsServer},
    upstream::MultiUpstream,
};


#[cfg(test)]
mod tests;
