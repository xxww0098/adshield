//! Phase 2 offline loopback integration tests covering configurable TTL + RFC 2308 SOA,
//! hosts vs adblock block modes, `$network` public IP filtering, negative & optimistic caching,
//! SVCB/HTTPS ECH extraction & stripping, Sequoia Private Relay, `$dnsrewrite`, fallback domains,
//! UDP+TCP dual-stack LocalDnsServer, MultiUpstream racing/failover, HTTP/2 DoH, and RFC 9250 DoQ.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use adshield_dns::{
    BlockMode, CacheLookup, DNS_HEADER_LEN, DnsCache, DnsError, DnsResolver, DnsRewriteAction,
    DnsRewriteRule, ExchangeFuture, LocalDnsServer, MultiUpstream, ResolverConfig, SVCPARAM_ALPN,
    SVCPARAM_ECH, UpstreamProtocol, UpstreamStrategy, UpstreamTransport, build_query_packet,
    ensure_edns0_do_bit, parse_message, parse_resolv_conf_nameservers, parse_upstream_uri,
    rewrite_svcb_https_response, synthesize_blocked_response_with_ttl,
};
use adshield_filter::{DnsRecordType, FilterEngine, FilterEngineBuilder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

#[derive(Debug)]
struct CustomMockUpstream {
    calls: AtomicUsize,
    mode: MockMode,
    delay: Duration,
}

#[derive(Debug, Clone)]
enum MockMode {
    FixedA(Ipv4Addr),
    NxDomainWithSoa(u32),
    HttpsWithEchAndH3(Vec<u8>),
    Fail(&'static str),
}

impl CustomMockUpstream {
    fn new(mode: MockMode) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            mode,
            delay: Duration::ZERO,
        }
    }

    fn with_delay(mode: MockMode, delay: Duration) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            mode,
            delay,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl UpstreamTransport for CustomMockUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        Box::pin(async move {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            let parsed = parse_message(query_wire)?;
            let q = parsed
                .question
                .ok_or(DnsError::MalformedPacket("missing question"))?;
            let qbytes = &query_wire[DNS_HEADER_LEN..q.question_end_offset];

            match &self.mode {
                MockMode::Fail(msg) => Err(DnsError::Upstream((*msg).to_owned())),
                MockMode::NxDomainWithSoa(ttl) => {
                    synthesize_blocked_response_with_ttl(query_wire, BlockMode::NxDomain, *ttl)
                }
                MockMode::FixedA(ip) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&parsed.header.id.to_be_bytes());
                    out.extend_from_slice(&0x8180u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(qbytes);
                    out.extend_from_slice(&[0xc0, 0x0c]);
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&120u32.to_be_bytes());
                    out.extend_from_slice(&4u16.to_be_bytes());
                    out.extend_from_slice(&ip.octets());
                    Ok(out)
                }
                MockMode::HttpsWithEchAndH3(ech) => {
                    let mut rdata = Vec::new();
                    rdata.extend_from_slice(&1u16.to_be_bytes());
                    rdata.push(0); // "."
                    let alpn = b"\x02h3\x02h2";
                    rdata.extend_from_slice(&SVCPARAM_ALPN.to_be_bytes());
                    rdata.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
                    rdata.extend_from_slice(alpn);
                    rdata.extend_from_slice(&SVCPARAM_ECH.to_be_bytes());
                    rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
                    rdata.extend_from_slice(ech);

                    let mut out = Vec::new();
                    out.extend_from_slice(&parsed.header.id.to_be_bytes());
                    out.extend_from_slice(&0x8180u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(qbytes);
                    out.extend_from_slice(&[0xc0, 0x0c]);
                    out.extend_from_slice(&65u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&300u32.to_be_bytes());
                    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    out.extend_from_slice(&rdata);
                    Ok(out)
                }
            }
        })
    }
}

#[tokio::test]
async fn configurable_ttl_nxdomain_soa_hosts_mode_sequoia_rewrite_and_fallback() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "mixed",
        "||adblock-domain.example.invalid^\n0.0.0.0 hosts-domain.example.invalid\n||router.asus.com^\n",
    );
    let engine = Arc::new(builder.build().unwrap());
    let primary = Arc::new(CustomMockUpstream::new(MockMode::FixedA(Ipv4Addr::new(
        93, 184, 216, 34,
    ))));
    let fallback = Arc::new(CustomMockUpstream::new(MockMode::FixedA(Ipv4Addr::new(
        192, 168, 1, 1,
    ))));

    let resolver = DnsResolver::new(
        engine,
        primary.clone(),
        ResolverConfig {
            block_mode: BlockMode::NullIp,
            hosts_block_mode: Some(BlockMode::NxDomain),
            blocked_response_ttl_secs: 3600,
            sequoia_private_relay_workaround: true,
            block_ipv6: true,
            fallback_domains: vec!["router.asus.com".to_owned(), "*.local".to_owned()],
            ..ResolverConfig::default()
        },
    );
    resolver.set_fallback_upstream(Some(fallback.clone()));
    resolver.set_dns_rewrites(vec![DnsRewriteRule {
        domain_suffix: "safesearch.example.invalid".to_owned(),
        record_type: Some(DnsRecordType::A),
        action: DnsRewriteAction::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
        list_id: "user".to_owned(),
        raw: "||safesearch.example.invalid^$dnsrewrite=203.0.113.55".to_owned(),
    }]);

    // 1. Adblock rule uses NullIp with custom TTL = 3600s
    let q_ab = build_query_packet(1, "adblock-domain.example.invalid", DnsRecordType::A).unwrap();
    let r_ab = resolver.resolve_wire(&q_ab).await.unwrap();
    let parsed_ab = parse_message(&r_ab.wire).unwrap();
    assert_eq!(parsed_ab.header.rcode(), 0);
    assert_eq!(parsed_ab.min_ttl, Some(3600));

    // 2. Hosts rule uses separate hosts_block_mode = NxDomain with RFC 2308 SOA in Authority section
    let q_hosts = build_query_packet(2, "hosts-domain.example.invalid", DnsRecordType::A).unwrap();
    let r_hosts = resolver.resolve_wire(&q_hosts).await.unwrap();
    let parsed_hosts = parse_message(&r_hosts.wire).unwrap();
    assert_eq!(parsed_hosts.header.rcode(), 3);
    assert_eq!(parsed_hosts.header.nscount, 1);
    assert_eq!(parsed_hosts.negative_ttl, Some(900));

    // 3. Sequoia iCloud Private Relay canary returns NXDOMAIN + SOA
    let q_pr = build_query_packet(3, "mask.icloud.com", DnsRecordType::Https).unwrap();
    let r_pr = resolver.resolve_wire(&q_pr).await.unwrap();
    let parsed_pr = parse_message(&r_pr.wire).unwrap();
    assert_eq!(parsed_pr.header.rcode(), 3);
    assert_eq!(parsed_pr.header.nscount, 1);

    // 4. block_ipv6 synthesizes empty NOERROR NODATA for AAAA
    let q_v6 = build_query_packet(4, "example.com", DnsRecordType::Aaaa).unwrap();
    let r_v6 = resolver.resolve_wire(&q_v6).await.unwrap();
    let parsed_v6 = parse_message(&r_v6.wire).unwrap();
    assert_eq!(parsed_v6.header.rcode(), 0);
    assert_eq!(parsed_v6.header.ancount, 0);

    // 5. $dnsrewrite synthesizes rewritten A IP
    let q_rw = build_query_packet(5, "safesearch.example.invalid", DnsRecordType::A).unwrap();
    let r_rw = resolver.resolve_wire(&q_rw).await.unwrap();
    assert_eq!(&r_rw.wire[r_rw.wire.len() - 4..], &[203, 0, 113, 55]);

    // 6. Fallback domain bypasses blocklist and hits fallback upstream (not primary!)
    let q_fb = build_query_packet(6, "router.asus.com", DnsRecordType::A).unwrap();
    let r_fb = resolver.resolve_wire(&q_fb).await.unwrap();
    assert_eq!(&r_fb.wire[r_fb.wire.len() - 4..], &[192, 168, 1, 1]);
    assert_eq!(fallback.calls(), 1);
    assert_eq!(primary.calls(), 0);
}

#[tokio::test]
async fn negative_cache_optimistic_cache_and_svcb_ech_rewriting_work_end_to_end() {
    // 1. Negative caching (NXDOMAIN cached across second lookup)
    let nx_mock = Arc::new(CustomMockUpstream::new(MockMode::NxDomainWithSoa(120)));
    let resolver = DnsResolver::new(
        Arc::new(FilterEngine::empty()),
        nx_mock.clone(),
        ResolverConfig {
            negative_cache_enabled: true,
            ..ResolverConfig::default()
        },
    );

    let q1 = build_query_packet(10, "nonexistent.example.invalid", DnsRecordType::A).unwrap();
    let r1 = resolver.resolve_wire(&q1).await.unwrap();
    assert_eq!(parse_message(&r1.wire).unwrap().header.rcode(), 3);
    assert_eq!(nx_mock.calls(), 1);

    let q2 = build_query_packet(11, "nonexistent.example.invalid", DnsRecordType::A).unwrap();
    let r2 = resolver.resolve_wire(&q2).await.unwrap();
    assert_eq!(parse_message(&r2.wire).unwrap().header.id, 11);
    assert!(r2.entry.cached);
    assert_eq!(
        nx_mock.calls(),
        1,
        "NXDOMAIN must be served from negative cache"
    );

    // 2. Optimistic cache returns Stale after TTL expiry within grace window
    let cache = DnsCache::new(16, Duration::from_secs(10), Duration::from_secs(60));
    let t0 = Instant::now();
    cache.insert_at("stale.example.test", DnsRecordType::A, vec![9, 9], 10, t0);
    assert_eq!(
        cache.get_optimistic_at(
            "stale.example.test",
            DnsRecordType::A,
            t0 + Duration::from_secs(5)
        ),
        CacheLookup::Fresh(vec![9, 9])
    );
    assert_eq!(
        cache.get_optimistic_at(
            "stale.example.test",
            DnsRecordType::A,
            t0 + Duration::from_secs(20)
        ),
        CacheLookup::Stale(vec![9, 9])
    );

    // 3. SVCB/HTTPS ECH extraction + stripping of ECH & H3 ALPN
    let fake_ech = b"\x00\x1aREAL_UPSTREAM_ECH_BYTES";
    let https_mock = Arc::new(CustomMockUpstream::new(MockMode::HttpsWithEchAndH3(
        fake_ech.to_vec(),
    )));
    resolver.replace_upstream("Mock HTTPS".to_owned(), https_mock);
    resolver.update_config(|cfg| {
        cfg.strip_ech_param = true;
        cfg.strip_h3_alpn = true;
    });

    let q_https = build_query_packet(12, "ech-site.example.test", DnsRecordType::Https).unwrap();
    let r_https = resolver.resolve_wire(&q_https).await.unwrap();
    // Real ECHConfigList must be captured in EchConfigCache for upstream TLS!
    assert_eq!(
        resolver
            .cached_ech_config("ech-site.example.test")
            .as_deref(),
        Some(fake_ech.as_slice())
    );
    // Client-visible response must have ECH and H3 stripped while preserving H2!
    let check_client = rewrite_svcb_https_response(&r_https.wire, false, false).unwrap();
    assert!(check_client.extracted_ech_config.is_none());
    assert!(r_https.wire.windows(2).any(|w| w == b"h2"));
    assert!(!r_https.wire.windows(3).any(|w| w == b"\x02h3"));
}

#[cfg(feature = "full-http")]
#[test]
fn evaluate_proxy_target_enforces_network_ip_rules_on_public_ip_literals() {
    use adshield_filter::{FullParseResult, NetworkRuleEngine, parse_full_rule_line};

    let mut net = NetworkRuleEngine::empty();
    if let FullParseResult::NetworkIp(r) = parse_full_rule_line("194.105.148.87:443$network") {
        net.insert(r, "net-list", false);
    }
    let resolver = DnsResolver::with_default_upstream(
        Arc::new(FilterEngine::empty()),
        ResolverConfig::default(),
    );
    resolver.set_network_rules(Some(Arc::new(net)));

    let blocked = resolver.evaluate_proxy_target_with_port(
        "194.105.148.87",
        443,
        None,
        DnsRecordType::A,
        "Direct",
    );
    assert!(blocked.blocked);
    assert_eq!(blocked.list_id.as_deref(), Some("net-list"));

    let allowed_port = resolver.evaluate_proxy_target_with_port(
        "194.105.148.87",
        80,
        None,
        DnsRecordType::A,
        "Direct",
    );
    assert!(!allowed_port.blocked);
}

#[tokio::test]
async fn local_dns_server_serves_both_udp_and_tcp_on_same_port_and_multi_upstream_races() {
    let slow = Arc::new(CustomMockUpstream::with_delay(
        MockMode::FixedA(Ipv4Addr::new(1, 1, 1, 1)),
        Duration::from_millis(250),
    ));
    let fast = Arc::new(CustomMockUpstream::new(MockMode::FixedA(Ipv4Addr::new(
        8, 8, 8, 8,
    ))));
    let failing = Arc::new(CustomMockUpstream::new(MockMode::Fail("simulated down")));

    // ParallelRace picks fast upstream over slow/failing
    let raced = Arc::new(MultiUpstream::new(
        vec![failing.clone(), slow.clone(), fast.clone()],
        Vec::new(),
        UpstreamStrategy::ParallelRace,
        false,
    ));
    let resolver = Arc::new(DnsResolver::new(
        Arc::new(FilterEngine::empty()),
        raced,
        ResolverConfig::default(),
    ));

    let server =
        LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&resolver))
            .await
            .expect("start UDP+TCP local DNS server");
    let udp_addr = server.local_addr();
    let tcp_addr = server.tcp_addr().expect("TCP listener bound on same port");
    assert_eq!(udp_addr, tcp_addr);

    // Query over UDP
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q_udp = build_query_packet(0x1111, "race-udp.example.test", DnsRecordType::A).unwrap();
    udp_client.send_to(&q_udp, udp_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = udp_client.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[n - 4..n], &[8, 8, 8, 8]);

    // Query over TCP (2-byte length-prefixed frame, two queries on the same persistent TCP socket!)
    let mut tcp_client = TcpStream::connect(tcp_addr).await.unwrap();
    for (txid, name) in [
        (0x2222u16, "race-tcp-1.example.test"),
        (0x3333, "race-tcp-2.example.test"),
    ] {
        let q_tcp = build_query_packet(txid, name, DnsRecordType::A).unwrap();
        tcp_client
            .write_all(&(q_tcp.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_client.write_all(&q_tcp).await.unwrap();
        tcp_client.flush().await.unwrap();

        let mut len_buf = [0u8; 2];
        tcp_client.read_exact(&mut len_buf).await.unwrap();
        let rlen = usize::from(u16::from_be_bytes(len_buf));
        let mut rbuf = vec![0u8; rlen];
        tcp_client.read_exact(&mut rbuf).await.unwrap();
        let parsed = parse_message(&rbuf).unwrap();
        assert_eq!(parsed.header.id, txid);
        assert_eq!(&rbuf[rlen - 4..], &[8, 8, 8, 8]);
    }

    server.stop().await;

    // Fallback when all primaries fail
    let fb_up = Arc::new(CustomMockUpstream::new(MockMode::FixedA(Ipv4Addr::new(
        9, 9, 9, 9,
    ))));
    let failover = MultiUpstream::new(
        vec![failing],
        vec![fb_up],
        UpstreamStrategy::Sequential,
        true,
    );
    let q_fo = build_query_packet(0x4444, "failover.example.test", DnsRecordType::A).unwrap();
    let resp = failover.exchange(&q_fo).await.unwrap();
    assert_eq!(&resp[resp.len() - 4..], &[9, 9, 9, 9]);
}

#[test]
fn parses_upstream_uris_edns0_do_and_resolv_conf() {
    let bootstrap = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
    assert!(matches!(
        parse_upstream_uri("system", &bootstrap).unwrap(),
        UpstreamProtocol::SystemDefault { .. }
    ));
    assert!(matches!(
        parse_upstream_uri("https://cloudflare-dns.com/dns-query", &bootstrap).unwrap(),
        UpstreamProtocol::Doh { port: 443, .. }
    ));
    assert!(matches!(
        parse_upstream_uri("tls://dns.quad9.net", &bootstrap).unwrap(),
        UpstreamProtocol::Dot { .. }
    ));
    assert!(matches!(
        parse_upstream_uri("quic://dns.adguard-dns.com", &bootstrap).unwrap(),
        UpstreamProtocol::Doq { .. }
    ));
    assert!(matches!(
        parse_upstream_uri("tcp://1.1.1.1:53", &bootstrap).unwrap(),
        UpstreamProtocol::Tcp { .. }
    ));

    let q = build_query_packet(0x5555, "dnssec.example.test", DnsRecordType::A).unwrap();
    let with_do = ensure_edns0_do_bit(&q);
    assert_eq!(u16::from_be_bytes([with_do[10], with_do[11]]), 1);
    assert_eq!(with_do.len(), q.len() + 11);
    // Calling a second time is idempotent (keeps ARCOUNT = 1).
    let with_do_again = ensure_edns0_do_bit(&with_do);
    assert_eq!(with_do_again.len(), with_do.len());

    let resolv = "\
# comment
nameserver 127.0.0.1
nameserver ::1
nameserver 198.18.0.2
nameserver 192.168.31.1
nameserver fe80::1%en0
";
    let servers = parse_resolv_conf_nameservers(resolv);
    assert_eq!(servers.len(), 3);
    assert!(servers.iter().all(|s| !s.ip().is_loopback()));
}

#[tokio::test]
async fn apply_upstream_from_service_config_switches_live_upstream_and_preserves_on_error() {
    use std::net::Ipv6Addr;

    // Start a loopback UDP DNS server returning deterministic A + AAAA records.
    let udp_sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let mock_addr = udp_sock.local_addr().unwrap();
    let v4 = Ipv4Addr::new(203, 0, 113, 42);
    let v6: Ipv6Addr = "2001:db8::42".parse().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            if let Ok(parsed) = parse_message(&buf[..n])
                && let Some(q) = parsed.question
            {
                let qbytes = &buf[DNS_HEADER_LEN..q.question_end_offset];
                let mut reply = Vec::new();
                reply.extend_from_slice(&parsed.header.id.to_be_bytes());
                reply.extend_from_slice(&0x8180u16.to_be_bytes());
                reply.extend_from_slice(&1u16.to_be_bytes());
                reply.extend_from_slice(&1u16.to_be_bytes());
                reply.extend_from_slice(&0u16.to_be_bytes());
                reply.extend_from_slice(&0u16.to_be_bytes());
                reply.extend_from_slice(qbytes);
                reply.extend_from_slice(&[0xc0, 0x0c]);
                match q.record_type {
                    DnsRecordType::A => {
                        reply.extend_from_slice(&1u16.to_be_bytes());
                        reply.extend_from_slice(&1u16.to_be_bytes());
                        reply.extend_from_slice(&120u32.to_be_bytes());
                        reply.extend_from_slice(&4u16.to_be_bytes());
                        reply.extend_from_slice(&v4.octets());
                    }
                    DnsRecordType::Aaaa => {
                        reply.extend_from_slice(&28u16.to_be_bytes());
                        reply.extend_from_slice(&1u16.to_be_bytes());
                        reply.extend_from_slice(&120u32.to_be_bytes());
                        reply.extend_from_slice(&16u16.to_be_bytes());
                        reply.extend_from_slice(&v6.octets());
                    }
                    _ => continue,
                }
                let _ = udp_sock.send_to(&reply, peer).await;
            }
        }
    });

    // Starts on default Cloudflare DoH.
    let resolver = DnsResolver::with_default_upstream(
        Arc::new(FilterEngine::empty()),
        ResolverConfig::default(),
    );
    assert_eq!(resolver.config().upstream_label, "Cloudflare DoH");

    // 1. Switch to a built-in preset ID via ServiceConfig.
    let mut cfg = adshield_proto::ServiceConfig::default();
    cfg.dns.upstreams = vec!["quad9-doh".to_owned()];
    cfg.dns.fallback_on_upstream_failure = false;
    let label = resolver
        .apply_upstream_from_service_config(&cfg)
        .expect("switch to quad9-doh preset");
    assert_eq!(label, "Quad9 Security DoH");
    assert_eq!(resolver.config().upstream_label, "Quad9 Security DoH");

    // 2. Switch to live loopback UDP upstream and resolve host IPs end-to-end.
    cfg.dns.upstreams = vec![format!("udp://{mock_addr}")];
    cfg.dns.fallback_upstreams.clear();
    let udp_label = resolver
        .apply_upstream_from_service_config(&cfg)
        .expect("switch to loopback UDP upstream");
    assert!(udp_label.contains(&mock_addr.to_string()));
    let ips = resolver
        .resolve_host_ips("switched.example.test")
        .await
        .expect("resolve_host_ips must hit live switched upstream");
    assert_eq!(ips, vec![IpAddr::V4(v4), IpAddr::V6(v6)]);

    // 3. Invalid ServiceConfig upstream returns error and preserves previous working upstream!
    let mut bad_cfg = adshield_proto::ServiceConfig::default();
    bad_cfg.dns.upstreams = vec!["not-a-valid-upstream".to_owned()];
    assert!(matches!(
        resolver.apply_upstream_from_service_config(&bad_cfg),
        Err(DnsError::Upstream(_))
    ));
    assert_eq!(resolver.config().upstream_label, udp_label);
    let still_ok = resolver
        .resolve_host_ips("still-working.example.test")
        .await
        .expect("failed upstream switch must leave prior upstream intact");
    assert_eq!(still_ok, vec![IpAddr::V4(v4), IpAddr::V6(v6)]);

    // 4. Switch to a hostname-only sdns:// DoH stamp without hijacking to 1.1.1.1.
    let cf_doh_stamp = "sdns://AgcAAAAAAAAABzEuMS4xLjEAEmNsb3VkZmxhcmUtZG5zLmNvbQovZG5zLXF1ZXJ5";
    cfg.dns.upstreams = vec![cf_doh_stamp.to_owned()];
    let sdns_label = resolver
        .apply_upstream_from_service_config(&cfg)
        .expect("switch to sdns:// stamp via ServiceConfig");
    assert_eq!(sdns_label, "DoH · cloudflare-dns.com");
    assert_eq!(resolver.config().upstream_label, "DoH · cloudflare-dns.com");

    server_task.abort();
}
