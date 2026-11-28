//! Offline/loopback DNS privacy, TUN packet, CNAME/HTTPS uncloaking, query-logging opt-out,
//! cache/log clearing, and encrypted upstream preset integration tests using RFC-2606 `.test`
//! and `.invalid` domains (zero live network queries).

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use adshield_dns::{
    BlockMode, DNS_HEADER_LEN, DNS_PORT, DnsError, DnsResolver, ExchangeFuture, LocalDnsServer,
    QueryOutcome, ResolverConfig, UPSTREAM_PRESETS, UpstreamPresetKind, UpstreamTransport,
    build_ipv4_udp_packet, build_ipv6_udp_packet, build_query_packet, internet_checksum,
    parse_message, parse_tun_udp_packet, upstream_preset_by_id,
};
use adshield_filter::{DnsRecordType, FilterEngine, FilterEngineBuilder};
use tokio::net::UdpSocket;

#[derive(Debug)]
struct OfflineMockUpstream {
    calls: AtomicUsize,
    answer_v4: Ipv4Addr,
    answer_v6: Ipv6Addr,
    cname_chain: Vec<String>,
    https_target: Option<(u16, String)>,
}

impl OfflineMockUpstream {
    fn plain(answer_v4: Ipv4Addr) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            answer_v4,
            answer_v6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0001),
            cname_chain: Vec::new(),
            https_target: None,
        }
    }

    fn with_cname_chain(answer_v4: Ipv4Addr, chain: &[&str]) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            answer_v4,
            answer_v6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0001),
            cname_chain: chain.iter().map(|s| (*s).to_owned()).collect(),
            https_target: None,
        }
    }

    fn with_https_target(priority: u16, target: &str) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            answer_v4: Ipv4Addr::new(192, 0, 2, 10),
            answer_v6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0001),
            cname_chain: Vec::new(),
            https_target: Some((priority, target.to_owned())),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn encode_uncompressed_name(out: &mut Vec<u8>, domain: &str) {
    if !domain.is_empty() && domain != "." {
        for label in domain.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
}

impl UpstreamTransport for OfflineMockUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let parsed = parse_message(query_wire)?;
            let q = parsed
                .question
                .ok_or(DnsError::MalformedPacket("missing question"))?;
            let question_bytes = &query_wire[DNS_HEADER_LEN..q.question_end_offset];

            let mut answers = Vec::new();
            let mut ancount = 0u16;

            if q.record_type == DnsRecordType::Https
                && let Some((prio, target)) = &self.https_target
            {
                let mut rdata = Vec::new();
                rdata.extend_from_slice(&prio.to_be_bytes());
                encode_uncompressed_name(&mut rdata, target);
                if *prio > 0 {
                    rdata.extend_from_slice(&1u16.to_be_bytes());
                    rdata.extend_from_slice(&3u16.to_be_bytes());
                    rdata.push(2);
                    rdata.extend_from_slice(b"h2");
                }
                answers.extend_from_slice(&[0xc0, 0x0c]);
                answers.extend_from_slice(&65u16.to_be_bytes());
                answers.extend_from_slice(&1u16.to_be_bytes());
                answers.extend_from_slice(&120u32.to_be_bytes());
                answers.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                answers.extend_from_slice(&rdata);
                ancount = 1;
            } else {
                for cname in &self.cname_chain {
                    let mut rdata = Vec::new();
                    encode_uncompressed_name(&mut rdata, cname);
                    answers.extend_from_slice(&[0xc0, 0x0c]);
                    answers.extend_from_slice(&5u16.to_be_bytes());
                    answers.extend_from_slice(&1u16.to_be_bytes());
                    answers.extend_from_slice(&120u32.to_be_bytes());
                    answers.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    answers.extend_from_slice(&rdata);
                    ancount += 1;
                }

                match q.record_type {
                    DnsRecordType::Aaaa => {
                        answers.extend_from_slice(&[0xc0, 0x0c]);
                        answers.extend_from_slice(&28u16.to_be_bytes());
                        answers.extend_from_slice(&1u16.to_be_bytes());
                        answers.extend_from_slice(&120u32.to_be_bytes());
                        answers.extend_from_slice(&16u16.to_be_bytes());
                        answers.extend_from_slice(&self.answer_v6.octets());
                        ancount += 1;
                    }
                    DnsRecordType::Https => {
                        let mut rdata = Vec::new();
                        rdata.extend_from_slice(&1u16.to_be_bytes());
                        rdata.push(0);
                        answers.extend_from_slice(&[0xc0, 0x0c]);
                        answers.extend_from_slice(&65u16.to_be_bytes());
                        answers.extend_from_slice(&1u16.to_be_bytes());
                        answers.extend_from_slice(&120u32.to_be_bytes());
                        answers.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                        answers.extend_from_slice(&rdata);
                        ancount += 1;
                    }
                    _ => {
                        answers.extend_from_slice(&[0xc0, 0x0c]);
                        answers.extend_from_slice(&1u16.to_be_bytes());
                        answers.extend_from_slice(&1u16.to_be_bytes());
                        answers.extend_from_slice(&120u32.to_be_bytes());
                        answers.extend_from_slice(&4u16.to_be_bytes());
                        answers.extend_from_slice(&self.answer_v4.octets());
                        ancount += 1;
                    }
                }
            }

            let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len() + answers.len());
            out.extend_from_slice(&parsed.header.id.to_be_bytes());
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&ancount.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(question_bytes);
            out.extend_from_slice(&answers);
            Ok(out)
        })
    }
}

async fn udp_query(
    client: &UdpSocket,
    server_addr: SocketAddr,
    txid: u16,
    domain: &str,
    rtype: DnsRecordType,
) -> Vec<u8> {
    let query = build_query_packet(txid, domain, rtype).expect("build DNS query");
    client.send_to(&query, server_addr).await.expect("send UDP");
    let mut buf = [0u8; 4096];
    let (n, _) = client.recv_from(&mut buf).await.expect("recv UDP");
    buf[..n].to_vec()
}

#[test]
fn upstream_presets_are_strictly_encrypted_with_cloudflare_doh_default() {
    assert!(!UPSTREAM_PRESETS.is_empty());
    assert_eq!(UPSTREAM_PRESETS[0].id, "cloudflare-doh");
    assert!(upstream_preset_by_id("quad9-doh").is_some());
    assert!(upstream_preset_by_id("cloudflare-dot").is_some());
    assert!(upstream_preset_by_id("alidns-doh").is_some());
    assert!(upstream_preset_by_id("adguard-doh").is_none());
    assert!(upstream_preset_by_id("cloudflare-udp").is_none());

    for preset in UPSTREAM_PRESETS {
        assert!(
            matches!(
                preset.kind,
                UpstreamPresetKind::Doh { .. } | UpstreamPresetKind::Dot { .. }
            ),
            "preset `{}` must use encrypted DoH or DoT",
            preset.id
        );
    }
}

#[tokio::test]
async fn loopback_udp_server_filters_caches_and_honors_block_modes() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "privacy-test",
        "||tracker.example.test^\n\
         ||beacon.example.test^\n\
         @@||safe.tracker.example.test^\n",
    );
    let engine = Arc::new(builder.build().expect("compile engine"));
    let upstream_ip = Ipv4Addr::new(192, 0, 2, 42);
    let mock = Arc::new(OfflineMockUpstream::plain(upstream_ip));
    let resolver = Arc::new(DnsResolver::new(
        Arc::clone(&engine),
        mock.clone(),
        ResolverConfig::default(),
    ));

    let server =
        LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&resolver))
            .await
            .expect("start local UDP DNS server");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");

    // 1. Blocked A -> 0.0.0.0 without touching upstream.
    let r_a = udp_query(
        &client,
        server.local_addr(),
        0x1001,
        "sub.tracker.example.test",
        DnsRecordType::A,
    )
    .await;
    let p_a = parse_message(&r_a).unwrap();
    assert_eq!(p_a.header.id, 0x1001);
    assert_eq!(p_a.header.rcode(), 0);
    assert_eq!(&r_a[r_a.len() - 4..], &[0, 0, 0, 0]);
    assert_eq!(mock.call_count(), 0);

    // 2. Blocked AAAA -> ::, blocked HTTPS -> empty NODATA.
    let r_aaaa = udp_query(
        &client,
        server.local_addr(),
        0x1002,
        "beacon.example.test",
        DnsRecordType::Aaaa,
    )
    .await;
    assert_eq!(&r_aaaa[r_aaaa.len() - 16..], &[0u8; 16]);

    let r_https = udp_query(
        &client,
        server.local_addr(),
        0x1003,
        "beacon.example.test",
        DnsRecordType::Https,
    )
    .await;
    assert_eq!(parse_message(&r_https).unwrap().header.ancount, 0);
    assert_eq!(mock.call_count(), 0);

    // 3. Allowlisted subdomain resolves via upstream, then hits cache with rewritten TXID.
    let r_ok1 = udp_query(
        &client,
        server.local_addr(),
        0x1004,
        "safe.tracker.example.test",
        DnsRecordType::A,
    )
    .await;
    assert_eq!(&r_ok1[r_ok1.len() - 4..], &upstream_ip.octets());
    assert_eq!(mock.call_count(), 1);

    let r_ok2 = udp_query(
        &client,
        server.local_addr(),
        0xCAFE,
        "safe.tracker.example.test",
        DnsRecordType::A,
    )
    .await;
    assert_eq!(parse_message(&r_ok2).unwrap().header.id, 0xCAFE);
    assert_eq!(mock.call_count(), 1);

    // 4. NXDOMAIN and REFUSED modes.
    resolver.update_config(|cfg| cfg.block_mode = BlockMode::NxDomain);
    let r_nx = udp_query(
        &client,
        server.local_addr(),
        0x1005,
        "tracker.example.test",
        DnsRecordType::A,
    )
    .await;
    assert_eq!(parse_message(&r_nx).unwrap().header.rcode(), 3);

    resolver.update_config(|cfg| cfg.block_mode = BlockMode::Refused);
    let r_ref = udp_query(
        &client,
        server.local_addr(),
        0x1006,
        "tracker.example.test",
        DnsRecordType::A,
    )
    .await;
    assert_eq!(parse_message(&r_ref).unwrap().header.rcode(), 5);

    server.stop().await;
}

#[tokio::test]
async fn tun_ipv4_ipv6_and_cname_https_alias_uncloaking_work_offline() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "user-privacy-sub",
        "||tracker-test.example.invalid^\n\
         ||cname-tracker.example.invalid^\n",
    );
    let engine = Arc::new(builder.build().expect("compile user test rules"));

    // 0. Empty BYOL engine forwards encrypted DNS cleanly with 0 filter rules.
    let empty_mock = Arc::new(OfflineMockUpstream::plain(Ipv4Addr::new(192, 0, 2, 11)));
    let empty_resolver = DnsResolver::new(
        Arc::new(FilterEngine::empty()),
        empty_mock.clone(),
        ResolverConfig::default(),
    );
    let empty_q =
        build_query_packet(0x4100, "tracker-test.example.invalid", DnsRecordType::A).unwrap();
    let empty_res = empty_resolver
        .resolve_wire(&empty_q)
        .await
        .expect("empty engine resolves cleanly");
    assert_eq!(empty_res.entry.outcome, QueryOutcome::Allowed);
    assert_eq!(empty_mock.call_count(), 1);

    // 1. Multi-hop CNAME chain resolving to `cname-tracker.example.invalid` over IPv4 TUN.
    let cname_upstream = Arc::new(OfflineMockUpstream::with_cname_chain(
        Ipv4Addr::new(192, 0, 2, 20),
        &[
            "hop1.cdn.example.test",
            "hop2.edge.example.test",
            "client.cname-tracker.example.invalid",
        ],
    ));
    let resolver = DnsResolver::new(
        Arc::clone(&engine),
        cname_upstream,
        ResolverConfig::default(),
    );

    let cloaked_q =
        build_query_packet(0x4101, "metrics.firstparty.example.test", DnsRecordType::A).unwrap();
    let v4_tun_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 111, 222, 1),
        Ipv4Addr::new(10, 111, 222, 2),
        52000,
        DNS_PORT,
        &cloaked_q,
    )
    .unwrap();
    let v4_reply = resolver
        .process_tun_packet(&v4_tun_pkt)
        .await
        .expect("v4 tun resolve")
        .expect("reply packet");
    assert_eq!(internet_checksum(&v4_reply[..20]), 0);
    let parsed_v4 = parse_tun_udp_packet(&v4_reply).unwrap().unwrap();
    assert_eq!(
        &parsed_v4.payload[parsed_v4.payload.len() - 4..],
        &[0, 0, 0, 0]
    );
    let last_log = resolver.recent_logs(1).pop().expect("log entry");
    assert_eq!(last_log.outcome, QueryOutcome::CnameBlocked);
    assert_eq!(
        last_log.cname_target.as_deref(),
        Some("client.cname-tracker.example.invalid")
    );

    // 2. Direct IPv6 TUN block for user-configured tracker test domain.
    let v6_q =
        build_query_packet(0x4102, "tracker-test.example.invalid", DnsRecordType::Aaaa).unwrap();
    let v6_tun_pkt = build_ipv6_udp_packet(
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2),
        53000,
        DNS_PORT,
        &v6_q,
    )
    .unwrap();
    let v6_reply = resolver
        .process_tun_packet(&v6_tun_pkt)
        .await
        .expect("v6 tun resolve")
        .expect("reply packet");
    let parsed_v6 = parse_tun_udp_packet(&v6_reply).unwrap().unwrap();
    assert_eq!(
        &parsed_v6.payload[parsed_v6.payload.len() - 16..],
        &[0u8; 16]
    );

    // 3. RFC 9460 HTTPS (Type 65) AliasMode uncloaking.
    let https_alias_upstream = Arc::new(OfflineMockUpstream::with_https_target(
        0,
        "alias.cname-tracker.example.invalid",
    ));
    resolver.replace_upstream("Mock HTTPS Alias".to_owned(), https_alias_upstream);
    let https_alias_q =
        build_query_packet(0x4103, "quic-alias.example.test", DnsRecordType::Https).unwrap();
    let resolved_alias = resolver
        .resolve_wire(&https_alias_q)
        .await
        .expect("https alias resolve");
    assert_eq!(resolved_alias.entry.outcome, QueryOutcome::CnameBlocked);
    assert_eq!(
        resolved_alias.entry.cname_target.as_deref(),
        Some("alias.cname-tracker.example.invalid")
    );

    // 4. RFC 9460 HTTPS ServiceMode with root `.` TargetName remains allowed.
    let https_root_upstream = Arc::new(OfflineMockUpstream::with_https_target(1, "."));
    resolver.replace_upstream("Mock HTTPS Service".to_owned(), https_root_upstream);
    let https_ok_q =
        build_query_packet(0x4104, "content.example.test", DnsRecordType::Https).unwrap();
    let resolved_ok = resolver
        .resolve_wire(&https_ok_q)
        .await
        .expect("https service resolve");
    assert_eq!(resolved_ok.entry.outcome, QueryOutcome::Allowed);
    assert_eq!(resolved_ok.entry.cname_target, None);
}

#[tokio::test]
async fn query_logging_opt_out_and_clear_wipe_all_domain_records_and_cache() {
    assert!(ResolverConfig::default().query_logging_enabled);

    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("user-privacy-sub", "||tracker-test.example.invalid^\n");
    let engine = Arc::new(builder.build().expect("compile test rules"));
    let mock = Arc::new(OfflineMockUpstream::plain(Ipv4Addr::new(192, 0, 2, 99)));

    // 1. With `query_logging_enabled = false`, ZERO queried domains are retained in RAM.
    let private_resolver = DnsResolver::new(
        Arc::clone(&engine),
        mock.clone(),
        ResolverConfig {
            query_logging_enabled: false,
            ..ResolverConfig::default()
        },
    );

    let blocked_q =
        build_query_packet(0x2001, "tracker-test.example.invalid", DnsRecordType::A).unwrap();
    let allowed_q =
        build_query_packet(0x2002, "private-query.example.test", DnsRecordType::A).unwrap();
    assert_eq!(
        private_resolver
            .resolve_wire(&blocked_q)
            .await
            .unwrap()
            .entry
            .outcome,
        QueryOutcome::Blocked
    );
    assert_eq!(
        private_resolver
            .resolve_wire(&allowed_q)
            .await
            .unwrap()
            .entry
            .outcome,
        QueryOutcome::Allowed
    );
    let _ = private_resolver
        .inspect_domain("tracker-test.example.invalid", DnsRecordType::A)
        .unwrap();
    let _ = private_resolver.evaluate_proxy_target(
        "tracker-test.example.invalid",
        None,
        DnsRecordType::A,
        "System Proxy",
    );

    assert!(
        private_resolver.recent_logs(100).is_empty(),
        "recent_logs must remain empty when query_logging_enabled is false"
    );
    assert!(
        private_resolver.top_blocked_domains(100).is_empty(),
        "top_blocked_domains must remain empty when query_logging_enabled is false"
    );
    let stats = private_resolver.traffic_stats();
    assert_eq!(stats.blocked_queries, 3);
    assert_eq!(stats.allowed_queries, 1);

    // 2. With `query_logging_enabled = true`, `clear_logs()` & `clear_cache()` wipe all records.
    let logging_resolver = DnsResolver::new(engine, mock.clone(), ResolverConfig::default());
    let calls_before = mock.call_count();
    let _ = logging_resolver.resolve_wire(&blocked_q).await.unwrap();
    let _ = logging_resolver.resolve_wire(&allowed_q).await.unwrap();
    assert_eq!(mock.call_count(), calls_before + 1);
    assert_eq!(logging_resolver.recent_logs(10).len(), 2);
    assert_eq!(logging_resolver.top_blocked_domains(10).len(), 1);
    assert_eq!(logging_resolver.cache_stats().entries, 1);

    logging_resolver.clear_logs();
    logging_resolver.clear_cache();

    assert!(logging_resolver.recent_logs(10).is_empty());
    assert!(logging_resolver.top_blocked_domains(10).is_empty());
    assert_eq!(logging_resolver.traffic_stats().total_queries, 0);
    assert_eq!(logging_resolver.cache_stats().entries, 0);

    // Re-querying `allowed_q` after `clear_cache()` must hit upstream again (no cached domain left).
    let _ = logging_resolver.resolve_wire(&allowed_q).await.unwrap();
    assert_eq!(mock.call_count(), calls_before + 2);
}
