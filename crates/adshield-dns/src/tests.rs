use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use adshield_filter::{DnsRecordType, FilterEngineBuilder};
use tokio::net::UdpSocket;

use super::*;

/// Deterministic mock upstream for testing resolution, caching, and CNAME uncloaking.
#[derive(Debug)]
struct MockUpstream {
    calls: AtomicUsize,
    cname_alias: Option<String>,
    answer_ip: Ipv4Addr,
}

impl MockUpstream {
    fn new(answer_ip: Ipv4Addr, cname_alias: Option<&str>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            cname_alias: cname_alias.map(str::to_owned),
            answer_ip,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn encode_labels(out: &mut Vec<u8>, domain: &str) {
    for label in domain.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

impl UpstreamTransport for MockUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let parsed = parse_message(query_wire)?;
            let q = parsed
                .question
                .ok_or(DnsError::MalformedPacket("missing question"))?;

            let question_bytes = &query_wire[DNS_HEADER_LEN..q.question_end_offset];
            let ancount: u16 = if self.cname_alias.is_some() { 2 } else { 1 };
            let mut out = Vec::new();
            out.extend_from_slice(&parsed.header.id.to_be_bytes());
            out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&ancount.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(question_bytes);

            if let Some(cname) = &self.cname_alias {
                let mut rdata = Vec::new();
                encode_labels(&mut rdata, cname);
                out.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
                out.extend_from_slice(&5u16.to_be_bytes()); // CNAME
                out.extend_from_slice(&1u16.to_be_bytes()); // IN
                out.extend_from_slice(&120u32.to_be_bytes()); // TTL
                out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&rdata);
            }

            // Final A record
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&1u16.to_be_bytes()); // A
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&120u32.to_be_bytes()); // TTL
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&self.answer_ip.octets());
            Ok(out)
        })
    }
}

#[test]
fn inspection_retains_exception_provenance_and_unmatched_allows() {
    let mut builder = adshield_filter::FilterEngineBuilder::new();
    builder.add_subscription_list(
        "test-list",
        "||tracker.test^
@@||allow.tracker.test^",
    );
    let engine = builder.build().unwrap();
    for (domain, expected, raw) in [
        (
            "tracker.test",
            QueryOutcome::Blocked,
            Some("||tracker.test^"),
        ),
        (
            "allow.tracker.test",
            QueryOutcome::Allowed,
            Some("@@||allow.tracker.test^"),
        ),
        ("other.test", QueryOutcome::Allowed, None),
    ] {
        let qtype = DnsRecordType::Aaaa;
        let inspection = DomainInspection::from_decision(
            domain.into(),
            qtype,
            engine.evaluate(domain, qtype),
            17,
        );
        assert_eq!(inspection.outcome, expected);
        assert_eq!(inspection.matched_rule.as_deref(), raw);
        assert_eq!(inspection.list_id.as_deref(), raw.map(|_| "test-list"));
        assert_eq!(inspection.latency_us, 17);
        assert_eq!(inspection.record_type, qtype);
    }
}

#[test]
fn synthetic_answers_preserve_wire_contract_for_both_policies() {
    let mut query = build_query_packet(0x1234, "x.test", DnsRecordType::A).unwrap();
    query[2] = 0; // RD clear
    let answer = synthesize_blocked_response_with_ttl(&query, BlockMode::NullIp, 7).unwrap();
    assert_eq!(
        answer,
        [
            0x12, 0x34, 0x80, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'x', 4, b't', b'e', b's', b't', 0,
            0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 7, 0, 4, 0, 0, 0, 0,
        ]
    );
    for qtype in [
        DnsRecordType::A,
        DnsRecordType::Aaaa,
        DnsRecordType::Https,
        DnsRecordType::Any,
    ] {
        let query = build_query_packet(42, "x.test", qtype).unwrap();
        let v4 = Ipv4Addr::new(192, 0, 2, 1);
        let v6 = std::net::Ipv6Addr::LOCALHOST;
        let action = match qtype {
            DnsRecordType::A => DnsRewriteAction::Ip(v4.into()),
            DnsRecordType::Aaaa => DnsRewriteAction::Ip(v6.into()),
            _ => DnsRewriteAction::Rcode(0),
        };
        for (mode, action) in [
            (BlockMode::CustomIp { ipv4: v4, ipv6: v6 }, action),
            (BlockMode::NxDomain, DnsRewriteAction::Rcode(0x13)),
            (BlockMode::Refused, DnsRewriteAction::Rcode(5)),
        ] {
            for ttl in [0, 120, 2000] {
                assert_eq!(
                    synthesize_blocked_response_with_ttl(&query, mode, ttl).unwrap(),
                    synthesize_dnsrewrite_response(&query, &action, ttl).unwrap()
                );
            }
        }
    }
}

#[test]
fn wire_roundtrip_and_compression_loop_protection() {
    let query =
        build_query_packet(0x1234, "Ads.Tracker.TEST.", DnsRecordType::A).expect("valid query");
    let parsed = parse_message(&query).expect("parse query");
    assert_eq!(parsed.header.id, 0x1234);
    assert_eq!(parsed.question.as_ref().unwrap().name, "ads.tracker.test");
    assert_eq!(
        parsed.question.as_ref().unwrap().record_type,
        DnsRecordType::A
    );

    // Synthesize NullIp reply
    let blocked = synthesize_blocked_response(&query, BlockMode::NullIp).expect("synth");
    let parsed_resp = parse_message(&blocked).expect("parse synth");
    assert!(parsed_resp.header.is_response());
    assert_eq!(parsed_resp.header.rcode(), 0);
    assert_eq!(parsed_resp.header.ancount, 1);
    assert_eq!(&blocked[blocked.len() - 4..], &[0, 0, 0, 0]);

    // Synthesize NXDOMAIN reply
    let nx = synthesize_blocked_response(&query, BlockMode::NxDomain).expect("nx");
    let parsed_nx = parse_message(&nx).expect("parse nx");
    assert_eq!(parsed_nx.header.rcode(), 3);
    assert_eq!(parsed_nx.header.ancount, 0);

    // Malicious self-referencing compression pointer at offset 12 -> 0xC00C
    let mut loop_pkt = vec![0u8; 18];
    loop_pkt[5] = 1; // QDCOUNT = 1
    loop_pkt[12] = 0xc0;
    loop_pkt[13] = 0x0c;
    assert!(matches!(
        parse_message(&loop_pkt),
        Err(DnsError::CompressionLoop)
    ));
}

#[test]
fn tun_ipv4_and_ipv6_packet_roundtrip_with_valid_checksums() {
    let dns_query = build_query_packet(0xBEEF, "tracker.example.test", DnsRecordType::A).unwrap();

    // IPv4 roundtrip
    let v4 = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 111, 222, 1),
        Ipv4Addr::new(10, 111, 222, 2),
        54321,
        DNS_PORT,
        &dns_query,
    )
    .expect("v4 build");
    assert_eq!(
        internet_checksum(&v4[..20]),
        0,
        "valid IPv4 header checksum sums to 0"
    );

    let parsed_v4 = parse_tun_udp_packet(&v4).unwrap().unwrap();
    assert_eq!(parsed_v4.src_port, 54321);
    assert_eq!(parsed_v4.dst_port, DNS_PORT);
    assert_eq!(parsed_v4.payload, dns_query.as_slice());

    let reply_dns = synthesize_blocked_response(&dns_query, BlockMode::NullIp).unwrap();
    let reply_v4 = build_tun_udp_reply(&parsed_v4, &reply_dns).unwrap();
    assert_eq!(internet_checksum(&reply_v4[..20]), 0);
    let parsed_reply_v4 = parse_tun_udp_packet(&reply_v4).unwrap().unwrap();
    assert_eq!(parsed_reply_v4.src_port, DNS_PORT);
    assert_eq!(parsed_reply_v4.dst_port, 54321);
    assert_eq!(
        parsed_reply_v4.ip,
        IpTuple::V4 {
            src: Ipv4Addr::new(10, 111, 222, 2),
            dst: Ipv4Addr::new(10, 111, 222, 1),
        }
    );

    // IPv6 roundtrip
    let v6 = build_ipv6_udp_packet(
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2),
        40000,
        DNS_PORT,
        &dns_query,
    )
    .expect("v6 build");
    let parsed_v6 = parse_tun_udp_packet(&v6).unwrap().unwrap();
    let reply_v6 = build_tun_udp_reply(&parsed_v6, &reply_dns).unwrap();
    let parsed_reply_v6 = parse_tun_udp_packet(&reply_v6).unwrap().unwrap();
    assert_eq!(parsed_reply_v6.src_port, DNS_PORT);
    assert_eq!(parsed_reply_v6.dst_port, 40000);
    assert_eq!(parsed_reply_v6.payload, reply_dns.as_slice());
}

#[test]
fn cache_respects_ttl_and_capacity() {
    let cache = DnsCache::new(2, Duration::from_secs(10), Duration::from_secs(60));
    let t0 = Instant::now();
    cache.insert_at("a.example.com", DnsRecordType::A, vec![1, 2, 3], 5, t0);
    assert_eq!(
        cache.get_at(
            "a.example.com",
            DnsRecordType::A,
            t0 + Duration::from_secs(9)
        ),
        Some(vec![1, 2, 3])
    );
    // Clamped min TTL was 10s, so at +11s it must expire
    assert_eq!(
        cache.get_at(
            "a.example.com",
            DnsRecordType::A,
            t0 + Duration::from_secs(11)
        ),
        None
    );

    cache.insert_at("one.test", DnsRecordType::A, vec![1], 30, t0);
    cache.insert_at("two.test", DnsRecordType::A, vec![2], 30, t0);
    cache.insert_at("three.test", DnsRecordType::A, vec![3], 30, t0);
    assert_eq!(cache.stats().entries, 2);
}

#[test]
fn parses_chunked_and_plain_doh_http_responses() {
    let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n\x12\x34hello";
    assert_eq!(
        upstream::parse_http_dns_response(plain).unwrap(),
        b"\x12\x34hello"
    );

    let chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    assert_eq!(
        upstream::parse_http_dns_response(chunked).unwrap(),
        b"abcde"
    );

    let err_status = b"HTTP/1.1 502 Bad Gateway\r\n\r\nfail";
    assert!(upstream::parse_http_dns_response(err_status).is_err());
}

#[tokio::test]
async fn resolver_blocks_caches_uncloaks_cname_and_serves_live_udp_proxy() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "test",
        "||tracker.example.test^\n||cname-sink.example.test^\n",
    );
    let engine = Arc::new(builder.build().unwrap());

    let mock = Arc::new(MockUpstream::new(Ipv4Addr::new(93, 184, 216, 34), None));
    let resolver = Arc::new(DnsResolver::new(
        Arc::clone(&engine),
        mock.clone(),
        ResolverConfig::default(),
    ));

    // 1. Live UDP proxy server test on ephemeral port
    let server =
        LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&resolver))
            .await
            .expect("start local UDP DNS proxy");

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blocked_q =
        build_query_packet(0x0042, "ad.tracker.example.test", DnsRecordType::A).unwrap();
    client
        .send_to(&blocked_q, server.local_addr())
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    let resp = parse_message(&buf[..n]).unwrap();
    assert_eq!(resp.header.id, 0x0042);
    assert_eq!(
        &buf[n - 4..n],
        &[0, 0, 0, 0],
        "blocked domain must synthesize 0.0.0.0"
    );
    assert_eq!(
        mock.call_count(),
        0,
        "blocked domain must never hit upstream"
    );

    // 2. Allowed domain hits upstream once, then cache hit on second query with new TXID
    let ok_q1 = build_query_packet(0x0101, "example.com", DnsRecordType::A).unwrap();
    client.send_to(&ok_q1, server.local_addr()).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[n - 4..n], &[93, 184, 216, 34]);
    assert_eq!(mock.call_count(), 1);

    let ok_q2 = build_query_packet(0x0202, "example.com", DnsRecordType::A).unwrap();
    client.send_to(&ok_q2, server.local_addr()).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    let resp2 = parse_message(&buf[..n]).unwrap();
    assert_eq!(resp2.header.id, 0x0202, "cached reply must rewrite TXID");
    assert_eq!(mock.call_count(), 1, "second query must come from cache");

    server.stop().await;

    // 3. CNAME cloaking through TUN IPv4 packet!
    let cname_mock = Arc::new(MockUpstream::new(
        Ipv4Addr::new(1, 2, 3, 4),
        Some("shop.cname-sink.example.test"),
    ));
    resolver.replace_upstream("Mock CNAME".to_owned(), cname_mock);

    let cloaked_q =
        build_query_packet(0x7777, "metrics.shop.example.test", DnsRecordType::A).unwrap();
    let tun_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 111, 222, 1),
        Ipv4Addr::new(10, 111, 222, 2),
        55555,
        DNS_PORT,
        &cloaked_q,
    )
    .unwrap();

    let tun_reply = resolver
        .process_tun_packet(&tun_pkt)
        .await
        .expect("tun resolve")
        .expect("must return reply packet");
    let parsed_reply = parse_tun_udp_packet(&tun_reply).unwrap().unwrap();
    assert_eq!(
        &parsed_reply.payload[parsed_reply.payload.len() - 4..],
        &[0, 0, 0, 0],
        "CNAME cloaked tracker must be blocked with 0.0.0.0"
    );

    let stats = resolver.traffic_stats();
    assert_eq!(stats.cname_blocked, 1);
    assert_eq!(stats.blocked_queries, 2);
    assert_eq!(stats.cache_hits, 1);
}

#[test]
fn wire_rejects_compression_amplification_and_cname_rdata_overflow() {
    // 1. Direct >255-octet domain name rejected
    let mut pkt = vec![0u8; DNS_HEADER_LEN];
    pkt[5] = 1; // QDCOUNT = 1
    for _ in 0..5 {
        pkt.push(60);
        pkt.extend_from_slice(&[b'a'; 60]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    assert!(matches!(
        parse_message(&pkt),
        Err(DnsError::MalformedPacket(_))
    ));

    // 2. Acyclic compression-pointer amplification (>255 decoded octets from a compact packet)
    let mut amp = vec![0u8; DNS_HEADER_LEN];
    amp[5] = 1; // QDCOUNT = 1
    // Place 5 distinct 60-byte labels chained via forward/backward compression pointers:
    // offset 12: pointer -> 18; offset 18: 60B label + ptr -> 81; ...
    let mut offsets = Vec::new();
    // Start QNAME at offset 12 pointing to first 60B chunk at offset 18
    amp.extend_from_slice(&[0xc0, 18]);
    amp.extend_from_slice(&1u16.to_be_bytes()); // QTYPE
    amp.extend_from_slice(&1u16.to_be_bytes()); // QCLASS
    for i in 0..5usize {
        offsets.push(amp.len());
        amp.push(60);
        amp.extend_from_slice(&[b'x'; 60]);
        if i < 4 {
            let next_off = (amp.len() + 2) as u16;
            amp.extend_from_slice(&(0xc000u16 | next_off).to_be_bytes());
        } else {
            amp.push(0);
        }
    }
    assert_eq!(offsets[0], 18);
    assert!(matches!(
        parse_message(&amp),
        Err(DnsError::MalformedPacket(_))
    ));

    // CNAME RR whose RDATA claims length 1 but contains a 2-byte pointer `0xc0 0x0c` spilling past rdata_end
    let q = build_query_packet(0x4444, "alias.example.com", DnsRecordType::A).unwrap();
    let mut bad_cname = q.clone();
    bad_cname[2] = 0x81;
    bad_cname[3] = 0x80;
    bad_cname[7] = 1; // ANCOUNT = 1
    bad_cname.extend_from_slice(&[0xc0, 0x0c]); // NAME
    bad_cname.extend_from_slice(&5u16.to_be_bytes()); // CNAME
    bad_cname.extend_from_slice(&1u16.to_be_bytes()); // IN
    bad_cname.extend_from_slice(&60u32.to_be_bytes()); // TTL
    bad_cname.extend_from_slice(&1u16.to_be_bytes()); // RDLENGTH = 1 (too short for 2-byte pointer!)
    bad_cname.extend_from_slice(&[0xc0, 0x0c]); // spills past RDLENGTH
    assert!(matches!(
        parse_message(&bad_cname),
        Err(DnsError::MalformedPacket(_))
    ));
}

#[test]
fn tun_ignores_ipv4_fragments_and_parses_ipv6_extension_headers() {
    let dns_query = build_query_packet(0x1357, "ext.example.com", DnsRecordType::A).unwrap();

    // IPv4 non-initial fragment (fragment offset = 1) must return Ok(None)
    let mut frag_v4 = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 111, 222, 1),
        Ipv4Addr::new(10, 111, 222, 2),
        50000,
        DNS_PORT,
        &dns_query,
    )
    .unwrap();
    frag_v4[6] = 0x00;
    frag_v4[7] = 0x01; // non-zero fragment offset
    assert!(parse_tun_udp_packet(&frag_v4).unwrap().is_none());

    // IPv6 packet with an 8-byte Hop-by-Hop extension header (Next Header = 0 -> 17)
    let udp_len = (8 + dns_query.len()) as u16;
    let payload_len = 8 + udp_len; // 8-byte Hop-by-Hop + UDP
    let mut v6_ext = vec![0u8; 40 + usize::from(payload_len)];
    v6_ext[0] = 0x60;
    v6_ext[4..6].copy_from_slice(&payload_len.to_be_bytes());
    v6_ext[6] = 0; // Hop-by-Hop Options
    v6_ext[7] = 64;
    v6_ext[8..24].copy_from_slice(&Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1).octets());
    v6_ext[24..40].copy_from_slice(&Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2).octets());
    // Hop-by-Hop extension header (8 bytes): next=17 (UDP), hdr_ext_len=0 ((0+1)*8 = 8 bytes)
    v6_ext[40] = 17;
    v6_ext[41] = 0;
    // UDP header starting at offset 48
    v6_ext[48..50].copy_from_slice(&51111u16.to_be_bytes());
    v6_ext[50..52].copy_from_slice(&DNS_PORT.to_be_bytes());
    v6_ext[52..54].copy_from_slice(&udp_len.to_be_bytes());
    v6_ext[56..].copy_from_slice(&dns_query);

    let parsed = parse_tun_udp_packet(&v6_ext).unwrap().unwrap();
    assert_eq!(parsed.src_port, 51111);
    assert_eq!(parsed.dst_port, DNS_PORT);
    assert_eq!(parsed.payload, dns_query.as_slice());
}

#[test]
fn cache_reinsertion_after_expiry_never_evicts_fresh_entry() {
    let cache = DnsCache::new(2, Duration::from_secs(10), Duration::from_secs(60));
    let t0 = Instant::now();
    cache.insert_at("a.test", DnsRecordType::A, vec![1], 10, t0);
    cache.insert_at("b.test", DnsRecordType::A, vec![2], 60, t0);

    // Expire `a.test` via `get_at`, then re-insert fresh `a.test` and insert `c.test`
    let t1 = t0 + Duration::from_secs(15);
    assert_eq!(cache.get_at("a.test", DnsRecordType::A, t1), None);
    cache.insert_at("a.test", DnsRecordType::A, vec![11], 60, t1);
    cache.insert_at("c.test", DnsRecordType::A, vec![3], 60, t1);

    // `b.test` was oldest live entry and must be evicted; fresh `a.test` and `c.test` MUST survive!
    assert_eq!(cache.get_at("b.test", DnsRecordType::A, t1), None);
    assert_eq!(cache.get_at("a.test", DnsRecordType::A, t1), Some(vec![11]));
    assert_eq!(cache.get_at("c.test", DnsRecordType::A, t1), Some(vec![3]));
}

#[test]
fn doh_http_parser_handles_content_length_and_rejects_chunk_overflow() {
    // Content-Length stops immediately without waiting for EOF and trims trailing bytes
    let framed = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
    assert_eq!(
        upstream::try_parse_http_dns_response(framed).unwrap(),
        upstream::HttpParseStatus::Complete(b"hello".to_vec())
    );

    // Truncated Content-Length errors at EOF
    let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi";
    assert!(upstream::parse_http_dns_response(truncated).is_err());

    // Malicious `usize::MAX` chunk length must error cleanly without integer overflow panic
    let overflow_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n";
    assert!(upstream::parse_http_dns_response(overflow_chunk).is_err());

    // Conflicting duplicate Content-Length headers must be rejected per RFC 9112 §6.3
    let conflicting_cl =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhelloEXTRA";
    assert!(upstream::try_parse_http_dns_response(conflicting_cl).is_err());
    assert!(upstream::parse_http_dns_response(conflicting_cl).is_err());

    // Identical duplicate Content-Length headers are valid per RFC 9112
    let matching_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
    assert_eq!(
        upstream::try_parse_http_dns_response(matching_cl).unwrap(),
        upstream::HttpParseStatus::Complete(b"hello".to_vec())
    );
}

#[tokio::test]
async fn resuming_cname_uncloaking_flushes_stale_cache_and_udp_checks_txid() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("cname", "||cname-sink.example.test^\n");
    let engine = Arc::new(builder.build().unwrap());
    let cname_mock = Arc::new(MockUpstream::new(
        Ipv4Addr::new(1, 2, 3, 4),
        Some("shop.cname-sink.example.test"),
    ));

    let resolver = DnsResolver::new(
        engine,
        cname_mock,
        ResolverConfig {
            cname_uncloaking: false,
            ..ResolverConfig::default()
        },
    );
    let mut events = resolver.subscribe_query_events();

    // While CNAME uncloaking is disabled, `metrics.shop.example.test` is allowed & cached
    let q1 = build_query_packet(0x5501, "metrics.shop.example.test", DnsRecordType::A).unwrap();
    let r1 = resolver.resolve_wire(&q1).await.unwrap();
    assert_eq!(r1.entry.outcome, QueryOutcome::Allowed);
    assert!(*events.borrow_and_update() >= 1);

    // Re-enable CNAME uncloaking -> cache MUST flush so cloaked tracker is blocked!
    resolver.update_config(|cfg| cfg.cname_uncloaking = true);
    let q2 = build_query_packet(0x5502, "metrics.shop.example.test", DnsRecordType::A).unwrap();
    let r2 = resolver.resolve_wire(&q2).await.unwrap();
    assert_eq!(r2.entry.outcome, QueryOutcome::CnameBlocked);

    // Loopback UDP upstream TXID verification: server sends spoofed wrong TXID first, then real reply
    let fake_upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_addr = fake_upstream.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = fake_upstream.recv_from(&mut buf).await.unwrap();
        let mut wrong = buf[..n].to_vec();
        wrong[0] ^= 0xff; // mismatched TXID
        fake_upstream.send_to(&wrong, peer).await.unwrap();
        let mut right = buf[..n].to_vec();
        right[2] = 0x81;
        right[3] = 0x80;
        fake_upstream.send_to(&right, peer).await.unwrap();
    });

    let udp_upstream = NetworkUpstream::with_timeout(
        UpstreamProtocol::Udp {
            addr: up_addr,
            fallback_addrs: Vec::new(),
        },
        Duration::from_secs(2),
    );
    let probe = build_query_packet(0x7a7a, "example.org", DnsRecordType::A).unwrap();
    let reply = udp_upstream.exchange(&probe).await.unwrap();
    assert_eq!(&reply[..2], &0x7a7au16.to_be_bytes());
    server_task.await.unwrap();
}

#[test]
fn log_store_bounds_tracked_blocked_domains() {
    let store = QueryLogStore::new(50);
    for i in 0..2500u64 {
        store.record(
            format!("sub-{i}.tracker.invalid"),
            DnsRecordType::A,
            QueryOutcome::Blocked,
            Some("||tracker.invalid^".to_owned()),
            Some("test".to_owned()),
            None,
            5,
            false,
            "Local Shield".to_owned(),
        );
    }
    assert_eq!(store.recent(100).len(), 50);
    assert!(store.top_blocked(5000).len() <= 2048);
}

// Test CA + leaf certificate chain (P-256 ECDSA, valid 2020-2049,
// SAN: DNS:dns.test, DNS:localhost, IP:127.0.0.1, IP:::1) for offline loopback TLS tests.
const TEST_CA_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x70, 0x30, 0x82, 0x01, 0x17, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01,
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x20, 0x31, 0x1e,
    0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x15, 0x41, 0x64, 0x53, 0x68, 0x69, 0x65, 0x6c,
    0x64, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e,
    0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17,
    0x0d, 0x34, 0x39, 0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5a, 0x30, 0x20,
    0x31, 0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x15, 0x41, 0x64, 0x53, 0x68, 0x69,
    0x65, 0x6c, 0x64, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41,
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x42, 0xc7, 0xba, 0xdc, 0x03,
    0xa9, 0x24, 0x35, 0x47, 0x9a, 0x64, 0x98, 0x7e, 0x83, 0x93, 0x7e, 0x81, 0xc2, 0x00, 0x47, 0x31,
    0x2b, 0xe7, 0x56, 0x35, 0x74, 0x2e, 0x65, 0xd7, 0xe2, 0xa7, 0x72, 0xcf, 0x6e, 0xac, 0x5b, 0x44,
    0x39, 0x8b, 0x28, 0xd0, 0x48, 0x5c, 0xd1, 0x7c, 0xb3, 0x38, 0x07, 0xdd, 0xd0, 0x9a, 0xf2, 0xc3,
    0x12, 0xe9, 0x8c, 0xaa, 0xb9, 0xb8, 0xd4, 0x9c, 0x6b, 0xcb, 0x58, 0xa3, 0x42, 0x30, 0x40, 0x30,
    0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06,
    0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xf4, 0xf5, 0x4d, 0x5a, 0x7a,
    0x69, 0x2b, 0x6e, 0x95, 0x78, 0x82, 0xfb, 0x23, 0x70, 0x7f, 0x1b, 0x0c, 0x30, 0xb2, 0x57, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44,
    0x02, 0x20, 0x6e, 0x05, 0x3e, 0x40, 0xf8, 0xf4, 0x77, 0x3c, 0xb0, 0xc3, 0xee, 0xe4, 0x83, 0x7d,
    0x54, 0xf6, 0xf7, 0x8f, 0x76, 0x5f, 0x78, 0xc3, 0x37, 0x27, 0x42, 0x33, 0xe9, 0x72, 0xcb, 0x4a,
    0xbd, 0x3b, 0x02, 0x20, 0x30, 0x21, 0xe7, 0xb3, 0x9f, 0x28, 0xa2, 0x11, 0x14, 0x52, 0x58, 0x02,
    0xd6, 0x30, 0x59, 0xef, 0x68, 0xf5, 0xf1, 0x7b, 0x53, 0xad, 0x3e, 0x9e, 0xdc, 0x64, 0x21, 0xad,
    0xc4, 0xf2, 0x48, 0xc7,
];
const TEST_LEAF_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x90, 0x30, 0x82, 0x01, 0x35, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02,
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x20, 0x31, 0x1e,
    0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x15, 0x41, 0x64, 0x53, 0x68, 0x69, 0x65, 0x6c,
    0x64, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e,
    0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17,
    0x0d, 0x34, 0x39, 0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5a, 0x30, 0x13,
    0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08, 0x64, 0x6e, 0x73, 0x2e, 0x74,
    0x65, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6b, 0x7a,
    0x29, 0xf7, 0xfd, 0x8e, 0x01, 0x20, 0xdb, 0xb4, 0x62, 0xca, 0x00, 0x55, 0x61, 0x24, 0xa0, 0xe3,
    0x82, 0xc2, 0x25, 0x82, 0x63, 0xd4, 0xfa, 0xec, 0x36, 0x85, 0x1c, 0x24, 0xf2, 0x29, 0x39, 0x55,
    0xc1, 0xd9, 0xfb, 0x53, 0x04, 0x13, 0xc8, 0xf4, 0x89, 0xa7, 0x3b, 0x18, 0xb5, 0xaf, 0x5a, 0x51,
    0x31, 0x9c, 0x00, 0xd6, 0xc4, 0x3c, 0x25, 0x66, 0x8f, 0x93, 0x63, 0x75, 0xeb, 0x10, 0xa3, 0x6d,
    0x30, 0x6b, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
    0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01,
    0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x36, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x2f, 0x30, 0x2d,
    0x82, 0x08, 0x64, 0x6e, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61,
    0x6c, 0x68, 0x6f, 0x73, 0x74, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x87, 0x10, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21,
    0x00, 0xdc, 0x57, 0x50, 0x75, 0x5b, 0x19, 0xea, 0x1b, 0x14, 0x4d, 0xbf, 0x1b, 0x97, 0x6a, 0x34,
    0x32, 0x03, 0xcf, 0xc4, 0x1a, 0x54, 0x0b, 0x7f, 0x62, 0xe8, 0xe5, 0x1e, 0x4c, 0x3d, 0xaa, 0x8f,
    0x69, 0x02, 0x21, 0x00, 0xde, 0x6b, 0x8b, 0x3b, 0xfd, 0x90, 0x0b, 0x81, 0x45, 0xef, 0x8d, 0xe2,
    0x01, 0x68, 0xee, 0x4d, 0xd5, 0x46, 0x71, 0x47, 0xa4, 0x14, 0x95, 0x3d, 0xb0, 0x75, 0x20, 0xa7,
    0xb5, 0x5e, 0x3d, 0x4f,
];
const TEST_LEAF_KEY_PKCS8_DER: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0xf9, 0x86, 0x36, 0xce, 0x99, 0xce, 0x5a, 0xe4, 0x8e, 0x09, 0x79, 0xd4,
    0x10, 0x55, 0x67, 0xd7, 0x57, 0x65, 0x25, 0x59, 0x01, 0xf0, 0x56, 0xb2, 0xc1, 0x0a, 0x66, 0x59,
    0x91, 0xc0, 0xc7, 0x09, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x6b, 0x7a, 0x29, 0xf7, 0xfd, 0x8e,
    0x01, 0x20, 0xdb, 0xb4, 0x62, 0xca, 0x00, 0x55, 0x61, 0x24, 0xa0, 0xe3, 0x82, 0xc2, 0x25, 0x82,
    0x63, 0xd4, 0xfa, 0xec, 0x36, 0x85, 0x1c, 0x24, 0xf2, 0x29, 0x39, 0x55, 0xc1, 0xd9, 0xfb, 0x53,
    0x04, 0x13, 0xc8, 0xf4, 0x89, 0xa7, 0x3b, 0x18, 0xb5, 0xaf, 0x5a, 0x51, 0x31, 0x9c, 0x00, 0xd6,
    0xc4, 0x3c, 0x25, 0x66, 0x8f, 0x93, 0x63, 0x75, 0xeb, 0x10,
];

fn make_test_tls_materials() -> (rustls::RootCertStore, tokio_rustls::TlsAcceptor) {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    let ca_cert = CertificateDer::from(TEST_CA_CERT_DER.to_vec());
    let leaf_cert = CertificateDer::from(TEST_LEAF_CERT_DER.to_vec());
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_PKCS8_DER.to_vec()));

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("valid test CA cert");

    let mut server_cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert], leaf_key)
            .expect("valid test server cert/key");
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec(), b"dot".to_vec()];
    (roots, tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)))
}

async fn read_http_post_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())?
                })
                .unwrap_or(0);
            let body_start = header_end + 4;
            while buf.len() < body_start + content_len {
                let m = stream.read(&mut tmp).await?;
                if m == 0 {
                    return Ok(None);
                }
                buf.extend_from_slice(&tmp[..m]);
            }
            return Ok(Some(buf[body_start..body_start + content_len].to_vec()));
        }
    }
}

#[test]
fn upstream_presets_preserve_dual_stack_ipv6_fallbacks() {
    for preset in UPSTREAM_PRESETS {
        let addrs = preset.to_protocol().socket_addrs();
        assert!(addrs.iter().any(|a| a.is_ipv4()), "preset {}", preset.id);
        if let Some(v6) = preset.bootstrap_ipv6 {
            assert!(
                addrs.iter().any(|a| a.ip() == std::net::IpAddr::V6(v6)),
                "preset {} dropped IPv6 fallback {v6}",
                preset.id
            );
        }
    }
}

#[tokio::test]
async fn loopback_tls_doh_keep_alive_chunked_error_and_unclean_eof() {
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    let (roots, acceptor) = make_test_tls_materials();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let req_counter = Arc::new(AtomicUsize::new(0));

    let conns_srv = Arc::clone(&accepted_conns);
    let reqs_srv = Arc::clone(&req_counter);
    let server = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let reqs = Arc::clone(&reqs_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let Ok(Some(query)) = read_http_post_body(&mut tls).await else {
                        break;
                    };
                    let idx = reqs.fetch_add(1, Ordering::SeqCst);
                    let mut reply = query.clone();
                    reply[2] = 0x81;
                    reply[3] = 0x80;

                    match idx {
                        // 0: Content-Length + keep-alive (stays open for #1!)
                        0 => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                                reply.len()
                            );
                            let _ = tls.write_all(head.as_bytes()).await;
                            let _ = tls.write_all(&reply).await;
                            let _ = tls.flush().await;
                        }
                        // 1: Chunked transfer encoding on the SAME TLS stream!
                        1 => {
                            let mid = reply.len() / 2;
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n";
                            let _ = tls.write_all(head.as_bytes()).await;
                            let c1 = format!("{:x}\r\n", mid);
                            let _ = tls.write_all(c1.as_bytes()).await;
                            let _ = tls.write_all(&reply[..mid]).await;
                            let _ = tls.write_all(b"\r\n").await;
                            let c2 = format!("{:x}\r\n", reply.len() - mid);
                            let _ = tls.write_all(c2.as_bytes()).await;
                            let _ = tls.write_all(&reply[mid..]).await;
                            let _ = tls.write_all(b"\r\n0\r\n\r\n").await;
                            let _ = tls.flush().await;
                        }
                        // 2: 200 OK with `Connection: close` on conn #1 -> client must NOT pool this stream
                        2 => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                reply.len()
                            );
                            let _ = tls.write_all(head.as_bytes()).await;
                            let _ = tls.write_all(&reply).await;
                            let _ = tls.flush().await;
                            break;
                        }
                        // 3: Keep-alive 200 OK on conn #2, then server drops idle socket so #4 triggers stale reconnect
                        3 => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                                reply.len()
                            );
                            let _ = tls.write_all(head.as_bytes()).await;
                            let _ = tls.write_all(&reply).await;
                            let _ = tls.flush().await;
                            let _ = tls.shutdown().await;
                            break;
                        }
                        // 4: HTTP 502 error on conn #3 -> client must fail without retrying
                        4 => {
                            let _ = tls
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                                .await;
                            let _ = tls.flush().await;
                            break;
                        }
                        // 5: Close-delimited body + abrupt TCP drop WITHOUT TLS close_notify
                        _ => {
                            let head =
                                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n";
                            let _ = tls.write_all(head.as_bytes()).await;
                            let _ = tls.write_all(&reply).await;
                            let _ = tls.flush().await;
                            // Drop `tls` immediately without calling `shutdown()` (no TLS close_notify).
                            drop(tls);
                            break;
                        }
                    }
                }
            });
        }
    });

    let upstream = NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Doh {
            url: format!("https://dns.test:{port}/dns-query"),
            server_name: "dns.test".to_owned(),
            bootstrap_ip: Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
            fallback_ips: Vec::new(),
            bootstrap_resolvers: Vec::new(),
            port,
            path: "/dns-query".to_owned(),
            cert_hashes: Vec::new(),
        },
        Duration::from_secs(3),
        roots,
        Duration::from_secs(30),
    );

    let q0 = build_query_packet(0x1001, "keepalive1.test", DnsRecordType::A).unwrap();
    let r0 = upstream.exchange(&q0).await.expect("DoH Content-Length");
    assert_eq!(&r0[..2], &0x1001u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 1);

    let q1 = build_query_packet(0x1002, "keepalive2.test", DnsRecordType::A).unwrap();
    let r1 = upstream.exchange(&q1).await.expect("DoH chunked reuse");
    assert_eq!(&r1[..2], &0x1002u16.to_be_bytes());
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "second DoH query must reuse pooled keep-alive TLS stream"
    );

    let q2 = build_query_packet(0x1003, "conn-close.test", DnsRecordType::A).unwrap();
    let r2 = upstream
        .exchange(&q2)
        .await
        .expect("DoH 200 Connection: close");
    assert_eq!(&r2[..2], &0x1003u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 1);

    // Next query MUST open conn #2 because server sent `Connection: close` on #2
    let q3 = build_query_packet(0x1004, "fresh-after-close.test", DnsRecordType::A).unwrap();
    let r3 = upstream.exchange(&q3).await.expect("DoH fresh conn #2");
    assert_eq!(&r3[..2], &0x1004u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

    // Server closed conn #2 right after #3; yield so FIN arrives, then #4 transparently reconnects (conn #3) and receives HTTP 502
    tokio::time::sleep(Duration::from_millis(20)).await;
    let q4 = build_query_packet(0x1005, "error502.test", DnsRecordType::A).unwrap();
    let err = upstream
        .exchange(&q4)
        .await
        .expect_err("HTTP 502 must error");
    assert!(err.to_string().contains("502"), "got: {err}");
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        3,
        "stale keep-alive reconnects once to conn #3, then HTTP 502 must not retry"
    );

    let q5 = build_query_packet(0x1006, "unclean-eof.test", DnsRecordType::A).unwrap();
    let r5 = upstream
        .exchange(&q5)
        .await
        .expect("DoH response without TLS close_notify must succeed");
    assert_eq!(&r5[..2], &0x1006u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 4);

    server.abort();
}

#[tokio::test]
async fn loopback_tls_dot_pool_reuse_reconnect_idle_expiry_and_fallback() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let (roots, acceptor) = make_test_tls_materials();
    // Bind a closed port (bind then drop) as primary to verify dual-stack/fallback connect!
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = listener.local_addr().unwrap();
    let accepted_conns = Arc::new(AtomicUsize::new(0));

    let conns_srv = Arc::clone(&accepted_conns);
    let server = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let conn_num = conns_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut served_on_conn = 0usize;
                loop {
                    let mut len_buf = [0u8; 2];
                    if tls.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let qlen = usize::from(u16::from_be_bytes(len_buf));
                    let mut q = vec![0u8; qlen];
                    if tls.read_exact(&mut q).await.is_err() {
                        break;
                    }
                    let mut resp = q.clone();
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    let rlen = (resp.len() as u16).to_be_bytes();
                    if tls.write_all(&rlen).await.is_err()
                        || tls.write_all(&resp).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        break;
                    }
                    served_on_conn += 1;
                    // On first connection, serve 2 queries then close server-side to force stale reconnect!
                    if conn_num == 1 && served_on_conn == 2 {
                        let _ = tls.shutdown().await;
                        break;
                    }
                }
            });
        }
    });

    let upstream = NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Dot {
            server_name: "dns.test".to_owned(),
            addr: Some(closed_addr),
            port: live_addr.port(),
            fallback_addrs: vec![live_addr],
            bootstrap_resolvers: Vec::new(),
            cert_hashes: Vec::new(),
        },
        Duration::from_secs(3),
        roots,
        Duration::from_millis(80),
    );

    // 1. Primary closed -> falls back to `live_addr` and connects (conn #1)
    let q1 = build_query_packet(0x3001, "dot1.test", DnsRecordType::A).unwrap();
    let r1 = upstream.exchange(&q1).await.expect("DoT fallback connect");
    assert_eq!(&r1[..2], &0x3001u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 1);

    // 2. Immediate second query reuses pooled TLS connection (still conn #1!)
    let q2 = build_query_packet(0x3002, "dot2.test", DnsRecordType::A).unwrap();
    let r2 = upstream.exchange(&q2).await.expect("DoT pooled reuse");
    assert_eq!(&r2[..2], &0x3002u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 1);

    // Server closed conn #1 right after serving query #2; yield briefly so FIN arrives
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 3. Third query transparently detects stale pooled stream and reconnects (conn #2!)
    let q3 = build_query_packet(0x3003, "dot3.test", DnsRecordType::A).unwrap();
    let r3 = upstream.exchange(&q3).await.expect("DoT stale reconnect");
    assert_eq!(&r3[..2], &0x3003u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

    // 4. Wait past 80ms idle timeout -> pooled stream expires and opens conn #3
    tokio::time::sleep(Duration::from_millis(110)).await;
    let q4 = build_query_packet(0x3004, "dot4.test", DnsRecordType::A).unwrap();
    let r4 = upstream
        .exchange(&q4)
        .await
        .expect("DoT reconnect after idle expiry");
    assert_eq!(&r4[..2], &0x3004u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 3);

    server.abort();
}

#[tokio::test]
async fn resolver_rejects_qr1_normalizes_txid_and_server_bounds_concurrency() {
    #[derive(Debug)]
    struct SlowZeroTxidUpstream {
        inflight: AtomicUsize,
        max_inflight: AtomicUsize,
        delay: Duration,
    }

    impl UpstreamTransport for SlowZeroTxidUpstream {
        fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
            Box::pin(async move {
                let cur = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_inflight.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                self.inflight.fetch_sub(1, Ordering::SeqCst);

                // Intentionally return TXID = 0x0000 (like RFC 8484 DoH servers may do)
                let mut resp = query_wire.to_vec();
                resp[0] = 0;
                resp[1] = 0;
                resp[2] = 0x81;
                resp[3] = 0x80;
                Ok(resp)
            })
        }
    }

    let engine = Arc::new(FilterEngineBuilder::new().build().unwrap());
    let slow_up = Arc::new(SlowZeroTxidUpstream {
        inflight: AtomicUsize::new(0),
        max_inflight: AtomicUsize::new(0),
        delay: Duration::from_millis(40),
    });
    let resolver = Arc::new(DnsResolver::new(
        engine,
        slow_up.clone(),
        ResolverConfig {
            cache_enabled: false,
            ..ResolverConfig::default()
        },
    ));

    // 1. Incoming packet with QR=1 (response bit set) MUST be rejected
    let mut qr1_pkt = build_query_packet(0x4242, "example.com", DnsRecordType::A).unwrap();
    qr1_pkt[2] |= 0x80; // Set QR=1
    assert!(matches!(
        resolver.resolve_wire(&qr1_pkt).await,
        Err(DnsError::MalformedPacket(_))
    ));

    // 2. Upstream returning TXID=0x0000 MUST be normalized back to query TXID=0xBEEF
    let q = build_query_packet(0xBEEF, "example.com", DnsRecordType::A).unwrap();
    let resolved = resolver.resolve_wire(&q).await.expect("resolve");
    assert_eq!(&resolved.wire[..2], &0xBEEFu16.to_be_bytes());

    // 3. LocalDnsServer semaphore strictly caps concurrent in-flight tasks at 2
    let server = LocalDnsServer::start_with_concurrency(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&resolver),
        2,
    )
    .await
    .expect("start bounded server");

    let mut handles = Vec::new();
    for i in 0..6u16 {
        let addr = server.local_addr();
        handles.push(tokio::spawn(async move {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let q = build_query_packet(0x6000 + i, &format!("d{i}.example.com"), DnsRecordType::A)
                .unwrap();
            client.send_to(&q, addr).await.unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
                .await
                .expect("reply within timeout")
                .unwrap();
            assert_eq!(&buf[..2], &(0x6000 + i).to_be_bytes());
            assert!(n >= DNS_HEADER_LEN);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert!(
        slow_up.max_inflight.load(Ordering::SeqCst) <= 2,
        "observed concurrency {} exceeded semaphore limit 2",
        slow_up.max_inflight.load(Ordering::SeqCst)
    );
    server.stop().await;
}

#[tokio::test]
async fn resolver_rejects_malformed_or_qr0_upstream_responses_and_logs_error() {
    #[derive(Debug)]
    struct BadReplyUpstream {
        payload: Vec<u8>,
    }

    impl UpstreamTransport for BadReplyUpstream {
        fn exchange<'a>(&'a self, _query_wire: &'a [u8]) -> ExchangeFuture<'a> {
            let bytes = self.payload.clone();
            Box::pin(async move { Ok(bytes) })
        }
    }

    let engine = Arc::new(FilterEngineBuilder::new().build().unwrap());
    let q = build_query_packet(0x4321, "bad-reply.example.com", DnsRecordType::A).unwrap();

    // 1. Truncated 4-byte upstream response rejected & logged as Error
    let resolver_short = DnsResolver::new(
        Arc::clone(&engine),
        Arc::new(BadReplyUpstream {
            payload: vec![0x43, 0x21, 0x81, 0x80],
        }),
        ResolverConfig::default(),
    );
    assert!(matches!(
        resolver_short.resolve_wire(&q).await,
        Err(DnsError::MalformedPacket(_))
    ));
    assert_eq!(
        resolver_short.recent_logs(5)[0].outcome,
        QueryOutcome::Error
    );

    // 2. 12+ byte upstream reply with QR=0 (query bit, not response) rejected & logged as Error
    let resolver_qr0 = DnsResolver::new(
        engine,
        Arc::new(BadReplyUpstream { payload: q.clone() }),
        ResolverConfig::default(),
    );
    assert!(matches!(
        resolver_qr0.resolve_wire(&q).await,
        Err(DnsError::MalformedPacket(_))
    ));
    assert_eq!(resolver_qr0.recent_logs(5)[0].outcome, QueryOutcome::Error);
}

#[tokio::test]
async fn loopback_tls_dual_stack_ipv6_fallback_and_concurrent_pool_contention() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let (roots, acceptor) = make_test_tls_materials();

    // Bind an IPv6 loopback listener (skip only on kernels without IPv6 loopback).
    let Ok(v6_listener) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    let v6_addr = v6_listener.local_addr().unwrap();

    // Two closed IPv4 ports precede the live IPv6 `[::1]` fallback so we exercise both
    // multi-address (3-addr) fallback and IPv4 -> IPv6 dual-stack failover!
    let closed1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed1_addr = closed1.local_addr().unwrap();
    drop(closed1);
    let closed2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed2_addr = closed2.local_addr().unwrap();
    drop(closed2);

    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&accepted_conns);
    let server = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = v6_listener.accept().await else {
                break;
            };
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let mut len_buf = [0u8; 2];
                    if tls.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let qlen = usize::from(u16::from_be_bytes(len_buf));
                    let mut q = vec![0u8; qlen];
                    if tls.read_exact(&mut q).await.is_err() {
                        break;
                    }
                    // Slight stagger so all 8 concurrent tasks overlap on the TLS pool.
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let mut resp = q.clone();
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    let rlen = (resp.len() as u16).to_be_bytes();
                    if tls.write_all(&rlen).await.is_err()
                        || tls.write_all(&resp).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let upstream = Arc::new(NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Dot {
            server_name: "dns.test".to_owned(),
            addr: Some(closed1_addr),
            port: v6_addr.port(),
            fallback_addrs: vec![closed2_addr, v6_addr],
            bootstrap_resolvers: Vec::new(),
            cert_hashes: Vec::new(),
        },
        Duration::from_secs(3),
        roots,
        Duration::from_secs(30),
    ));

    // 1. First query fails over past two dead IPv4 endpoints onto live IPv6 `[::1]`
    let q0 = build_query_packet(0x7000, "v6-first.test", DnsRecordType::A).unwrap();
    let r0 = upstream
        .exchange(&q0)
        .await
        .expect("3-addr IPv4 -> IPv6 fallback must succeed");
    assert_eq!(&r0[..2], &0x7000u16.to_be_bytes());

    // 2. Burst 8 concurrent queries (exceeding MAX_POOLED_TLS_CONNECTIONS = 4)
    let mut tasks = Vec::new();
    for i in 0..8u16 {
        let up = Arc::clone(&upstream);
        tasks.push(tokio::spawn(async move {
            let txid = 0x7100 + i;
            let q = build_query_packet(txid, &format!("c{i}.v6.test"), DnsRecordType::A).unwrap();
            let r = up.exchange(&q).await.expect("concurrent DoT exchange");
            assert_eq!(&r[..2], &txid.to_be_bytes());
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    // 3. Subsequent burst of 4 sequential queries must reuse pooled IPv6 TLS connections (0 new dials)
    let conns_after_burst = accepted_conns.load(Ordering::SeqCst);
    for i in 0..4u16 {
        let txid = 0x7200 + i;
        let q = build_query_packet(txid, &format!("reuse{i}.v6.test"), DnsRecordType::A).unwrap();
        let r = upstream.exchange(&q).await.expect("pooled IPv6 reuse");
        assert_eq!(&r[..2], &txid.to_be_bytes());
    }
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        conns_after_burst,
        "sequential queries after concurrent burst must reuse pooled IPv6 TLS streams"
    );

    server.abort();
}

#[test]
fn cache_prune_expired_and_log_store_in_place_error_burst() {
    let base = Instant::now();
    let cache = DnsCache::new(16, Duration::from_secs(10), Duration::from_secs(60));
    cache.insert_at("expired.test", DnsRecordType::A, vec![1, 2, 3], 10, base);
    cache.insert_at("fresh.test", DnsRecordType::A, vec![4, 5, 6], 60, base);
    assert_eq!(cache.stats().entries, 2);

    let removed = cache.prune_expired_at(base + Duration::from_secs(20));
    assert_eq!(removed, 1);
    assert_eq!(cache.stats().entries, 1);
    assert!(
        cache
            .get_at(
                "fresh.test",
                DnsRecordType::A,
                base + Duration::from_secs(20)
            )
            .is_some()
    );

    let store = QueryLogStore::new(32);
    for dom in ["e1.test", "ok.test", "e2.test", "e3.test"] {
        let outcome = if dom.starts_with('e') {
            QueryOutcome::Error
        } else {
            QueryOutcome::Allowed
        };
        store.record(
            dom.to_owned(),
            DnsRecordType::A,
            outcome,
            None,
            None,
            None,
            10,
            false,
            "Cloudflare".to_owned(),
        );
    }
    let burst = store
        .check_error_burst_since(0, 12, 3)
        .expect("3 errors in window should trigger burst");
    assert_eq!(burst.0, 4);
    assert_eq!(burst.1, "e3.test");
    assert!(store.check_error_burst_since(burst.0, 12, 3).is_none());
}

#[cfg(feature = "doh-h2")]
#[tokio::test]
async fn loopback_tls_doh_http2_multiplexed_exchange() {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use tokio::net::TcpListener;

    let ca_cert = CertificateDer::from(TEST_CA_CERT_DER.to_vec());
    let leaf_cert = CertificateDer::from(TEST_LEAF_CERT_DER.to_vec());
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_PKCS8_DER.to_vec()));
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).unwrap();

    let mut server_cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert], leaf_key)
            .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&accepted_conns);

    let srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let mut body_stream = req.into_body();
                    let mut req_body = Vec::new();
                    while let Some(Ok(chunk)) = body_stream.data().await {
                        req_body.extend_from_slice(&chunk);
                        let _ = body_stream.flow_control().release_capacity(chunk.len());
                    }
                    let mut reply = req_body;
                    if reply.len() >= DNS_HEADER_LEN {
                        reply[2] = 0x81;
                        reply[3] = 0x80;
                    }
                    let resp = http::Response::builder()
                        .status(200)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(bytes::Bytes::from(reply), true);
                    }
                }
            });
        }
    });

    let upstream = NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Doh {
            url: format!("https://dns.test:{port}/dns-query"),
            server_name: "dns.test".to_owned(),
            bootstrap_ip: Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
            fallback_ips: Vec::new(),
            bootstrap_resolvers: Vec::new(),
            port,
            path: "/dns-query".to_owned(),
            cert_hashes: Vec::new(),
        },
        Duration::from_secs(3),
        roots,
        Duration::from_secs(30),
    );

    // Two sequential DoH queries must share a single multiplexed HTTP/2 connection!
    for txid in [0x8801u16, 0x8802u16] {
        let q = build_query_packet(txid, "h2.example.test", DnsRecordType::A).unwrap();
        let reply = upstream.exchange(&q).await.expect("DoH H2 exchange");
        assert_eq!(&reply[..2], &txid.to_be_bytes());
    }
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "HTTP/2 DoH must multiplex queries on a single TLS connection"
    );
    srv.abort();
}

#[cfg(feature = "doq")]
#[tokio::test]
async fn loopback_doq_rfc9250_zeroes_txid_and_restores_caller_txid() {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    let ca_cert = CertificateDer::from(TEST_CA_CERT_DER.to_vec());
    let leaf_cert = CertificateDer::from(TEST_LEAF_CERT_DER.to_vec());
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_PKCS8_DER.to_vec()));
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).unwrap();

    let mut tls_srv =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert], leaf_key)
            .unwrap();
    tls_srv.alpn_protocols = vec![b"doq".to_vec()];
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

    let endpoint =
        quinn::Endpoint::server(server_cfg, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let srv_addr = endpoint.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        if let Some(incoming) = endpoint.accept().await
            && let Ok(conn) = incoming.await
            && let Ok((mut send, mut recv)) = conn.accept_bi().await
        {
            let mut len_buf = [0u8; 2];
            recv.read_exact(&mut len_buf).await.unwrap();
            let qlen = usize::from(u16::from_be_bytes(len_buf));
            let mut q = vec![0u8; qlen];
            recv.read_exact(&mut q).await.unwrap();
            // RFC 9250 §4.2.1: verify client zeroed Message ID on the wire!
            assert_eq!(&q[..2], &[0, 0]);
            let mut reply = q;
            reply[2] = 0x81;
            reply[3] = 0x80;
            send.write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&reply).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        }
    });

    let upstream = NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Doq {
            server_name: "dns.test".to_owned(),
            addr: Some(srv_addr),
            port: srv_addr.port(),
            fallback_addrs: Vec::new(),
            bootstrap_resolvers: Vec::new(),
            cert_hashes: Vec::new(),
        },
        Duration::from_secs(3),
        roots,
        Duration::from_secs(30),
    );

    let q = build_query_packet(0x9a9b, "doq.example.test", DnsRecordType::A).unwrap();
    let reply = upstream.exchange(&q).await.expect("DoQ RFC 9250 exchange");
    assert_eq!(&reply[..2], &0x9a9bu16.to_be_bytes());
    let _ = srv.await;
}

#[test]
fn wire_extracts_a_and_aaaa_answers_with_compression_and_handles_edge_cases() {
    use std::net::IpAddr;

    let q = build_query_packet(0x4242, "www.example.test", DnsRecordType::A).unwrap();
    let q_end = q.len();

    // Build a realistic response containing:
    // 1. CNAME www.example.test -> alias.example.test (with compression pointer into QNAME suffix!)
    // 2. A (IN) 93.184.216.34 (owner points to CNAME RDATA offset)
    // 3. A (IN) 93.184.216.34 (duplicate to verify deduplication in extract_answer_ips)
    // 4. A (CH class=3) 10.0.0.1 (non-IN class must be ignored)
    // 5. AAAA (IN) 2606:2800:220:1:248:1893:25c8:1946
    let mut resp = Vec::new();
    resp.extend_from_slice(&0x4242u16.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&5u16.to_be_bytes()); // ANCOUNT=5
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&q[DNS_HEADER_LEN..q_end]);

    // Offset of "example.test" inside question: 12 + 4 ("www" = 1+3) = 16
    let suffix_ptr = 0xc000u16 | 16u16;

    // RR 1: CNAME -> alias.<ptr to example.test>
    resp.extend_from_slice(&[0xc0, 0x0c]);
    resp.extend_from_slice(&5u16.to_be_bytes()); // CNAME
    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
    resp.extend_from_slice(&300u32.to_be_bytes());
    let cname_rdata_len = 1 + 5 + 2; // "\x05alias" + 2-byte ptr
    resp.extend_from_slice(&(cname_rdata_len as u16).to_be_bytes());
    let cname_target_offset = resp.len() as u16;
    resp.push(5);
    resp.extend_from_slice(b"alias");
    resp.extend_from_slice(&suffix_ptr.to_be_bytes());

    let cname_owner_ptr = (0xc000u16 | cname_target_offset).to_be_bytes();
    let v4 = Ipv4Addr::new(93, 184, 216, 34);
    let v6: Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();

    // RR 2: A (IN)
    resp.extend_from_slice(&cname_owner_ptr);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&120u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&v4.octets());

    // RR 3: duplicate A (IN)
    resp.extend_from_slice(&cname_owner_ptr);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&v4.octets());

    // RR 4: non-IN class A (CH = 3) -> ignored
    resp.extend_from_slice(&cname_owner_ptr);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&3u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&[10, 0, 0, 1]);

    // RR 5: AAAA (IN)
    resp.extend_from_slice(&cname_owner_ptr);
    resp.extend_from_slice(&28u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&90u32.to_be_bytes());
    resp.extend_from_slice(&16u16.to_be_bytes());
    resp.extend_from_slice(&v6.octets());

    let parsed = parse_message(&resp).expect("parse mixed CNAME/A/AAAA response");
    assert_eq!(parsed.cname_targets, vec!["alias.example.test"]);
    assert_eq!(
        parsed.answer_ips,
        vec![IpAddr::V4(v4), IpAddr::V4(v4), IpAddr::V6(v6)]
    );
    assert_eq!(parsed.min_ttl, Some(60));

    let unique = extract_answer_ips(&resp).expect("extract unique answer IPs");
    assert_eq!(unique, vec![IpAddr::V4(v4), IpAddr::V6(v6)]);

    // Query (QR=0), NXDOMAIN (RCODE=3), REFUSED (RCODE=5), and NODATA return empty vec.
    assert!(extract_answer_ips(&q).unwrap().is_empty());
    let nx = synthesize_blocked_response(&q, BlockMode::NxDomain).unwrap();
    assert!(extract_answer_ips(&nx).unwrap().is_empty());
    let refused = synthesize_blocked_response(&q, BlockMode::Refused).unwrap();
    assert!(extract_answer_ips(&refused).unwrap().is_empty());
    let nodata = synthesize_dnsrewrite_response(&q, &DnsRewriteAction::Rcode(0), 60).unwrap();
    assert!(extract_answer_ips(&nodata).unwrap().is_empty());

    // Malformed A RDATA length (3 bytes instead of 4) must be rejected.
    let mut bad_a = Vec::new();
    bad_a.extend_from_slice(&0x1111u16.to_be_bytes());
    bad_a.extend_from_slice(&0x8180u16.to_be_bytes());
    bad_a.extend_from_slice(&1u16.to_be_bytes());
    bad_a.extend_from_slice(&1u16.to_be_bytes());
    bad_a.extend_from_slice(&0u16.to_be_bytes());
    bad_a.extend_from_slice(&0u16.to_be_bytes());
    bad_a.extend_from_slice(&q[DNS_HEADER_LEN..q_end]);
    bad_a.extend_from_slice(&[0xc0, 0x0c]);
    bad_a.extend_from_slice(&1u16.to_be_bytes());
    bad_a.extend_from_slice(&1u16.to_be_bytes());
    bad_a.extend_from_slice(&60u32.to_be_bytes());
    bad_a.extend_from_slice(&3u16.to_be_bytes());
    bad_a.extend_from_slice(&[1, 2, 3]);
    assert!(matches!(
        parse_message(&bad_a),
        Err(DnsError::MalformedPacket(_))
    ));

    // Malformed AAAA RDATA length (12 bytes instead of 16) must be rejected.
    let mut bad_aaaa = Vec::new();
    bad_aaaa.extend_from_slice(&0x1112u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&0x8180u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&1u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&1u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&0u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&0u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&q[DNS_HEADER_LEN..q_end]);
    bad_aaaa.extend_from_slice(&[0xc0, 0x0c]);
    bad_aaaa.extend_from_slice(&28u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&1u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&60u32.to_be_bytes());
    bad_aaaa.extend_from_slice(&12u16.to_be_bytes());
    bad_aaaa.extend_from_slice(&[0u8; 12]);
    assert!(matches!(
        parse_message(&bad_aaaa),
        Err(DnsError::MalformedPacket(_))
    ));
}

#[derive(Debug)]
struct DualStackMockUpstream {
    calls: AtomicUsize,
}

impl DualStackMockUpstream {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl UpstreamTransport for DualStackMockUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let parsed = parse_message(query_wire)?;
            let q = parsed
                .question
                .ok_or(DnsError::MalformedPacket("missing question"))?;
            let qbytes = &query_wire[DNS_HEADER_LEN..q.question_end_offset];

            if q.name == "fail.example.test" {
                return Err(DnsError::Upstream("simulated upstream failure".into()));
            }
            if q.name == "nx.example.test" {
                return synthesize_blocked_response_with_ttl(query_wire, BlockMode::NxDomain, 120);
            }

            let mut out = Vec::new();
            out.extend_from_slice(&parsed.header.id.to_be_bytes());
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());

            if q.name == "v4only.example.test" {
                if q.record_type == DnsRecordType::A {
                    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(qbytes);
                    out.extend_from_slice(&[0xc0, 0x0c]);
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&120u32.to_be_bytes());
                    out.extend_from_slice(&4u16.to_be_bytes());
                    out.extend_from_slice(&[198, 51, 100, 10]);
                    return Ok(out);
                }
                // NODATA for AAAA (triggers negative cache)
                return synthesize_dnsrewrite_response(
                    query_wire,
                    &DnsRewriteAction::Rcode(0),
                    120,
                );
            }

            if q.name == "cloaked.shop.test" {
                match q.record_type {
                    DnsRecordType::A => {
                        out.extend_from_slice(&2u16.to_be_bytes()); // CNAME + A
                        out.extend_from_slice(&0u16.to_be_bytes());
                        out.extend_from_slice(&0u16.to_be_bytes());
                        out.extend_from_slice(qbytes);
                        let mut cname_rdata = Vec::new();
                        encode_labels(&mut cname_rdata, "tracker.evil.test");
                        out.extend_from_slice(&[0xc0, 0x0c]);
                        out.extend_from_slice(&5u16.to_be_bytes());
                        out.extend_from_slice(&1u16.to_be_bytes());
                        out.extend_from_slice(&120u32.to_be_bytes());
                        out.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
                        out.extend_from_slice(&cname_rdata);

                        out.extend_from_slice(&[0xc0, 0x0c]);
                        out.extend_from_slice(&1u16.to_be_bytes());
                        out.extend_from_slice(&1u16.to_be_bytes());
                        out.extend_from_slice(&120u32.to_be_bytes());
                        out.extend_from_slice(&4u16.to_be_bytes());
                        out.extend_from_slice(&[203, 0, 113, 99]);
                        return Ok(out);
                    }
                    DnsRecordType::Aaaa => {
                        // Even if AAAA returns a real IPv6, A CNAME-block MUST block the host!
                        let v6: Ipv6Addr = "2001:db8::99".parse().unwrap();
                        out.extend_from_slice(&1u16.to_be_bytes());
                        out.extend_from_slice(&0u16.to_be_bytes());
                        out.extend_from_slice(&0u16.to_be_bytes());
                        out.extend_from_slice(qbytes);
                        out.extend_from_slice(&[0xc0, 0x0c]);
                        out.extend_from_slice(&28u16.to_be_bytes());
                        out.extend_from_slice(&1u16.to_be_bytes());
                        out.extend_from_slice(&120u32.to_be_bytes());
                        out.extend_from_slice(&16u16.to_be_bytes());
                        out.extend_from_slice(&v6.octets());
                        return Ok(out);
                    }
                    _ => {}
                }
            }

            // Default dual-stack host
            match q.record_type {
                DnsRecordType::A => {
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(qbytes);
                    out.extend_from_slice(&[0xc0, 0x0c]);
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&180u32.to_be_bytes());
                    out.extend_from_slice(&4u16.to_be_bytes());
                    out.extend_from_slice(&[93, 184, 216, 34]);
                }
                DnsRecordType::Aaaa => {
                    let v6: Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(qbytes);
                    out.extend_from_slice(&[0xc0, 0x0c]);
                    out.extend_from_slice(&28u16.to_be_bytes());
                    out.extend_from_slice(&1u16.to_be_bytes());
                    out.extend_from_slice(&180u32.to_be_bytes());
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&v6.octets());
                }
                _ => {
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(qbytes);
                }
            }
            Ok(out)
        })
    }
}

#[tokio::test]
async fn resolve_host_ips_enforces_rules_cname_uncloaking_cache_and_ipv6_policy() {
    use std::net::IpAddr;

    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "test-rules",
        "||ads.example.test^\n||tracker.evil.test^\n||198.51.100.77^\n",
    );
    let engine = Arc::new(builder.build().unwrap());
    let mock = Arc::new(DualStackMockUpstream::new());
    let resolver = DnsResolver::new(
        engine,
        Arc::clone(&mock) as Arc<dyn UpstreamTransport>,
        ResolverConfig::default(),
    );

    // 1. Allowed dual-stack host returns merged unique IPv4 + IPv6.
    let ips = resolver
        .resolve_host_ips("Allowed.Example.TEST.")
        .await
        .expect("allowed host resolves");
    assert_eq!(
        ips,
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
        ]
    );
    let calls_after_first = mock.calls();
    assert_eq!(calls_after_first, 2, "must issue one A and one AAAA query");

    // 2. Second lookup hits positive cache (0 additional upstream calls!).
    let cached_ips = resolver
        .resolve_host_ips("allowed.example.test")
        .await
        .expect("cached host resolves");
    assert_eq!(cached_ips, ips);
    assert_eq!(
        mock.calls(),
        calls_after_first,
        "second resolve_host_ips must hit cache"
    );

    // 3. IPv4-only host caches A positively and AAAA NODATA negatively.
    let v4_only = resolver
        .resolve_host_ips("v4only.example.test")
        .await
        .expect("v4-only host resolves");
    assert_eq!(v4_only, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
    let calls_after_v4 = mock.calls();
    let v4_only_again = resolver
        .resolve_host_ips("v4only.example.test")
        .await
        .expect("v4-only cache hit");
    assert_eq!(v4_only_again, v4_only);
    assert_eq!(
        mock.calls(),
        calls_after_v4,
        "positive A + negative AAAA cache must avoid upstream hits"
    );

    // 4. Blocked domain rule returns HostResolveError::Blocked even under NullIp mode (never 0.0.0.0!).
    let blocked_err = resolver
        .resolve_host_ips("sub.ads.example.test")
        .await
        .expect_err("blocked domain must error");
    assert!(blocked_err.is_blocked());
    assert!(matches!(
        blocked_err,
        HostResolveError::Blocked {
            ref domain,
            matched_rule: Some(_),
            list_id: Some(_),
            cname_target: None,
        } if domain == "sub.ads.example.test"
    ));
    assert_eq!(
        mock.calls(),
        calls_after_v4,
        "blocked domain must never reach upstream"
    );

    // 5. Blocked via CNAME uncloaking returns HostResolveError::Blocked with cname_target
    //    even when AAAA returned a real IPv6 address!
    let cname_err = resolver
        .resolve_host_ips("cloaked.shop.test")
        .await
        .expect_err("CNAME-cloaked domain must be blocked");
    assert!(cname_err.is_blocked());
    assert!(matches!(
        cname_err,
        HostResolveError::Blocked {
            ref domain,
            cname_target: Some(ref target),
            ..
        } if domain == "cloaked.shop.test" && target == "tracker.evil.test"
    ));

    // 6. Upstream failure vs NXDOMAIN vs invalid host produce distinct non-blocked errors.
    let fail_err = resolver
        .resolve_host_ips("fail.example.test")
        .await
        .expect_err("upstream failure must return LookupFailed");
    assert!(!fail_err.is_blocked());
    assert!(matches!(fail_err, HostResolveError::LookupFailed { .. }));

    let nx_err = resolver
        .resolve_host_ips("nx.example.test")
        .await
        .expect_err("NXDOMAIN must return NoAddresses");
    assert!(!nx_err.is_blocked());
    assert!(matches!(nx_err, HostResolveError::NoAddresses { .. }));

    assert!(matches!(
        resolver.resolve_host_ips("   ").await,
        Err(HostResolveError::InvalidHost(_))
    ));

    // 7. `block_ipv6 = true` skips AAAA and still resolves IPv4 without false blocking.
    resolver.update_config(|c| c.block_ipv6 = true);
    let calls_before_v6_block = mock.calls();
    let v4_res = resolver
        .resolve_host_ips("allowed.example.test")
        .await
        .expect("block_ipv6 must not falsely block A resolution");
    assert_eq!(v4_res, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    assert_eq!(
        mock.calls(),
        calls_before_v6_block + 1,
        "block_ipv6 must issue only the A query"
    );

    // 8. IP literals & RFC 6761 localhost: blocked public IP errors; localhost returns IPv4 only when block_ipv6=true.
    let blocked_ip = resolver
        .resolve_host_ips("198.51.100.77")
        .await
        .expect_err("blocked public IP literal must return Blocked");
    assert!(blocked_ip.is_blocked());
    assert_eq!(
        resolver.resolve_host_ips("localhost").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    resolver.update_config(|c| c.block_ipv6 = false);
    assert_eq!(
        resolver.resolve_host_ips("localhost").await.unwrap(),
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]
    );

    // 9. `$dnsrewrite` IP rule returns rewritten IP while RCODE(3) rewrite returns Blocked.
    resolver.set_dns_rewrites(vec![
        DnsRewriteRule {
            domain_suffix: "rewritten.example.test".to_owned(),
            record_type: None,
            action: DnsRewriteAction::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
            list_id: "rw".to_owned(),
            raw: "||rewritten.example.test^$dnsrewrite=203.0.113.55".to_owned(),
        },
        DnsRewriteRule {
            domain_suffix: "nxrewrite.example.test".to_owned(),
            record_type: None,
            action: DnsRewriteAction::Rcode(3),
            list_id: "rw".to_owned(),
            raw: "||nxrewrite.example.test^$dnsrewrite=NXDOMAIN".to_owned(),
        },
    ]);
    assert_eq!(
        resolver
            .resolve_host_ips("rewritten.example.test")
            .await
            .expect("IP dnsrewrite resolves to rewritten IP"),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]
    );
    assert!(
        resolver
            .resolve_host_ips("nxrewrite.example.test")
            .await
            .expect_err("NXDOMAIN dnsrewrite blocks host")
            .is_blocked()
    );
}

#[tokio::test]
async fn loopback_sdns_hostname_only_non_default_port_and_cert_pinning() {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    // 1. Start a loopback UDP bootstrap DNS server that resolves "dns.test" -> 127.0.0.1.
    let bootstrap_sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let bootstrap_addr = bootstrap_sock.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = bootstrap_sock.recv_from(&mut buf).await {
            if let Ok(parsed) = parse_message(&buf[..n])
                && let Some(q) = parsed.question
            {
                let qbytes = &buf[DNS_HEADER_LEN..q.question_end_offset];
                if q.name == "dns.test" && q.record_type == DnsRecordType::A {
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&parsed.header.id.to_be_bytes());
                    reply.extend_from_slice(&0x8180u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                    reply.extend_from_slice(qbytes);
                    reply.extend_from_slice(&[0xc0, 0x0c]);
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&60u32.to_be_bytes());
                    reply.extend_from_slice(&4u16.to_be_bytes());
                    reply.extend_from_slice(&[127, 0, 0, 1]);
                    let _ = bootstrap_sock.send_to(&reply, peer).await;
                } else if let Ok(nodata) =
                    synthesize_dnsrewrite_response(&buf[..n], &DnsRewriteAction::Rcode(0), 60)
                {
                    let _ = bootstrap_sock.send_to(&nodata, peer).await;
                }
            }
        }
    });

    // 2. Start a loopback DoT server on a non-default ephemeral port with TEST_LEAF_CERT_DER.
    let ca_cert = CertificateDer::from(TEST_CA_CERT_DER.to_vec());
    let leaf_cert = CertificateDer::from(TEST_LEAF_CERT_DER.to_vec());
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_PKCS8_DER.to_vec()));
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).unwrap();

    let mut tls_srv =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert], leaf_key)
            .unwrap();
    tls_srv.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_srv));

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let dot_port = listener.local_addr().unwrap().port();
    let dot_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut len_buf = [0u8; 2];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                let mut q = vec![0u8; qlen];
                if tls.read_exact(&mut q).await.is_err() {
                    return;
                }
                let mut reply = q;
                reply[2] = 0x81;
                reply[3] = 0x80;
                let _ = tls.write_all(&(reply.len() as u16).to_be_bytes()).await;
                let _ = tls.write_all(&reply).await;
                let _ = tls.flush().await;
            });
        }
    });

    let leaf_tbs_pin = cert_tbs_sha256(TEST_LEAF_CERT_DER).expect("extract leaf TBS SHA-256");

    let build_dot_stamp = |pin: [u8; 32]| -> String {
        let mut raw = vec![0x03u8]; // DoT
        raw.extend_from_slice(&0x07u64.to_le_bytes());
        let addr_str = format!(":{dot_port}"); // hostname-only + non-default port!
        raw.push(addr_str.len() as u8);
        raw.extend_from_slice(addr_str.as_bytes());
        raw.push(32); // 1 hash of 32 bytes
        raw.extend_from_slice(&pin);
        let host = b"dns.test";
        raw.push(host.len() as u8);
        raw.extend_from_slice(host);
        let boot = bootstrap_addr.to_string();
        raw.push(boot.len() as u8);
        raw.extend_from_slice(boot.as_bytes());
        format!(
            "sdns://{}",
            crate::stamp::tests::encode_base64url_nopad(&raw)
        )
    };

    // 3. Valid hostname-only + non-default port + matching TBS SHA-256 pin succeeds end-to-end!
    let valid_proto = DnsStamp::parse(&build_dot_stamp(leaf_tbs_pin))
        .expect("parse pinned hostname-only DoT stamp")
        .to_upstream_protocol(&[])
        .expect("convert pinned hostname-only DoT stamp");
    assert!(valid_proto.socket_addrs().is_empty());
    assert_eq!(valid_proto.port(), Some(dot_port));
    assert_eq!(valid_proto.cert_hashes(), &[leaf_tbs_pin]);

    let pinned_up = NetworkUpstream::with_custom_root_store(
        valid_proto,
        Duration::from_secs(3),
        roots.clone(),
        Duration::from_secs(30),
    );
    let q = build_query_packet(0x5a5b, "pinned.example.test", DnsRecordType::A).unwrap();
    let reply = pinned_up
        .exchange(&q)
        .await
        .expect("hostname-only pinned DoT stamp must resolve via bootstrap and pass pin check");
    assert_eq!(&reply[..2], &0x5a5bu16.to_be_bytes());

    // 4. Mismatched TBS SHA-256 pin MUST be rejected during TLS handshake!
    let bad_pin = [0xaau8; 32];
    let bad_proto = DnsStamp::parse(&build_dot_stamp(bad_pin))
        .unwrap()
        .to_upstream_protocol(&[])
        .unwrap();
    let bad_up = NetworkUpstream::with_custom_root_store(
        bad_proto,
        Duration::from_secs(3),
        roots,
        Duration::from_secs(30),
    );
    let err = bad_up
        .exchange(&q)
        .await
        .expect_err("mismatched sdns:// certificate pin must fail TLS handshake");
    assert!(
        err.to_string().contains("TLS handshake failed"),
        "expected TLS handshake pin failure, got: {err}"
    );

    dot_task.abort();
    bootstrap_task.abort();
}

#[cfg(feature = "doq")]
#[tokio::test]
async fn loopback_doq_connection_pool_reuse_stale_recovery_and_cert_pinning() {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    let ca_cert = CertificateDer::from(TEST_CA_CERT_DER.to_vec());
    let leaf_cert = CertificateDer::from(TEST_LEAF_CERT_DER.to_vec());
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY_PKCS8_DER.to_vec()));
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).unwrap();

    let mut tls_srv =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert], leaf_key)
            .unwrap();
    tls_srv.alpn_protocols = vec![b"doq".to_vec()];
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

    let endpoint =
        quinn::Endpoint::server(server_cfg, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let srv_addr = endpoint.local_addr().unwrap();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let accepted_clone = Arc::clone(&accepted_conns);

    let srv = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn_num = accepted_clone.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let mut served = 0usize;
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    served += 1;
                    let close_after = conn_num == 1 && served == 6;
                    let conn_for_close = conn.clone();
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0u8; qlen];
                        if recv.read_exact(&mut q).await.is_err() {
                            return;
                        }
                        assert_eq!(&q[..2], &[0, 0], "DoQ must zero DNS Message ID on wire");
                        let mut reply = q;
                        reply[2] = 0x81;
                        reply[3] = 0x80;
                        let _ = send.write_all(&(reply.len() as u16).to_be_bytes()).await;
                        let _ = send.write_all(&reply).await;
                        let _ = send.finish();
                        let _ = send.stopped().await;
                        if close_after {
                            conn_for_close.close(0u32.into(), b"server-reset");
                        }
                    });
                }
            });
        }
    });

    let leaf_pin = cert_tbs_sha256(TEST_LEAF_CERT_DER).expect("leaf TBS SHA-256");
    let upstream = Arc::new(NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Doq {
            server_name: "dns.test".to_owned(),
            addr: Some(srv_addr),
            port: srv_addr.port(),
            fallback_addrs: Vec::new(),
            bootstrap_resolvers: Vec::new(),
            cert_hashes: vec![leaf_pin],
        },
        Duration::from_secs(3),
        roots.clone(),
        Duration::from_millis(80),
    ));

    // 1. Two sequential queries reuse a single QUIC connection (conn #1).
    for txid in [0xa101u16, 0xa102u16] {
        let q = build_query_packet(txid, "doq-seq.example.test", DnsRecordType::A).unwrap();
        let reply = upstream.exchange(&q).await.expect("sequential DoQ query");
        assert_eq!(&reply[..2], &txid.to_be_bytes());
    }
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "sequential DoQ queries must reuse the pooled QUIC connection"
    );

    // 2. Four concurrent queries multiplex on that same QUIC connection (still conn #1!).
    let mut tasks = Vec::new();
    for txid in 0xa201u16..=0xa204u16 {
        let up = Arc::clone(&upstream);
        tasks.push(tokio::spawn(async move {
            let q = build_query_packet(txid, "doq-conc.example.test", DnsRecordType::A).unwrap();
            let reply = up.exchange(&q).await.expect("concurrent DoQ query");
            assert_eq!(&reply[..2], &txid.to_be_bytes());
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "concurrent DoQ queries must multiplex over the single pooled QUIC connection"
    );

    // 3. Server closed conn #1 right after stream #6 -> next query transparently reconnects (conn #2).
    tokio::time::sleep(Duration::from_millis(25)).await;
    let q7 = build_query_packet(0xa301, "doq-reconnect.example.test", DnsRecordType::A).unwrap();
    let r7 = upstream
        .exchange(&q7)
        .await
        .expect("DoQ must recover cleanly from closed pooled connection");
    assert_eq!(&r7[..2], &0xa301u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

    // 4. Wait past pool idle timeout (80ms) -> evicts stale session and opens conn #3.
    tokio::time::sleep(Duration::from_millis(110)).await;
    let q8 = build_query_packet(0xa401, "doq-idle.example.test", DnsRecordType::A).unwrap();
    let r8 = upstream
        .exchange(&q8)
        .await
        .expect("DoQ must reconnect cleanly after pool idle expiry");
    assert_eq!(&r8[..2], &0xa401u16.to_be_bytes());
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 3);

    // 5. DoQ certificate pin mismatch fails handshake.
    let wrong_pin_up = NetworkUpstream::with_custom_root_store(
        UpstreamProtocol::Doq {
            server_name: "dns.test".to_owned(),
            addr: Some(srv_addr),
            port: srv_addr.port(),
            fallback_addrs: Vec::new(),
            bootstrap_resolvers: Vec::new(),
            cert_hashes: vec![[0x55u8; 32]],
        },
        Duration::from_secs(3),
        roots,
        Duration::from_secs(30),
    );
    let q_bad = build_query_packet(0xa501, "doq-badpin.example.test", DnsRecordType::A).unwrap();
    assert!(
        wrong_pin_up.exchange(&q_bad).await.is_err(),
        "DoQ must reject server when sdns:// TBS SHA-256 pin does not match"
    );

    srv.abort();
}
