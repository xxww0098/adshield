//! End-to-end DNS wire, live UDP proxy, IPv4/IPv6 TUN, CNAME & RFC 9460 HTTPS AliasMode
//! uncloaking, and live AliDNS DoH interception tests for Hongguo Short Drama (红果短视频)
//! and 10 other major video streaming platforms.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use adshield_dns::{
    BlockMode, DNS_HEADER_LEN, DNS_PORT, DnsError, DnsResolver, ExchangeFuture, LocalDnsServer,
    NetworkUpstream, QueryOutcome, ResolverConfig, UpstreamTransport, build_ipv4_udp_packet,
    build_ipv6_udp_packet, build_query_packet, internet_checksum, parse_message,
    parse_tun_udp_packet, upstream_preset_by_id,
};
use adshield_filter::{
    BUILTIN_PRESETS, DnsRecordType, FilterEngine, FilterEngineBuilder, GithubMirrorMode,
    MAX_SUBSCRIPTION_PAYLOAD_BYTES, SAFARI_MAX_RULES, SmartChannelRanker, VIDEO_PLATFORM_SUITES,
    VideoProbeKind, export_safari_content_blocker_json, is_github_subscription_url, preset_by_id,
    resolve_subscription_fetch_urls, run_video_shield_audit, validate_subscription_payload,
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

/// Mock upstream capable of returning A/AAAA records, multi-hop CNAME chains,
/// or RFC 9460 HTTPS AliasMode / ServiceMode answers.
#[derive(Debug)]
struct VideoMockUpstream {
    calls: AtomicUsize,
    answer_v4: Ipv4Addr,
    answer_v6: Ipv6Addr,
    cname_chain: Vec<String>,
    https_target: Option<(u16, String)>,
}

impl VideoMockUpstream {
    fn plain(answer_v4: Ipv4Addr) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            answer_v4,
            answer_v6: Ipv6Addr::new(0x2408, 0x8756, 0, 0, 0, 0, 0, 0x1001),
            cname_chain: Vec::new(),
            https_target: None,
        }
    }

    fn with_cname_chain(answer_v4: Ipv4Addr, chain: &[&str]) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            answer_v4,
            answer_v6: Ipv6Addr::new(0x2408, 0x8756, 0, 0, 0, 0, 0, 0x1001),
            cname_chain: chain.iter().map(|s| (*s).to_owned()).collect(),
            https_target: None,
        }
    }

    fn with_https_target(priority: u16, target: &str) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            answer_v4: Ipv4Addr::new(120, 39, 195, 25),
            answer_v6: Ipv6Addr::new(0x2408, 0x8756, 0, 0, 0, 0, 0, 0x1001),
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

impl UpstreamTransport for VideoMockUpstream {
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
                // Optional minimal SvcParam ALPN (`h2`) for ServiceMode records
                if *prio > 0 {
                    rdata.extend_from_slice(&1u16.to_be_bytes()); // key=alpn
                    rdata.extend_from_slice(&3u16.to_be_bytes()); // len=3
                    rdata.push(2);
                    rdata.extend_from_slice(b"h2");
                }
                answers.extend_from_slice(&[0xc0, 0x0c]);
                answers.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
                answers.extend_from_slice(&1u16.to_be_bytes()); // IN
                answers.extend_from_slice(&120u32.to_be_bytes());
                answers.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                answers.extend_from_slice(&rdata);
                ancount = 1;
            } else {
                for cname in &self.cname_chain {
                    let mut rdata = Vec::new();
                    encode_uncompressed_name(&mut rdata, cname);
                    answers.extend_from_slice(&[0xc0, 0x0c]);
                    answers.extend_from_slice(&5u16.to_be_bytes()); // CNAME
                    answers.extend_from_slice(&1u16.to_be_bytes()); // IN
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
                        rdata.push(0); // root TargetName `.`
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

#[tokio::test]
async fn live_udp_proxy_blocks_hongguo_and_all_video_platforms_while_preserving_playback() {
    let engine = Arc::new(FilterEngine::with_builtin_defaults());
    let upstream_ip = Ipv4Addr::new(120, 39, 195, 25);
    let mock = Arc::new(VideoMockUpstream::plain(upstream_ip));
    let resolver = Arc::new(DnsResolver::new(
        Arc::clone(&engine),
        mock.clone(),
        ResolverConfig::default(),
    ));

    let server =
        LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&resolver))
            .await
            .expect("start local UDP DNS proxy");
    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");

    let mut txid = 0x1000u16;
    let mut blocked_count = 0usize;
    let mut allowed_count = 0usize;

    for suite in VIDEO_PLATFORM_SUITES {
        for case in suite.cases {
            let VideoProbeKind::Dns(rtype) = case.kind else {
                continue;
            };
            txid = txid.wrapping_add(1);
            let before_calls = mock.call_count();
            let reply = udp_query(&client, server.local_addr(), txid, case.target, rtype).await;
            let parsed = parse_message(&reply).expect("valid DNS reply");
            assert_eq!(parsed.header.id, txid, "TXID mismatch for {}", case.target);
            assert!(parsed.header.is_response());

            if case.expected_blocked {
                blocked_count += 1;
                assert_eq!(
                    mock.call_count(),
                    before_calls,
                    "blocked video ad `{}` ({}) leaked to upstream!",
                    case.target,
                    suite.id
                );
                assert_eq!(parsed.header.rcode(), 0);
                match rtype {
                    DnsRecordType::A => {
                        assert_eq!(parsed.header.ancount, 1);
                        assert_eq!(
                            &reply[reply.len() - 4..],
                            &[0, 0, 0, 0],
                            "expected 0.0.0.0 for blocked A `{}`",
                            case.target
                        );
                    }
                    DnsRecordType::Aaaa => {
                        assert_eq!(parsed.header.ancount, 1);
                        assert_eq!(
                            &reply[reply.len() - 16..],
                            &[0u8; 16],
                            "expected :: for blocked AAAA `{}`",
                            case.target
                        );
                    }
                    DnsRecordType::Https | DnsRecordType::Svcb => {
                        assert_eq!(
                            parsed.header.ancount, 0,
                            "expected empty NODATA for blocked HTTPS `{}`",
                            case.target
                        );
                    }
                    _ => {}
                }
            } else {
                allowed_count += 1;
                assert_eq!(
                    mock.call_count(),
                    before_calls + 1,
                    "legitimate playback host `{}` ({}) was wrongly blocked!",
                    case.target,
                    suite.id
                );
                assert_eq!(parsed.header.rcode(), 0);
                assert_eq!(parsed.header.ancount, 1);
                if rtype == DnsRecordType::A {
                    assert_eq!(&reply[reply.len() - 4..], &upstream_ip.octets());
                }
            }
        }
    }

    assert!(blocked_count >= 55);
    assert!(allowed_count >= 25);

    // Repeat query for Hongguo VOD CDN must hit local DNS cache with rewritten TXID
    let calls_before_cache = mock.call_count();
    let cached_reply = udp_query(
        &client,
        server.local_addr(),
        0xCAFE,
        "v3-novelapp.fqnovelvod.com",
        DnsRecordType::A,
    )
    .await;
    let parsed_cached = parse_message(&cached_reply).expect("cached reply");
    assert_eq!(parsed_cached.header.id, 0xCAFE);
    assert_eq!(mock.call_count(), calls_before_cache);

    // Verify NXDOMAIN and REFUSED block modes on Hongguo ad domain
    resolver.update_config(|cfg| cfg.block_mode = BlockMode::NxDomain);
    let nx_reply = udp_query(
        &client,
        server.local_addr(),
        0xBEE1,
        "p3-ad-sign.byteimg.com",
        DnsRecordType::A,
    )
    .await;
    let parsed_nx = parse_message(&nx_reply).expect("nx reply");
    assert_eq!(parsed_nx.header.rcode(), 3);
    assert_eq!(parsed_nx.header.ancount, 0);

    resolver.update_config(|cfg| cfg.block_mode = BlockMode::Refused);
    let ref_reply = udp_query(
        &client,
        server.local_addr(),
        0xBEE2,
        "api-access.pangolin-sdk-toutiao.com",
        DnsRecordType::A,
    )
    .await;
    let parsed_ref = parse_message(&ref_reply).expect("refused reply");
    assert_eq!(parsed_ref.header.rcode(), 5);
    assert_eq!(parsed_ref.header.ancount, 0);

    server.stop().await;
}

#[tokio::test]
async fn tun_ipv4_ipv6_intercepts_hongguo_packets_and_uncloaks_cname_and_https_alias_records() {
    let engine = Arc::new(FilterEngine::with_builtin_defaults());

    // 1. Multi-hop ByteDance VOD Ad CNAME chain over IPv4 TUN
    let cname_upstream = Arc::new(VideoMockUpstream::with_cname_chain(
        Ipv4Addr::new(111, 0, 253, 169),
        &[
            "drama-cdn.bytedns1.com",
            "drama-cdn.volcgslb.com",
            "zx-vodad-all.volcgtm.com",
        ],
    ));
    let resolver = DnsResolver::new(
        Arc::clone(&engine),
        cname_upstream,
        ResolverConfig::default(),
    );

    let cloaked_q =
        build_query_packet(0x4101, "firstparty-video.example.test", DnsRecordType::A).unwrap();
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
        &[0, 0, 0, 0],
        "multi-hop CNAME to zx-vodad-all.volcgtm.com must be uncloaked & blocked"
    );
    let last_log = resolver.recent_logs(1).pop().expect("log entry");
    assert_eq!(last_log.outcome, QueryOutcome::CnameBlocked);
    assert_eq!(
        last_log.cname_target.as_deref(),
        Some("zx-vodad-all.volcgtm.com")
    );

    // 2. Direct Hongguo ad block over IPv6 TUN (Android / iOS dual-stack mobile VPN)
    let v6_ad_q =
        build_query_packet(0x4102, "ads5-normal-hl.zijieapi.com", DnsRecordType::Aaaa).unwrap();
    let v6_tun_pkt = build_ipv6_udp_packet(
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2),
        53000,
        DNS_PORT,
        &v6_ad_q,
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
        &[0u8; 16],
        "IPv6 TUN Hongguo ad query must synthesize ::"
    );

    // 3. RFC 9460 HTTPS (Type 65) AliasMode uncloaking (iOS / TTNet / Cronet QUIC ad alias!)
    let https_alias_upstream = Arc::new(VideoMockUpstream::with_https_target(
        0, // AliasMode
        "apigw-cupid.iqiyi.com",
    ));
    resolver.replace_upstream("Mock HTTPS Alias".to_owned(), https_alias_upstream);
    let https_alias_q =
        build_query_packet(0x4103, "quic-ad-alias.example.test", DnsRecordType::Https).unwrap();
    let resolved_alias = resolver
        .resolve_wire(&https_alias_q)
        .await
        .expect("https alias resolve");
    assert_eq!(resolved_alias.entry.outcome, QueryOutcome::CnameBlocked);
    assert_eq!(
        resolved_alias.entry.cname_target.as_deref(),
        Some("apigw-cupid.iqiyi.com")
    );
    let parsed_alias_resp = parse_message(&resolved_alias.wire).expect("parse blocked https");
    assert_eq!(parsed_alias_resp.header.ancount, 0);

    // 4. RFC 9460 HTTPS (Type 65) ServiceMode with root `.` TargetName MUST remain allowed!
    let https_root_upstream = Arc::new(VideoMockUpstream::with_https_target(1, "."));
    resolver.replace_upstream("Mock HTTPS Service".to_owned(), https_root_upstream);
    let https_ok_q =
        build_query_packet(0x4104, "reading.snssdk.com", DnsRecordType::Https).unwrap();
    let resolved_ok = resolver
        .resolve_wire(&https_ok_q)
        .await
        .expect("https service mode resolve");
    assert_eq!(resolved_ok.entry.outcome, QueryOutcome::Allowed);
    assert_eq!(resolved_ok.entry.cname_target, None);

    // 5. Malformed RFC 9460 HTTPS RDATA (truncated or containing illegal compression pointer) is rejected safely
    let mut bad_https =
        build_query_packet(0x4105, "bad-https.example.test", DnsRecordType::Https).unwrap();
    bad_https[2] = 0x81;
    bad_https[3] = 0x80;
    bad_https[7] = 1; // ANCOUNT = 1
    bad_https.extend_from_slice(&[0xc0, 0x0c]);
    bad_https.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
    bad_https.extend_from_slice(&1u16.to_be_bytes());
    bad_https.extend_from_slice(&60u32.to_be_bytes());
    bad_https.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4: prio(2) + compression ptr(2)
    bad_https.extend_from_slice(&0u16.to_be_bytes()); // SvcPriority = 0
    bad_https.extend_from_slice(&[0xc0, 0x0c]); // Forbidden compression pointer in SVCB/HTTPS TargetName!
    assert!(matches!(
        parse_message(&bad_https),
        Err(DnsError::MalformedPacket(_))
    ));
}

/// Extracts all IPv4 (`A`) addresses from the RFC 1035 Answer section of a DNS wire reply,
/// ignoring Authority and Additional (e.g. EDNS0 OPT) trailing sections.
fn extract_answer_ipv4s(packet: &[u8]) -> Vec<Ipv4Addr> {
    let parsed = parse_message(packet).expect("valid DNS reply");
    let Some(q) = parsed.question else {
        return Vec::new();
    };
    let mut offset = q.question_end_offset;
    let mut ips = Vec::new();
    for _ in 0..parsed.header.ancount {
        // Skip RR NAME (labels or 2-byte compression pointer)
        loop {
            assert!(offset < packet.len(), "truncated RR name");
            let len = packet[offset];
            if len == 0 {
                offset += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                offset += 2;
                break;
            }
            offset += 1 + usize::from(len);
        }
        assert!(offset + 10 <= packet.len(), "truncated RR header");
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]));
        let rdata_start = offset + 10;
        let rdata_end = rdata_start + rdlen;
        assert!(rdata_end <= packet.len(), "truncated RR rdata");
        if rtype == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            ));
        }
        offset = rdata_end;
    }
    ips
}

/// REAL LIVE NETWORK INTERCEPTION TEST against AliDNS DoH (`https://dns.alidns.com/dns-query`).
///
/// Run explicitly with:
/// `cargo test -p adshield-dns --test video_dns_interception -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live internet access to AliDNS DoH"]
async fn live_network_alidns_doh_interception_test_hongguo_and_video_platforms() {
    let engine = Arc::new(FilterEngine::with_builtin_defaults());
    let alidns = upstream_preset_by_id("alidns-doh").expect("alidns-doh preset");
    let upstream = Arc::new(NetworkUpstream::new(alidns.to_protocol()));
    let resolver = Arc::new(DnsResolver::new(
        Arc::clone(&engine),
        upstream,
        ResolverConfig {
            upstream_label: alidns.name.to_owned(),
            ..ResolverConfig::default()
        },
    ));

    let server =
        LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&resolver))
            .await
            .expect("start live UDP proxy");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");

    // 1. REAL Hongguo Short Drama & multi-platform ad domains -> MUST be blocked locally (0.0.0.0)
    let live_ad_domains = [
        // Hongguo Short Drama (红果短视频) Pangle / GroMore / ByteImg / ZijieAPI / HTTPDNS / Waterfall SDKs
        "api-access.pangolin-sdk-toutiao.com",
        "api-access.pangolin-sdk-toutiao2.com",
        "gromore.pangolin-sdk-toutiao.com",
        "sf3-fe-tos.pglstatp-toutiao.com",
        "v3-be-pack.pglstatp-toutiao.com",
        "p3-ad-sign.byteimg.com",
        "p26-ad-sign.byteimg.com",
        "p3-ad-sign.douyinpic.com",
        "v3-ad.bytecdn.cn",
        "ads3-normal.zijieapi.com",
        "ads3-normal-lq.zijieapi.com",
        "ads5-normal-hl.zijieapi.com",
        "mon11-misc-lq.fqnovel.com",
        "dig.bdurl.net",
        "applog.zijieapi.com",
        "apmplus.volces.com",
        "pangolin.snssdk.com",
        "toblog.ctobsnssdk.com",
        "mi.gdt.qq.com",
        "adsmind.ugdtimg.com",
        "adsmind.gdtimg.com",
        "open.e.kuaishou.com",
        "open.e.kuaishou.cn",
        "p1-ad.adukwai.com",
        "tx-ad.a.yximgs.com",
        "v1-ad.video.yximgs.com",
        "mobads.baidu.com",
        "adservice.sigmob.cn",
        "sdk.beizi.biz",
        "net.rayjump.com",
        "api.anythinktech.com",
        "api.toponadss.com",
        "config.tradplusad.com",
        "adx.toutiao.com",
        "union.baidu.com",
        "dup.baidustatic.com",
        "cpro.baidustatic.com",
        "httpdns.baidu.com",
        "httpsdns.baidu.com",
        "httpdns.baidubce.com",
        // Major CN & Global Video Platforms
        "cm.bilibili.com",
        "httpdns.bilivideo.com",
        "lives.l.qq.com",
        "livep.l.qq.com",
        "livec.l.qq.com",
        "c.l.qq.com",
        "vd6.l.qq.com",
        "mcgi.v.qq.com",
        "ad.qq.com",
        "t7z.cupid.iqiyi.com",
        "doh.iqiyi.com",
        "valf.atm.youku.com",
        "ykad-gateway.youku.com",
        "adx.youku.com",
        "mobile.da.mgtv.com",
        "googleads.g.doubleclick.net",
        "imasdk.googleapis.com",
        "ads-sg.tiktok.com",
        "spade.twitch.tv",
    ];

    let mut txid = 0x7000u16;
    for domain in live_ad_domains {
        txid = txid.wrapping_add(1);
        let reply = udp_query(&client, server.local_addr(), txid, domain, DnsRecordType::A).await;
        let parsed = parse_message(&reply).expect("valid blocked reply");
        let ips = extract_answer_ipv4s(&reply);
        assert_eq!(parsed.header.id, txid);
        assert_eq!(parsed.header.rcode(), 0);
        assert_eq!(
            ips,
            vec![Ipv4Addr::UNSPECIFIED],
            "LIVE TEST: ad domain `{domain}` was NOT blocked with 0.0.0.0! got {ips:?}"
        );
        let log = resolver.recent_logs(1).pop().expect("log");
        assert_eq!(log.outcome, QueryOutcome::Blocked, "domain `{domain}`");
    }

    // Verify AAAA (::) and HTTPS (empty NODATA) local blocking for Hongguo Short Drama ads
    for (domain, rtype) in [
        ("p3-ad-sign.byteimg.com", DnsRecordType::Aaaa),
        ("ads3-normal.zijieapi.com", DnsRecordType::Https),
        ("dig.bdurl.net", DnsRecordType::Https),
        ("httpdns.bilivideo.com", DnsRecordType::Aaaa),
        ("httpsdns.baidu.com", DnsRecordType::Https),
    ] {
        txid = txid.wrapping_add(1);
        let reply = udp_query(&client, server.local_addr(), txid, domain, rtype).await;
        let parsed = parse_message(&reply).expect("valid blocked reply");
        assert_eq!(parsed.header.id, txid);
        assert_eq!(parsed.header.rcode(), 0);
        match rtype {
            DnsRecordType::Aaaa => {
                assert_eq!(parsed.header.ancount, 1);
                assert_eq!(&reply[reply.len() - 16..], &[0u8; 16]);
            }
            DnsRecordType::Https => {
                assert_eq!(parsed.header.ancount, 0);
            }
            _ => unreachable!(),
        }
    }

    // 2. REAL Hongguo Short Drama & video platform playback/API domains -> MUST resolve LIVE via AliDNS DoH!
    let live_playback_domains = [
        // Hongguo Short Drama (红果短视频) playback & drama APIs
        "reading.snssdk.com",
        "api5-normal-sinfonlineb.fqnovel.com",
        "api5-normal-hl.fqnovel.com",
        "v3-novelapp.fqnovelvod.com",
        "v6-novelapp.fqnovelvod.com",
        "p3-novel.byteimg.com",
        "p3-reading-sign.fqnovelpic.com",
        // Other video platforms (including scoped Douyin/Bilibili/Youku playback CDNs)
        "aweme.snssdk.com",
        "v26-web.douyinvod.com",
        "p3-pc-sign.douyinpic.com",
        "p3-sign.douyinpic.com",
        "v2.kwaicdn.com",
        "api.bilibili.com",
        "upos-sz-mirrorcos.bilivideo.com",
        "v.qq.com",
        "www.iqiyi.com",
        "v.youku.com",
        "ups.youku.com",
        "www.mgtv.com",
    ];

    for domain in live_playback_domains {
        txid = txid.wrapping_add(1);
        let reply = udp_query(&client, server.local_addr(), txid, domain, DnsRecordType::A).await;
        let parsed = parse_message(&reply).expect("valid live reply");
        let ips = extract_answer_ipv4s(&reply);
        assert_eq!(parsed.header.id, txid);
        assert_eq!(
            parsed.header.rcode(),
            0,
            "LIVE TEST: playback domain `{domain}` failed with RCODE {}",
            parsed.header.rcode()
        );
        assert!(
            !ips.is_empty() && ips.iter().all(|ip| !ip.is_unspecified()),
            "LIVE TEST: playback domain `{domain}` did not resolve to real non-zero IPv4s: {ips:?}"
        );
        let log = resolver.recent_logs(1).pop().expect("log");
        assert_eq!(
            log.outcome,
            QueryOutcome::Allowed,
            "LIVE TEST: playback domain `{domain}` was blocked (rule={:?}, cname={:?})",
            log.matched_rule,
            log.cname_target
        );
        eprintln!(
            "[LIVE ALLOWED] {domain:38} -> {:?} ({} µs via {})",
            ips[0], log.latency_us, log.upstream_label
        );
    }

    let stats = resolver.traffic_stats();
    assert_eq!(stats.blocked_queries, live_ad_domains.len() as u64 + 5);
    assert_eq!(stats.allowed_queries, live_playback_domains.len() as u64);
    eprintln!(
        "[LIVE SUMMARY] {} ad queries blocked locally (0.0.0.0/::/NODATA), {} video playback domains resolved live via AliDNS DoH!",
        stats.blocked_queries, stats.allowed_queries
    );

    server.stop().await;
}

/// REAL LIVE NETWORK CNAME UNCLOAKING TEST via AliDNS DoH (`223.5.5.5:443`).
///
/// Uses an engine loaded ONLY with `CNAME_TRACKERS_BUNDLED` (so the queried first-party ad
/// domains are NOT directly blocked), forcing every query over real TLS to AliDNS DoH,
/// inspecting real production CNAME chains, and verifying CNAME uncloaking blocks them while
/// preserving real video playback domains!
///
/// Run explicitly with:
/// `cargo test -p adshield-dns --test video_dns_interception -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live internet access to AliDNS DoH"]
async fn live_network_alidns_doh_real_cname_uncloaking_video_ads() {
    let cname_preset = preset_by_id("cname-trackers").expect("cname-trackers preset");
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(cname_preset.id, cname_preset.bundled_rules);
    let engine = Arc::new(builder.build().expect("compile cname-only engine"));

    let alidns = upstream_preset_by_id("alidns-doh").expect("alidns-doh preset");
    let upstream = Arc::new(NetworkUpstream::new(alidns.to_protocol()));
    let resolver = Arc::new(DnsResolver::new(
        engine,
        upstream,
        ResolverConfig {
            upstream_label: alidns.name.to_owned(),
            ..ResolverConfig::default()
        },
    ));

    // Real production video ad hosts whose live DNS answers return CNAMEs matching `cname-trackers`:
    let real_cloaked_video_ads = [
        ("t7z.cupid.iqiyi.com", "apigw-cupid.iqiyi.com"),
        ("mobile.da.mgtv.com", "ssp.da.mgtv.com"),
        ("open.e.kuaishou.com", "adjs-default-scd.e.kuaishou.com"),
        ("open.e.kuaishou.cn", "ad.v6.kuaishou.cn"),
        (
            "promotion-partner.kuaishou.com",
            "bjm7-promotion.gifshow.com",
        ),
        ("mobads.baidu.com", "mobads.e.shifen.com"),
        ("union.baidu.com", "union.e.shifen.com"),
        ("httpdns.baidu.com", "httpdns.n.shifen.com"),
        ("httpsdns.baidu.com", "httpsdns.n.shifen.com"),
        ("httpdns.baidubce.com", "bce-httpsdns.n.shifen.com"),
    ];

    for (idx, (domain, expected_cname)) in real_cloaked_video_ads.iter().enumerate() {
        let q = build_query_packet(0x7500 + idx as u16, domain, DnsRecordType::A).unwrap();
        let resolved = resolver
            .resolve_wire(&q)
            .await
            .unwrap_or_else(|e| panic!("live DoH query failed for `{domain}`: {e}"));
        let ips = extract_answer_ipv4s(&resolved.wire);
        assert_eq!(
            resolved.entry.outcome,
            QueryOutcome::CnameBlocked,
            "LIVE CNAME TEST: expected `{domain}` to be CnameBlocked (via `{expected_cname}`), got {:?}",
            resolved.entry
        );
        assert_eq!(
            resolved.entry.cname_target.as_deref(),
            Some(*expected_cname),
            "unexpected live CNAME target for `{domain}`"
        );
        assert_eq!(ips, vec![Ipv4Addr::UNSPECIFIED]);
        eprintln!(
            "[LIVE CNAME BLOCKED] {domain:32} -> CNAME {expected_cname} -> 0.0.0.0 ({} µs)",
            resolved.entry.latency_us
        );
    }

    // Real production playback hosts whose live CNAME chains MUST remain allowed
    for (idx, safe_domain) in [
        "cache.video.iqiyi.com",
        "pcweb.api.mgtv.com",
        "ups.youku.com",
        "v3-novelapp.fqnovelvod.com",
    ]
    .iter()
    .enumerate()
    {
        let q = build_query_packet(0x7600 + idx as u16, safe_domain, DnsRecordType::A).unwrap();
        let resolved = resolver
            .resolve_wire(&q)
            .await
            .unwrap_or_else(|e| panic!("live DoH query failed for `{safe_domain}`: {e}"));
        let ips = extract_answer_ipv4s(&resolved.wire);
        assert_eq!(
            resolved.entry.outcome,
            QueryOutcome::Allowed,
            "LIVE CNAME TEST: playback host `{safe_domain}` falsely blocked: {:?}",
            resolved.entry
        );
        assert!(!ips.is_empty() && ips.iter().all(|ip| !ip.is_unspecified()));
    }
}

#[tokio::test]
async fn concurrent_hongguo_cold_launch_burst_over_udp_proxy() {
    let engine = Arc::new(FilterEngine::with_builtin_defaults());
    let upstream_ip = Ipv4Addr::new(120, 39, 195, 25);
    let mock = Arc::new(VideoMockUpstream::plain(upstream_ip));
    let resolver = Arc::new(DnsResolver::new(
        engine,
        mock.clone(),
        ResolverConfig {
            cache_enabled: false,
            ..ResolverConfig::default()
        },
    ));
    let server =
        LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&resolver))
            .await
            .expect("start concurrent proxy");
    let server_addr = server.local_addr();

    // Simulate a simultaneous Hongguo Short Drama cold-launch + episode-load DNS burst (30 queries)
    let burst: Vec<(&'static str, DnsRecordType, bool)> = vec![
        (
            "api-access.pangolin-sdk-toutiao.com",
            DnsRecordType::A,
            true,
        ),
        (
            "api-access.pangolin-sdk-toutiao.com",
            DnsRecordType::Https,
            true,
        ),
        (
            "api-access.pangolin-sdk-toutiao2.com",
            DnsRecordType::Aaaa,
            true,
        ),
        ("gromore.pangolin-sdk-toutiao.com", DnsRecordType::A, true),
        ("sf3-fe-tos.pglstatp-toutiao.com", DnsRecordType::A, true),
        ("v3-be-pack.pglstatp-toutiao.com", DnsRecordType::A, true),
        ("p3-ad-sign.byteimg.com", DnsRecordType::A, true),
        ("p26-ad-sign.byteimg.com", DnsRecordType::Aaaa, true),
        ("p3-ad-sign.douyinpic.com", DnsRecordType::A, true),
        ("ads3-normal.zijieapi.com", DnsRecordType::A, true),
        ("ads3-normal-lq.zijieapi.com", DnsRecordType::Https, true),
        ("ads5-normal-hl.zijieapi.com", DnsRecordType::A, true),
        ("mon11-misc-lq.fqnovel.com", DnsRecordType::A, true),
        ("dig.bdurl.net", DnsRecordType::A, true),
        ("applog.zijieapi.com", DnsRecordType::A, true),
        ("apmplus.volces.com", DnsRecordType::A, true),
        ("mi.gdt.qq.com", DnsRecordType::A, true),
        ("adsmind.gdtimg.com", DnsRecordType::A, true),
        ("open.e.kuaishou.cn", DnsRecordType::A, true),
        ("v1-ad.video.yximgs.com", DnsRecordType::A, true),
        ("httpdns.bilivideo.com", DnsRecordType::A, true),
        ("vd6.l.qq.com", DnsRecordType::Aaaa, true),
        // Core Hongguo & video playback domains fired in parallel
        ("reading.snssdk.com", DnsRecordType::A, false),
        (
            "api5-normal-sinfonlineb.fqnovel.com",
            DnsRecordType::A,
            false,
        ),
        ("v3-novelapp.fqnovelvod.com", DnsRecordType::A, false),
        ("v6-novelapp.fqnovelvod.com", DnsRecordType::Aaaa, false),
        ("p3-novel.byteimg.com", DnsRecordType::A, false),
        ("p3-reading-sign.fqnovelpic.com", DnsRecordType::A, false),
        ("p3-pc-sign.douyinpic.com", DnsRecordType::A, false),
        ("upos-sz-mirrorcos.bilivideo.com", DnsRecordType::A, false),
    ];

    let expected_blocked = burst.iter().filter(|(_, _, b)| *b).count() as u64;
    let expected_allowed = burst.iter().filter(|(_, _, b)| !*b).count() as u64;

    let mut handles = Vec::with_capacity(burst.len());
    for (idx, (domain, rtype, should_block)) in burst.into_iter().enumerate() {
        let txid = 0x9000 + idx as u16;
        handles.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            let reply = udp_query(&sock, server_addr, txid, domain, rtype).await;
            let parsed = parse_message(&reply).expect("valid DNS reply");
            assert_eq!(parsed.header.id, txid);
            assert!(parsed.header.is_response());
            if should_block {
                match rtype {
                    DnsRecordType::A => assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]),
                    DnsRecordType::Aaaa => assert_eq!(&reply[reply.len() - 16..], &[0u8; 16]),
                    DnsRecordType::Https => assert_eq!(parsed.header.ancount, 0),
                    _ => {}
                }
            } else {
                assert_eq!(parsed.header.ancount, 1);
                if rtype == DnsRecordType::A {
                    assert_eq!(&reply[reply.len() - 4..], &upstream_ip.octets());
                }
            }
        }));
    }

    for h in handles {
        h.await.expect("burst query task succeeded");
    }

    let stats = resolver.traffic_stats();
    assert_eq!(stats.blocked_queries, expected_blocked);
    assert_eq!(stats.allowed_queries, expected_allowed);
    assert_eq!(
        mock.call_count() as u64,
        expected_allowed,
        "zero blocked ad queries may leak to upstream under concurrent burst"
    );

    server.stop().await;
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` payload cleanly.
fn decode_http_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked size line".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|e| format!("invalid chunk size utf8: {e}"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|e| format!("invalid chunk size `{size_hex}`: {e}"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err("truncated chunked payload".to_owned());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}

/// Minimal HTTPS GET helper using workspace `tokio-rustls` + `webpki-roots` (no extra crates),
/// supporting HTTP redirects, chunked transfer encoding, and bounded payload size.
async fn fetch_live_https_feed(start_url: &str) -> Result<(Option<String>, Vec<u8>), String> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls_cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let mut current_url = start_url.to_owned();
    for _redirect in 0..5 {
        let rest = current_url
            .strip_prefix("https://")
            .ok_or_else(|| format!("expected https:// URL, got `{current_url}`"))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .map_err(|e| format!("invalid port `{p}`: {e}"))?,
            ),
            None => (host_port, 443),
        };

        let mut addrs: Vec<SocketAddr> =
            timeout(Duration::from_secs(10), lookup_host((host, port)))
                .await
                .map_err(|_| format!("DNS lookup timed out for {host}"))?
                .map_err(|e| format!("DNS lookup failed for {host}: {e}"))?
                .collect();
        // Prefer IPv4 addresses first so IPv6-blackholed links do not stall TLS connect.
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

        let mut tcp = None;
        let mut last_err = None;
        for addr in addrs {
            match timeout(Duration::from_secs(10), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    tcp = Some(stream);
                    break;
                }
                Ok(Err(err)) => last_err = Some(err.to_string()),
                Err(_) => last_err = Some(format!("TCP connect timed out to {addr}")),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            format!(
                "failed to connect to {host}:{port}: {}",
                last_err.unwrap_or_else(|| "no addresses".to_owned())
            )
        })?;

        let sni = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("invalid SNI `{host}`: {e}"))?;
        let mut tls = timeout(Duration::from_secs(15), connector.connect(sni, tcp))
            .await
            .map_err(|_| format!("TLS handshake timed out for {host}"))?
            .map_err(|e| format!("TLS handshake failed for {host}: {e}"))?;

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             User-Agent: AdShield-LiveTest/0.1\r\n\
             Accept: text/plain, */*\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("HTTPS write failed: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("HTTPS flush failed: {e}"))?;

        let max_read = MAX_SUBSCRIPTION_PAYLOAD_BYTES + 64 * 1024;
        let mut raw = Vec::with_capacity(64 * 1024);
        let mut buf = [0u8; 16 * 1024];
        timeout(Duration::from_secs(30), async {
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if raw.len() > max_read {
                            return Err(format!(
                                "response from `{current_url}` exceeded {} bytes",
                                MAX_SUBSCRIPTION_PAYLOAD_BYTES
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                        break;
                    }
                    Err(err) => return Err(format!("HTTPS read failed: {err}")),
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| format!("HTTPS read timed out for `{current_url}`"))??;

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| format!("malformed HTTP response from `{current_url}`"))?;
        let header_text = std::str::from_utf8(&raw[..header_end])
            .map_err(|e| format!("non-UTF8 HTTP headers: {e}"))?;
        let mut lines = header_text.lines();
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid HTTP status line `{status_line}`"))?;

        let mut content_type = None;
        let mut location = None;
        let mut chunked = false;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let name_lower = name.trim().to_ascii_lowercase();
                let val_trimmed = val.trim();
                match name_lower.as_str() {
                    "content-type" => content_type = Some(val_trimmed.to_owned()),
                    "location" => location = Some(val_trimmed.to_owned()),
                    "transfer-encoding" if val_trimmed.to_ascii_lowercase().contains("chunked") => {
                        chunked = true;
                    }
                    _ => {}
                }
            }
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = location
        {
            current_url = if loc.starts_with("https://") {
                loc
            } else if loc.starts_with('/') {
                format!("https://{host_port}{loc}")
            } else {
                return Err(format!("unsupported redirect target `{loc}`"));
            };
            continue;
        }

        if status_code != 200 {
            return Err(format!(
                "unexpected HTTP {status_code} fetching `{current_url}`"
            ));
        }

        let body_slice = &raw[header_end + 4..];
        let body = if chunked {
            decode_http_chunked(body_slice)?
        } else {
            body_slice.to_vec()
        };
        return Ok((content_type, body));
    }

    Err(format!("too many redirects fetching `{start_url}`"))
}

/// REAL LIVE UPSTREAM FEED SYNC, CORE-MERGE AUDIT, AND IPv4/IPv6 TUN INTERCEPTION TEST.
///
/// Fetches the live remote upstream `video-ads-shield` (`AWAvenue-Ads-Rule.txt`) and
/// `cname-trackers` (`combined_original_trackers.txt`) feeds over HTTPS, validates them
/// with production `validate_subscription_payload` (8 MiB & captive-portal checks),
/// merges them with the built-in cores, verifies 100% pass on `run_video_shield_audit`
/// within mobile memory bounds, and runs live IPv4/IPv6 TUN packet interception over
/// real AliDNS DoH for Hongguo Short Drama and major video platforms.
///
/// Run explicitly with:
/// `cargo test -p adshield-dns --test video_dns_interception live_network_upstream_feed_merge_audit_and_tun_interception -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live internet access to GitHub raw feeds and AliDNS DoH"]
async fn live_network_upstream_feed_merge_audit_and_tun_interception() {
    let video_preset = preset_by_id("video-ads-shield").expect("video-ads-shield preset");
    let cname_preset = preset_by_id("cname-trackers").expect("cname-trackers preset");
    assert!(video_preset.retains_bundled_core());
    assert!(cname_preset.retains_bundled_core());
    assert!(
        cname_preset
            .url
            .ends_with("/data/combined_original_trackers.txt"),
        "expected compact combined_original_trackers.txt URL, got {}",
        cname_preset.url
    );

    // 1. Fetch both live upstream feeds via smart GitHub acceleration channels (automatic failover)
    //    and validate with production 8 MiB / captive-portal checks.
    let mut ranker = SmartChannelRanker::new();
    let (live_video_text, video_bytes_len, video_channel) =
        fetch_live_feed_smart(video_preset.url, &mut ranker, false)
            .await
            .expect("live smart fetch video-ads-shield upstream feed");
    let (live_cname_text, cname_bytes_len, cname_channel) =
        fetch_live_feed_smart(cname_preset.url, &mut ranker, false)
            .await
            .expect("live smart fetch cname-trackers upstream feed");

    eprintln!(
        "[LIVE UPSTREAM] video-ads-shield: {} bytes ({} lines via {}), cname-trackers: {} bytes ({} lines via {})",
        video_bytes_len,
        live_video_text.lines().count(),
        video_channel,
        cname_bytes_len,
        live_cname_text.lines().count(),
        cname_channel,
    );
    assert!(video_bytes_len <= MAX_SUBSCRIPTION_PAYLOAD_BYTES);
    assert!(cname_bytes_len <= MAX_SUBSCRIPTION_PAYLOAD_BYTES);

    // 2. Merge live upstream feeds with built-in cores (full engine + slim iOS/Android tunnel engine)
    let mut full_builder = FilterEngineBuilder::new();
    let mut slim_builder = FilterEngineBuilder::new();
    slim_builder.disable_export_metadata();

    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        full_builder.add_subscription_list(preset.id, preset.bundled_rules);
        slim_builder.add_subscription_list(preset.id, preset.bundled_rules);
        if preset.id == "video-ads-shield" {
            full_builder.add_subscription_list(preset.id, &live_video_text);
            slim_builder.add_subscription_list(preset.id, &live_video_text);
        } else if preset.id == "cname-trackers" {
            full_builder.add_subscription_list(preset.id, &live_cname_text);
            slim_builder.add_subscription_list(preset.id, &live_cname_text);
        }
    }

    let full_merged = full_builder.build().expect("compile full merged engine");
    let slim_merged = slim_builder.build().expect("compile slim merged engine");

    let full_stats = full_merged.stats();
    let slim_stats = slim_merged.stats();
    eprintln!(
        "[LIVE MERGED] full: {} block / {} allow / {} KiB | slim tunnel: {} block / {} allow / {} KiB",
        full_stats.block_rules,
        full_stats.allow_rules,
        full_stats.estimated_memory_bytes / 1024,
        slim_stats.block_rules,
        slim_stats.allow_rules,
        slim_stats.estimated_memory_bytes / 1024
    );

    // Mobile memory bounds (iOS NEPacketTunnelProvider hard ceiling is 15 MiB)
    assert!(
        slim_stats.estimated_memory_bytes < 6 * 1024 * 1024,
        "slim live-merged tunnel engine exceeded 6 MiB mobile budget: {} bytes",
        slim_stats.estimated_memory_bytes
    );
    assert!(
        full_stats.estimated_memory_bytes < 10 * 1024 * 1024,
        "full live-merged engine exceeded 10 MiB budget: {} bytes",
        full_stats.estimated_memory_bytes
    );
    assert!(
        full_stats.block_rules > 1_000,
        "expected live upstream AWAvenue + CNAME merge to add >1,000 rules, got {}",
        full_stats.block_rules
    );

    // 3. Assert 100% pass on built-in 11-platform audit with live upstream feeds merged,
    //    plus valid WebKit-safe Safari Content Blocker JSON export preserving video rules!
    let report = run_video_shield_audit(&full_merged);
    assert!(
        report.all_passed(),
        "live upstream merge broke video shield audit ({} failures): {:#?}",
        report.failures.len(),
        report.failures
    );

    let safari_json =
        export_safari_content_blocker_json(&full_merged, SAFARI_MAX_RULES).expect("safari export");
    assert!(safari_json.contains("pangolin-sdk-toutiao\\\\.com"));
    assert!(safari_json.contains(".ytp-ad-module"));
    assert!(safari_json.contains("youtube\\\\.com/api/stats/ads"));

    // Also verify every DNS & CNAME probe in VIDEO_PLATFORM_SUITES passes on the slim tunnel engine
    for suite in VIDEO_PLATFORM_SUITES {
        for case in suite.cases {
            let actual_blocked = match case.kind {
                VideoProbeKind::Dns(rtype) => slim_merged.evaluate(case.target, rtype).is_blocked(),
                VideoProbeKind::CnameAlias { cname_target } => slim_merged
                    .evaluate_cname_chain(case.target, &[cname_target.to_owned()], DnsRecordType::A)
                    .is_blocked(),
                VideoProbeKind::HttpUrl => continue,
            };
            assert_eq!(
                actual_blocked, case.expected_blocked,
                "slim live-merged tunnel mismatch on `{}` ({})",
                case.target, suite.id
            );
        }
    }

    // 4. Real live IPv4 & IPv6 TUN packet interception over AliDNS DoH using the live-merged slim engine
    let alidns = upstream_preset_by_id("alidns-doh").expect("alidns-doh preset");
    let upstream = Arc::new(NetworkUpstream::new(alidns.to_protocol()));
    let resolver = DnsResolver::new(
        Arc::new(slim_merged),
        upstream,
        ResolverConfig {
            upstream_label: alidns.name.to_owned(),
            ..ResolverConfig::default()
        },
    );

    // 4a. IPv4 TUN blocked ad packets (Hongguo Short Drama + mediation + Tencent/iQIYI/Baidu/Bilibili)
    let tun_v4_ads = [
        "api-access.pangolin-sdk-toutiao.com",
        "p3-ad-sign.byteimg.com",
        "ads3-normal-lq.zijieapi.com",
        "api.anythinktech.com",
        "config.tradplusad.com",
        "adx.toutiao.com",
        "livep.l.qq.com",
        "mcgi.v.qq.com",
        "union.baidu.com",
        "httpdns.baidu.com",
        "doh.iqiyi.com",
        "cm.bilibili.com",
    ];
    for (idx, domain) in tun_v4_ads.iter().enumerate() {
        let txid = 0x6100 + idx as u16;
        let query = build_query_packet(txid, domain, DnsRecordType::A).unwrap();
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(10, 111, 222, 2),
            51000 + idx as u16,
            DNS_PORT,
            &query,
        )
        .unwrap();
        let reply = resolver
            .process_tun_packet(&pkt)
            .await
            .expect("v4 tun ad resolve")
            .expect("v4 tun ad reply");
        assert_eq!(internet_checksum(&reply[..20]), 0);
        let udp = parse_tun_udp_packet(&reply).unwrap().unwrap();
        assert_eq!(udp.src_port, DNS_PORT);
        assert_eq!(udp.dst_port, 51000 + idx as u16);
        assert_eq!(
            extract_answer_ipv4s(udp.payload),
            vec![Ipv4Addr::UNSPECIFIED],
            "IPv4 TUN ad `{domain}` must be sinkholed to 0.0.0.0"
        );
        let log = resolver.recent_logs(1).pop().expect("log");
        assert_eq!(log.outcome, QueryOutcome::Blocked, "domain `{domain}`");
    }

    // 4b. IPv6 TUN blocked ad packets (`AAAA` -> `::`)
    let tun_v6_ads = [
        "p26-ad-sign.byteimg.com",
        "vd6.l.qq.com",
        "httpdns.bilivideo.com",
        "httpsdns.baidu.com",
    ];
    for (idx, domain) in tun_v6_ads.iter().enumerate() {
        let txid = 0x6200 + idx as u16;
        let query = build_query_packet(txid, domain, DnsRecordType::Aaaa).unwrap();
        let pkt = build_ipv6_udp_packet(
            Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2),
            52000 + idx as u16,
            DNS_PORT,
            &query,
        )
        .unwrap();
        let reply = resolver
            .process_tun_packet(&pkt)
            .await
            .expect("v6 tun ad resolve")
            .expect("v6 tun ad reply");
        let udp = parse_tun_udp_packet(&reply).unwrap().unwrap();
        assert_eq!(udp.src_port, DNS_PORT);
        assert_eq!(udp.dst_port, 52000 + idx as u16);
        let parsed = parse_message(udp.payload).expect("valid v6 dns reply");
        assert_eq!(parsed.header.id, txid);
        assert_eq!(parsed.header.ancount, 1);
        assert_eq!(
            &udp.payload[udp.payload.len() - 16..],
            &[0u8; 16],
            "IPv6 TUN ad `{domain}` must be sinkholed to ::"
        );
    }

    // 4c. IPv4 TUN live playback packets resolved through real AliDNS DoH
    let tun_v4_playback = [
        "reading.snssdk.com",
        "api5-normal-sinfonlineb.fqnovel.com",
        "v3-novelapp.fqnovelvod.com",
        "p3-novel.byteimg.com",
        "v26-web.douyinvod.com",
        "upos-sz-mirrorcos.bilivideo.com",
        "vv.video.qq.com",
        "cache.video.iqiyi.com",
        "ups.youku.com",
        "pcweb.api.mgtv.com",
    ];
    for (idx, domain) in tun_v4_playback.iter().enumerate() {
        let txid = 0x6300 + idx as u16;
        let query = build_query_packet(txid, domain, DnsRecordType::A).unwrap();
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(10, 111, 222, 2),
            53000 + idx as u16,
            DNS_PORT,
            &query,
        )
        .unwrap();
        let reply = resolver
            .process_tun_packet(&pkt)
            .await
            .unwrap_or_else(|e| panic!("IPv4 TUN live playback failed for `{domain}`: {e}"))
            .expect("v4 tun playback reply");
        assert_eq!(internet_checksum(&reply[..20]), 0);
        let udp = parse_tun_udp_packet(&reply).unwrap().unwrap();
        let parsed = parse_message(udp.payload).expect("valid dns reply");
        let ips = extract_answer_ipv4s(udp.payload);
        assert_eq!(parsed.header.id, txid);
        assert_eq!(parsed.header.rcode(), 0);
        assert!(
            !ips.is_empty() && ips.iter().all(|ip| !ip.is_unspecified()),
            "IPv4 TUN playback `{domain}` did not return live IPv4s: {ips:?}"
        );
        let log = resolver.recent_logs(1).pop().expect("log");
        assert_eq!(
            log.outcome,
            QueryOutcome::Allowed,
            "LIVE MERGED TUN false positive on `{domain}` (rule={:?}, cname={:?})",
            log.matched_rule,
            log.cname_target
        );
    }

    // 4d. IPv6 TUN live playback packets resolved through real AliDNS DoH
    for (idx, (domain, rtype)) in [
        ("v6-novelapp.fqnovelvod.com", DnsRecordType::A),
        ("v6-novelapp.fqnovelvod.com", DnsRecordType::Aaaa),
        ("reading.snssdk.com", DnsRecordType::A),
    ]
    .iter()
    .enumerate()
    {
        let txid = 0x6400 + idx as u16;
        let query = build_query_packet(txid, domain, *rtype).unwrap();
        let pkt = build_ipv6_udp_packet(
            Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2),
            54000 + idx as u16,
            DNS_PORT,
            &query,
        )
        .unwrap();
        let reply = resolver
            .process_tun_packet(&pkt)
            .await
            .unwrap_or_else(|e| {
                panic!("IPv6 TUN live playback failed for `{domain}` ({rtype}): {e}")
            })
            .expect("v6 tun playback reply");
        let udp = parse_tun_udp_packet(&reply).unwrap().unwrap();
        assert_eq!(udp.src_port, DNS_PORT);
        assert_eq!(udp.dst_port, 54000 + idx as u16);
        let parsed = parse_message(udp.payload).expect("valid dns reply");
        assert_eq!(parsed.header.id, txid);
        assert_eq!(parsed.header.rcode(), 0);
        if *rtype == DnsRecordType::A {
            let ips = extract_answer_ipv4s(udp.payload);
            assert!(
                !ips.is_empty() && ips.iter().all(|ip| !ip.is_unspecified()),
                "IPv6 TUN live A query for `{domain}` returned no live IPs: {ips:?}"
            );
        }
        let log = resolver.recent_logs(1).pop().expect("log");
        assert_eq!(
            log.outcome,
            QueryOutcome::Allowed,
            "LIVE MERGED IPv6 TUN false positive on `{domain}` ({rtype}): {:?}",
            log
        );
    }

    eprintln!(
        "[LIVE UPSTREAM+TUN SUMMARY] Audit 100% ({}/{} platforms, {}/{} ads, {}/{} playback), IPv4/IPv6 TUN verified live via AliDNS DoH!",
        report.platforms_passed,
        report.platforms.len(),
        report.total_ads_blocked,
        report.total_ads,
        report.total_playback_allowed,
        report.total_playback,
    );
}

/// Fetches a subscription URL via [`resolve_subscription_fetch_urls`] + [`SmartChannelRanker`],
/// validating every response with [`validate_subscription_payload`] before accepting it.
/// When `accelerated_only` is `true`, direct GitHub endpoints are excluded to prove sync works
/// even when direct GitHub access is completely unreachable.
async fn fetch_live_feed_smart(
    canonical_url: &str,
    ranker: &mut SmartChannelRanker,
    accelerated_only: bool,
) -> Result<(String, usize, String), String> {
    let mut candidates =
        resolve_subscription_fetch_urls(canonical_url, GithubMirrorMode::Auto, None);
    if accelerated_only {
        candidates.retain(|c| c.is_accelerated);
    }
    ranker.rank_candidates(&mut candidates);

    let mut errors = Vec::new();
    for cand in candidates {
        let started = Instant::now();
        match fetch_live_https_feed(&cand.url).await {
            Ok((ct, body)) => match validate_subscription_payload(ct.as_deref(), &body) {
                Ok(validated) => {
                    let latency_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    ranker.record_success(&cand.channel, latency_ms);
                    return Ok((validated, body.len(), cand.channel));
                }
                Err(reason) => {
                    ranker.record_failure(&cand.channel);
                    errors.push(format!("{} -> validation failed: {reason}", cand.url));
                }
            },
            Err(err) => {
                ranker.record_failure(&cand.channel);
                errors.push(format!("{} -> {err}", cand.url));
            }
        }
    }
    Err(format!(
        "all smart channels failed for `{canonical_url}`: {}",
        errors.join(" | ")
    ))
}

/// REAL LIVE GITHUB ACCELERATION CHANNEL TEST (ZERO DIRECT GITHUB ACCESS).
///
/// Fetches ALL 5 built-in GitHub-hosted filter presets (`adguard-dns`, `video-ads-shield`,
/// `stevenblack-hosts`, `cname-trackers`, `malware-shield`) strictly through accelerated
/// mirror/CDN channels (`is_accelerated == true`, never touching `raw.githubusercontent.com`
/// or `*.github.io` directly), verifying every payload passes validation and `SmartChannelRanker`
/// promotes the fastest healthy mirror.
///
/// Run explicitly with:
/// `cargo test -p adshield-dns --test video_dns_interception live_network_github_smart_acceleration_syncs_all_github_presets_without_direct -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live internet access to GitHub acceleration mirrors"]
async fn live_network_github_smart_acceleration_syncs_all_github_presets_without_direct() {
    let github_presets: Vec<_> = BUILTIN_PRESETS
        .iter()
        .filter(|p| is_github_subscription_url(p.url))
        .collect();
    assert!(
        github_presets.len() >= 5,
        "expected >= 5 GitHub-hosted built-in presets, found {}",
        github_presets.len()
    );

    let mut ranker = SmartChannelRanker::new();
    for preset in &github_presets {
        let (text, bytes, channel) = fetch_live_feed_smart(preset.url, &mut ranker, true)
            .await
            .unwrap_or_else(|e| panic!("accelerated sync failed for `{}`: {e}", preset.id));
        assert_ne!(
            channel, "direct",
            "preset `{}` must sync through an accelerated channel",
            preset.id
        );
        assert!(
            bytes > 1_000,
            "unexpectedly tiny payload for `{}`",
            preset.id
        );
        assert!(
            bytes <= MAX_SUBSCRIPTION_PAYLOAD_BYTES,
            "payload for `{}` exceeded 8 MiB",
            preset.id
        );
        eprintln!(
            "[LIVE ACCEL SYNC] {:18} -> {:22} ({} bytes, {} lines)",
            preset.id,
            channel,
            bytes,
            text.lines().count()
        );
    }

    assert!(ranker.has_healthy_accelerated());
    let best = ranker
        .best_healthy_channel()
        .expect("best healthy accelerated channel recorded");
    eprintln!(
        "[LIVE ACCEL SUMMARY] All {} GitHub presets synced without direct GitHub access! Best channel: {best}",
        github_presets.len()
    );
}
