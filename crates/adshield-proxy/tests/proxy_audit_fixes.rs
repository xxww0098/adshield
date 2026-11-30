use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use adshield_dns::{
    BlockMode, DnsError, DnsResolver, DnsRewriteAction, DnsRewriteRule, ExchangeFuture,
    ResolverConfig, UpstreamTransport, parse_message,
};
use adshield_filter::{DnsRecordType, FilterEngineBuilder};
use adshield_proto::{AntiDpiConfig, AntiDpiSplitStrategy, ServiceConfig, UpstreamProxy};
use adshield_proxy::{
    DesktopProxyServer, FilterPipeline, HttpRuleIndex, OutboundDialPolicy, OutboundDialer,
    PipelineContext, ProxyError, VIRTUAL_LOCAL_API_HOST, serve_client_stream,
};
use adshield_tls::{RootCaMaterial, SslExclusionPolicy, TlsMitmEngine};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Body, Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto as hyper_auto,
};
use rustls::{ServerConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn make_resolver_with_upstream(
    rules: &str,
    upstream: Arc<dyn UpstreamTransport>,
) -> Arc<DnsResolver> {
    let mut b = FilterEngineBuilder::new();
    b.add_subscription_list("user-byol", rules);
    let engine = Arc::new(b.build().unwrap());
    Arc::new(DnsResolver::new(
        engine,
        upstream,
        ResolverConfig {
            protection_enabled: true,
            block_mode: BlockMode::NullIp,
            cname_uncloaking: true,
            cache_enabled: true,
            ..ResolverConfig::default()
        },
    ))
}

fn make_offline_resolver(rules: &str) -> Arc<DnsResolver> {
    make_resolver_with_upstream(
        rules,
        Arc::new(adshield_dns::NetworkUpstream::new(
            adshield_dns::UpstreamProtocol::Udp {
                addr: SocketAddr::from(([127, 0, 0, 1], 1)),
                fallback_addrs: Vec::new(),
            },
        )),
    )
}

/// Builds a syntactically valid TLS ClientHello record with optional PQ-sized `key_share` padding
/// placed BEFORE the SNI extension (so SNI sits past byte 1,500 like `X25519MLKEM768`).
fn build_pq_client_hello(sni: &str, key_share_pad_bytes: usize) -> Vec<u8> {
    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    ch_body.extend_from_slice(&[0x42; 32]); // random
    ch_body.push(0); // session id len
    ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression

    let mut exts = Vec::new();
    if key_share_pad_bytes > 0 {
        exts.extend_from_slice(&[0x00, 0x33]); // key_share
        exts.extend_from_slice(&(key_share_pad_bytes as u16).to_be_bytes());
        exts.resize(exts.len() + key_share_pad_bytes, 0xCC);
    }
    let host = sni.as_bytes();
    exts.extend_from_slice(&[0x00, 0x00]); // server_name (SNI)
    exts.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
    exts.extend_from_slice(host);

    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut hs = vec![
        0x01,
        ((ch_body.len() >> 16) & 0xFF) as u8,
        ((ch_body.len() >> 8) & 0xFF) as u8,
        (ch_body.len() & 0xFF) as u8,
    ];
    hs.extend_from_slice(&ch_body);

    let mut rec = vec![
        0x16,
        0x03,
        0x01,
        ((hs.len() >> 8) & 0xFF) as u8,
        (hs.len() & 0xFF) as u8,
    ];
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Debug)]
struct TestCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for TestCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[tokio::test]
async fn direct_tls_fixes_1byte_prefixed_stream_blocks_sni_mitms_and_splits_pq_client_hello() {
    // 1. Raw TCP origin recording accepted connections + TLS record counts for AntiDPI verification.
    let raw_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_origin_port = raw_origin.local_addr().unwrap().port();
    let raw_hits = Arc::new(AtomicUsize::new(0));
    let raw_hits_srv = Arc::clone(&raw_hits);

    let (rec_tx, mut rec_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(8);
    let raw_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = raw_origin.accept().await {
            raw_hits_srv.fetch_add(1, Ordering::SeqCst);
            let tx = rec_tx.clone();
            tokio::spawn(async move {
                // Read first TLS record header to know whether it's split, then read until
                // full handshake message length (from bytes 1..4 of first record payload).
                let mut hdr = [0u8; 5];
                if tcp.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len1 = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body1 = vec![0u8; len1];
                if tcp.read_exact(&mut body1).await.is_err() {
                    return;
                }
                let total_hs_len = if body1.len() >= 4 && body1[0] == 0x01 {
                    4 + (((usize::from(body1[1])) << 16)
                        | ((usize::from(body1[2])) << 8)
                        | usize::from(body1[3]))
                } else {
                    body1.len()
                };
                let mut payload = body1;
                let mut count = 1usize;
                while payload.len() < total_hs_len {
                    let mut h = [0u8; 5];
                    if tcp.read_exact(&mut h).await.is_err() {
                        break;
                    }
                    let l = usize::from(u16::from_be_bytes([h[3], h[4]]));
                    let mut b = vec![0u8; l];
                    if tcp.read_exact(&mut b).await.is_err() {
                        break;
                    }
                    payload.extend_from_slice(&b);
                    count += 1;
                }
                let _ = tx.send((count, payload)).await;
                let _ = tcp.write_all(b"ORIGIN_OK").await;
            });
        }
    });

    let rules_text = "||blocked-direct-pq.example.test^\n";
    let resolver = make_offline_resolver(rules_text);
    let tls_engine = Arc::new(TlsMitmEngine::new());
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.stealth.anti_dpi = AntiDpiConfig {
        enabled: true,
        split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
        ..AntiDpiConfig::default()
    };
    let filters = Arc::new(FilterPipeline::new(cfg, Arc::new(HttpRuleIndex::empty())));
    let ctx = Arc::new(PipelineContext::new(
        resolver,
        Arc::clone(&tls_engine),
        filters,
    ));
    let dialer = OutboundDialer::new(OutboundDialPolicy {
        allow_loopback_targets: true,
        allow_private_targets: true,
        ..OutboundDialPolicy::default()
    });

    // Subtest A: Transparent direct TLS (`default_direct_target = Some(...)`) with PQ >1.6 KiB
    // ClientHello carrying a BLOCKED SNI MUST be blocked (previously bypassed due to 1-byte PrefixedStream!).
    let blocked_ch = build_pq_client_hello("blocked-direct-pq.example.test", 1650);
    assert!(blocked_ch.len() > 1700);
    {
        let (mut client_end, proxy_end) = tokio::io::duplex(8192);
        let ctx_c = Arc::clone(&ctx);
        let dialer_c = dialer.clone();
        let h = tokio::spawn(async move {
            serve_client_stream(
                proxy_end,
                ctx_c,
                dialer_c,
                Some(("127.0.0.1".to_owned(), raw_origin_port)),
                None,
            )
            .await;
        });
        client_end.write_all(&blocked_ch).await.unwrap();
        let mut resp = [0u8; 16];
        let n = client_end.read(&mut resp).await.unwrap();
        assert_eq!(
            n, 0,
            "blocked direct TLS SNI must close connection immediately"
        );
        h.await.unwrap();
        assert_eq!(
            raw_hits.load(Ordering::SeqCst),
            0,
            "blocked direct TLS SNI must NEVER dial origin"
        );
    }

    // Subtest B: Transparent direct TLS with allowed PQ >1.6 KiB ClientHello MUST trigger
    // AntiDPI splitting across 2 TLS records (proving full ClientHello was accumulated past byte 1 & 512!).
    let allowed_ch = build_pq_client_hello("pq-direct-antidpi.example.test", 1650);
    assert!(allowed_ch.len() > 1700);
    {
        let (mut client_end, proxy_end) = tokio::io::duplex(8192);
        let ctx_c = Arc::clone(&ctx);
        let dialer_c = dialer.clone();
        let h = tokio::spawn(async move {
            serve_client_stream(
                proxy_end,
                ctx_c,
                dialer_c,
                Some(("127.0.0.1".to_owned(), raw_origin_port)),
                None,
            )
            .await;
        });
        client_end.write_all(&allowed_ch).await.unwrap();
        let mut reply = [0u8; 9];
        client_end.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ORIGIN_OK");
        drop(client_end);
        h.await.unwrap();

        let (rec_count, payload) = rec_rx.recv().await.unwrap();
        assert_eq!(
            rec_count, 2,
            "transparent direct PQ TLS ClientHello must be split into 2 TLS records by AntiDPI"
        );
        assert_eq!(payload, &allowed_ch[5..]);
    }

    // Subtest C: Transparent direct TLS in Layer 2 MITM mode with a real rustls client MUST
    // enter `run_two_leg_tls_mitm` and rewrite HTML (proving 1-byte PrefixedStream does NOT bypass MITM!).
    let origin_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let origin_inter = origin_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let origin_leaf = origin_inter
        .mint_leaf("direct-mitm.example.test", &["127.0.0.1".to_owned()], 30)
        .unwrap();
    let mut origin_tls_cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(TestCertResolver(origin_leaf.certified_key)));
    origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));
    let https_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_origin_port = https_origin.local_addr().unwrap().port();
    let https_origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = https_origin.accept().await {
            let acc = origin_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/html")
                            .body(Full::new(Bytes::from(
                                "<html><head></head><body><div class=\"direct-ad\">ad</div><p>ok</p></body></html>",
                            )))
                            .unwrap(),
                    )
                });
                let _ = hyper_auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let local_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let local_inter = local_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let mitm_tls = Arc::new(TlsMitmEngine::new());
    mitm_tls.set_upstream_root_store(origin_root.to_root_cert_store().unwrap());
    mitm_tls.install_intermediate_ca(local_inter);
    mitm_tls.set_exclusion_policy(SslExclusionPolicy::from_rules(
        vec!["pq-excluded.example.test".to_owned()],
        Vec::new(),
    ));

    let mut mitm_cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    mitm_cfg.https.enabled = true;
    mitm_cfg.https.ocsp_check_enabled = false;
    mitm_cfg.stealth.anti_dpi = AntiDpiConfig {
        enabled: true,
        split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
        ..AntiDpiConfig::default()
    };
    let mitm_rules = Arc::new(HttpRuleIndex::from_sources([(
        "byol",
        "direct-mitm.example.test$$div.direct-ad\n",
    )]));
    let mitm_ctx = Arc::new(PipelineContext::new(
        make_offline_resolver(""),
        Arc::clone(&mitm_tls),
        Arc::new(FilterPipeline::new(
            mitm_cfg.clone(),
            Arc::clone(&mitm_rules),
        )),
    ));

    {
        let (client_end, proxy_end) = tokio::io::duplex(16 * 1024);
        let ctx_c = Arc::clone(&mitm_ctx);
        let dialer_c = dialer.clone();
        let srv_h = tokio::spawn(async move {
            serve_client_stream(
                proxy_end,
                ctx_c,
                dialer_c,
                Some(("127.0.0.1".to_owned(), https_origin_port)),
                None,
            )
            .await;
        });

        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(local_root.to_root_cert_store().unwrap())
        .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls_stream = TlsConnector::from(Arc::new(client_tls_cfg))
            .connect(
                ServerName::try_from("direct-mitm.example.test".to_owned()).unwrap(),
                client_end,
            )
            .await
            .expect("direct TLS must complete Layer 2 MITM handshake");

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "direct-mitm.example.test")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !body.contains("direct-ad"),
            "direct TLS MITM must run HTML filter: {body}"
        );
        assert!(body.contains("<p>ok</p>"));
        drop(sender);
        let _ = srv_h.await;
    }

    // Subtest D: Layer 2 CONNECT to IP literal with PQ >1.6 KiB ClientHello carrying an
    // SSL-excluded SNI (`pq-excluded.example.test`) MUST detect SNI past byte 512, bypass MITM,
    // and split ClientHello cleanly via AntiDPI!
    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        make_offline_resolver(""),
        Arc::clone(&mitm_tls),
        mitm_cfg,
        mitm_rules,
        None,
        true,
    )
    .await
    .unwrap();
    {
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        tcp.write_all(
            format!(
                "CONNECT 127.0.0.1:{raw_origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{raw_origin_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut hdr_buf = [0u8; 256];
        let n = tcp.read(&mut hdr_buf).await.unwrap();
        assert!(
            std::str::from_utf8(&hdr_buf[..n])
                .unwrap()
                .contains("200 Connection Established")
        );

        let excl_ch = build_pq_client_hello("pq-excluded.example.test", 1650);
        assert!(excl_ch.len() > 1700);
        tcp.write_all(&excl_ch).await.unwrap();
        let mut reply = [0u8; 9];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ORIGIN_OK");

        let (rec_count, payload) = rec_rx.recv().await.unwrap();
        assert_eq!(
            rec_count, 2,
            "Layer 2 PQ SSL-excluded fallback must extract SNI > 512B and split ClientHello"
        );
        assert_eq!(payload, &excl_ch[5..]);
    }

    proxy.stop().await;
    raw_task.abort();
    https_origin_task.abort();
}

#[tokio::test]
async fn stealth_rule_exempts_antidpi_before_tls_handshake_in_layer1_and_layer2() {
    // 1. Layer 1 raw TLS record counter origin.
    let raw_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_port = raw_origin.local_addr().unwrap().port();
    let (rec_tx, mut rec_rx) = tokio::sync::mpsc::channel::<usize>(8);

    let raw_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = raw_origin.accept().await {
            let tx = rec_tx.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 5];
                if tcp.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let l1 = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut b1 = vec![0u8; l1];
                if tcp.read_exact(&mut b1).await.is_err() {
                    return;
                }
                let total_hs_len = if b1.len() >= 4 && b1[0] == 0x01 {
                    4 + (((usize::from(b1[1])) << 16)
                        | ((usize::from(b1[2])) << 8)
                        | usize::from(b1[3]))
                } else {
                    b1.len()
                };
                let mut acc_len = b1.len();
                let mut count = 1usize;
                while acc_len < total_hs_len {
                    let mut h = [0u8; 5];
                    if tcp.read_exact(&mut h).await.is_err() {
                        break;
                    }
                    let l = usize::from(u16::from_be_bytes([h[3], h[4]]));
                    let mut b = vec![0u8; l];
                    if tcp.read_exact(&mut b).await.is_err() {
                        break;
                    }
                    acc_len += b.len();
                    count += 1;
                }
                let _ = tx.send(count).await;
                let _ = tcp.write_all(b"DONE").await;
            });
        }
    });

    // Mock DNS resolving our test hostnames to 127.0.0.1!
    let mock_dns = Arc::new(MockDnsUpstream::new(vec![
        (
            "stealth-exempt.example.test",
            MockAnswer::A(Ipv4Addr::LOCALHOST),
        ),
        (
            "normal-split.example.test",
            MockAnswer::A(Ipv4Addr::LOCALHOST),
        ),
        (
            "app-exempt.example.test",
            MockAnswer::A(Ipv4Addr::LOCALHOST),
        ),
    ]));

    let rules_text = "\
@@||stealth-exempt.example.test^$stealth
@@||app-exempt.example.test^$stealth,app=com.apple.Safari
";
    let resolver = make_resolver_with_upstream("", mock_dns);
    let http_rules = Arc::new(HttpRuleIndex::from_sources([("byol", rules_text)]));

    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.stealth.enabled = true;
    cfg.stealth.anti_dpi = AntiDpiConfig {
        enabled: true,
        split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
        ..AntiDpiConfig::default()
    };

    // Layer 1 proxy (no CA installed).
    let ctx_l1 = Arc::new(PipelineContext::new(
        Arc::clone(&resolver),
        Arc::new(TlsMitmEngine::new()),
        Arc::new(FilterPipeline::new(cfg.clone(), Arc::clone(&http_rules))),
    ));
    let dialer = OutboundDialer::new(OutboundDialPolicy {
        allow_loopback_targets: true,
        allow_private_targets: true,
        ..OutboundDialPolicy::default()
    });

    // Layer 1a: `stealth-exempt.example.test` -> 1 unsplit record!
    {
        let (mut client, proxy_end) = tokio::io::duplex(8192);
        let h = tokio::spawn(serve_client_stream(
            proxy_end,
            Arc::clone(&ctx_l1),
            dialer.clone(),
            None,
            None,
        ));
        client
            .write_all(
                format!(
                    "CONNECT stealth-exempt.example.test:{raw_port} HTTP/1.1\r\nHost: stealth-exempt.example.test:{raw_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        let ch = build_pq_client_hello("stealth-exempt.example.test", 100);
        client.write_all(&ch).await.unwrap();
        let mut done = [0u8; 4];
        client.read_exact(&mut done).await.unwrap();
        drop(client);
        h.await.unwrap();
        assert_eq!(
            rec_rx.recv().await.unwrap(),
            1,
            "Layer 1 `$stealth` host MUST NOT split ClientHello"
        );
    }

    // Layer 1b: `normal-split.example.test` -> 2 split records!
    {
        let (mut client, proxy_end) = tokio::io::duplex(8192);
        let h = tokio::spawn(serve_client_stream(
            proxy_end,
            Arc::clone(&ctx_l1),
            dialer.clone(),
            None,
            None,
        ));
        client
            .write_all(
                format!(
                    "CONNECT normal-split.example.test:{raw_port} HTTP/1.1\r\nHost: normal-split.example.test:{raw_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        let ch = build_pq_client_hello("normal-split.example.test", 100);
        client.write_all(&ch).await.unwrap();
        let mut done = [0u8; 4];
        client.read_exact(&mut done).await.unwrap();
        drop(client);
        h.await.unwrap();
        assert_eq!(
            rec_rx.recv().await.unwrap(),
            2,
            "Layer 1 non-exempt host MUST split ClientHello into 2 records"
        );
    }

    // Layer 1c: `$stealth,app=com.apple.Safari` exempts Safari (1 record) but splits other apps (2 records)!
    for (app, expected_records) in [("com.apple.Safari", 1usize), ("com.other.App", 2usize)] {
        let (mut client, proxy_end) = tokio::io::duplex(8192);
        let h = tokio::spawn(serve_client_stream(
            proxy_end,
            Arc::clone(&ctx_l1),
            dialer.clone(),
            None,
            Some(app.to_owned()),
        ));
        client
            .write_all(
                format!(
                    "CONNECT app-exempt.example.test:{raw_port} HTTP/1.1\r\nHost: app-exempt.example.test:{raw_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        let ch = build_pq_client_hello("app-exempt.example.test", 100);
        client.write_all(&ch).await.unwrap();
        let mut done = [0u8; 4];
        client.read_exact(&mut done).await.unwrap();
        drop(client);
        h.await.unwrap();
        assert_eq!(
            rec_rx.recv().await.unwrap(),
            expected_records,
            "Layer 1 `$stealth,app=...` check failed for app={app}"
        );
    }

    // Layer 2: Verify upstream TLS handshake inside `run_two_leg_tls_mitm` ALSO honors `$stealth`
    // BEFORE sending the upstream rustls ClientHello!
    let local_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let local_inter = local_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let tls_l2 = Arc::new(TlsMitmEngine::new());
    tls_l2.install_intermediate_ca(local_inter);

    let mut l2_cfg = cfg.clone();
    l2_cfg.https.enabled = true;
    l2_cfg.https.ocsp_check_enabled = false;

    let ctx_l2 = Arc::new(PipelineContext::new(
        Arc::clone(&resolver),
        Arc::clone(&tls_l2),
        Arc::new(FilterPipeline::new(l2_cfg, Arc::clone(&http_rules))),
    ));

    for (host, expected_records) in [
        ("stealth-exempt.example.test", 1usize),
        ("normal-split.example.test", 2usize),
    ] {
        let (client, proxy_end) = tokio::io::duplex(8192);
        let h = tokio::spawn(serve_client_stream(
            proxy_end,
            Arc::clone(&ctx_l2),
            dialer.clone(),
            Some(("127.0.0.1".to_owned(), raw_port)),
            None,
        ));
        // Real rustls client initiates TLS handshake -> proxy enters run_two_leg_tls_mitm ->
        // dials `raw_origin` -> sends upstream rustls ClientHello through AntiDpiWriter!
        let mut c_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(local_root.to_root_cert_store().unwrap())
        .with_no_client_auth();
        c_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let _ = TlsConnector::from(Arc::new(c_cfg))
            .connect(ServerName::try_from(host.to_owned()).unwrap(), client)
            .await;
        let _ = h.await;
        assert_eq!(
            rec_rx.recv().await.unwrap(),
            expected_records,
            "Layer 2 MITM upstream ClientHello split count mismatch for {host}"
        );
    }

    raw_task.abort();
}

#[tokio::test]
async fn http_keep_alive_evicts_dead_upstream_and_recovers_seamlessly() {
    // Raw HTTP/1.1 origin server:
    // - Conn #1: serves 1st request `200 OK` (claiming Keep-Alive), then IMMEDIATELY drops socket!
    // - Conn #2: serves 2nd request (`GET /two`) `200 OK`, then on next request (`POST /reset`)
    //            reads request line and abruptly drops socket without responding!
    // - Conn #3: serves 3rd request (`GET /three`) `200 OK`!
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let conn_counter_srv = Arc::clone(&conn_counter);

    let origin_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = origin_listener.accept().await {
            let conn_id = conn_counter_srv.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if conn_id == 1 {
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let body = b"resp-from-conn-1";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.write_all(body).await;
                        let _ = tcp.flush().await;
                    }
                    // Abruptly drop TCP connection WITHOUT sending `Connection: close`!
                    drop(tcp);
                } else if conn_id == 2 {
                    // Request 2 (`GET /two`) succeeds cleanly on conn #2.
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let body = b"resp-from-conn-2";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.write_all(body).await;
                        let _ = tcp.flush().await;
                    }
                    // Next request (`POST /reset`) arrives on conn #2 -> read it and drop!
                    let _ = tcp.read(&mut buf).await;
                    drop(tcp);
                } else {
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let body = b"resp-from-conn-3";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.write_all(body).await;
                        let _ = tcp.flush().await;
                    }
                }
            });
        }
    });

    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        make_offline_resolver(""),
        Arc::new(TlsMitmEngine::new()),
        ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        },
        Arc::new(HttpRuleIndex::empty()),
        None,
        true,
    )
    .await
    .unwrap();

    // Open ONE persistent client Keep-Alive connection to the proxy.
    let client_tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Request 1 -> served by origin conn #1, then conn #1 dies!
    let r1 = sender
        .send_request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{origin_port}/one"))
                .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"resp-from-conn-1"
    );

    // Give origin a brief moment to drop conn #1.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Request 2 (`GET /two`) on SAME client Keep-Alive connection MUST evict dead conn #1 and
    // succeed seamlessly on fresh conn #2!
    let r2 = sender
        .send_request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{origin_port}/two"))
                .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"resp-from-conn-2"
    );

    // Request 3 (`POST /reset`) fails mid-flight on conn #2 -> returns 502 (non-idempotent POST
    // must not duplicate side effects) AND MUST evict dead conn #2 from cache!
    let r3 = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://127.0.0.1:{origin_port}/reset"))
                .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                .body(Full::new(Bytes::from_static(b"payload")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::BAD_GATEWAY);
    let _ = r3.into_body().collect().await;

    // Request 4 (`GET /three`) on the SAME client Keep-Alive connection MUST NOT be poisoned by
    // failed conn #2 — dials fresh conn #3 and succeeds!
    let r4 = sender
        .send_request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{origin_port}/three"))
                .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r4.status(), StatusCode::OK);
    assert_eq!(
        r4.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"resp-from-conn-3"
    );
    assert_eq!(conn_counter.load(Ordering::SeqCst), 3);

    proxy.stop().await;
    origin_task.abort();
}

#[tokio::test]
async fn large_responses_over_16mib_stream_without_truncation_and_har_records_exact_method() {
    const TOTAL_BYTES: usize = 18 * 1024 * 1024; // 18 MiB (> 16 MiB cap!)
    const CHUNK_BYTES: usize = 256 * 1024;
    const NUM_CHUNKS: usize = TOTAL_BYTES / CHUNK_BYTES;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let method = req.method().clone();
                    if path == "/binary-18mb" {
                        return Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/octet-stream")
                                .header(header::CONTENT_LENGTH, TOTAL_BYTES)
                                .header("x-strip-me", "secret")
                                .body(ChunkBody::new(NUM_CHUNKS, CHUNK_BYTES, 0x5A).boxed())
                                .unwrap(),
                        );
                    }
                    if path == "/chunked-html-18mb" {
                        // No Content-Length -> chunked transfer encoding! Exceeds 16 MiB while
                        // HTML cosmetic rules are active, exercising PrefixedIncomingBody overflow!
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                            .header("x-strip-me", "secret")
                            .body(ChunkBody::new(NUM_CHUNKS, CHUNK_BYTES, b'A').boxed())
                            .unwrap());
                    }
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/plain")
                        .body(
                            Full::new(Bytes::from(format!("method={method}")))
                                .map_err(|never| match never {})
                                .boxed(),
                        )
                        .unwrap())
                });
                let _ = hyper_auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let rules_text = "\
||127.0.0.1^$removeheader=x-strip-me
127.0.0.1##.banner-ad
";
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.diagnostics.har_recording_enabled = true;

    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        make_offline_resolver(""),
        Arc::new(TlsMitmEngine::new()),
        cfg,
        Arc::new(HttpRuleIndex::from_sources([("byol", rules_text)])),
        None,
        true,
    )
    .await
    .unwrap();

    let client_tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. 18 MiB binary response with Content-Length streams intact & still applies `$removeheader`!
    let r_bin = sender
        .send_request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{origin_port}/binary-18mb"))
                .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bin.status(), StatusCode::OK);
    assert!(
        r_bin.headers().get("x-strip-me").is_none(),
        "header-side rules must still run on streamed >16 MiB responses"
    );
    assert_eq!(
        r_bin.headers().get(header::CONTENT_LENGTH).unwrap(),
        &TOTAL_BYTES.to_string()
    );
    let mut bin_body = r_bin.into_body();
    let mut received_bin = 0usize;
    while let Some(frame) = bin_body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        assert!(data.iter().all(|&b| b == 0x5A));
        received_bin += data.len();
    }
    assert_eq!(
        received_bin, TOTAL_BYTES,
        "18 MiB binary response MUST NOT be truncated at 16 MiB"
    );

    // 2. 18 MiB chunked HTML response (with active HTML filter rule) overflows 16 MiB cleanly
    //    via PrefixedIncomingBody without losing or corrupting a single byte!
    let r_html = sender
        .send_request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{origin_port}/chunked-html-18mb"))
                .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_html.status(), StatusCode::OK);
    assert!(r_html.headers().get("x-strip-me").is_none());
    let mut html_body = r_html.into_body();
    let mut received_html = 0usize;
    while let Some(frame) = html_body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        assert!(data.iter().all(|&b| b == b'A'));
        received_html += data.len();
    }
    assert_eq!(
        received_html, TOTAL_BYTES,
        "18 MiB chunked HTML response MUST stream all bytes intact without truncation"
    );

    // 3. HAR recording MUST preserve exact HTTP methods (POST, DELETE), never hardcoded GET!
    for method in [Method::POST, Method::DELETE] {
        let r = sender
            .send_request(
                Request::builder()
                    .method(method.clone())
                    .uri(format!("http://127.0.0.1:{origin_port}/api/item"))
                    .header(header::HOST, format!("127.0.0.1:{origin_port}"))
                    .body(Full::new(Bytes::from_static(b"body")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let b = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b.as_ref(), format!("method={method}").as_bytes());
    }

    let har_entries = proxy.filter_pipeline().har().entries_snapshot();
    let methods: Vec<&str> = har_entries
        .iter()
        .filter_map(|e| e["request"]["method"].as_str())
        .collect();
    assert!(
        methods.contains(&"POST"),
        "HAR must record POST method accurately, got: {methods:?}"
    );
    assert!(
        methods.contains(&"DELETE"),
        "HAR must record DELETE method accurately, got: {methods:?}"
    );

    proxy.stop().await;
    origin_task.abort();
}

struct ChunkBody {
    remaining_chunks: usize,
    chunk_size: usize,
    fill_byte: u8,
}

impl ChunkBody {
    const fn new(remaining_chunks: usize, chunk_size: usize, fill_byte: u8) -> Self {
        Self {
            remaining_chunks,
            chunk_size,
            fill_byte,
        }
    }
}

impl Body for ChunkBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining_chunks == 0 {
            return std::task::Poll::Ready(None);
        }
        self.remaining_chunks -= 1;
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![
            self.fill_byte;
            self.chunk_size
        ])))))
    }
}

#[tokio::test]
async fn bound_proxy_waits_for_the_vpn_route_before_serving_clients() {
    let (proxy, ready) = DesktopProxyServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        make_offline_resolver(""),
        Arc::new(TlsMitmEngine::new()),
        ServiceConfig::default(),
        Arc::new(HttpRuleIndex::empty()),
        None,
        false,
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client.write_all(format!("GET http://{VIRTUAL_LOCAL_API_HOST}/cert.cer HTTP/1.1\r\nHost: {VIRTUAL_LOCAL_API_HOST}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = String::new();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(40),
            client.read_to_string(&mut response)
        )
        .await
        .is_err()
    );
    assert!(response.is_empty());
    ready.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    proxy.stop().await;
}

#[tokio::test]
async fn dynamic_cert_cer_tracks_layer2_ca_activation_rotation_and_clearing() {
    // Start DesktopProxyServer in Layer 1 zero-CA mode (NO Intermediate CA installed yet).
    let tls_engine = Arc::new(TlsMitmEngine::new());
    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        make_offline_resolver(""),
        Arc::clone(&tls_engine),
        ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        },
        Arc::new(HttpRuleIndex::empty()),
        None,
        true,
    )
    .await
    .unwrap();

    let fetch_cert = || {
        let addr = proxy.local_addr();
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender
                .send_request(
                    Request::builder()
                        .uri(format!("http://{VIRTUAL_LOCAL_API_HOST}/cert.cer"))
                        .header(header::HOST, VIRTUAL_LOCAL_API_HOST)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, body)
        }
    };

    // 1. Before Layer 2 activation: `/cert.cer` returns 404.
    let (st0, _) = fetch_cert().await;
    assert_eq!(st0, StatusCode::NOT_FOUND);

    // 2. Activate Layer 2 AFTER proxy startup -> `/cert.cer` immediately serves Root CA #1!
    let root1 = RootCaMaterial::generate_local_personal_ca().unwrap();
    let inter1 = root1
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    tls_engine.install_intermediate_ca(inter1);

    let (st1, der1) = fetch_cert().await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(der1.as_ref(), root1.cert_der());

    // 3. Rotate Root CA live -> `/cert.cer` immediately serves Root CA #2!
    let root2 = RootCaMaterial::generate_local_personal_ca().unwrap();
    let inter2 = root2
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    tls_engine.install_intermediate_ca(inter2);

    let (st2, der2) = fetch_cert().await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(der2.as_ref(), root2.cert_der());
    assert_ne!(der1, der2);

    // 4. Disable/clear Layer 2 -> `/cert.cer` immediately returns 404 (no stale snapshot!).
    tls_engine.clear_intermediate_ca();
    let (st3, _) = fetch_cert().await;
    assert_eq!(st3, StatusCode::NOT_FOUND);

    proxy.stop().await;
}

#[derive(Debug, Clone)]
enum MockAnswer {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    CnameAndA(&'static str, Ipv4Addr),
}

#[derive(Debug)]
struct MockDnsUpstream {
    records: Vec<(&'static str, MockAnswer)>,
    queries: AtomicUsize,
}

impl MockDnsUpstream {
    fn new(records: Vec<(&'static str, MockAnswer)>) -> Self {
        Self {
            records,
            queries: AtomicUsize::new(0),
        }
    }

    fn query_count(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

fn encode_dns_name(buf: &mut Vec<u8>, domain: &str) {
    for label in domain.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

impl UpstreamTransport for MockDnsUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.queries.fetch_add(1, Ordering::SeqCst);
            let parsed = parse_message(query_wire)?;
            let q = parsed
                .question
                .ok_or(DnsError::MalformedPacket("missing question"))?;
            let q_bytes = &query_wire[12..q.question_end_offset];

            let matched = self
                .records
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&q.name))
                .map(|(_, ans)| ans.clone());

            let mut out = Vec::new();
            out.extend_from_slice(&parsed.header.id.to_be_bytes());
            let mut answers = Vec::new();
            let mut ancount = 0u16;

            if let Some(ans) = matched {
                match ans {
                    MockAnswer::A(ip) => {
                        if q.record_type == DnsRecordType::A {
                            answers.extend_from_slice(&[0xc0, 0x0c]); // owner ptr
                            answers.extend_from_slice(&1u16.to_be_bytes()); // A
                            answers.extend_from_slice(&1u16.to_be_bytes()); // IN
                            answers.extend_from_slice(&300u32.to_be_bytes()); // TTL
                            answers.extend_from_slice(&4u16.to_be_bytes());
                            answers.extend_from_slice(&ip.octets());
                            ancount = 1;
                        }
                    }
                    MockAnswer::Aaaa(ip6) => {
                        if q.record_type == DnsRecordType::Aaaa {
                            answers.extend_from_slice(&[0xc0, 0x0c]); // owner ptr
                            answers.extend_from_slice(&28u16.to_be_bytes()); // AAAA
                            answers.extend_from_slice(&1u16.to_be_bytes()); // IN
                            answers.extend_from_slice(&300u32.to_be_bytes()); // TTL
                            answers.extend_from_slice(&16u16.to_be_bytes());
                            answers.extend_from_slice(&ip6.octets());
                            ancount = 1;
                        }
                    }
                    MockAnswer::CnameAndA(target, ip) => {
                        // CNAME RR
                        let mut cname_rdata = Vec::new();
                        encode_dns_name(&mut cname_rdata, target);
                        answers.extend_from_slice(&[0xc0, 0x0c]);
                        answers.extend_from_slice(&5u16.to_be_bytes()); // CNAME
                        answers.extend_from_slice(&1u16.to_be_bytes());
                        answers.extend_from_slice(&300u32.to_be_bytes());
                        answers.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
                        answers.extend_from_slice(&cname_rdata);
                        ancount += 1;

                        if q.record_type == DnsRecordType::A {
                            encode_dns_name(&mut answers, target);
                            answers.extend_from_slice(&1u16.to_be_bytes()); // A
                            answers.extend_from_slice(&1u16.to_be_bytes());
                            answers.extend_from_slice(&300u32.to_be_bytes());
                            answers.extend_from_slice(&4u16.to_be_bytes());
                            answers.extend_from_slice(&ip.octets());
                            ancount += 1;
                        }
                    }
                }
            }

            // QR=1, RD=1, RA=1, RCODE=0
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
            out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(q_bytes);
            out.extend_from_slice(&answers);
            Ok(out)
        })
    }
}

#[tokio::test]
async fn outbound_dialer_uses_encrypted_dns_resolver_for_direct_dials_and_bypasses_for_chained_proxy()
 {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let host = req
                        .headers()
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/plain")
                            .body(Full::new(Bytes::from(format!("ok:{host}"))))
                            .unwrap(),
                    )
                });
                let _ = hyper_auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mock_dns = Arc::new(MockDnsUpstream::new(vec![
        (
            "encrypted-ok.example.test",
            MockAnswer::A(Ipv4Addr::LOCALHOST),
        ),
        (
            "cloaked.example.test",
            MockAnswer::CnameAndA("bad-tracker.example.test", Ipv4Addr::LOCALHOST),
        ),
        ("rebind.example.test", MockAnswer::A(Ipv4Addr::LOCALHOST)),
    ]));

    let resolver = make_resolver_with_upstream(
        "||bad-tracker.example.test^\n",
        Arc::clone(&mock_dns) as Arc<dyn UpstreamTransport>,
    );

    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&resolver),
        Arc::new(TlsMitmEngine::new()),
        ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        },
        Arc::new(HttpRuleIndex::empty()),
        None,
        true,
    )
    .await
    .unwrap();

    // 1. Direct HTTP request to `encrypted-ok.example.test` resolves via encrypted DnsResolver!
    let tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let r1 = sender
        .send_request(
            Request::builder()
                .uri(format!("http://encrypted-ok.example.test:{origin_port}/hi"))
                .header(
                    header::HOST,
                    format!("encrypted-ok.example.test:{origin_port}"),
                )
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&b1).unwrap().starts_with("ok:"));
    let queries_after_first = mock_dns.query_count();
    assert!(
        queries_after_first >= 1,
        "direct dial MUST query DnsResolver instead of OS DNS"
    );

    // 2. Direct dial to CNAME-cloaked domain is blocked by DnsResolver CNAME uncloaking -> 403!
    let r_cloaked = sender
        .send_request(
            Request::builder()
                .uri(format!("http://cloaked.example.test:{origin_port}/pixel"))
                .header(header::HOST, format!("cloaked.example.test:{origin_port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r_cloaked.status(),
        StatusCode::FORBIDDEN,
        "CNAME-cloaked domain must be blocked with 403 during encrypted DNS dial"
    );

    // 3. Direct OutboundDialer with SSRF loopback guard (`allow_loopback_targets = false`) MUST
    //    reject `rebind.example.test` (which resolved to 127.0.0.1 via DnsResolver) as SsrfBlocked!
    let strict_dialer = OutboundDialer::new(OutboundDialPolicy {
        allow_loopback_targets: false,
        allow_private_targets: false,
        ..OutboundDialPolicy::default()
    })
    .with_resolver(Arc::clone(&resolver));
    let ssrf_err = strict_dialer
        .dial("rebind.example.test", origin_port)
        .await
        .err()
        .expect("rebind to 127.0.0.1 must fail SSRF check");
    assert!(
        matches!(ssrf_err, ProxyError::SsrfBlocked(_)),
        "expected ProxyError::SsrfBlocked, got {ssrf_err:?}"
    );

    // 4. Cache hit test: dialing `encrypted-ok.example.test` again via strict_dialer (with loopback
    //    allowed) uses DnsResolver cache and does NOT hit mock_dns upstream again!
    let cached_dialer = OutboundDialer::new(OutboundDialPolicy {
        allow_loopback_targets: true,
        allow_private_targets: true,
        ..OutboundDialPolicy::default()
    })
    .with_resolver(Arc::clone(&resolver));
    let q_before_cached = mock_dns.query_count();
    let (_s, used_proxy) = cached_dialer
        .dial("encrypted-ok.example.test", origin_port)
        .await
        .unwrap();
    assert!(!used_proxy);
    assert_eq!(
        mock_dns.query_count(),
        q_before_cached,
        "cached encrypted DNS record should not trigger extra upstream queries"
    );

    // 5. Chained upstream proxy MUST pass domain through directly WITHOUT calling DnsResolver!
    let chained_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chained_port = chained_listener.local_addr().unwrap().port();
    let (connect_line_tx, connect_line_rx) = tokio::sync::oneshot::channel::<String>();
    let chained_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = chained_listener.accept().await {
            let mut buf = [0u8; 512];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            let line = std::str::from_utf8(&buf[..n])
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            let _ = connect_line_tx.send(line);
            let _ = tcp
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let _ = tcp.flush().await;
            let mut ping = [0u8; 4];
            if tcp.read_exact(&mut ping).await.is_ok() && &ping == b"PING" {
                let _ = tcp.write_all(b"CHAINED_OK").await;
                let _ = tcp.flush().await;
            }
        }
    });

    let chained_proxy = DesktopProxyServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&resolver),
        Arc::new(TlsMitmEngine::new()),
        ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        },
        Arc::new(HttpRuleIndex::empty()),
        Some(UpstreamProxy::Http {
            host: "127.0.0.1".to_owned(),
            port: chained_port,
        }),
    )
    .await
    .unwrap();

    let q_before_chained = mock_dns.query_count();
    let mut c = TcpStream::connect(chained_proxy.local_addr())
        .await
        .unwrap();
    c.write_all(
        b"CONNECT chained-domain.example.test:443 HTTP/1.1\r\nHost: chained-domain.example.test:443\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp_buf = [0u8; 256];
    let n = c.read(&mut resp_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&resp_buf[..n])
            .unwrap()
            .contains("200 Connection Established")
    );
    c.write_all(b"PING").await.unwrap();
    let mut chained_banner = [0u8; 10];
    c.read_exact(&mut chained_banner).await.unwrap();
    assert_eq!(&chained_banner, b"CHAINED_OK");

    let seen_connect = connect_line_rx.await.unwrap();
    assert_eq!(
        seen_connect,
        "CONNECT chained-domain.example.test:443 HTTP/1.1"
    );
    assert_eq!(
        mock_dns.query_count(),
        q_before_chained,
        "chained upstream proxy MUST pass domain through without resolving via DnsResolver"
    );

    chained_proxy.stop().await;
    proxy.stop().await;
    chained_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn outbound_dialer_handles_dnsrewrite_ip_dnstype_fallback_and_paused_block_ipv6() {
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_port = v4_listener.local_addr().unwrap().port();
    let v4_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = v4_listener.accept().await {
            let _ = tcp.write_all(b"V4OK").await;
        }
    });

    let v6_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let v6_port = v6_listener.local_addr().unwrap().port();
    let v6_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = v6_listener.accept().await {
            let _ = tcp.write_all(b"V6OK").await;
        }
    });

    let mock_dns = Arc::new(MockDnsUpstream::new(vec![
        (
            "v4-fallback.example.test",
            MockAnswer::A(Ipv4Addr::LOCALHOST),
        ),
        (
            "v6-only.example.test",
            MockAnswer::Aaaa(Ipv6Addr::LOCALHOST),
        ),
    ]));

    let resolver = make_resolver_with_upstream(
        "||v4-fallback.example.test^$dnstype=AAAA\n",
        Arc::clone(&mock_dns) as Arc<dyn UpstreamTransport>,
    );
    resolver.set_dns_rewrites(vec![
        DnsRewriteRule {
            domain_suffix: "rewritten-ip.example.test".to_owned(),
            record_type: None,
            action: DnsRewriteAction::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            list_id: "user".to_owned(),
            raw: "||rewritten-ip.example.test^$dnsrewrite=127.0.0.1".to_owned(),
        },
        DnsRewriteRule {
            domain_suffix: "rewritten-nx.example.test".to_owned(),
            record_type: None,
            action: DnsRewriteAction::Rcode(3),
            list_id: "user".to_owned(),
            raw: "||rewritten-nx.example.test^$dnsrewrite=NXDOMAIN".to_owned(),
        },
    ]);

    let dialer = OutboundDialer::new(OutboundDialPolicy {
        allow_loopback_targets: true,
        allow_private_targets: true,
        ..OutboundDialPolicy::default()
    })
    .with_resolver(Arc::clone(&resolver));

    // 1. `$dnsrewrite` with an IP answer MUST succeed (NOT be rejected as Blocked!).
    let (mut s_rw, used_p) = dialer
        .dial("rewritten-ip.example.test", v4_port)
        .await
        .expect("$dnsrewrite IP rule must resolve & dial cleanly");
    assert!(!used_p);
    let mut b = [0u8; 4];
    s_rw.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"V4OK");

    // 2. `$dnsrewrite` with NXDOMAIN (no IPs) MUST return ProxyError::Blocked.
    let nx_err = dialer
        .dial("rewritten-nx.example.test", v4_port)
        .await
        .err()
        .expect("$dnsrewrite=NXDOMAIN must fail");
    assert!(
        matches!(nx_err, ProxyError::Blocked(_)),
        "expected ProxyError::Blocked for NXDOMAIN rewrite, got {nx_err:?}"
    );

    // 3. Single-record-type block `||v4-fallback.example.test^$dnstype=AAAA` MUST still dial IPv4!
    let (mut s_v4, _) = dialer
        .dial("v4-fallback.example.test", v4_port)
        .await
        .expect("$dnstype=AAAA block must still allow IPv4 A resolution");
    s_v4.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"V4OK");

    // 4. `block_ipv6 = true` with `protection_enabled = true` suppresses AAAA for v6-only host.
    resolver.update_config(|c| {
        c.protection_enabled = true;
        c.block_ipv6 = true;
    });
    assert!(
        dialer.dial("v6-only.example.test", v6_port).await.is_err(),
        "active block_ipv6 must suppress AAAA"
    );

    // 5. Pausing protection (`protection_enabled = false`) while `block_ipv6 = true` MUST NOT
    //    suppress AAAA — `v6-only.example.test` resolves `::1` and dials cleanly!
    resolver.update_config(|c| {
        c.protection_enabled = false;
        c.block_ipv6 = true;
    });
    let (mut s_v6, _) = dialer
        .dial("v6-only.example.test", v6_port)
        .await
        .expect("paused protection must not honor block_ipv6");
    s_v6.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"V6OK");

    v4_task.abort();
    v6_task.abort();
}
