use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use adshield_dns::{BlockMode, DnsResolver, ResolverConfig, build_query_packet, parse_message};
use adshield_filter::{DnsRecordType, FilterEngineBuilder};
use adshield_proto::{AntiDpiConfig, AntiDpiSplitStrategy, ServiceConfig, UpstreamProxy};
use adshield_proxy::{
    ContentEncodingKind, DesktopProxyServer, HostNetworkContext, HttpRuleIndex, LocalParentalStore,
    VIRTUAL_LOCAL_API_HOST, apply_hls_rules, apply_jsonprune_rules, apply_replace_rules,
    apply_xmlprune_rules, compress_body, compute_ne_rules, decompress_body_bounded,
    escape_js_string, split_tls_client_hello_record,
};
use adshield_tls::{RootCaMaterial, TlsMitmEngine};
use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
use base64::Engine as _;
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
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

fn make_resolver(rules: &str) -> Arc<DnsResolver> {
    let mut b = FilterEngineBuilder::new();
    b.add_subscription_list("user-byol", rules);
    let engine = Arc::new(b.build().unwrap());
    Arc::new(DnsResolver::new(
        engine,
        Arc::new(adshield_dns::NetworkUpstream::new(
            adshield_dns::UpstreamProtocol::Udp {
                addr: SocketAddr::from(([127, 0, 0, 1], 1)),
                fallback_addrs: Vec::new(),
            },
        )),
        ResolverConfig {
            protection_enabled: true,
            block_mode: BlockMode::NullIp,
            ..ResolverConfig::default()
        },
    ))
}

#[tokio::test]
async fn tier3_plain_http_keep_alive_filters_multiple_requests_on_one_connection() {
    // Origin HTTP/1.1 Keep-Alive server counting accepted TCP connections.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_conns = Arc::new(AtomicUsize::new(0));
    let origin_conns_srv = Arc::clone(&origin_conns);

    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            origin_conns_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path_q = req
                        .uri()
                        .path_and_query()
                        .map_or("/", |p| p.as_str())
                        .to_owned();
                    let dnt = req
                        .headers()
                        .get("dnt")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let has_xcd = req.headers().contains_key("x-client-data");
                    let body = format!(
                        r#"<!doctype html><html><head><title>Origin</title></head><body><div class="ad-slot">buy</div><p id="echo">{path_q}|dnt={dnt}|xcd={has_xcd}</p></body></html>"#
                    );
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                            .header("content-security-policy", "script-src 'nonce-TESTNONCE123'")
                            .header("x-track-resp", "secret")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = hyper_auto::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let rules_text = r#"
||blocked-beacon.example.test^
||127.0.0.1/ads/pixel.js$redirect=noopjs
||127.0.0.1^$removeparam=utm_source
||127.0.0.1^$removeheader=x-track-resp
127.0.0.1##.ad-slot
127.0.0.1#?#div:has-text(Sponsored)
127.0.0.1#%#//scriptlet('set-constant', 'adsEnabled', 'false')
"#;
    let resolver = make_resolver(rules_text);
    let http_rules = Arc::new(HttpRuleIndex::from_sources([("byol", rules_text)]));
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.stealth.enabled = true;
    cfg.stealth.send_do_not_track = true;
    cfg.stealth.remove_x_client_data = true;
    cfg.stealth.block_webrtc = true;

    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        resolver,
        Arc::new(TlsMitmEngine::new()),
        cfg,
        http_rules,
        None,
        true, // allow loopback origin for offline test
    )
    .await
    .unwrap();

    // Send 3 sequential HTTP/1.1 Keep-Alive requests over a SINGLE client TCP connection!
    let client_tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Request 1: `$redirect=noopjs` returns 200 benign JS directly without hitting origin!
    let r1 = sender
        .send_request(
            Request::builder()
                .uri(format!(
                    "http://127.0.0.1:{}/ads/pixel.js",
                    origin_addr.port()
                ))
                .header(header::HOST, format!("127.0.0.1:{}", origin_addr.port()))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-adshield-redirect").unwrap(), "noopjs");
    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(b1.as_ref(), b"(function(){})();");

    // Request 2: HTML page rewritten with `$removeparam`, Stealth (`dnt=1`, `X-Client-Data` stripped),
    // `$removeheader`, CSP nonce-aware `<style>` + Scriptlets + on-demand `ExtendedCss`!
    let r2 = sender
        .send_request(
            Request::builder()
                .uri(format!(
                    "http://127.0.0.1:{}/article?id=7&utm_source=tracker",
                    origin_addr.port()
                ))
                .header(header::HOST, format!("127.0.0.1:{}", origin_addr.port()))
                .header("x-client-data", "leak-me")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert!(
        r2.headers().get("x-track-resp").is_none(),
        "$removeheader must strip response header"
    );
    let b2 =
        String::from_utf8(r2.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(b2.contains("/article?id=7|dnt=1|xcd=false"), "got: {b2}");
    assert!(
        b2.contains(r#"<style data-adshield="1" nonce="TESTNONCE123">.ad-slot{display:none!important}</style>"#),
        "must inject CSS with extracted CSP nonce: {b2}"
    );
    assert!(
        b2.contains(r#"<script data-adshield="1" nonce="TESTNONCE123">"#),
        "must inject scriptlets + stealth + ExtendedCss with CSP nonce: {b2}"
    );
    assert!(
        b2.contains("RTCPeerConnection"),
        "stealth WebRTC shim missing"
    );
    assert!(b2.contains("adsEnabled"), "set-constant scriptlet missing");
    assert!(
        b2.contains("Sponsored"),
        "on-demand ExtendedCss runtime missing"
    );

    // Request 3 on the SAME Keep-Alive connection hits the SAME reused upstream TCP connection!
    let r3 = sender
        .send_request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{}/second", origin_addr.port()))
                .header(header::HOST, format!("127.0.0.1:{}", origin_addr.port()))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(
        origin_conns.load(Ordering::SeqCst),
        1,
        "upstream HTTP/1.1 Keep-Alive connection should be reused across requests"
    );

    proxy.stop().await;
    origin_task.abort();
}

#[tokio::test]
async fn layer2_https_mitm_supports_h2_doh_intercept_and_virtual_local_api_tokens() {
    // 1. Setup origin HTTPS server speaking HTTP/2 (`h2`) with gzip HTML + JSON response.
    let origin_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let origin_inter = origin_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let origin_leaf = origin_inter
        .mint_leaf("origin-h2.example.test", &["127.0.0.1".to_owned()], 30)
        .unwrap();

    let mut origin_tls_cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(TestCertResolver(origin_leaf.certified_key)));
    origin_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            let acc = origin_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    if req.uri().path() == "/api.json" {
                        let json = r#"{"ok":true,"adPlacements":[{"id":1}],"playerAds":[1,2]}"#;
                        let gz = compress_body(json.as_bytes(), ContentEncodingKind::Gzip).unwrap();
                        return Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .header(header::CONTENT_ENCODING, "gzip")
                                .body(Full::new(Bytes::from(gz)))
                                .unwrap(),
                        );
                    }
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html")
                        .body(Full::new(Bytes::from(
                            "<html><head></head><body><script class=\"ad-inline\">bad()</script><main>clean</main></body></html>",
                        )))
                        .unwrap())
                });
                let _ = hyper_auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    // 2. Setup Layer 2 AdShield local personal CA + ephemeral 24h Intermediate CA.
    let local_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let local_inter = local_root
        .mint_intermediate_ca(Duration::from_secs(24 * 3600))
        .unwrap();
    let tls_engine = Arc::new(TlsMitmEngine::new());
    tls_engine.set_upstream_root_store(origin_root.to_root_cert_store().unwrap());
    tls_engine.install_intermediate_ca(local_inter);

    let rules_text = r#"
||tracker-doh.example.test^
||origin-h2.example.test/api.json$jsonprune=adPlacements playerAds
origin-h2.example.test$$script.ad-inline
"#;
    let resolver = make_resolver(rules_text);
    let http_rules = Arc::new(HttpRuleIndex::from_sources([("byol", rules_text)]));

    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.https.enabled = true;
    cfg.https.ocsp_check_enabled = false;
    cfg.dns.filter_browser_doh = true;

    let proxy = DesktopProxyServer::start_with_options(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        resolver,
        Arc::clone(&tls_engine),
        cfg,
        http_rules,
        None,
        true,
    )
    .await
    .unwrap();

    // Helper: client TLS config trusting ONLY AdShield's Local Personal Root CA.
    let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(local_root.to_root_cert_store().unwrap())
    .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let client_connector = TlsConnector::from(Arc::new(client_tls_cfg));

    // A) CONNECT to loopback origin port with SNI `origin-h2.example.test` over HTTP/2!
    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    tcp.write_all(
        format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut hdr_buf = vec![0u8; 256];
    let n = tcp.read(&mut hdr_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&hdr_buf[..n])
            .unwrap()
            .contains("200 Connection Established")
    );

    let tls = client_connector
        .connect(
            ServerName::try_from("origin-h2.example.test".to_owned()).unwrap(),
            tcp,
        )
        .await
        .expect("client trusts AdShield [leaf, intermediate] chain");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "MITM must mirror negotiated upstream h2 ALPN"
    );

    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // A1: gzip JSON response gets decompressed, `$jsonprune`d, and recompressed cleanly!
    let resp_json = h2_sender
        .send_request(
            Request::builder()
                .uri("https://origin-h2.example.test/api.json")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_json.status(), StatusCode::OK);
    let gz_bytes = resp_json.into_body().collect().await.unwrap().to_bytes();
    let plain_json = String::from_utf8(
        decompress_body_bounded(&gz_bytes, ContentEncodingKind::Gzip, 1024 * 1024).unwrap(),
    )
    .unwrap();
    assert!(plain_json.contains(r#""ok":true"#));
    assert!(!plain_json.contains("adPlacements"));
    assert!(!plain_json.contains("playerAds"));

    // A2: `$$script.ad-inline` HTML filter removes the ad `<script>` via `lol_html`!
    let resp_html = h2_sender
        .send_request(
            Request::builder()
                .uri("https://origin-h2.example.test/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let html = String::from_utf8(
        resp_html
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        !html.contains("ad-inline"),
        "lol_html must strip matched element: {html}"
    );
    assert!(html.contains("<main>clean</main>"));

    // A3: In-process RFC 8484 DoH interception (POST + GET) answers blocked domain with 0.0.0.0!
    let q_wire = build_query_packet(0x4242, "tracker-doh.example.test", DnsRecordType::A).unwrap();
    let doh_post = h2_sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("https://origin-h2.example.test/dns-query")
                .header(header::CONTENT_TYPE, "application/dns-message")
                .body(Full::new(Bytes::from(q_wire.clone())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(doh_post.status(), StatusCode::OK);
    let doh_wire = doh_post.into_body().collect().await.unwrap().to_bytes();
    let parsed_dns = parse_message(&doh_wire).unwrap();
    assert_eq!(parsed_dns.header.id, 0x4242);
    assert_eq!(parsed_dns.header.rcode(), 0);
    assert_eq!(parsed_dns.header.ancount, 1);

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&q_wire);
    let doh_get = h2_sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "https://origin-h2.example.test/dns-query?dns={b64}"
                ))
                .header(header::ACCEPT, "application/dns-message")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(doh_get.status(), StatusCode::OK);

    // B) Virtual HTTPS LocalAPI (`https://local.adshield.internal`): `/cert.cer` + single-use token!
    let mut api_tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    api_tcp
        .write_all(
            format!("CONNECT {VIRTUAL_LOCAL_API_HOST}:443 HTTP/1.1\r\nHost: {VIRTUAL_LOCAL_API_HOST}:443\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut b = vec![0u8; 256];
    let n = api_tcp.read(&mut b).await.unwrap();
    assert!(std::str::from_utf8(&b[..n]).unwrap().contains("200"));

    let mut api_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(local_root.to_root_cert_store().unwrap())
    .with_no_client_auth();
    api_client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let api_tls = TlsConnector::from(Arc::new(api_client_cfg))
        .connect(
            ServerName::try_from(VIRTUAL_LOCAL_API_HOST.to_owned()).unwrap(),
            api_tcp,
        )
        .await
        .unwrap();
    let (mut api_sender, api_conn) = hyper::client::conn::http1::handshake(TokioIo::new(api_tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = api_conn.await;
    });

    let cert_resp = api_sender
        .send_request(
            Request::builder()
                .uri("/cert.cer")
                .header(header::HOST, VIRTUAL_LOCAL_API_HOST)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let der = cert_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(der.as_ref(), local_root.cert_der());

    // Single-use URL-bound HMAC-SHA256 bypass token: wrong URL -> 403, valid URL once -> 200, replay -> 403!
    let target_url = "https://warned.example.test/page";
    let tok = proxy
        .filter_pipeline()
        .local_api_tokens()
        .issue_token(target_url, Duration::from_secs(60));
    let wrong_url = api_sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/api/v1/bypass")
                .header(header::HOST, VIRTUAL_LOCAL_API_HOST)
                .body(Full::new(Bytes::from(
                    serde_json::json!({"token": tok, "url": "https://other.example.test/"})
                        .to_string(),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_url.status(), StatusCode::FORBIDDEN);

    let first_use = api_sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/api/v1/bypass")
                .header(header::HOST, VIRTUAL_LOCAL_API_HOST)
                .body(Full::new(Bytes::from(
                    serde_json::json!({"token": tok, "url": target_url}).to_string(),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_use.status(), StatusCode::OK);

    let replay = api_sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/api/v1/bypass")
                .header(header::HOST, VIRTUAL_LOCAL_API_HOST)
                .body(Full::new(Bytes::from(
                    serde_json::json!({"token": tok, "url": target_url}).to_string(),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        replay.status(),
        StatusCode::FORBIDDEN,
        "replayed token MUST be rejected"
    );

    proxy.stop().await;
    origin_task.abort();
}

#[tokio::test]
async fn proxy_peel_chaining_fails_closed_when_upstream_unavailable_and_supports_socks5() {
    let resolver = make_resolver("||ads-chain.example.test^\n");
    let cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };

    // Unreachable chained upstream proxy (like stopped FlClash port) MUST fail closed with 502!
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let proxy = DesktopProxyServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        resolver,
        Arc::new(TlsMitmEngine::new()),
        cfg,
        Arc::new(HttpRuleIndex::empty()),
        Some(UpstreamProxy::Http {
            host: "127.0.0.1".to_owned(),
            port: dead_port,
        }),
    )
    .await
    .unwrap();

    // 1. Blocked domain via SOCKS5 returns 0x02 (not allowed by ruleset)
    let mut s5 = TcpStream::connect(proxy.local_addr()).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    s5.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [0x05, 0x00]);
    let dom = b"ads-chain.example.test";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
    req.extend_from_slice(dom);
    req.extend_from_slice(&443u16.to_be_bytes());
    s5.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s5.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x02, "blocked domain over SOCKS5 must return 0x02");

    // 2. Allowed domain via HTTP CONNECT when chained upstream is down fails closed with 502!
    let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
    c.write_all(
        b"CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = vec![0u8; 128];
    let n = c.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .contains("502 Bad Gateway"),
        "unreachable chained upstream must fail closed"
    );

    proxy.stop().await;
}

#[test]
fn antidpi_content_transforms_parental_argon2_scriptlet_escape_and_ne_rules_work() {
    // 1. AntiDPI TLS ClientHello split across all 5 strategies preserves exact handshake payload.
    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]);
    ch_body.extend_from_slice(&[0x11; 32]);
    ch_body.push(0);
    ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    let host = b"sni-split.example.test";
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
    exts.extend_from_slice(host);
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut hs = vec![
        0x01,
        0,
        (ch_body.len() >> 8) as u8,
        (ch_body.len() & 0xFF) as u8,
    ];
    hs.extend_from_slice(&ch_body);
    let mut tls_rec = vec![
        0x16,
        0x03,
        0x01,
        (hs.len() >> 8) as u8,
        (hs.len() & 0xFF) as u8,
    ];
    tls_rec.extend_from_slice(&hs);

    for strat in [
        AntiDpiSplitStrategy::MiddleOfSni,
        AntiDpiSplitStrategy::BeforeSniHeader,
        AntiDpiSplitStrategy::EndOfSni,
        AntiDpiSplitStrategy::RandomInSni,
        AntiDpiSplitStrategy::FixedOffset,
    ] {
        let cfg = AntiDpiConfig {
            enabled: true,
            split_strategy: strat,
            client_hello_split_fragment_size: 20,
            ..AntiDpiConfig::default()
        };
        let (r1, r2) = split_tls_client_hello_record(&tls_rec, &cfg).expect("split record");
        assert_eq!(&r1[0..3], &[0x16, 0x03, 0x01]);
        assert_eq!(&r2[0..3], &[0x16, 0x03, 0x01]);
        let mut recombined = Vec::new();
        recombined.extend_from_slice(&r1[5..]);
        recombined.extend_from_slice(&r2[5..]);
        assert_eq!(
            recombined, hs,
            "strategy {strat:?} must preserve exact ClientHello bytes"
        );
    }

    // 2. Content transforms: `$replace`, `$jsonprune`, `$xmlprune`, `$hls`, brotli & zstd round-trip.
    let (rep, ch) = apply_replace_rules("hello ads world ads", &["/ads/clean/g".to_owned()]);
    assert!(ch && rep == "hello clean world clean");

    let pruned = apply_jsonprune_rules(
        r#"{"items":[{"name":"ok","ad":1},{"name":"ok2","ad":2}]}"#,
        &["items.*.ad".to_owned()],
    )
    .unwrap();
    assert!(!pruned.contains("\"ad\""));

    let (xml, xch) = apply_xmlprune_rules(
        "<VAST><Ad id=\"1\"><InLine/></Ad><Content>ok</Content></VAST>",
        &["//Ad".to_owned()],
    );
    assert!(xch && !xml.contains("<Ad") && xml.contains("<Content>ok</Content>"));

    let m3u8 = "#EXTM3U\n#EXTINF:5.0,\nhttps://cdn.example/video1.ts\n#EXTINF:15.0,\nhttps://cdn.example/ad_stitch_01.ts\n";
    let (hls_out, hch) = apply_hls_rules(m3u8, &["ad_stitch".to_owned()]);
    assert!(hch && !hls_out.contains("ad_stitch") && hls_out.contains("video1.ts"));

    for enc in [ContentEncodingKind::Brotli, ContentEncodingKind::Zstd] {
        let comp = compress_body(b"adshield-phase3-compression-check", enc).unwrap();
        let dec = decompress_body_bounded(&comp, enc, 1024).unwrap();
        assert_eq!(dec, b"adshield-phase3-compression-check");
    }

    // 3. Scriptlet string escaper blocks `</script>` breakout!
    let escaped = escape_js_string("foo</script><img src=x>");
    assert!(!escaped.contains("</script>"));
    assert!(escaped.contains("\\u003C"));

    // 4. Local Argon2 parental password verifier
    let salt = SaltString::encode_b64(&[0x42u8; 16]).unwrap();
    let hash = Argon2::default()
        .hash_password(b"local-secret-pin", &salt)
        .unwrap()
        .to_string();
    assert!(LocalParentalStore::verify_password(
        &hash,
        "local-secret-pin"
    ));
    assert!(!LocalParentalStore::verify_password(&hash, "wrong-pin"));

    // 5. Dynamic NE A/B/C ruleset calculation
    let mut ne_cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    ne_cfg.https.filter_http3 = true;
    ne_cfg.network.exclude_ports = vec![22];
    let ne = compute_ne_rules(
        &ne_cfg,
        &HostNetworkContext {
            system_dns_servers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
            active_lan_subnets: vec!["192.168.1.0/24".parse().unwrap()],
            detected_system_proxies: vec![SocketAddr::from(([127, 0, 0, 1], 7890))],
        },
    );
    assert!(ne.included.iter().any(|r| r.label == "group-b-system-dns"
        && r.cidr.to_string() == "192.168.1.1/32"
        && r.port.is_none()));
    assert!(ne.included.iter().any(|r| r.label == "group-b-local-proxy"
        && r.port == Some(7890)
        && r.applies_to_loopback));
    assert!(ne.excluded.iter().any(|r| r.label == "group-c-active-lan"));
    assert!(ne.excluded.iter().any(|r| r.port == Some(22)));

    // Keep AtomicBool import exercised cleanly
    let flag = AtomicBool::new(false);
    assert!(!flag.load(Ordering::Relaxed));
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
