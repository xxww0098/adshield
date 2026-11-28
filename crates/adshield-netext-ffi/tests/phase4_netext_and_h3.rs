use std::{
    ffi::{CStr, CString},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use adshield_dns::{DnsResolver, ResolverConfig, build_query_packet, parse_message};
use adshield_filter::{DnsRecordType, FilterEngineBuilder, SnapshotBuilder};
use adshield_netext_ffi::{
    ChannelUdpSocket, FlowAppMeta, FlowGate, FlowGateDecision, NetExtEngine, ReconfigState,
    ReconfigStateMachine, SnapshotContainer, UdpDatagramAction, c_abi, run_h3_mitm_session,
};
use adshield_proto::{DnsBlockModeConfig, FilteredAppEntry, ServiceConfig};
use adshield_proxy::{FilterPipeline, HostNetworkContext, HttpRuleIndex};
use adshield_tls::{RootCaMaterial, TlsMitmEngine};
use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode, header};
use quinn::{
    Endpoint,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::ServerConfig;

#[test]
fn three_gate_flow_gate_handles_null_ip_system_dns_app_allowlist_and_network_rules() {
    let mut snap_builder = SnapshotBuilder::new(42);
    snap_builder.add_rules_text("198.51.100.0/24$network\n@@198.51.100.7$network\n", false);
    let snap_bytes = snap_builder.build_bytes();

    let tmp = std::env::temp_dir().join(format!("adshield-gate-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let container = SnapshotContainer::open(&tmp).unwrap();
    let (mapped, desc) = container.ingest_snapshot_bytes(&snap_bytes).unwrap();
    assert_eq!(desc.generation, 42);

    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.apps.filtered_apps.push(FilteredAppEntry {
        bundle_id: "com.apple.Safari".to_owned(),
        display_name: "Safari".to_owned(),
        enabled: true,
        path_globs: vec!["/Applications/Safari.app/*".to_owned()],
    });

    let gate = FlowGate::new(cfg, true);
    gate.set_snapshot(mapped);

    let curl = FlowAppMeta {
        bundle_id: Some("com.apple.curl".to_owned()),
        executable_path: Some("/usr/bin/curl".to_owned()),
        pid: Some(100),
    };
    let safari_webkit = FlowAppMeta {
        bundle_id: Some("com.apple.WebKit.Networking".to_owned()),
        executable_path: Some("/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc".to_owned()),
        pid: Some(101),
    };
    let warp_vpn = FlowAppMeta {
        bundle_id: Some("com.cloudflare.1dot1dot1dot1.macos".to_owned()),
        executable_path: None,
        pid: Some(102),
    };

    // Gate 0: Null-IP (`0.0.0.0` / `::`) MUST be intercepted & reset immediately (Ch 17.4).
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443, &curl),
        FlowGateDecision::NullIpReset
    );
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80, &curl),
        FlowGateDecision::NullIpReset
    );

    // Gate 1: Port 53 DNS applies to ALL apps (including `curl`) EXCEPT `dns_exclude_bundle_ids` (WARP).
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53, &curl),
        FlowGateDecision::InterceptDnsInProcess
    );
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53, &warp_vpn),
        FlowGateDecision::BypassNative
    );

    // Gate 2: Non-allowlisted `curl` bypasses zero-copy; `WebKit.Networking` inherits Safari allowlist!
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443, &curl),
        FlowGateDecision::BypassNative
    );
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443, &safari_webkit),
        FlowGateDecision::InterceptProxyPipeline
    );
    // `$network` IP/CIDR block + allow exception evaluated against immutable mmap snapshot!
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 443, &safari_webkit),
        FlowGateDecision::BlockAndReset
    );
    assert_eq!(
        gate.evaluate_tcp_flow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443, &safari_webkit),
        FlowGateDecision::BypassNative
    );

    // Per-datagram UDP routing: gQUIC dropped, DNS dispatched in-process, Null-IP dropped.
    let mut gquic = [0u8; 16];
    gquic[0] = 0x09;
    gquic[9..13].copy_from_slice(b"Q046");
    assert_eq!(
        gate.route_udp_datagram(
            IpAddr::V4(Ipv4Addr::new(142, 250, 72, 14)),
            443,
            &gquic,
            &safari_webkit
        ),
        UdpDatagramAction::DropGquic
    );
    assert_eq!(
        gate.route_udp_datagram(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53, &[0u8; 16], &curl),
        UdpDatagramAction::DispatchDnsInProcess
    );
    assert_eq!(
        gate.route_udp_datagram(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443, &[0u8; 16], &safari_webkit),
        UdpDatagramAction::DropNullIp
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn snapshot_container_boots_last_known_good_rejects_tamper_and_runs_reconfig_fsm_and_c_abi() {
    let tmp = std::env::temp_dir().join(format!("adshield-cabi-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let container_dir = tmp.join("sysext-container");
    let stage_file = tmp.join("rules.stage.bin");

    let mut sb = SnapshotBuilder::new(7);
    sb.add_rules_text("203.0.113.0/24$network\n", false);
    let valid_bytes = sb.build_bytes();
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(&stage_file, &valid_bytes).unwrap();

    // Verify tamper rejection (flip one payload byte -> BLAKE3 mismatch!).
    let mut tampered = valid_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let container = SnapshotContainer::open(&container_dir).unwrap();
    assert!(container.ingest_snapshot_bytes(&tampered).is_err());

    // Verify ReconfigStateMachine separates zero-drop RuleHotSwap vs UDP-epoch NetReconfig.
    let mut cfg1 = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg1.apps.filtered_apps.push(FilteredAppEntry {
        bundle_id: "com.google.Chrome".to_owned(),
        display_name: "Chrome".to_owned(),
        enabled: true,
        path_globs: Vec::new(),
    });
    let fsm = ReconfigStateMachine::new(ServiceConfig::default());
    fsm.mark_ready();
    assert_eq!(fsm.state(), ReconfigState::Ready);
    let epoch_before = fsm.udp_epoch();
    fsm.run_rule_hot_swap(|| {});
    assert_eq!(fsm.udp_epoch(), epoch_before, "RuleHotSwap must NOT bump udp_epoch");

    let plan = fsm.apply_network_reconfig(
        &cfg1,
        &HostNetworkContext {
            system_dns_servers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
            active_lan_subnets: vec!["192.168.1.0/24".parse().unwrap()],
            detected_system_proxies: vec![SocketAddr::from(([127, 0, 0, 1], 7890))],
        },
    );
    assert!(plan.close_active_udp_flows);
    assert_eq!(plan.udp_epoch, epoch_before + 1);
    assert_eq!(plan.newly_filtered_bundle_ids, vec!["com.google.Chrome".to_owned()]);

    // Exercise C-ABI lifecycle + boot persistence across restart without main UI!
    let dir_c = CString::new(container_dir.to_str().unwrap()).unwrap();
    let stage_c = CString::new(stage_file.to_str().unwrap()).unwrap();
    let cfg_c = CString::new(serde_json::to_string(&cfg1).unwrap()).unwrap();
    let host_c = CString::new(r#"{"system_dns_servers":["192.168.1.1"],"detected_system_proxies":["127.0.0.1:7890"]}"#).unwrap();

    // SAFETY: Passing valid NUL-terminated CStrings and checking non-null handles cleanly.
    unsafe {
        let handle = c_abi::adshield_netext_create(dir_c.as_ptr());
        assert!(!handle.is_null());

        let plan_ptr = c_abi::adshield_netext_apply_config_json(handle, cfg_c.as_ptr(), host_c.as_ptr());
        assert!(!plan_ptr.is_null());
        let plan_json = CStr::from_ptr(plan_ptr).to_str().unwrap().to_owned();
        c_abi::adshield_netext_string_free(plan_ptr);
        assert!(plan_json.contains("group-b-local-proxy"));

        assert_eq!(c_abi::adshield_netext_reload_snapshot(handle, stage_c.as_ptr()), 0);

        let ip_blocked = CString::new("203.0.113.55").unwrap();
        let chrome_bid = CString::new("com.google.Chrome").unwrap();
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                handle,
                ip_blocked.as_ptr(),
                443,
                chrome_bid.as_ptr(),
                std::ptr::null(),
                999
            ),
            FlowGateDecision::BlockAndReset as i32
        );
        c_abi::adshield_netext_destroy(handle);
    }

    // Boot a brand-new NetExtEngine instance from container_dir ONLY (no UI push!) -> Ch 17.10!
    let rebooted = NetExtEngine::boot(&container_dir).unwrap();
    assert_eq!(rebooted.flow_gate().active_snapshot_generation(), 7);
    assert_eq!(
        rebooted.flow_gate().evaluate_tcp_flow(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
            443,
            &FlowAppMeta {
                bundle_id: Some("com.google.Chrome".to_owned()),
                executable_path: None,
                pid: None,
            }
        ),
        FlowGateDecision::BlockAndReset
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn two_leg_http3_mitm_over_virtual_channel_udp_socket_runs_shared_10_stage_filters() {
    // 1. Start real offline origin HTTP/3 (`quinn` + `h3`) server on loopback.
    let origin_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let origin_inter = origin_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let origin_leaf = origin_inter
        .mint_leaf("h3-origin.example.test", &[], 30)
        .unwrap();

    let mut origin_tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(TestResolver(origin_leaf.certified_key)));
    origin_tls.alpn_protocols = vec![b"h3".to_vec()];
    let origin_quic = QuicServerConfig::try_from(origin_tls).unwrap();
    let origin_ep = Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(origin_quic)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap();
    let origin_addr = origin_ep.local_addr().unwrap();

    let origin_task = tokio::spawn(async move {
        if let Some(incoming) = origin_ep.accept().await
            && let Ok(conn) = incoming.await
            && let Ok(mut h3_srv) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
        {
            while let Ok(Some(req_res)) = h3_srv.accept().await {
                if let Ok((req, mut stream)) = req_res.resolve_request().await {
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map_or("/", |p| p.as_str())
                        .to_owned();
                    let body = format!(
                        "<html><head></head><body><div class=\"h3-ad\">ad</div><p>{pq}</p></body></html>"
                    );
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html")
                        .body(())
                        .unwrap();
                    if stream.send_response(resp).await.is_ok() {
                        let _ = stream.send_data(Bytes::from(body)).await;
                        let _ = stream.finish().await;
                    }
                }
            }
        }
    });

    // 2. Configure Layer 2 AdShield TLS MITM + shared 10-stage FilterPipeline + DnsResolver.
    let local_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let local_inter = local_root
        .mint_intermediate_ca(Duration::from_secs(24 * 3600))
        .unwrap();
    let tls_engine = Arc::new(TlsMitmEngine::new());
    tls_engine.set_upstream_root_store(origin_root.to_root_cert_store().unwrap());
    tls_engine.install_intermediate_ca(local_inter);

    let rules_text = r#"
||blocked-h3-doh.example.test^
||h3-origin.example.test/ad.js$redirect=noopjs
||h3-origin.example.test^$removeparam=fbclid
h3-origin.example.test##.h3-ad
"#;
    let mut fb = FilterEngineBuilder::new();
    fb.add_subscription_list("byol", rules_text);
    let resolver = Arc::new(DnsResolver::with_default_upstream(
        Arc::new(fb.build().unwrap()),
        ResolverConfig {
            protection_enabled: true,
            ..ResolverConfig::default()
        },
    ));
    let mut svc_cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    svc_cfg.https.enabled = true;
    svc_cfg.https.filter_http3 = true;
    svc_cfg.https.ocsp_check_enabled = false;
    svc_cfg.dns.filter_browser_doh = true;
    let filters = Arc::new(FilterPipeline::new(
        svc_cfg,
        Arc::new(HttpRuleIndex::from_sources([("byol", rules_text)])),
    ));

    // 3. Bridge a real client UDP socket into our virtual `ChannelUdpSocket` (simulating NEAppProxyUDPFlow!).
    let relay_udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay_udp.local_addr().unwrap();
    let (chan_sock, mut peer_handle) = ChannelUdpSocket::pair(relay_addr);

    let mitm_task = tokio::spawn(run_h3_mitm_session(
        "h3-origin.example.test",
        origin_addr,
        chan_sock,
        Arc::clone(&tls_engine),
        Arc::clone(&resolver),
        Arc::clone(&filters),
        Some("com.apple.Safari".to_owned()),
    ));

    // Pump UDP datagrams bidirectionally between real client socket and virtual `ChannelUdpSocket`!
    let relay_pump = Arc::clone(&relay_udp);
    let pump_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                recv_res = relay_pump.recv_from(&mut buf) => {
                    let Ok((n, src)) = recv_res else { break; };
                    peer_handle.push_from_client(src, buf[..n].to_vec());
                }
                out_opt = peer_handle.recv_for_client() => {
                    let Some((dst, pkt)) = out_opt else { break; };
                    let _ = relay_pump.send_to(&pkt, dst).await;
                }
            }
        }
    });

    // 4. Connect a real HTTP/3 (`quinn` + `h3`) client trusting ONLY AdShield's Local Personal Root CA!
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(local_root.to_root_cert_store().unwrap())
    .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client_ep = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).unwrap(),
    )));

    let client_conn = client_ep
        .connect(relay_addr, "h3-origin.example.test")
        .unwrap()
        .await
        .expect("HTTP/3 client connects through virtual ChannelUdpSocket MITM");

    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(client_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // A) `$redirect=noopjs` over HTTP/3!
    let mut s1 = send_req
        .send_request(
            Request::builder()
                .uri("https://h3-origin.example.test/ad.js")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    s1.finish().await.unwrap();
    let r1 = s1.recv_response().await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let mut b1 = Vec::new();
    while let Some(mut c) = s1.recv_data().await.unwrap() {
        b1.extend_from_slice(&c.copy_to_bytes(c.remaining()));
    }
    assert_eq!(b1, b"(function(){})();");

    // B) `$removeparam=fbclid` + `##.h3-ad` CSS injection over HTTP/3!
    let mut s2 = send_req
        .send_request(
            Request::builder()
                .uri("https://h3-origin.example.test/page?x=1&fbclid=spy")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    s2.finish().await.unwrap();
    let r2 = s2.recv_response().await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let mut b2 = Vec::new();
    while let Some(mut c) = s2.recv_data().await.unwrap() {
        b2.extend_from_slice(&c.copy_to_bytes(c.remaining()));
    }
    let html2 = String::from_utf8(b2).unwrap();
    assert!(html2.contains("/page?x=1</p>"), "fbclid must be stripped: {html2}");
    assert!(
        html2.contains(".h3-ad{display:none!important}"),
        "HTML CSS injection must apply over HTTP/3: {html2}"
    );

    // C) In-process RFC 8484 DoH over HTTP/3 interception!
    let q_wire = build_query_packet(0x7777, "blocked-h3-doh.example.test", DnsRecordType::A).unwrap();
    let mut s3 = send_req
        .send_request(
            Request::builder()
                .method("POST")
                .uri("https://h3-origin.example.test/dns-query")
                .header(header::CONTENT_TYPE, "application/dns-message")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    s3.send_data(Bytes::from(q_wire)).await.unwrap();
    s3.finish().await.unwrap();
    let r3 = s3.recv_response().await.unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    let mut b3 = Vec::new();
    while let Some(mut c) = s3.recv_data().await.unwrap() {
        b3.extend_from_slice(&c.copy_to_bytes(c.remaining()));
    }
    let parsed_dns = parse_message(&b3).unwrap();
    assert_eq!(parsed_dns.header.id, 0x7777);
    assert_eq!(parsed_dns.header.ancount, 1);

    driver_task.abort();
    pump_task.abort();
    mitm_task.abort();
    origin_task.abort();
}

#[derive(Debug)]
struct TestResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for TestResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[test]
fn netext_apply_config_propagates_dns_block_modes_and_ttl() {
    let tmp = std::env::temp_dir().join(format!(
        "adshield-netext-cfg-prop-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let engine = NetExtEngine::boot(&tmp).expect("boot netext engine");

    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.dns.adblock_block_mode = DnsBlockModeConfig::NxDomain;
    cfg.dns.hosts_block_mode = DnsBlockModeConfig::Refused;
    cfg.dns.blocked_response_ttl_secs = 120;

    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config");

    let rc = engine.pipeline_ctx().resolver.config();
    assert!(rc.protection_enabled);
    assert_eq!(rc.block_mode, adshield_dns::BlockMode::NxDomain);
    assert_eq!(rc.hosts_block_mode, Some(adshield_dns::BlockMode::Refused));
    assert_eq!(rc.blocked_response_ttl_secs, 120);

    // CustomIp round-trip check
    let mut cfg2 = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg2.dns.adblock_block_mode = DnsBlockModeConfig::CustomIp {
        ipv4: "198.51.100.9".to_owned(),
        ipv6: "2001:db8::9".to_owned(),
    };
    engine
        .apply_config(cfg2, &HostNetworkContext::default())
        .expect("apply_config custom ip");

    let rc2 = engine.pipeline_ctx().resolver.config();
    assert_eq!(
        rc2.block_mode,
        adshield_dns::BlockMode::CustomIp {
            ipv4: Ipv4Addr::new(198, 51, 100, 9),
            ipv6: "2001:db8::9".parse::<Ipv6Addr>().unwrap(),
        }
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
