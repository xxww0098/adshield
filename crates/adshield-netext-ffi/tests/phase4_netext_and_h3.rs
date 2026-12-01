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

    let gate = FlowGate::new(cfg.clone(), true);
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
        gate.evaluate_tcp_flow(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
            &safari_webkit
        ),
        FlowGateDecision::InterceptProxyPipeline
    );
    // `$network` IP/CIDR block + allow exception evaluated against immutable mmap snapshot!
    assert_eq!(
        gate.evaluate_tcp_flow(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            443,
            &safari_webkit
        ),
        FlowGateDecision::BlockAndReset
    );
    assert_eq!(
        gate.evaluate_tcp_flow(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            443,
            &safari_webkit
        ),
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
        gate.route_udp_datagram(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            443,
            &[0u8; 16],
            &safari_webkit
        ),
        UdpDatagramAction::DropNullIp
    );

    // DNS port exclusions are enforced on flow delivery because macOS rejects a :53 rule.
    cfg.network.exclude_ports.push(53);
    gate.set_config(cfg);
    let vpn_dns = "198.18.0.2".parse().unwrap();
    assert_eq!(
        gate.evaluate_tcp_flow(vpn_dns, 53, &curl),
        FlowGateDecision::BypassNative
    );
    assert_eq!(
        gate.evaluate_tcp_domain("dns.example", 53, &curl),
        FlowGateDecision::BypassNative
    );
    assert_eq!(
        gate.route_udp_datagram(vpn_dns, 53, &[], &curl),
        UdpDatagramAction::PassThroughRaw
    );
    assert_eq!(
        gate.route_udp_domain("dns.example", 53, &[], &curl),
        UdpDatagramAction::PassThroughRaw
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
    assert_eq!(
        fsm.udp_epoch(),
        epoch_before,
        "RuleHotSwap must NOT bump udp_epoch"
    );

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
    assert_eq!(
        plan.newly_filtered_bundle_ids,
        vec!["com.google.Chrome".to_owned()]
    );

    // Exercise C-ABI lifecycle + boot persistence across restart without main UI!
    let dir_c = CString::new(container_dir.to_str().unwrap()).unwrap();
    let stage_c = CString::new(stage_file.to_str().unwrap()).unwrap();
    let cfg_c = CString::new(serde_json::to_string(&cfg1).unwrap()).unwrap();
    let host_c = CString::new(
        r#"{"system_dns_servers":["192.168.1.1"],"detected_system_proxies":["127.0.0.1:7890"]}"#,
    )
    .unwrap();

    // SAFETY: Passing valid NUL-terminated CStrings and checking non-null handles cleanly.
    unsafe {
        let handle = c_abi::adshield_netext_create(dir_c.as_ptr());
        assert!(!handle.is_null());

        let plan_ptr =
            c_abi::adshield_netext_apply_config_json(handle, cfg_c.as_ptr(), host_c.as_ptr());
        assert!(!plan_ptr.is_null());
        let plan_json = CStr::from_ptr(plan_ptr).to_str().unwrap().to_owned();
        c_abi::adshield_netext_string_free(plan_ptr);
        assert!(plan_json.contains("group-b-local-proxy"));

        assert_eq!(
            c_abi::adshield_netext_reload_snapshot(handle, stage_c.as_ptr()),
            0
        );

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

    let mut origin_tls =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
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
            && let Ok(mut h3_srv) =
                h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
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
    assert!(
        html2.contains("/page?x=1</p>"),
        "fbclid must be stripped: {html2}"
    );
    assert!(
        html2.contains(".h3-ad{display:none!important}"),
        "HTML CSS injection must apply over HTTP/3: {html2}"
    );

    // C) In-process RFC 8484 DoH over HTTP/3 interception!
    let q_wire =
        build_query_packet(0x7777, "blocked-h3-doh.example.test", DnsRecordType::A).unwrap();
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
    let tmp = std::env::temp_dir().join(format!("adshield-netext-cfg-prop-{}", std::process::id()));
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

#[test]
fn active_tcp_flow_concurrent_read_and_write_never_deadlocks() {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback http");
    let srv_addr = listener.local_addr().unwrap();
    let srv_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let body = b"hello-from-split-duplex";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        }
    });

    let tmp = std::env::temp_dir().join(format!("adshield-tcp-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let engine = Arc::new(NetExtEngine::boot(&tmp).expect("boot"));
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.network.filter_loopback_connections = true;
    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config");

    let host_c = CString::new("127.0.0.1").unwrap();
    let app_c = CString::new("com.apple.Safari").unwrap();
    let engine_ptr = Arc::as_ptr(&engine);

    // SAFETY: `engine` stays alive across the entire test; C strings are NUL-terminated.
    let flow_id = unsafe {
        c_abi::adshield_netext_open_tcp_flow(
            engine_ptr,
            host_c.as_ptr(),
            srv_addr.port(),
            app_c.as_ptr(),
        )
    };
    assert!(flow_id > 0);

    // First verify bounded timeout returns ADSHIELD_IO_TIMEOUT (-2) while no bytes arrive yet.
    let mut probe_buf = [0u8; 256];
    // SAFETY: Valid engine pointer and writable buffer.
    let probe_rc = unsafe {
        c_abi::adshield_netext_read_tcp_server_bytes(
            engine_ptr,
            flow_id,
            probe_buf.as_mut_ptr(),
            probe_buf.len(),
            40,
        )
    };
    assert_eq!(probe_rc, c_abi::ADSHIELD_IO_TIMEOUT);

    // Now park a reader thread on `timeout_ms = 0` (holding `read_half.lock().await`) BEFORE
    // pushing any client request bytes. With an un-split `DuplexStream` mutex this deadlocks!
    let reader_engine = Arc::clone(&engine);
    let reader_thread = std::thread::spawn(move || {
        let mut collected = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            // SAFETY: `reader_engine` owns the valid `NetExtEngine`; `chunk` is writable.
            let n = unsafe {
                c_abi::adshield_netext_read_tcp_server_bytes(
                    Arc::as_ptr(&reader_engine),
                    flow_id,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..usize::try_from(n).unwrap()]);
        }
        collected
    });

    // Give the reader thread time to acquire `read_half` and block on `read()`.
    std::thread::sleep(Duration::from_millis(60));

    let req = format!(
        "GET /hello HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        srv_addr.port()
    );
    // SAFETY: Valid engine pointer and readable request byte slice.
    let push_rc = unsafe {
        c_abi::adshield_netext_push_tcp_client_bytes(engine_ptr, flow_id, req.as_ptr(), req.len())
    };
    assert_eq!(
        push_rc, 0,
        "concurrent write while reader is parked must NOT deadlock"
    );

    let response_bytes = reader_thread
        .join()
        .expect("reader thread completes cleanly");
    let response_text = String::from_utf8_lossy(&response_bytes);
    assert!(
        response_text.contains("200 OK") && response_text.contains("hello-from-split-duplex"),
        "expected full HTTP response through split duplex bridge, got: {response_text}"
    );

    // Verify clean client write half-close (FIN) succeeds without error.
    // SAFETY: Valid engine pointer.
    let fin_rc = unsafe { c_abi::adshield_netext_finish_tcp_client_write(engine_ptr, flow_id) };
    assert_eq!(fin_rc, 0);

    // SAFETY: Valid engine pointer.
    unsafe { c_abi::adshield_netext_close_tcp_flow(engine_ptr, flow_id) };
    let _ = srv_thread.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn snapshot_reload_and_reboot_update_live_dns_resolver_and_filter_pipeline() {
    use std::sync::atomic::AtomicBool;

    let tmp = std::env::temp_dir().join(format!("adshield-snap-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let container_dir = tmp.join("container");
    let stage_file = tmp.join("rules.stage.bin");

    let mut sb = SnapshotBuilder::new(21);
    sb.add_rules_text(
        r#"
||snap-dns-blocked.example.test^
0.0.0.0 snap-hosts-blocked.example.test
198.51.100.0/24$network
||snap-http.example.test/ad.js$redirect=noopjs
||snap-http.example.test^$removeparam=fbclid
snap-http.example.test##.snap-ad-banner
"#,
        false,
    );
    let snap_bytes = sb.build_bytes();
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(&stage_file, &snap_bytes).unwrap();

    let engine = NetExtEngine::boot(&container_dir).expect("boot");
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.https.enabled = true;
    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config");

    // Hot-reload snapshot via C-ABI and prove live DnsResolver + FilterPipeline + FlowGate ALL update!
    let stage_c = CString::new(stage_file.to_str().unwrap()).unwrap();
    // SAFETY: Valid engine reference and NUL-terminated path CString.
    let rc = unsafe { c_abi::adshield_netext_reload_snapshot(&engine, stage_c.as_ptr()) };
    assert_eq!(rc, 0);

    let verify_live_engines = |eng: &NetExtEngine| {
        // 1. Live DnsResolver blocks both domain-anchor and hosts rules from the snapshot!
        let q_dns = build_query_packet(
            0x4141,
            "sub.snap-dns-blocked.example.test",
            DnsRecordType::A,
        )
        .unwrap();
        let ans_dns = eng
            .resolve_dns_wire_sync(&q_dns)
            .expect("resolve blocked dns");
        let parsed = parse_message(&ans_dns).unwrap();
        assert_eq!(parsed.header.id, 0x4141);
        assert_eq!(
            parsed.header.ancount, 1,
            "snapshot DNS rule must synthesize blocked answer"
        );

        let q_hosts =
            build_query_packet(0x4242, "snap-hosts-blocked.example.test", DnsRecordType::A)
                .unwrap();
        let ans_hosts = eng
            .resolve_dns_wire_sync(&q_hosts)
            .expect("resolve hosts blocked");
        assert_eq!(parse_message(&ans_hosts).unwrap().header.ancount, 1);

        // 2. Live FilterPipeline runs `$redirect=noopjs` from the reloaded snapshot!
        let exempt = Arc::new(AtomicBool::new(false));
        let mut uri: http::Uri = "/ad.js".parse().unwrap();
        let mut headers = http::HeaderMap::new();
        let action = eng.pipeline_ctx().filters.process_request(
            "https",
            "snap-http.example.test",
            &http::Method::GET,
            &mut uri,
            &mut headers,
            &[],
            Some("com.apple.Safari"),
            &exempt,
        );
        match action {
            adshield_proxy::RequestFilterAction::Respond {
                response,
                redirected,
                ..
            } => {
                assert!(redirected);
                assert_eq!(response.body, b"(function(){})();");
            }
            adshield_proxy::RequestFilterAction::Continue { .. } => {
                panic!("expected $redirect=noopjs from snapshot-rebuilt FilterPipeline");
            }
        }

        // 3. Live FilterPipeline strips `$removeparam=fbclid` AND injects `##.snap-ad-banner` CSS!
        let mut page_uri: http::Uri = "/article?id=9&fbclid=trackme".parse().unwrap();
        let mut req_headers = http::HeaderMap::new();
        let page_action = eng.pipeline_ctx().filters.process_request(
            "https",
            "snap-http.example.test",
            &http::Method::GET,
            &mut page_uri,
            &mut req_headers,
            &[],
            Some("com.apple.Safari"),
            &exempt,
        );
        assert_eq!(page_uri.to_string(), "/article?id=9");
        let adshield_proxy::RequestFilterAction::Continue { state } = page_action else {
            panic!("expected Continue for HTML page");
        };
        let mut resp_headers = http::HeaderMap::new();
        resp_headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/html"),
        );
        let filtered = eng.pipeline_ctx().filters.process_response(
            &state,
            &mut resp_headers,
            b"<html><head></head><body><div class=\"snap-ad-banner\">ad</div></body></html>"
                .to_vec(),
        );
        let html = String::from_utf8(filtered.body).unwrap();
        assert!(
            html.contains(".snap-ad-banner{display:none!important}"),
            "expected cosmetic CSS from snapshot-rebuilt FilterPipeline: {html}"
        );
    };

    verify_live_engines(&engine);
    drop(engine);

    // 4. Reboot fresh NetExtEngine from container_dir ONLY (Ch 17.10) — live DnsResolver &
    // FilterPipeline MUST also rebuild cleanly on boot!
    let rebooted = NetExtEngine::boot(&container_dir).expect("reboot");
    assert_eq!(rebooted.flow_gate().active_snapshot_generation(), 21);
    verify_live_engines(&rebooted);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn apply_config_switches_live_dns_upstream_away_from_cloudflare() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Start an offline loopback UDP DNS responder answering A queries with 198.51.100.42.
    let udp_srv = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp dns");
    let srv_addr = udp_srv.local_addr().unwrap();
    udp_srv
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_count_srv = Arc::clone(&hit_count);

    let srv_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = udp_srv.recv_from(&mut buf) {
            hit_count_srv.fetch_add(1, Ordering::SeqCst);
            let mut resp = buf[..n].to_vec();
            if resp.len() >= 12 {
                resp[2] = 0x81; // QR=1, RD=1
                resp[3] = 0x80; // RA=1, NOERROR
                resp[6] = 0x00;
                resp[7] = 0x01; // ANCOUNT=1
                // Answer: pointer to QNAME (0xC00C), TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4, IP 198.51.100.42
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 198,
                    51, 100, 42,
                ]);
                let _ = udp_srv.send_to(&resp, peer);
            }
        }
    });

    let tmp = std::env::temp_dir().join(format!("adshield-upstream-switch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let engine = NetExtEngine::boot(&tmp).expect("boot");

    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.dns.upstreams = vec![format!("udp://127.0.0.1:{}", srv_addr.port())];
    cfg.dns.fallback_upstreams.clear();
    cfg.dns.fallback_on_upstream_failure = false;

    engine
        .apply_config(cfg.clone(), &HostNetworkContext::default())
        .expect("apply_config loopback udp upstream");

    let label = engine.pipeline_ctx().resolver.config().upstream_label;
    assert!(
        label.contains(&srv_addr.port().to_string()) && !label.contains("Cloudflare"),
        "upstream must switch away from Cloudflare DoH, got: {label}"
    );

    let q = build_query_packet(0x55AA, "custom-upstream.example.test", DnsRecordType::A).unwrap();
    let reply = engine
        .resolve_dns_wire_sync(&q)
        .expect("resolve against switched loopback UDP upstream");
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);
    assert!(reply.ends_with(&[198, 51, 100, 42]));

    // Also verify preset ID switching (e.g. `quad9-doh`).
    cfg.dns.upstreams = vec!["quad9-doh".to_owned()];
    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config quad9-doh");
    assert_eq!(
        engine.pipeline_ctx().resolver.config().upstream_label,
        "Quad9 Security DoH"
    );

    let _ = srv_thread.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn scoped_ipv6_and_domain_endpoints_evaluate_properly_in_tcp_and_udp_c_abi() {
    use adshield_netext_ffi::{FlowTarget, parse_endpoint_target};

    assert_eq!(
        parse_endpoint_target("fe80::1%en0"),
        Some(FlowTarget::Ip("fe80::1".parse().unwrap()))
    );
    assert_eq!(
        parse_endpoint_target("[fe80::1%en0]"),
        Some(FlowTarget::Ip("fe80::1".parse().unwrap()))
    );
    assert_eq!(
        parse_endpoint_target("::%lo0"),
        Some(FlowTarget::Ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))
    );
    assert_eq!(
        parse_endpoint_target("Tracker.Example.Test."),
        Some(FlowTarget::Domain("tracker.example.test".to_owned()))
    );

    let tmp = std::env::temp_dir().join(format!("adshield-endpoints-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let container_dir = tmp.join("container");
    let stage_file = tmp.join("rules.stage.bin");

    let mut sb = SnapshotBuilder::new(33);
    sb.add_rules_text(
        "||blocked-dom.example.test^\n2001:db8:cafe::/48$network\n",
        false,
    );
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(&stage_file, sb.build_bytes()).unwrap();

    let engine = NetExtEngine::boot(&container_dir).expect("boot");
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.apps.filtered_apps.push(FilteredAppEntry {
        bundle_id: "com.apple.Safari".to_owned(),
        display_name: "Safari".to_owned(),
        enabled: true,
        path_globs: Vec::new(),
    });
    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config");
    engine
        .reload_staged_snapshot(&stage_file)
        .expect("reload_staged_snapshot");

    let safari = CString::new("com.apple.Safari").unwrap();
    let scoped_dns = CString::new("fe80::1%en0").unwrap();
    let scoped_null = CString::new("::%lo0").unwrap();
    let scoped_blocked_v6 = CString::new("2001:db8:cafe::9%en0").unwrap();
    let blocked_dom = CString::new("sub.blocked-dom.example.test").unwrap();
    let clean_dom = CString::new("clean.example.test").unwrap();
    let excluded_dom = CString::new("gateway.icloud.com").unwrap();

    // SAFETY: Passing valid engine reference and NUL-terminated CStrings.
    unsafe {
        // Scoped IPv6 DNS server MUST hit Gate 1 DNS interception instead of silently bypassing!
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                &engine,
                scoped_dns.as_ptr(),
                53,
                safari.as_ptr(),
                std::ptr::null(),
                100
            ),
            FlowGateDecision::InterceptDnsInProcess as i32
        );
        let mut out_id: u64 = 0;
        assert_eq!(
            c_abi::adshield_netext_route_udp_datagram(
                &engine,
                scoped_dns.as_ptr(),
                53,
                [0u8; 16].as_ptr(),
                16,
                safari.as_ptr(),
                std::ptr::null(),
                &mut out_id
            ),
            c_abi::ADSHIELD_UDP_DISPATCH_DNS
        );

        // Scoped unspecified IPv6 `::%lo0` MUST hit Gate 0 Null-IP reset/drop!
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                &engine,
                scoped_null.as_ptr(),
                443,
                safari.as_ptr(),
                std::ptr::null(),
                100
            ),
            FlowGateDecision::NullIpReset as i32
        );

        // Scoped IPv6 matching `$network` CIDR MUST block & reset!
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                &engine,
                scoped_blocked_v6.as_ptr(),
                443,
                safari.as_ptr(),
                std::ptr::null(),
                100
            ),
            FlowGateDecision::BlockAndReset as i32
        );

        // Domain endpoints from URLSession / Network.framework MUST evaluate against snapshot rules!
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                &engine,
                blocked_dom.as_ptr(),
                443,
                safari.as_ptr(),
                std::ptr::null(),
                100
            ),
            FlowGateDecision::BlockAndReset as i32
        );
        assert_eq!(
            c_abi::adshield_netext_route_udp_datagram(
                &engine,
                blocked_dom.as_ptr(),
                443,
                [0u8; 16].as_ptr(),
                16,
                safari.as_ptr(),
                std::ptr::null(),
                &mut out_id
            ),
            c_abi::ADSHIELD_UDP_DROP
        );

        // Clean domain from allowlisted app routes to proxy pipeline (NOT bypassed!).
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                &engine,
                clean_dom.as_ptr(),
                443,
                safari.as_ptr(),
                std::ptr::null(),
                100
            ),
            FlowGateDecision::InterceptProxyPipeline as i32
        );

        // Excluded NE domain (`icloud.com`) cleanly bypasses.
        assert_eq!(
            c_abi::adshield_netext_evaluate_tcp_flow(
                &engine,
                excluded_dom.as_ptr(),
                443,
                safari.as_ptr(),
                std::ptr::null(),
                100
            ),
            FlowGateDecision::BypassNative as i32
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn c_abi_install_intermediate_ca_and_udp_quic_replay_preserve_buffered_datagrams() {
    let tmp = std::env::temp_dir().join(format!("adshield-ca-quic-cabi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let engine = NetExtEngine::boot(&tmp).expect("boot");

    // 1. Install ephemeral Intermediate CA via C-ABI and confirm TLS MITM becomes ready.
    assert!(!engine.pipeline_ctx().tls.is_mitm_ready());
    let root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let inter = root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let inter_der = inter.cert_der().to_vec();
    let root_der = root.cert_der().to_vec();
    let key_der = inter.key_pkcs8_der_zeroizing();

    // SAFETY: Passing valid engine reference and valid byte slice pointers.
    let ca_rc = unsafe {
        c_abi::adshield_netext_install_intermediate_ca(
            &engine,
            inter_der.as_ptr(),
            inter_der.len(),
            root_der.as_ptr(),
            root_der.len(),
            key_der.as_ptr(),
            key_der.len(),
            3600,
        )
    };
    assert_eq!(ca_rc, 0);
    assert!(engine.pipeline_ctx().tls.is_mitm_ready());

    // 2. Capture a real QUIC Initial datagram from `quinn` on loopback and verify
    // `adshield_netext_route_udp_datagram` preserves it in `PASSTHROUGH_REPLAY` instead of dropping it!
    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.https.enabled = false;
    cfg.https.filter_http3 = false;
    cfg.apps.filtered_apps.push(FilteredAppEntry {
        bundle_id: "com.apple.Safari".to_owned(),
        display_name: "Safari".to_owned(),
        enabled: true,
        path_globs: Vec::new(),
    });
    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config");

    // Capture a genuine QUIC Initial packet generated by `quinn` targeting a blackhole UDP socket.
    let quic_initial_pkt: Vec<u8> = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sink_addr = sink.local_addr().unwrap();
            let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root.to_root_cert_store().unwrap())
            .with_no_client_auth();
            client_tls.alpn_protocols = vec![b"h3".to_vec()];
            let mut ep = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from(client_tls).unwrap(),
            )));
            let _connecting = ep.connect(sink_addr, "quic-replay.example.test").unwrap();
            let mut buf = [0u8; 2048];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
                .await
                .expect("receive quic initial")
                .unwrap();
            buf[..n].to_vec()
        })
    };

    let dst_c = CString::new("93.184.216.34").unwrap();
    let safari_c = CString::new("com.apple.Safari").unwrap();
    let mut replay_id: u64 = 0;

    // SAFETY: Valid engine reference, NUL-terminated strings, and readable QUIC Initial slice.
    let action = unsafe {
        c_abi::adshield_netext_route_udp_datagram(
            &engine,
            dst_c.as_ptr(),
            443,
            quic_initial_pkt.as_ptr(),
            quic_initial_pkt.len(),
            safari_c.as_ptr(),
            std::ptr::null(),
            &mut replay_id,
        )
    };
    assert_eq!(
        action,
        c_abi::ADSHIELD_UDP_PASSTHROUGH_REPLAY,
        "completed QUIC Initial with H3 MITM off must return PASSTHROUGH_REPLAY"
    );
    assert!(replay_id > 0);

    let mut out_buf = [0u8; 4096];
    // SAFETY: Valid engine reference and writable buffer.
    let popped_len = unsafe {
        c_abi::adshield_netext_pop_udp_replay_datagram(
            &engine,
            replay_id,
            out_buf.as_mut_ptr(),
            out_buf.len(),
        )
    };
    assert_eq!(popped_len as usize, quic_initial_pkt.len());
    assert_eq!(
        &out_buf[..quic_initial_pkt.len()],
        quic_initial_pkt.as_slice()
    );

    // Queue must now report EOF (0) and auto-free.
    // SAFETY: Valid engine reference and writable buffer.
    let drained_len = unsafe {
        c_abi::adshield_netext_pop_udp_replay_datagram(
            &engine,
            replay_id,
            out_buf.as_mut_ptr(),
            out_buf.len(),
        )
    };
    assert_eq!(drained_len, c_abi::ADSHIELD_IO_EOF);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn ipv6_h3_mitm_upstream_bind_selects_matching_family_and_connects_over_ipv6_loopback() {
    use adshield_netext_ffi::upstream_quic_bind_addr;

    assert_eq!(
        upstream_quic_bind_addr(SocketAddr::from(([93, 184, 216, 34], 443))),
        SocketAddr::from(([0, 0, 0, 0], 0))
    );
    assert_eq!(
        upstream_quic_bind_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443)),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    );

    // Start a real IPv6 `[::1]:0` origin HTTP/3 server to prove IPv6 upstream bind succeeds!
    let origin_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let origin_inter = origin_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let origin_leaf = origin_inter
        .mint_leaf("h3-v6.example.test", &[], 30)
        .unwrap();

    let mut origin_tls =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(TestResolver(origin_leaf.certified_key)));
    origin_tls.alpn_protocols = vec![b"h3".to_vec()];
    let origin_quic = QuicServerConfig::try_from(origin_tls).unwrap();

    let Ok(origin_ep) = Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(origin_quic)),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    ) else {
        // Host without IPv6 loopback configured (unit assertions above already verified bind addr).
        return;
    };
    let origin_addr = origin_ep.local_addr().unwrap();
    assert!(origin_addr.is_ipv6());

    let origin_task = tokio::spawn(async move {
        if let Some(incoming) = origin_ep.accept().await
            && let Ok(conn) = incoming.await
            && let Ok(mut h3_srv) =
                h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
        {
            while let Ok(Some(req_res)) = h3_srv.accept().await {
                if let Ok((_req, mut stream)) = req_res.resolve_request().await {
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/plain")
                        .body(())
                        .unwrap();
                    if stream.send_response(resp).await.is_ok() {
                        let _ = stream.send_data(Bytes::from_static(b"ipv6-h3-ok")).await;
                        let _ = stream.finish().await;
                    }
                }
            }
        }
    });

    let local_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let local_inter = local_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let tls_engine = Arc::new(TlsMitmEngine::new());
    tls_engine.set_upstream_root_store(origin_root.to_root_cert_store().unwrap());
    tls_engine.install_intermediate_ca(local_inter);

    let resolver = Arc::new(DnsResolver::with_default_upstream(
        Arc::new(FilterEngineBuilder::new().build().unwrap()),
        ResolverConfig::default(),
    ));
    let mut svc_cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    svc_cfg.https.enabled = true;
    svc_cfg.https.filter_http3 = true;
    svc_cfg.https.ocsp_check_enabled = false;
    let filters = Arc::new(FilterPipeline::new(
        svc_cfg,
        Arc::new(HttpRuleIndex::empty()),
    ));

    let relay_udp = Arc::new(
        tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
            .await
            .unwrap(),
    );
    let relay_addr = relay_udp.local_addr().unwrap();
    let (chan_sock, peer_handle) = ChannelUdpSocket::pair(relay_addr);
    let (writer, mut reader) = peer_handle.split();

    let mitm_task = tokio::spawn(run_h3_mitm_session(
        "h3-v6.example.test",
        origin_addr,
        chan_sock,
        Arc::clone(&tls_engine),
        Arc::clone(&resolver),
        Arc::clone(&filters),
        None,
    ));

    let relay_pump = Arc::clone(&relay_udp);
    let pump_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                recv_res = relay_pump.recv_from(&mut buf) => {
                    let Ok((n, src)) = recv_res else { break; };
                    writer.push_from_client(src, buf[..n].to_vec());
                }
                out_opt = reader.recv_for_client() => {
                    let Some((dst, pkt)) = out_opt else { break; };
                    let _ = relay_pump.send_to(&pkt, dst).await;
                }
            }
        }
    });

    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(local_root.to_root_cert_store().unwrap())
    .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client_ep =
        Endpoint::client(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).unwrap();
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).unwrap(),
    )));

    let client_conn = client_ep
        .connect(relay_addr, "h3-v6.example.test")
        .unwrap()
        .await
        .expect("IPv6 HTTP/3 MITM connection succeeds");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(client_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut s = send_req
        .send_request(
            Request::builder()
                .uri("https://h3-v6.example.test/")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    s.finish().await.unwrap();
    let r = s.recv_response().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut c) = s.recv_data().await.unwrap() {
        body.extend_from_slice(&c.copy_to_bytes(c.remaining()));
    }
    assert_eq!(body, b"ipv6-h3-ok");

    driver_task.abort();
    pump_task.abort();
    mitm_task.abort();
    origin_task.abort();
}

#[test]
fn c_abi_udp_route_spawns_live_h3_mitm_session_and_returns_server_quic_datagrams() {
    let tmp = std::env::temp_dir().join(format!("adshield-cabi-h3-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let engine = NetExtEngine::boot(&tmp).expect("boot");

    let origin_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let origin_inter = origin_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    let origin_leaf = origin_inter
        .mint_leaf("cabi-h3.example.test", &[], 30)
        .unwrap();

    // Start loopback HTTP/3 origin server on a dedicated background Tokio runtime.
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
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
            let local_addr = origin_ep.local_addr().unwrap();
            addr_tx.send(local_addr).unwrap();
            let accept_task = tokio::spawn(async move {
                if let Some(incoming) = origin_ep.accept().await
                    && let Ok(conn) = incoming.await
                    && let Ok(mut h3_srv) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                {
                    let _ = h3_srv.accept().await;
                }
            });
            let _ = tokio::time::timeout(Duration::from_secs(5), stop_rx).await;
            accept_task.abort();
        });
    });
    let origin_addr = addr_rx.recv().unwrap();

    // Trust origin root CA and install local ephemeral Intermediate CA via C-ABI.
    let local_root = RootCaMaterial::generate_local_personal_ca().unwrap();
    let local_inter = local_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .unwrap();
    engine
        .pipeline_ctx()
        .tls
        .set_upstream_root_store(origin_root.to_root_cert_store().unwrap());
    let inter_der = local_inter.cert_der().to_vec();
    let root_der = local_root.cert_der().to_vec();
    let key_der = local_inter.key_pkcs8_der_zeroizing();
    // SAFETY: Valid pointers and lengths.
    let ca_install_rc = unsafe {
        c_abi::adshield_netext_install_intermediate_ca(
            &engine,
            inter_der.as_ptr(),
            inter_der.len(),
            root_der.as_ptr(),
            root_der.len(),
            key_der.as_ptr(),
            key_der.len(),
            3600,
        )
    };
    assert_eq!(ca_install_rc, 0);

    let mut cfg = ServiceConfig {
        protection_enabled: true,
        ..ServiceConfig::default()
    };
    cfg.https.enabled = true;
    cfg.https.filter_http3 = true;
    cfg.https.ocsp_check_enabled = false;
    cfg.network.force_udp = true;
    cfg.apps.filtered_apps.push(FilteredAppEntry {
        bundle_id: "com.apple.Safari".to_owned(),
        display_name: "Safari".to_owned(),
        enabled: true,
        path_globs: Vec::new(),
    });
    engine
        .apply_config(cfg, &HostNetworkContext::default())
        .expect("apply_config");

    // Capture a genuine client QUIC Initial targeting `cabi-h3.example.test`.
    let client_initial_pkt: Vec<u8> = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sink_addr = sink.local_addr().unwrap();
            let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(local_root.to_root_cert_store().unwrap())
            .with_no_client_auth();
            client_tls.alpn_protocols = vec![b"h3".to_vec()];
            let mut ep = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from(client_tls).unwrap(),
            )));
            let _connecting = ep.connect(sink_addr, "cabi-h3.example.test").unwrap();
            let mut buf = [0u8; 2048];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            buf[..n].to_vec()
        })
    };

    let host_c = CString::new("127.0.0.1").unwrap();
    let safari_c = CString::new("com.apple.Safari").unwrap();
    let mut session_id: u64 = 0;
    // SAFETY: Valid engine reference, CStrings, and readable QUIC Initial buffer.
    let action = unsafe {
        c_abi::adshield_netext_route_udp_datagram(
            &engine,
            host_c.as_ptr(),
            origin_addr.port(),
            client_initial_pkt.as_ptr(),
            client_initial_pkt.len(),
            safari_c.as_ptr(),
            std::ptr::null(),
            &mut session_id,
        )
    };
    assert_eq!(action, c_abi::ADSHIELD_UDP_MITM_HTTP3);
    assert!(session_id > 0);

    // Read the server QUIC handshake datagram generated by `quinn` over the C-ABI!
    let mut server_pkt = [0u8; 4096];
    // SAFETY: Valid engine reference and writable buffer.
    let n = unsafe {
        c_abi::adshield_netext_read_h3_server_datagram(
            &engine,
            session_id,
            server_pkt.as_mut_ptr(),
            server_pkt.len(),
            3000,
        )
    };
    assert!(
        n > 0,
        "expected live server QUIC response datagram from H3 MITM session, got rc={n}"
    );

    // Subsequent client datagram push succeeds, and close unblocks cleanly.
    // SAFETY: Valid engine reference and byte slice.
    let push_h3_rc = unsafe {
        c_abi::adshield_netext_push_h3_client_datagram(
            &engine,
            session_id,
            client_initial_pkt.as_ptr(),
            client_initial_pkt.len(),
        )
    };
    assert_eq!(push_h3_rc, 0);
    // SAFETY: Valid engine reference.
    unsafe { c_abi::adshield_netext_close_h3_session(&engine, session_id) };

    let _ = stop_tx.send(());
    let _ = srv_handle.join();
    let _ = std::fs::remove_dir_all(&tmp);
}
