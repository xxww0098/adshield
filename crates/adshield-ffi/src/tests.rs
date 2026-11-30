use std::net::Ipv4Addr;

use adshield_dns::{DNS_PORT, build_ipv4_udp_packet, build_query_packet, parse_tun_udp_packet};

use super::*;

#[test]
fn ffi_lifecycle_tun_blocking_and_exports_work_safely() {
    // Null checks never crash
    // SAFETY: Explicitly testing null-pointer rejection.
    unsafe {
        assert_eq!(
            adshield_engine_set_protection_enabled(ptr::null_mut(), 1),
            ADSHIELD_ERR_NULL
        );
        adshield_engine_free(ptr::null_mut());
        adshield_string_free(ptr::null_mut());
    }

    // SAFETY: Valid FFI creation and teardown within this test.
    unsafe {
        let handle = adshield_engine_new(ptr::null());
        assert!(!handle.is_null());

        // Fresh BYOL handle starts with 0 rules and allows all domains cleanly.
        let domain = CString::new("sub.tracker-test.example.invalid").unwrap();
        let empty_eval_ptr = adshield_engine_evaluate_domain_json(handle, domain.as_ptr(), 1);
        assert!(!empty_eval_ptr.is_null());
        let empty_eval_str = CStr::from_ptr(empty_eval_ptr).to_str().unwrap().to_owned();
        adshield_string_free(empty_eval_ptr);
        assert!(
            empty_eval_str.contains("\"Allowed\""),
            "empty BYOL engine must allow all domains, got: {empty_eval_str}"
        );

        // Load a user-supplied subscription rule list via FFI.
        let list_id = CString::new("user-privacy").unwrap();
        let list_rules = CString::new("||tracker-test.example.invalid^\n##.ad-banner\n").unwrap();
        assert_eq!(
            adshield_engine_load_rules(handle, list_id.as_ptr(), list_rules.as_ptr()),
            ADSHIELD_OK
        );

        // Evaluate the now-blocked test domain.
        let eval_ptr = adshield_engine_evaluate_domain_json(handle, domain.as_ptr(), 1);
        assert!(!eval_ptr.is_null());
        let eval_str = CStr::from_ptr(eval_ptr).to_str().unwrap().to_owned();
        adshield_string_free(eval_ptr);
        assert!(eval_str.contains("\"Blocked\""), "got: {eval_str}");

        // Process a raw IPv4 TUN DNS packet for a blocked domain
        let dns_q =
            build_query_packet(0xABCD, "tracker-test.example.invalid", DnsRecordType::A).unwrap();
        let tun_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(10, 111, 222, 2),
            51234,
            DNS_PORT,
            &dns_q,
        )
        .unwrap();

        // First test buffer-too-small contract
        let mut tiny = [0u8; 4];
        let mut written = 0usize;
        let rc_small = adshield_engine_process_tun_packet(
            handle,
            tun_pkt.as_ptr(),
            tun_pkt.len(),
            tiny.as_mut_ptr(),
            tiny.len(),
            &mut written,
        );
        assert_eq!(rc_small, ADSHIELD_ERR_BUFFER_TOO_SMALL);
        assert!(written > 28);

        // Now with proper buffer
        let mut reply_buf = vec![0u8; 1500];
        let rc_ok = adshield_engine_process_tun_packet(
            handle,
            tun_pkt.as_ptr(),
            tun_pkt.len(),
            reply_buf.as_mut_ptr(),
            reply_buf.len(),
            &mut written,
        );
        assert_eq!(rc_ok, ADSHIELD_OK);
        let parsed_reply = parse_tun_udp_packet(&reply_buf[..written])
            .unwrap()
            .unwrap();
        assert_eq!(parsed_reply.src_port, DNS_PORT);
        assert_eq!(parsed_reply.dst_port, 51234);
        assert_eq!(
            &parsed_reply.payload[parsed_reply.payload.len() - 4..],
            &[0, 0, 0, 0]
        );

        // Non-DNS UDP port returns ADSHIELD_IGNORED
        let non_dns = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            443,
            b"hello",
        )
        .unwrap();
        let rc_ignored = adshield_engine_process_tun_packet(
            handle,
            non_dns.as_ptr(),
            non_dns.len(),
            reply_buf.as_mut_ptr(),
            reply_buf.len(),
            &mut written,
        );
        assert_eq!(rc_ignored, ADSHIELD_IGNORED);
        assert_eq!(written, 0);

        // User allowlist override via FFI
        let allow_rule = CString::new("@@||sub.tracker-test.example.invalid^\n").unwrap();
        assert_eq!(
            adshield_engine_set_user_rules(handle, allow_rule.as_ptr()),
            ADSHIELD_OK
        );
        let eval2_ptr = adshield_engine_evaluate_domain_json(handle, domain.as_ptr(), 1);
        let eval2_str = CStr::from_ptr(eval2_ptr).to_str().unwrap().to_owned();
        adshield_string_free(eval2_ptr);
        assert!(eval2_str.contains("\"Allowed\""), "got: {eval2_str}");

        // Safari Content Blocker JSON export via FFI
        let safari_ptr = adshield_engine_export_safari_json(handle, 500);
        assert!(!safari_ptr.is_null());
        let safari_str = CStr::from_ptr(safari_ptr).to_str().unwrap().to_owned();
        adshield_string_free(safari_ptr);
        assert!(safari_str.contains("url-filter"));

        // Stats JSON via FFI:
        // 1) empty evaluate(sub.tracker-test.example.invalid) -> Allowed
        // 2) evaluate(sub.tracker-test.example.invalid) -> Blocked
        // 3) process_tun_packet(tracker-test.example.invalid) with tiny buffer -> Blocked
        // 4) process_tun_packet(tracker-test.example.invalid) with full buffer -> Blocked
        // 5) evaluate(sub.tracker-test.example.invalid) after user allowlist -> Allowed
        let stats_ptr = adshield_engine_stats_json(handle);
        assert!(!stats_ptr.is_null());
        let stats_str = CStr::from_ptr(stats_ptr).to_str().unwrap().to_owned();
        adshield_string_free(stats_ptr);
        assert!(
            stats_str.contains("\"blocked_queries\":3")
                && stats_str.contains("\"allowed_queries\":2"),
            "got: {stats_str}"
        );

        adshield_engine_free(handle);
    }
}

#[test]
fn ffi_transactional_rollback_live_config_update_and_concurrent_tun_processing() {
    use adshield_dns::parse_message;

    // SAFETY: Valid FFI creation, concurrent read-only calls, and teardown after thread join.
    unsafe {
        let handle = adshield_engine_new(ptr::null());
        assert!(!handle.is_null());

        // 1. Invalid user regex must return ADSHIELD_ERR_ENGINE WITHOUT poisoning `sources`!
        let bad_regex = CString::new("/([unclosed/\n").unwrap();
        assert_eq!(
            adshield_engine_set_user_rules(handle, bad_regex.as_ptr()),
            ADSHIELD_ERR_ENGINE
        );

        // Subsequent load_rules must succeed cleanly because bad user_rules was rolled back
        let list_id = CString::new("custom-extra").unwrap();
        let list_rules = CString::new("||extra-ad.example.test^\n").unwrap();
        assert_eq!(
            adshield_engine_load_rules(handle, list_id.as_ptr(), list_rules.as_ptr()),
            ADSHIELD_OK
        );

        let extra_domain = CString::new("sub.extra-ad.example.test").unwrap();
        let eval_ptr = adshield_engine_evaluate_domain_json(handle, extra_domain.as_ptr(), 1);
        let eval_str = CStr::from_ptr(eval_ptr).to_str().unwrap().to_owned();
        adshield_string_free(eval_ptr);
        assert!(eval_str.contains("\"Blocked\""), "got: {eval_str}");

        // 2. Removing the list unblocks the domain atomically
        assert_eq!(
            adshield_engine_remove_rules(handle, list_id.as_ptr()),
            ADSHIELD_OK
        );
        let eval2_ptr = adshield_engine_evaluate_domain_json(handle, extra_domain.as_ptr(), 1);
        let eval2_str = CStr::from_ptr(eval2_ptr).to_str().unwrap().to_owned();
        adshield_string_free(eval2_ptr);
        assert!(eval2_str.contains("\"Allowed\""), "got: {eval2_str}");

        // 3. Live config update switches block_mode to NxDomain without restarting engine,
        //    and a user subscription list supplies rules for concurrent TUN verification.
        let concurrent_list = CString::new("concurrent-sub").unwrap();
        let concurrent_rules = CString::new("||tracker-test.example.invalid^\n").unwrap();
        assert_eq!(
            adshield_engine_load_rules(handle, concurrent_list.as_ptr(), concurrent_rules.as_ptr()),
            ADSHIELD_OK
        );
        let cfg_update = CString::new(r#"{"block_mode":"NxDomain"}"#).unwrap();
        assert_eq!(
            adshield_engine_update_config(handle, cfg_update.as_ptr()),
            ADSHIELD_OK
        );

        // 4. Concurrent TUN packet processing across 4 OS threads
        let handle_addr = handle as usize;
        let threads: Vec<_> = (0..4u16)
            .map(|i| {
                std::thread::spawn(move || {
                    let h = handle_addr as *mut AdShieldEngineHandle;
                    let q = build_query_packet(
                        0x2000 + i,
                        "tracker-test.example.invalid",
                        DnsRecordType::A,
                    )
                    .unwrap();
                    let pkt = build_ipv4_udp_packet(
                        Ipv4Addr::new(10, 111, 222, 1),
                        Ipv4Addr::new(10, 111, 222, 2),
                        40000 + i,
                        DNS_PORT,
                        &q,
                    )
                    .unwrap();
                    let mut out = [0u8; 1500];
                    let mut written = 0usize;
                    let rc = adshield_engine_process_tun_packet(
                        h,
                        pkt.as_ptr(),
                        pkt.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut written,
                    );
                    assert_eq!(rc, ADSHIELD_OK);
                    let udp = parse_tun_udp_packet(&out[..written]).unwrap().unwrap();
                    let dns = parse_message(udp.payload).unwrap();
                    assert_eq!(dns.header.id, 0x2000 + i);
                    assert_eq!(dns.header.rcode(), 3, "expected NXDOMAIN after live update");
                })
            })
            .collect();
        for t in threads {
            t.join().expect("worker thread completed");
        }

        // 5. Malformed TUN packet returns ADSHIELD_ERR_ENGINE without panicking
        let garbage = [0xffu8; 16];
        let mut out = [0u8; 512];
        let mut written = 99usize;
        assert_eq!(
            adshield_engine_process_tun_packet(
                handle,
                garbage.as_ptr(),
                garbage.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            ),
            ADSHIELD_ERR_ENGINE
        );
        assert_eq!(written, 0);

        adshield_engine_free(handle);
    }
}

#[test]
fn ffi_reload_from_dir_handles_sanitized_ids_disabled_defaults_rollback_and_slim_memory() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "adshield_ffi_reload_{}_{}",
        std::process::id(),
        unique
    ));
    let subs_dir = dir.join("subscriptions");
    fs::create_dir_all(&subs_dir).unwrap();

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = TempDirGuard(dir.clone());

    // Write user-synced state with a standard list, a tricky `list_id` containing `/` and `..`,
    // a missing/unreferenced list ID (skipped cleanly with zero built-in fallback), plus a user allow rule.
    fs::write(
        dir.join("resolver-config.json"),
        r#"{"protection_enabled":true,"block_mode":"NxDomain","cname_uncloaking":true,"cache_enabled":true,"query_logging_enabled":false}"#,
    )
    .unwrap();
    fs::write(
        dir.join("user-rules.txt"),
        "@@||allowed.tracker-test.example.invalid^\n",
    )
    .unwrap();
    fs::write(
        dir.join("active-lists.json"),
        r#"["user-privacy","vendor/custom..list","missing-list"]"#,
    )
    .unwrap();
    fs::write(
        subs_dir.join("user-privacy.txt"),
        "||tracker-test.example.invalid^\n##.ad-banner\n",
    )
    .unwrap();
    // Sanitized filename for `vendor/custom..list` is `vendor_custom__list.txt`
    assert_eq!(
        sanitize_list_id("vendor/custom..list").as_deref(),
        Some("vendor_custom__list")
    );
    fs::write(
        subs_dir.join("vendor_custom__list.txt"),
        "||sanitized-tracker.test^\n",
    )
    .unwrap();

    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
    let slim_cfg =
        CString::new(r#"{"preload_defaults":false,"retain_export_metadata":false}"#).unwrap();
    let full_cfg =
        CString::new(r#"{"preload_defaults":false,"retain_export_metadata":true}"#).unwrap();

    // SAFETY: Valid FFI handles and C strings created/freed in this test.
    unsafe {
        let slim = adshield_engine_new(slim_cfg.as_ptr());
        let full = adshield_engine_new(full_cfg.as_ptr());
        assert!(!slim.is_null() && !full.is_null());

        // Slim headless tunnel defaults `query_logging_enabled` to `false`; full defaults `true`.
        assert!(!(*slim).resolver.config().query_logging_enabled);
        assert!((*full).resolver.config().query_logging_enabled);

        assert_eq!(
            adshield_engine_reload_from_dir(slim, dir_c.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            adshield_engine_reload_from_dir(full, dir_c.as_ptr()),
            ADSHIELD_OK
        );
        // Reload applied `"query_logging_enabled": false` to `full` as well.
        assert!(!(*full).resolver.config().query_logging_enabled);

        // Compare estimated RAM: `retain_export_metadata: false` must use strictly less RAM
        let stats_slim_ptr = adshield_engine_stats_json(slim);
        let stats_full_ptr = adshield_engine_stats_json(full);
        let stats_slim: serde_json::Value =
            serde_json::from_str(CStr::from_ptr(stats_slim_ptr).to_str().unwrap()).unwrap();
        let stats_full: serde_json::Value =
            serde_json::from_str(CStr::from_ptr(stats_full_ptr).to_str().unwrap()).unwrap();
        adshield_string_free(stats_slim_ptr);
        adshield_string_free(stats_full_ptr);
        assert!(
            stats_slim["estimated_memory_bytes"].as_u64().unwrap()
                < stats_full["estimated_memory_bytes"].as_u64().unwrap()
        );

        let eval = |handle: *mut AdShieldEngineHandle, domain: &str| -> String {
            let d = CString::new(domain).unwrap();
            let ptr = adshield_engine_evaluate_domain_json(handle, d.as_ptr(), 1);
            let out = CStr::from_ptr(ptr).to_str().unwrap().to_owned();
            adshield_string_free(ptr);
            out
        };

        // User-synced lists are active; unlisted domains remain Allowed (zero built-in lists).
        assert!(eval(slim, "tracker-test.example.invalid").contains("\"Blocked\""));
        assert!(eval(slim, "sub.sanitized-tracker.test").contains("\"Blocked\""));
        assert!(eval(slim, "allowed.tracker-test.example.invalid").contains("\"Allowed\""));
        assert!(
            eval(slim, "malware-test.adshield.invalid").contains("\"Allowed\""),
            "unlisted domain must remain Allowed in pure BYOL mode"
        );
        // With `query_logging_enabled == false`, zero queried domains are buffered in RAM!
        assert!((*slim).resolver.recent_logs(10).is_empty());
        assert!((*slim).resolver.top_blocked_domains(10).is_empty());

        // Corrupt user-rules.txt with invalid regex + change config to paused -> MUST roll back BOTH!
        fs::write(dir.join("user-rules.txt"), "/([broken/\n").unwrap();
        fs::write(
            dir.join("resolver-config.json"),
            r#"{"protection_enabled":false}"#,
        )
        .unwrap();
        assert_eq!(
            adshield_engine_reload_from_dir(slim, dir_c.as_ptr()),
            ADSHIELD_ERR_ENGINE
        );
        assert!(
            eval(slim, "sub.sanitized-tracker.test").contains("\"Blocked\""),
            "failed reload must preserve previous rules and protection_enabled=true"
        );

        // Clearing active-lists.json (`[]`) and fixing user-rules removes all subscription blocks
        fs::write(dir.join("user-rules.txt"), "").unwrap();
        fs::write(dir.join("active-lists.json"), "[]").unwrap();
        fs::write(
            dir.join("resolver-config.json"),
            r#"{"protection_enabled":true}"#,
        )
        .unwrap();
        assert_eq!(
            adshield_engine_reload_from_dir(slim, dir_c.as_ptr()),
            ADSHIELD_OK
        );
        assert!(eval(slim, "tracker-test.example.invalid").contains("\"Allowed\""));
        assert!(eval(slim, "sub.sanitized-tracker.test").contains("\"Allowed\""));

        adshield_engine_free(slim);
        adshield_engine_free(full);
    }
}

#[test]
fn ffi_shutdown_cancels_inflight_tun_lookup_immediately() {
    use std::time::{Duration, Instant};

    use adshield_dns::{ExchangeFuture, UpstreamTransport};

    #[derive(Debug)]
    struct HangingUpstream;
    impl UpstreamTransport for HangingUpstream {
        fn exchange<'a>(&'a self, _query_wire: &'a [u8]) -> ExchangeFuture<'a> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Err(adshield_dns::DnsError::Timeout)
            })
        }
    }

    let cfg = CString::new(r#"{"preload_defaults":false}"#).unwrap();
    // SAFETY: Valid FFI handle synchronized via thread join before `adshield_engine_free`.
    unsafe {
        let handle = adshield_engine_new(cfg.as_ptr());
        assert!(!handle.is_null());
        (*handle)
            .resolver
            .replace_upstream("Hanging".to_owned(), Arc::new(HangingUpstream));

        let handle_addr = handle as usize;
        let worker = std::thread::spawn(move || {
            let h = handle_addr as *mut AdShieldEngineHandle;
            let q = build_query_packet(0x9999, "slow.example.com", DnsRecordType::A).unwrap();
            let pkt = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 111, 222, 1),
                Ipv4Addr::new(10, 111, 222, 2),
                51234,
                DNS_PORT,
                &q,
            )
            .unwrap();
            let mut out = [0u8; 1500];
            let mut written = 42usize;
            let rc = adshield_engine_process_tun_packet(
                h,
                pkt.as_ptr(),
                pkt.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            );
            (rc, written)
        });

        std::thread::sleep(Duration::from_millis(30));
        let t0 = Instant::now();
        assert_eq!(adshield_engine_shutdown(handle), ADSHIELD_OK);
        let (rc, written) = worker.join().expect("worker exited cleanly");
        let elapsed = t0.elapsed();

        assert_eq!(rc, ADSHIELD_ERR_SHUTDOWN);
        assert_eq!(written, 0);
        assert!(
            elapsed < Duration::from_millis(500),
            "shutdown cancellation took too long: {elapsed:?}"
        );

        // Subsequent calls after shutdown return ADSHIELD_ERR_SHUTDOWN immediately
        let q = build_query_packet(0x999a, "after-stop.example.com", DnsRecordType::A).unwrap();
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(10, 111, 222, 2),
            51235,
            DNS_PORT,
            &q,
        )
        .unwrap();
        let mut out = [0u8; 1500];
        let mut written = 1usize;
        assert_eq!(
            adshield_engine_process_tun_packet(
                handle,
                pkt.as_ptr(),
                pkt.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            ),
            ADSHIELD_ERR_SHUTDOWN
        );
        assert_eq!(written, 0);

        // Reload after shutdown returns ADSHIELD_ERR_SHUTDOWN immediately without reading disk
        let tmp_dir = CString::new(std::env::temp_dir().to_str().unwrap()).unwrap();
        assert_eq!(
            adshield_engine_reload_from_dir(handle, tmp_dir.as_ptr()),
            ADSHIELD_ERR_SHUTDOWN
        );

        adshield_engine_free(handle);
    }
}

#[test]
fn compact_tunnel_reload_keeps_query_logging_disabled() {
    let dir =
        std::env::temp_dir().join(format!("adshield-ffi-compact-nolog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("resolver-config.json"),
        r#"{"protection_enabled":true,"query_logging_enabled":true}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("user-rules.txt"),
        "||tracker-test.example.invalid^\n",
    )
    .unwrap();

    // Even if init config requests `query_logging_enabled: true`, compact headless tunnels
    // (`retain_export_metadata: false`) clamp query logging off at init AND on reload.
    let init_json = CString::new(
        r#"{"preload_defaults":false,"retain_export_metadata":false,"query_logging_enabled":true}"#,
    )
    .unwrap();
    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();

    // SAFETY: Valid C strings and handle lifecycle managed within this test.
    unsafe {
        let handle = adshield_engine_new(init_json.as_ptr());
        assert!(!handle.is_null());

        assert_eq!(
            adshield_engine_reload_from_dir(handle, dir_c.as_ptr()),
            ADSHIELD_OK
        );

        let q =
            build_query_packet(0x4242, "tracker-test.example.invalid", DnsRecordType::A).unwrap();
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            53000,
            DNS_PORT,
            &q,
        )
        .unwrap();
        let mut out = [0u8; 1500];
        let mut written = 0usize;
        assert_eq!(
            adshield_engine_process_tun_packet(
                handle,
                pkt.as_ptr(),
                pkt.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            ),
            ADSHIELD_OK
        );
        assert!(written > 0);

        let engine = &*handle;
        assert!(
            engine.resolver.recent_logs(16).is_empty(),
            "compact headless tunnel must never retain queried domains even after reload_from_dir"
        );
        assert!(engine.resolver.traffic_stats().blocked_queries >= 1);

        adshield_engine_free(handle);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(target_os = "android", feature = "jni"))]
#[test]
fn jni_handle_roundtrip_preserves_arm64_tagged_pointers() {
    assert!(jni_bridge::handle_from_jlong(0).is_null());

    #[cfg(target_pointer_width = "64")]
    {
        // Simulated Android 11+ ARM64 TBI / MTE / Scudo tagged heap address (bit 63 set).
        let tagged_addr: usize = 0xb400_007a_1234_5678;
        let raw_ptr = tagged_addr as *mut AdShieldEngineHandle;
        let jhandle = jni_bridge::handle_to_jlong(raw_ptr);
        assert!(
            jhandle < 0,
            "bit-63 tagged pointer must map to a negative jlong: {jhandle}"
        );
        assert_eq!(jni_bridge::handle_from_jlong(jhandle) as usize, tagged_addr);
    }

    let normal_addr: usize = 0x0000_0000_1234_5678;
    let jnormal = jni_bridge::handle_to_jlong(normal_addr as *mut AdShieldEngineHandle);
    assert_eq!(jni_bridge::handle_from_jlong(jnormal) as usize, normal_addr);
}

#[test]
fn ffi_applies_custom_sdns_stamp_and_falls_back_cleanly_to_upstream_id() {
    const VALID_DOH_STAMP: &str =
        "sdns://AgAAAAAAAAAABzEuMS4xLjEAEGRucy5leGFtcGxlLnRlc3QKL2Rucy1xdWVyeQ";
    const VALID_DNSCRYPT_STAMP: &str = "sdns://AQAAAAAAAAAADTEyNy4wLjAuMTo0NDMgEREREREREREREREREREREREREREREREREREREREREREcMi5kbnNjcnlwdC1jZXJ0LmV4YW1wbGUudGVzdA";
    const VALID_DOQ_STAMP: &str = "sdns://BAAAAAAAAAAABzEuMS4xLjEAEGRucy5leGFtcGxlLnRlc3Q";
    const HOSTNAME_ONLY_DOH_STAMP: &str =
        "sdns://AgAAAAAAAAAAAAAPZG5zLmN1c3RvbS50ZXN0Ci9kbnMtcXVlcnk";

    // 1. Valid DoH custom_sdns_stamp at init overrides `upstream_id`.
    let init_doh = CString::new(format!(
        r#"{{"upstream_id":"quad9-doh","custom_sdns_stamp":"{VALID_DOH_STAMP}"}}"#
    ))
    .unwrap();
    // SAFETY: Valid C string and handle managed strictly inside this test.
    unsafe {
        let handle = adshield_engine_new(init_doh.as_ptr());
        assert!(!handle.is_null());
        assert_eq!(
            (*handle).resolver.config().upstream_label,
            "DoH · dns.example.test"
        );

        // 2. Live config update switches to DNSCrypt stamp (enabled in `adshield-ffi`).
        let upd_dnscrypt = CString::new(format!(
            r#"{{"upstream_id":"quad9-doh","custom_sdns_stamp":"{VALID_DNSCRYPT_STAMP}"}}"#
        ))
        .unwrap();
        assert_eq!(
            adshield_engine_update_config(handle, upd_dnscrypt.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            (*handle).resolver.config().upstream_label,
            "DNSCrypt · 2.dnscrypt-cert.example.test (127.0.0.1:443)"
        );

        // 3. DoQ stamp applies when `adshield-dns/doq` is unified into the build, or falls back
        //    cleanly to `upstream_id` in slim mobile FFI builds (default features without `doq`).
        let upd_doq = CString::new(format!(
            r#"{{"upstream_id":"quad9-doh","custom_sdns_stamp":"{VALID_DOQ_STAMP}"}}"#
        ))
        .unwrap();
        assert_eq!(
            adshield_engine_update_config(handle, upd_doq.as_ptr()),
            ADSHIELD_OK
        );
        let doq_supported = adshield_dns::parse_upstream_uri("quic://127.0.0.1:853", &[])
            .is_ok_and(|p| p.is_supported_in_this_build());
        let expected_after_doq = if doq_supported {
            "DoQ · dns.example.test"
        } else {
            "Quad9 Security DoH"
        };
        assert_eq!(
            (*handle).resolver.config().upstream_label,
            expected_after_doq
        );

        // 4. Hostname-only DoH stamp (no embedded IP) is accepted cleanly via `to_upstream_protocol(&[])`.
        let upd_host_only = CString::new(format!(
            r#"{{"upstream_id":"quad9-doh","custom_sdns_stamp":"{HOSTNAME_ONLY_DOH_STAMP}"}}"#
        ))
        .unwrap();
        assert_eq!(
            adshield_engine_update_config(handle, upd_host_only.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            (*handle).resolver.config().upstream_label,
            "DoH · dns.custom.test"
        );

        // 5. Malformed stamp falls back cleanly to `upstream_id`.
        let upd_bad = CString::new(
            r#"{"upstream_id":"google-doh","custom_sdns_stamp":"sdns://not-valid!!!"}"#,
        )
        .unwrap();
        assert_eq!(
            adshield_engine_update_config(handle, upd_bad.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            (*handle).resolver.config().upstream_label,
            "Google Public DoH"
        );

        // 5. Reload from dir applies custom_sdns_stamp and clearing it reverts to `upstream_id`.
        let dir =
            std::env::temp_dir().join(format!("adshield-ffi-sdns-reload-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("resolver-config.json"),
            format!(r#"{{"upstream_id":"quad9-doh","custom_sdns_stamp":"{VALID_DOH_STAMP}"}}"#),
        )
        .unwrap();
        let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
        assert_eq!(
            adshield_engine_reload_from_dir(handle, dir_c.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            (*handle).resolver.config().upstream_label,
            "DoH · dns.example.test"
        );

        fs::write(
            dir.join("resolver-config.json"),
            r#"{"upstream_id":"cloudflare-dot","custom_sdns_stamp":null}"#,
        )
        .unwrap();
        assert_eq!(
            adshield_engine_reload_from_dir(handle, dir_c.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!((*handle).resolver.config().upstream_label, "Cloudflare DoT");

        let _ = fs::remove_dir_all(&dir);
        adshield_engine_free(handle);
    }
}
