//! C-ABI FFI privacy & tunnel integration tests using RFC-2606 `.test` and `.invalid` domains
//! to verify pure BYOL initialization (0 bundled rules), mobile IPv4/IPv6 TUN filtering,
//! zero-domain RAM logging defaults, Safari export, and atomic directory reloads.

use std::{
    ffi::{CStr, CString},
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use adshield_dns::{
    DNS_PORT, ResolverConfig, build_ipv4_udp_packet, build_ipv6_udp_packet, build_query_packet,
    parse_tun_udp_packet,
};
use adshield_ffi::{
    ADSHIELD_OK, AdShieldEngineHandle, adshield_engine_evaluate_domain_json,
    adshield_engine_export_safari_json, adshield_engine_free, adshield_engine_load_rules,
    adshield_engine_new, adshield_engine_process_tun_packet, adshield_engine_reload_from_dir,
    adshield_engine_remove_rules, adshield_engine_shutdown, adshield_engine_stats_json,
    adshield_engine_update_config, adshield_string_free,
};
use adshield_filter::DnsRecordType;

fn eval_domain_outcome(handle: *mut AdShieldEngineHandle, domain: &str) -> String {
    let c_dom = CString::new(domain).unwrap();
    // SAFETY: Caller passes a valid live handle and `c_dom` is a NUL-terminated UTF-8 C string.
    let json_ptr = unsafe { adshield_engine_evaluate_domain_json(handle, c_dom.as_ptr(), 1) };
    assert!(!json_ptr.is_null(), "eval returned null for {domain}");
    // SAFETY: Returned pointer is a valid NUL-terminated UTF-8 string allocated by Rust.
    let json_str = unsafe { CStr::from_ptr(json_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    // SAFETY: Freeing once via matching FFI destructor.
    unsafe { adshield_string_free(json_ptr) };
    let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    val["outcome"].as_str().unwrap().to_owned()
}

fn fetch_stats(handle: *mut AdShieldEngineHandle) -> serde_json::Value {
    // SAFETY: Caller passes a valid live handle.
    let stats_ptr = unsafe { adshield_engine_stats_json(handle) };
    assert!(!stats_ptr.is_null());
    // SAFETY: Returned pointer is a valid NUL-terminated UTF-8 C string.
    let stats_str = unsafe { CStr::from_ptr(stats_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    // SAFETY: Freeing once via matching FFI destructor.
    unsafe { adshield_string_free(stats_ptr) };
    serde_json::from_str(&stats_str).unwrap()
}

#[test]
fn ffi_slim_tunnel_starts_empty_filters_user_lists_under_memory_budget_and_exports_safari() {
    // Verify `ResolverConfig` serde backward-compatibility (`query_logging_enabled` defaults to `true`).
    let legacy_cfg_json = r#"{
        "protection_enabled": true,
        "block_mode": "NullIp",
        "cname_uncloaking": true,
        "cache_enabled": true,
        "upstream_label": "Cloudflare DoH"
    }"#;
    let parsed_resolver_cfg: ResolverConfig =
        serde_json::from_str(legacy_cfg_json).expect("deserialize legacy ResolverConfig");
    assert!(parsed_resolver_cfg.query_logging_enabled);

    let cfg = CString::new(r#"{"retain_export_metadata":false}"#).unwrap();
    // SAFETY: `cfg` is a valid NUL-terminated UTF-8 C string.
    let handle = unsafe { adshield_engine_new(cfg.as_ptr()) };
    assert!(!handle.is_null(), "FFI engine init failed");

    // 0. Fresh BYOL engine starts with 0 rules and allows all domains cleanly.
    let initial_stats = fetch_stats(handle);
    assert_eq!(initial_stats["active_block_rules"].as_u64().unwrap(), 0);
    assert_eq!(initial_stats["active_allow_rules"].as_u64().unwrap(), 0);

    // Load user-supplied RFC-2606 filter lists via FFI.
    let user_list_id = CString::new("user-https-privacy").unwrap();
    let user_rules_text = CString::new(
        "! User HTTPS privacy list\n\
         ||tracker-test.example.invalid^\n\
         ||cname-tracker.example.invalid^\n\
         ||malware-test.adshield.invalid^$important\n\
         ||phishing-test.adshield.invalid^$important\n\
         ||threat-test.example.invalid^$important\n\
         ##.ad-banner\n",
    )
    .unwrap();
    // SAFETY: Valid handle and NUL-terminated C strings.
    let rc_load = unsafe {
        adshield_engine_load_rules(handle, user_list_id.as_ptr(), user_rules_text.as_ptr())
    };
    assert_eq!(rc_load, ADSHIELD_OK);

    // 1. Raw IPv4 TUN packets for user-blocked RFC-2606 test domains sinkhole to 0.0.0.0.
    let blocked_domains = [
        "tracker-test.example.invalid",
        "sub.cname-tracker.example.invalid",
        "malware-test.adshield.invalid",
        "phishing-test.adshield.invalid",
        "threat-test.example.invalid",
    ];
    let mut out_buf = [0u8; 4096];
    let mut written = 0usize;

    for (idx, domain) in blocked_domains.iter().enumerate() {
        let dns_q = build_query_packet(0x8000 + idx as u16, domain, DnsRecordType::A).unwrap();
        let tun_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(10, 111, 222, 2),
            54000 + idx as u16,
            DNS_PORT,
            &dns_q,
        )
        .unwrap();
        // SAFETY: All pointers and buffer lengths are valid for the duration of the FFI call.
        let rc = unsafe {
            adshield_engine_process_tun_packet(
                handle,
                tun_pkt.as_ptr(),
                tun_pkt.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut written,
            )
        };
        assert_eq!(rc, ADSHIELD_OK, "TUN block failed for {domain}");
        let parsed = parse_tun_udp_packet(&out_buf[..written]).unwrap().unwrap();
        assert_eq!(&parsed.payload[parsed.payload.len() - 4..], &[0, 0, 0, 0]);
    }

    // 2. Raw IPv6 TUN packet for AAAA query synthesizes `::`.
    let dns_q6 =
        build_query_packet(0x8100, "tracker-test.example.invalid", DnsRecordType::Aaaa).unwrap();
    let tun_v6 = build_ipv6_udp_packet(
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd66, 0, 0, 0, 0, 0, 0, 2),
        55000,
        DNS_PORT,
        &dns_q6,
    )
    .unwrap();
    // SAFETY: All pointers and buffer lengths are valid.
    let rc6 = unsafe {
        adshield_engine_process_tun_packet(
            handle,
            tun_v6.as_ptr(),
            tun_v6.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut written,
        )
    };
    assert_eq!(rc6, ADSHIELD_OK);
    let parsed_v6 = parse_tun_udp_packet(&out_buf[..written]).unwrap().unwrap();
    assert_eq!(
        &parsed_v6.payload[parsed_v6.payload.len() - 16..],
        &[0u8; 16]
    );

    // 3. Clean `.test` domains stay Allowed.
    for allowed in [
        "app.example.test",
        "cdn.example.test",
        "social-beacon.example.invalid",
    ] {
        assert_eq!(eval_domain_outcome(handle, allowed), "Allowed");
    }

    // 4. Stats confirm slim tunnel stays well below iOS 15 MiB budget (< 512 KiB) and counts blocks.
    let stats = fetch_stats(handle);
    let mem_bytes = stats["estimated_memory_bytes"].as_u64().unwrap();
    assert!(
        mem_bytes < 512 * 1024,
        "slim FFI tunnel RAM exceeded 512 KiB: {mem_bytes} bytes"
    );
    assert_eq!(stats["blocked_queries"].as_u64().unwrap(), 6);
    assert_eq!(stats["allowed_queries"].as_u64().unwrap(), 3);

    // Live config update can toggle `query_logging_enabled` cleanly.
    let toggle_log = CString::new(r#"{"query_logging_enabled":false}"#).unwrap();
    // SAFETY: Valid handle and C string.
    let rc_cfg = unsafe { adshield_engine_update_config(handle, toggle_log.as_ptr()) };
    assert_eq!(rc_cfg, ADSHIELD_OK);

    // SAFETY: Valid handle, shut down and freed once.
    unsafe {
        assert_eq!(adshield_engine_shutdown(handle), ADSHIELD_OK);
        adshield_engine_free(handle);
    }

    // 5. Full FFI handle exports empty `[]` on fresh BYOL init, and valid Safari JSON once rules load.
    // SAFETY: Null config uses defaults (`retain_export_metadata: true`).
    let full_handle = unsafe { adshield_engine_new(std::ptr::null()) };
    assert!(!full_handle.is_null());

    // SAFETY: Valid handle.
    let empty_safari_ptr = unsafe { adshield_engine_export_safari_json(full_handle, 50_000) };
    assert!(!empty_safari_ptr.is_null());
    // SAFETY: Valid C string.
    let empty_safari_json = unsafe { CStr::from_ptr(empty_safari_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    // SAFETY: Free once.
    unsafe { adshield_string_free(empty_safari_ptr) };
    assert_eq!(empty_safari_json, "[]");

    // SAFETY: Valid handle and C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(
                full_handle,
                user_list_id.as_ptr(),
                user_rules_text.as_ptr()
            ),
            ADSHIELD_OK
        );
    }
    // SAFETY: Valid handle.
    let safari_ptr = unsafe { adshield_engine_export_safari_json(full_handle, 50_000) };
    assert!(!safari_ptr.is_null());
    // SAFETY: Valid C string.
    let safari_json = unsafe { CStr::from_ptr(safari_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    // SAFETY: Free once.
    unsafe {
        adshield_string_free(safari_ptr);
        adshield_engine_free(full_handle);
    }
    let safari_rules: Vec<serde_json::Value> = serde_json::from_str(&safari_json).unwrap();
    assert!(safari_rules.iter().any(|r| {
        r["trigger"]["url-filter"]
            .as_str()
            .is_some_and(|u| u.contains("tracker-test\\.example\\.invalid"))
    }));
    assert!(
        safari_rules
            .iter()
            .any(|r| r["action"]["selector"].as_str() == Some(".ad-banner"))
    );
}

#[test]
fn ffi_reload_from_dir_loads_only_user_synced_lists_and_cleanly_handles_empty_dir() {
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let cfg = CString::new(r#"{"retain_export_metadata":true}"#).unwrap();
    // SAFETY: Valid NUL-terminated JSON C string.
    let handle = unsafe { adshield_engine_new(cfg.as_ptr()) };
    assert!(!handle.is_null());

    let list_a = "! User list A\n||extra-tracker.example.test^\n";
    let list_b = "! User list B\n||extra-cname.example.test^\n";
    let c_a_id = CString::new("custom-privacy").unwrap();
    let c_b_id = CString::new("custom-cname").unwrap();
    let c_list_a = CString::new(list_a).unwrap();
    let c_list_b = CString::new(list_b).unwrap();

    // SAFETY: Valid handle and NUL-terminated C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(handle, c_a_id.as_ptr(), c_list_a.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            adshield_engine_load_rules(handle, c_b_id.as_ptr(), c_list_b.as_ptr()),
            ADSHIELD_OK
        );
    }

    assert_eq!(
        eval_domain_outcome(handle, "extra-tracker.example.test"),
        "Blocked"
    );
    assert_eq!(
        eval_domain_outcome(handle, "extra-cname.example.test"),
        "Blocked"
    );
    assert_eq!(
        fetch_stats(handle)["active_block_rules"].as_u64().unwrap(),
        2
    );

    // Removing `custom-privacy` disables only its rules cleanly.
    // SAFETY: Valid handle and C string.
    unsafe {
        assert_eq!(
            adshield_engine_remove_rules(handle, c_a_id.as_ptr()),
            ADSHIELD_OK
        );
    }
    assert_eq!(
        eval_domain_outcome(handle, "extra-tracker.example.test"),
        "Allowed"
    );
    assert_eq!(
        eval_domain_outcome(handle, "extra-cname.example.test"),
        "Blocked"
    );

    // Directory reload loads ONLY user-synced `subscriptions/<safe_id>.txt` + `user-rules.txt`.
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "adshield_ffi_byol_{}_{}",
        std::process::id(),
        unique
    ));
    let subs_dir = dir.join("subscriptions");
    fs::create_dir_all(&subs_dir).unwrap();
    let _guard = TempDirGuard(dir.clone());

    fs::write(
        dir.join("resolver-config.json"),
        r#"{"protection_enabled":true,"block_mode":"NullIp","cname_uncloaking":true,"cache_enabled":true,"query_logging_enabled":false,"upstream_id":"cloudflare-doh"}"#,
    )
    .unwrap();
    fs::write(
        dir.join("active-lists.json"),
        r#"["custom-privacy","custom-cname"]"#,
    )
    .unwrap();
    fs::write(subs_dir.join("custom-privacy.txt"), list_a).unwrap();
    fs::write(subs_dir.join("custom-cname.txt"), list_b).unwrap();
    fs::write(dir.join("user-rules.txt"), "||user-direct.example.test^\n").unwrap();

    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
    // SAFETY: Valid handle and directory path C string.
    let reload_rc = unsafe { adshield_engine_reload_from_dir(handle, dir_c.as_ptr()) };
    assert_eq!(reload_rc, ADSHIELD_OK);
    assert_eq!(
        eval_domain_outcome(handle, "extra-tracker.example.test"),
        "Blocked"
    );
    assert_eq!(
        eval_domain_outcome(handle, "extra-cname.example.test"),
        "Blocked"
    );
    assert_eq!(
        eval_domain_outcome(handle, "user-direct.example.test"),
        "Blocked"
    );
    assert_eq!(
        eval_domain_outcome(handle, "tracker-test.example.invalid"),
        "Allowed"
    );

    // Reloading empty active-lists.json + empty user-rules.txt falls back cleanly to 0 rules.
    fs::write(dir.join("active-lists.json"), "[]").unwrap();
    fs::write(dir.join("user-rules.txt"), "").unwrap();
    // SAFETY: Valid handle and directory path C string.
    let empty_reload_rc = unsafe { adshield_engine_reload_from_dir(handle, dir_c.as_ptr()) };
    assert_eq!(empty_reload_rc, ADSHIELD_OK);
    assert_eq!(
        fetch_stats(handle)["active_block_rules"].as_u64().unwrap(),
        0
    );
    assert_eq!(
        eval_domain_outcome(handle, "extra-tracker.example.test"),
        "Allowed"
    );

    // SAFETY: Valid handle shut down and freed once.
    unsafe {
        assert_eq!(adshield_engine_shutdown(handle), ADSHIELD_OK);
        adshield_engine_free(handle);
    }
}
