//! C-ABI FFI integration tests verifying that the slim mobile tunnel configuration
//! used by iOS `NEPacketTunnelProvider` and Android `VpnService` ships with built-in
//! video & Hongguo Short Drama ad protection out of the box within the 15 MiB ceiling.

use std::{
    ffi::{CStr, CString},
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use adshield_dns::{
    DNS_PORT, build_ipv4_udp_packet, build_ipv6_udp_packet, build_query_packet,
    parse_tun_udp_packet,
};
use adshield_ffi::{
    ADSHIELD_OK, AdShieldEngineHandle, adshield_engine_evaluate_domain_json,
    adshield_engine_export_safari_json, adshield_engine_free, adshield_engine_load_rules,
    adshield_engine_new, adshield_engine_process_tun_packet, adshield_engine_reload_from_dir,
    adshield_engine_remove_rules, adshield_engine_shutdown, adshield_engine_stats_json,
    adshield_string_free,
};
use adshield_filter::{DnsRecordType, preset_by_id};

#[test]
fn ffi_mobile_tunnel_blocks_hongguo_ads_over_ipv4_ipv6_tun_and_preserves_playback_under_memory_budget()
 {
    // Exact slim configuration used by iOS NEPacketTunnelProvider & Android VpnService
    let cfg = CString::new(r#"{"preload_defaults":true,"retain_export_metadata":false}"#).unwrap();
    // SAFETY: `cfg` is a valid NUL-terminated UTF-8 C string.
    let handle = unsafe { adshield_engine_new(cfg.as_ptr()) };
    assert!(!handle.is_null(), "FFI engine init failed");

    // 1. Raw IPv4 TUN packets for Hongguo Short Drama ad SDKs & CDNs MUST return 0.0.0.0 offline
    let hongguo_ads = [
        "api-access.pangolin-sdk-toutiao.com",
        "sf3-fe-tos.pglstatp-toutiao.com",
        "p3-ad-sign.byteimg.com",
        "ads3-normal-lq.zijieapi.com",
        "adservice.sigmob.cn",
        "cm.bilibili.com",
        "t7z.cupid.iqiyi.com",
    ];

    let mut out_buf = [0u8; 4096];
    let mut written = 0usize;

    for (idx, domain) in hongguo_ads.iter().enumerate() {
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
        assert!(written > 0);
        let parsed_reply = parse_tun_udp_packet(&out_buf[..written])
            .expect("valid reply IP/UDP")
            .expect("UDP reply");
        assert_eq!(
            &parsed_reply.payload[parsed_reply.payload.len() - 4..],
            &[0, 0, 0, 0],
            "FFI IPv4 TUN must sinkhole {domain} to 0.0.0.0"
        );
    }

    // 2. Raw IPv6 TUN packet for Hongguo ad AAAA query MUST synthesize ::
    let dns_q6 =
        build_query_packet(0x8100, "p26-ad-sign.byteimg.com", DnsRecordType::Aaaa).unwrap();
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
        &[0u8; 16],
        "FFI IPv6 TUN must sinkhole AAAA ad to ::"
    );

    // 3. Offline domain evaluation confirms Hongguo playback domains are ALLOWED
    for safe_domain in [
        "reading.snssdk.com",
        "v3-novelapp.fqnovelvod.com",
        "p3-novel.byteimg.com",
        "p3-reading-sign.fqnovelpic.com",
        "api5-normal-sinfonlineb.fqnovel.com",
    ] {
        let c_dom = CString::new(safe_domain).unwrap();
        // SAFETY: Valid handle and C string.
        let json_ptr = unsafe { adshield_engine_evaluate_domain_json(handle, c_dom.as_ptr(), 1) };
        assert!(!json_ptr.is_null(), "eval returned null for {safe_domain}");
        // SAFETY: Returned pointer is a valid NUL-terminated UTF-8 string allocated by Rust.
        let json_str = unsafe { CStr::from_ptr(json_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: Freeing once via matching FFI destructor.
        unsafe { adshield_string_free(json_ptr) };

        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(
            val["outcome"], "Allowed",
            "FFI slim tunnel falsely blocked playback host {safe_domain}: {json_str}"
        );
    }

    // 4. Stats confirm slim tunnel RAM stays well below iOS's 15 MiB ceiling (< 512 KiB)
    // SAFETY: Valid handle.
    let stats_ptr = unsafe { adshield_engine_stats_json(handle) };
    assert!(!stats_ptr.is_null());
    // SAFETY: Valid C string from `adshield_engine_stats_json`.
    let stats_str = unsafe { CStr::from_ptr(stats_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    // SAFETY: Free once.
    unsafe { adshield_string_free(stats_ptr) };
    let stats: serde_json::Value = serde_json::from_str(&stats_str).unwrap();
    let mem_bytes = stats["estimated_memory_bytes"].as_u64().unwrap();
    assert!(
        mem_bytes < 512 * 1024,
        "slim FFI tunnel RAM exceeded 512 KiB: {mem_bytes} bytes"
    );
    assert_eq!(stats["blocked_queries"].as_u64().unwrap(), 8);

    // SAFETY: Valid handle, shut down and freed once.
    unsafe {
        assert_eq!(adshield_engine_shutdown(handle), ADSHIELD_OK);
        adshield_engine_free(handle);
    }

    // 5. Full FFI handle exports Safari JSON containing built-in video ad rules
    // SAFETY: Null config uses defaults (`preload_defaults: true`, `retain_export_metadata: true`).
    let full_handle = unsafe { adshield_engine_new(std::ptr::null()) };
    assert!(!full_handle.is_null());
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
            .is_some_and(|u| u.contains("pangolin-sdk-toutiao\\.com"))
    }));
    assert!(
        safari_rules
            .iter()
            .any(|r| { r["action"]["selector"].as_str() == Some(".ytp-ad-module") })
    );
}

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
fn ffi_load_rules_retains_bundled_core_for_video_and_cname_without_duplicating_premerged_payloads()
{
    let video_preset = preset_by_id("video-ads-shield").expect("video-ads-shield preset");
    let cname_preset = preset_by_id("cname-trackers").expect("cname-trackers preset");
    assert!(video_preset.retains_bundled_core());
    assert!(cname_preset.retains_bundled_core());

    let cfg = CString::new(r#"{"preload_defaults":false,"retain_export_metadata":true}"#).unwrap();
    // SAFETY: Valid NUL-terminated JSON C string.
    let handle = unsafe { adshield_engine_new(cfg.as_ptr()) };
    assert!(!handle.is_null());

    // Raw remote feeds WITHOUT bundled core (including an overbroad `||snssdk.com^` in the remote
    // feed to verify built-in playback allowlists like `@@||reading.snssdk.com^` stay active).
    let raw_remote_video = "! Raw remote AWAvenue feed\n\
        ||remote-shortdrama-ad.example.test^\n\
        ||snssdk.com^\n";
    let raw_remote_cname = "! Raw remote AdGuard CNAME original trackers\n\
        ||remote-cname-tracker.example.test^\n";

    let c_video_id = CString::new("video-ads-shield").unwrap();
    let c_cname_id = CString::new("cname-trackers").unwrap();
    let c_raw_video = CString::new(raw_remote_video).unwrap();
    let c_raw_cname = CString::new(raw_remote_cname).unwrap();

    // SAFETY: Valid handle and NUL-terminated C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(handle, c_video_id.as_ptr(), c_raw_video.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            adshield_engine_load_rules(handle, c_cname_id.as_ptr(), c_raw_cname.as_ptr()),
            ADSHIELD_OK
        );
    }

    // 1. Built-in Hongguo/video/mediation/HTTPDNS ad rules, built-in CNAME targets, AND remote rules are active
    for blocked in [
        "api-access.pangolin-sdk-toutiao.com",
        "p3-ad-sign.byteimg.com",
        "api.anythinktech.com",
        "api.toponadss.com",
        "config.tradplusad.com",
        "livep.l.qq.com",
        "mcgi.v.qq.com",
        "adx.toutiao.com",
        "union.baidu.com",
        "httpdns.baidu.com",
        "doh.iqiyi.com",
        "zx-vodad-all.volcgtm.com",
        "apigw-cupid.iqiyi.com",
        "union.e.shifen.com",
        "httpdns.n.shifen.com",
        "bce-httpsdns.n.shifen.com",
        "remote-shortdrama-ad.example.test",
        "remote-cname-tracker.example.test",
    ] {
        assert_eq!(
            eval_domain_outcome(handle, blocked),
            "Blocked",
            "expected `{blocked}` to be blocked after standalone FFI load_rules"
        );
    }

    // 2. Built-in playback-safety allowlist still protects Hongguo & Douyin playback despite `||snssdk.com^`
    for allowed in [
        "reading.snssdk.com",
        "aweme.snssdk.com",
        "v3-novelapp.fqnovelvod.com",
        "p3-novel.byteimg.com",
        "vv.video.qq.com",
        "cache.video.iqiyi.com",
    ] {
        assert_eq!(
            eval_domain_outcome(handle, allowed),
            "Allowed",
            "expected playback host `{allowed}` to remain allowed"
        );
    }

    // 3. Built-in Safari cosmetic rules are also retained when loading raw remote text
    // SAFETY: Valid handle.
    let safari_ptr = unsafe { adshield_engine_export_safari_json(handle, 50_000) };
    assert!(!safari_ptr.is_null());
    // SAFETY: Valid C string returned by Rust.
    let safari_json = unsafe { CStr::from_ptr(safari_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    // SAFETY: Free once.
    unsafe { adshield_string_free(safari_ptr) };
    assert!(
        safari_json.contains(".ytp-ad-module"),
        "built-in Safari video cosmetic rules must be retained"
    );

    let stats_raw = fetch_stats(handle);
    let raw_blocks = stats_raw["active_block_rules"].as_u64().unwrap();
    let raw_allows = stats_raw["active_allow_rules"].as_u64().unwrap();
    assert!(raw_blocks > 100);
    assert!(raw_allows > 10);

    // 4. Loading pre-merged payloads (as emitted by `AppController::push_vpn_config_sync`) MUST NOT
    //    duplicate the bundled core rules (including CRLF variants)!
    let premerged_video = format!("{}\n{}", video_preset.bundled_rules, raw_remote_video);
    let premerged_cname = format!("{}\n{}", cname_preset.bundled_rules, raw_remote_cname);
    let c_premerged_video = CString::new(premerged_video.clone()).unwrap();
    let c_premerged_cname = CString::new(premerged_cname).unwrap();

    // SAFETY: Valid handle and C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(handle, c_video_id.as_ptr(), c_premerged_video.as_ptr()),
            ADSHIELD_OK
        );
        assert_eq!(
            adshield_engine_load_rules(handle, c_cname_id.as_ptr(), c_premerged_cname.as_ptr()),
            ADSHIELD_OK
        );
    }

    let stats_premerged = fetch_stats(handle);
    assert_eq!(
        stats_premerged["active_block_rules"].as_u64().unwrap(),
        raw_blocks,
        "pre-merged payload must not inflate active_block_rules"
    );
    assert_eq!(
        stats_premerged["active_allow_rules"].as_u64().unwrap(),
        raw_allows,
        "pre-merged payload must not inflate active_allow_rules"
    );

    let crlf_video = CString::new(premerged_video.replace('\n', "\r\n")).unwrap();
    // SAFETY: Valid handle and C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(handle, c_video_id.as_ptr(), crlf_video.as_ptr()),
            ADSHIELD_OK
        );
    }
    let stats_crlf = fetch_stats(handle);
    assert_eq!(
        stats_crlf["active_block_rules"].as_u64().unwrap(),
        raw_blocks,
        "CRLF pre-merged payload must not inflate active_block_rules"
    );
    assert_eq!(
        stats_crlf["active_allow_rules"].as_u64().unwrap(),
        raw_allows,
        "CRLF pre-merged payload must not inflate active_allow_rules"
    );

    // 4b. Simulate an upgraded binary loading an OLDER version's pre-merged payload (missing newly
    //     added rules like `||anythinktech.com^` and `||doh.iqiyi.com^`, prefixed with UTF-8 BOM,
    //     and containing overlapping rules): newly added core rules MUST become active with ZERO
    //     duplicate inflation in `active_block_rules` or `active_allow_rules`!
    let older_premerged_video = format!(
        "\u{feff}{}\n{}",
        video_preset
            .bundled_rules
            .replace("||anythinktech.com^\n", "")
            .replace("||doh.iqiyi.com^\n", ""),
        raw_remote_video
    );
    let c_older_video = CString::new(older_premerged_video).unwrap();
    // SAFETY: Valid handle and C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(handle, c_video_id.as_ptr(), c_older_video.as_ptr()),
            ADSHIELD_OK
        );
    }
    assert_eq!(
        eval_domain_outcome(handle, "api.anythinktech.com"),
        "Blocked"
    );
    assert_eq!(eval_domain_outcome(handle, "doh.iqiyi.com"), "Blocked");
    assert_eq!(
        eval_domain_outcome(handle, "remote-shortdrama-ad.example.test"),
        "Blocked"
    );
    let stats_upgrade = fetch_stats(handle);
    assert_eq!(
        stats_upgrade["active_block_rules"].as_u64().unwrap(),
        raw_blocks,
        "older pre-merged core upgrade must NOT duplicate rules in active_block_rules"
    );
    assert_eq!(
        stats_upgrade["active_allow_rules"].as_u64().unwrap(),
        raw_allows,
        "older pre-merged core upgrade must NOT duplicate rules in active_allow_rules"
    );

    // 5. Empty rules text for a core preset still retains built-in core; removing the list disables it
    let empty = CString::new("").unwrap();
    // SAFETY: Valid handle and C strings.
    unsafe {
        assert_eq!(
            adshield_engine_load_rules(handle, c_video_id.as_ptr(), empty.as_ptr()),
            ADSHIELD_OK
        );
    }
    assert_eq!(
        eval_domain_outcome(handle, "api-access.pangolin-sdk-toutiao.com"),
        "Blocked"
    );
    // SAFETY: Valid handle and C string.
    unsafe {
        assert_eq!(
            adshield_engine_remove_rules(handle, c_video_id.as_ptr()),
            ADSHIELD_OK
        );
    }
    assert_eq!(
        eval_domain_outcome(handle, "api-access.pangolin-sdk-toutiao.com"),
        "Allowed",
        "explicitly removing video-ads-shield must disable its rules"
    );

    // SAFETY: Valid handle freed once.
    unsafe {
        adshield_engine_free(handle);
    }
}

#[test]
fn ffi_reload_from_dir_retains_bundled_core_on_raw_subscription_files_without_duplication() {
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "adshield_ffi_video_core_{}_{}",
        std::process::id(),
        unique
    ));
    let subs_dir = dir.join("subscriptions");
    fs::create_dir_all(&subs_dir).unwrap();
    let _guard = TempDirGuard(dir.clone());

    let video_preset = preset_by_id("video-ads-shield").expect("video-ads-shield preset");
    let cname_preset = preset_by_id("cname-trackers").expect("cname-trackers preset");

    let raw_remote_video = "! Raw upstream feed stored directly in subscriptions/\n\
        ||dir-remote-video-ad.example.test^\n\
        ||snssdk.com^\n";
    let raw_remote_cname = "! Raw upstream CNAME feed\n\
        ||dir-remote-cname.example.test^\n";

    fs::write(
        dir.join("active-lists.json"),
        r#"["video-ads-shield","cname-trackers"]"#,
    )
    .unwrap();
    fs::write(subs_dir.join("video-ads-shield.txt"), raw_remote_video).unwrap();
    fs::write(subs_dir.join("cname-trackers.txt"), raw_remote_cname).unwrap();

    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
    let slim_cfg =
        CString::new(r#"{"preload_defaults":false,"retain_export_metadata":false}"#).unwrap();
    // SAFETY: Valid JSON config C string.
    let handle = unsafe { adshield_engine_new(slim_cfg.as_ptr()) };
    assert!(!handle.is_null());

    // 1. Reload from dir containing ONLY raw remote feeds -> bundled cores MUST remain active
    // SAFETY: Valid handle and directory path C string.
    let rc_raw = unsafe { adshield_engine_reload_from_dir(handle, dir_c.as_ptr()) };
    assert_eq!(rc_raw, ADSHIELD_OK);

    for blocked in [
        "api-access.pangolin-sdk-toutiao.com",
        "p3-ad-sign.byteimg.com",
        "api.anythinktech.com",
        "config.tradplusad.com",
        "mcgi.v.qq.com",
        "union.baidu.com",
        "httpdns.baidu.com",
        "doh.iqiyi.com",
        "zx-vodad-all.volcgtm.com",
        "union.e.shifen.com",
        "dir-remote-video-ad.example.test",
        "dir-remote-cname.example.test",
    ] {
        assert_eq!(
            eval_domain_outcome(handle, blocked),
            "Blocked",
            "expected `{blocked}` to be blocked after reload_from_dir with raw remote feed"
        );
    }

    for allowed in [
        "reading.snssdk.com",
        "aweme.snssdk.com",
        "v3-novelapp.fqnovelvod.com",
        "vv.video.qq.com",
    ] {
        assert_eq!(
            eval_domain_outcome(handle, allowed),
            "Allowed",
            "built-in playback allowlist must protect `{allowed}` after reload_from_dir"
        );
    }

    // Verify raw IPv4 TUN packet interception works on both built-in Hongguo and remote rules
    let mut out_buf = [0u8; 4096];
    let mut written = 0usize;
    for (idx, domain) in [
        "api-access.pangolin-sdk-toutiao.com",
        "dir-remote-video-ad.example.test",
    ]
    .iter()
    .enumerate()
    {
        let dns_q = build_query_packet(0x8800 + idx as u16, domain, DnsRecordType::A).unwrap();
        let tun_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 111, 222, 1),
            Ipv4Addr::new(10, 111, 222, 2),
            56000 + idx as u16,
            DNS_PORT,
            &dns_q,
        )
        .unwrap();
        // SAFETY: All pointers and buffer lengths are valid.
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
        assert_eq!(rc, ADSHIELD_OK);
        let parsed = parse_tun_udp_packet(&out_buf[..written]).unwrap().unwrap();
        assert_eq!(&parsed.payload[parsed.payload.len() - 4..], &[0, 0, 0, 0]);
    }

    let stats_raw = fetch_stats(handle);
    let raw_blocks = stats_raw["active_block_rules"].as_u64().unwrap();
    let raw_allows = stats_raw["active_allow_rules"].as_u64().unwrap();
    assert!(
        stats_raw["estimated_memory_bytes"].as_u64().unwrap() < 512 * 1024,
        "slim tunnel memory must remain under 512 KiB"
    );

    // 2. Overwrite files with pre-merged payloads (as written by `AppController::push_vpn_config_sync`)
    //    and reload -> rule counts MUST match identically (no duplicate inflation)!
    fs::write(
        subs_dir.join("video-ads-shield.txt"),
        format!("{}\n{}", video_preset.bundled_rules, raw_remote_video),
    )
    .unwrap();
    fs::write(
        subs_dir.join("cname-trackers.txt"),
        format!("{}\n{}", cname_preset.bundled_rules, raw_remote_cname),
    )
    .unwrap();
    // SAFETY: Valid handle and directory path C string.
    let rc_merged = unsafe { adshield_engine_reload_from_dir(handle, dir_c.as_ptr()) };
    assert_eq!(rc_merged, ADSHIELD_OK);

    let stats_premerged = fetch_stats(handle);
    assert_eq!(
        stats_premerged["active_block_rules"].as_u64().unwrap(),
        raw_blocks,
        "reload_from_dir with pre-merged files must not duplicate bundled core block rules"
    );
    assert_eq!(
        stats_premerged["active_allow_rules"].as_u64().unwrap(),
        raw_allows,
        "reload_from_dir with pre-merged files must not duplicate bundled core allow rules"
    );

    // 2b. Binary upgrade scenario on disk: `subscriptions/video-ads-shield.txt` contains an older
    //     app version's pre-merged rules (lacking newer `||anythinktech.com^` & `||doh.iqiyi.com^`)
    //     + overlapping remote rules -> reloading picks up new core rules with ZERO duplicate inflation!
    let older_disk_video = format!(
        "\u{feff}{}\n||ads3-normal.zijieapi.com^\n{}",
        video_preset
            .bundled_rules
            .replace("||anythinktech.com^\n", "")
            .replace("||doh.iqiyi.com^\n", ""),
        raw_remote_video
    );
    fs::write(subs_dir.join("video-ads-shield.txt"), older_disk_video).unwrap();
    // SAFETY: Valid handle and directory path C string.
    let rc_upgrade = unsafe { adshield_engine_reload_from_dir(handle, dir_c.as_ptr()) };
    assert_eq!(rc_upgrade, ADSHIELD_OK);
    assert_eq!(
        eval_domain_outcome(handle, "api.anythinktech.com"),
        "Blocked"
    );
    assert_eq!(eval_domain_outcome(handle, "doh.iqiyi.com"), "Blocked");
    assert_eq!(
        eval_domain_outcome(handle, "dir-remote-video-ad.example.test"),
        "Blocked"
    );
    let stats_upgrade = fetch_stats(handle);
    assert_eq!(
        stats_upgrade["active_block_rules"].as_u64().unwrap(),
        raw_blocks,
        "reload_from_dir after app binary upgrade must not duplicate block rules"
    );
    assert_eq!(
        stats_upgrade["active_allow_rules"].as_u64().unwrap(),
        raw_allows,
        "reload_from_dir after app binary upgrade must not duplicate allow rules"
    );

    // 3. Disabling `video-ads-shield` in `active-lists.json` removes it while keeping `cname-trackers`
    fs::write(dir.join("active-lists.json"), r#"["cname-trackers"]"#).unwrap();
    // SAFETY: Valid handle and directory path C string.
    let rc_disabled = unsafe { adshield_engine_reload_from_dir(handle, dir_c.as_ptr()) };
    assert_eq!(rc_disabled, ADSHIELD_OK);
    assert_eq!(
        eval_domain_outcome(handle, "api-access.pangolin-sdk-toutiao.com"),
        "Allowed",
        "disabled video-ads-shield must not stay active after reload_from_dir"
    );
    assert_eq!(
        eval_domain_outcome(handle, "zx-vodad-all.volcgtm.com"),
        "Blocked",
        "enabled cname-trackers core must stay active"
    );
    assert_eq!(
        eval_domain_outcome(handle, "dir-remote-cname.example.test"),
        "Blocked",
        "enabled cname-trackers remote rules must stay active"
    );

    // SAFETY: Valid handle shut down and freed once.
    unsafe {
        assert_eq!(adshield_engine_shutdown(handle), ADSHIELD_OK);
        adshield_engine_free(handle);
    }
}
