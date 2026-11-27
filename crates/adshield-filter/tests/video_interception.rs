//! Integration tests verifying built-in offline video platform ad blocking
//! (Hongguo Short Drama / 红果短视频, Douyin, Kuaishou, Bilibili, Tencent Video,
//! iQIYI, Youku, MangoTV, YouTube, TikTok, Twitch & GroMore mediation waterfalls),
//! HTTP URL path evaluation, Safari/Shadowrocket exports, and iOS 15 MiB memory budget.

use adshield_filter::{
    BUILTIN_PRESETS, BlockReason, Decision, DnsRecordType, FilterEngine, FilterEngineBuilder,
    MatcherPattern, ParseLineResult, SAFARI_MAX_RULES, VIDEO_PLATFORM_SUITES,
    domain_matches_suffix, export_safari_content_blocker_json, export_shadowrocket_rules,
    parse_rule_line, preset_by_id, run_video_shield_audit, run_video_shield_audit_with_options,
    validate_subscription_payload,
};
use regex::Regex;

#[test]
fn builtin_default_engine_passes_all_11_video_platforms_with_zero_false_positives() {
    let engine = FilterEngine::with_builtin_defaults();
    let report = run_video_shield_audit(&engine);

    assert_eq!(report.platforms.len(), VIDEO_PLATFORM_SUITES.len());
    assert!(
        report.platforms.len() >= 11,
        "expected >= 11 video platforms in built-in audit"
    );
    assert!(
        report.all_passed(),
        "video shield audit failed ({} failures): {:#?}",
        report.failures.len(),
        report.failures
    );
    assert!(report.total_ads >= 60, "expected broad ad coverage");
    assert_eq!(report.total_ads_blocked, report.total_ads);
    assert!(
        report.total_playback >= 25,
        "expected broad playback-safety coverage"
    );
    assert_eq!(report.total_playback_allowed, report.total_playback);

    let hongguo = report
        .platforms
        .iter()
        .find(|p| p.platform_id == "hongguo")
        .expect("hongguo suite present");
    assert!(hongguo.passed);
    assert!(hongguo.ads_total >= 25);
    assert_eq!(hongguo.ads_blocked, hongguo.ads_total);
    assert!(hongguo.playback_total >= 8);
    assert_eq!(hongguo.playback_allowed, hongguo.playback_total);
}

#[test]
fn hongguo_dynamic_cluster_rotation_and_sibling_preservation() {
    let engine = FilterEngine::with_builtin_defaults();

    // Dynamic cluster rotations & case/trailing-dot variants MUST be blocked across A/AAAA/HTTPS/SVCB
    let dynamic_ads = [
        "API-ACCESS.PANGOLIN-SDK-TOUTIAO9.COM.",
        "ads3-normal.zijieapi.com",
        "ads5-normal.zijieapi.com",
        "ads9-normal-west.zijieapi.com",
        "ads7-normal-hl.snssdk.com",
        "mon11-misc-lq.fqnovel.com",
        "mon99-misc-hl.fqnovel.com",
        "dig.bdurl.net",
        "applog.zijieapi.com",
        "apmplus.volces.com",
        "pangolin-south.snssdk.com",
        "pangolin16.sgsnssdk.com",
        "P99-AD-SIGN.BYTEIMG.COM.",
        "p12-ad.byteimg.com",
        "p3-ad-sign.douyinpic.com",
        "p12-ad-sign.douyinpic.com",
        "ad.douyin.com",
        "v9-ad.bytecdn.cn",
        "p19-ad-sg.ibyteimg.com",
        "lf21-adcdn-va.ibytedtos.com",
        "edge-vodad-cn.volcgtm.com",
        "sz-ad.a.yximgs.com",
        "v1-ad.video.yximgs.com",
        "v9-ad.video.yximgs.com",
        "open.e.kuaishou.cn",
        "adsmind.gdtimg.com",
        "vd6.l.qq.com",
        "httpdns.bilivideo.com",
        "ykad-gateway.youku.com",
        "adx.youku.com",
        // Requirement 3 live-verified short-drama mediation waterfalls, Tencent/Toutiao/Baidu ads & HTTPDNS/DoH bypass
        "api.anythinktech.com",
        "tk.anythinktech.com",
        "api.toponadss.com",
        "config.tradplusad.com",
        "livep.l.qq.com",
        "livec.l.qq.com",
        "c.l.qq.com",
        "mcgi.v.qq.com",
        "ad.qq.com",
        "adx.toutiao.com",
        "union.baidu.com",
        "dup.baidustatic.com",
        "cpro.baidustatic.com",
        "httpdns.baidu.com",
        "httpsdns.baidu.com",
        "httpdns.baidubce.com",
        "doh.iqiyi.com",
    ];
    for domain in dynamic_ads {
        for rtype in [
            DnsRecordType::A,
            DnsRecordType::Aaaa,
            DnsRecordType::Https,
            DnsRecordType::Svcb,
        ] {
            let verdict = engine.evaluate(domain, rtype);
            assert!(
                verdict.is_blocked(),
                "expected dynamic ad cluster `{domain}` ({rtype}) to be blocked, got {verdict:?}"
            );
        }
    }

    // Sibling non-ad content/API hosts on the SAME parent domains MUST remain allowed!
    let safe_siblings = [
        "reading.snssdk.com",
        "aweme.snssdk.com",
        "api3-normal-c-hl.snssdk.com",
        "api5-normal-c-lq.snssdk.com",
        "api5-normal-sinfonlineb.fqnovel.com",
        "api5-normal-hl.fqnovel.com",
        "v3-novelapp.fqnovelvod.com",
        "v6-novelapp.fqnovelvod.com",
        "p3-novel.byteimg.com",
        "p99-novel.byteimg.com",
        "p3-sign.byteimg.com",
        "p3-reading-sign.fqnovelpic.com",
        "p3-pc-sign.douyinpic.com",
        "p3-sign.douyinpic.com",
        "upos-sz-mirrorcos.bilivideo.com",
        "mcdn.bilivideo.com",
        "gecko.zijieapi.com",
        "api3-normal-lq.zijieapi.com",
        "txmov2.a.yximgs.com",
        "p16-sign-sg.tiktokcdn.com",
        "normal-vod.volcgtm.com",
        "v.youku.com",
        "ups.youku.com",
        "v.qq.com",
        "vv.video.qq.com",
        "www.iqiyi.com",
        "cache.video.iqiyi.com",
        "www.toutiao.com",
        "www.baidu.com",
        "cloud.baidu.com",
    ];
    for domain in safe_siblings {
        for rtype in [DnsRecordType::A, DnsRecordType::Aaaa, DnsRecordType::Https] {
            let verdict = engine.evaluate(domain, rtype);
            assert!(
                !verdict.is_blocked(),
                "false positive! safe video/drama host `{domain}` ({rtype}) was blocked: {verdict:?}"
            );
        }
    }
}

#[test]
fn playback_safety_allowlist_defends_against_overzealous_third_party_lists_while_allowing_user_override()
 {
    let mut builder = FilterEngineBuilder::new();
    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        builder.add_subscription_list(preset.id, preset.bundled_rules);
    }
    // Simulate a noisy third-party remote subscription that accidentally blackholes parent domains.
    builder.add_subscription_list(
        "aggressive-third-party",
        "||snssdk.com^\n||fqnovelvod.com^\n||bilivideo.com^\n||googlevideo.com^\n",
    );
    // Simulate a user explicitly overriding one domain with a custom UserBlock rule.
    builder.add_user_rules("||v6-novelapp.fqnovelvod.com^\n");

    let engine = builder.build().expect("compile");

    // Built-in playback-safety allowlist (`SubscriptionAllow`) protects playback from third-party `SubscriptionBlock`.
    assert!(
        !engine
            .evaluate("reading.snssdk.com", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("v3-novelapp.fqnovelvod.com", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("upos-sz-mirrorcos.bilivideo.com", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("rr1---sn-test.googlevideo.com", DnsRecordType::A)
            .is_blocked()
    );

    // User's explicit custom block (`UserBlock`) still overrides built-in `SubscriptionAllow`.
    assert!(
        engine
            .evaluate("v6-novelapp.fqnovelvod.com", DnsRecordType::A)
            .is_blocked()
    );
}

#[test]
fn evaluate_url_handles_shared_host_video_ad_paths_precedence_and_edge_cases() {
    let engine = FilterEngine::with_builtin_defaults();

    // Shared-host video ad paths blocked while non-ad API paths on the exact same host stay allowed!
    assert!(
        engine
            .evaluate_url("https://reading.snssdk.com/api/ad/v1/splash?aid=1967#top")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://reading.snssdk.com/reading/bookapi/detail/v/?book_id=42")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://api5-normal-hl.fqnovel.com/reading/ad/reward/v1")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://api5-normal-hl.fqnovel.com/reading/bookapi/episode/v1")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://api.bilibili.com/x/ad/splash?plat=ios")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://api.bilibili.com/x/web-interface/view?bvid=BV1xx")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://www.youtube.com/api/stats/ads?adformat=15_2_1")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ")
            .is_blocked()
    );

    // Port, uppercase host, bare `host/path`, and userinfo URL variants
    assert!(
        engine
            .evaluate_url("HTTPS://USER:PASS@P3-AD-SIGN.BYTEIMG.COM:443/creative/1.jpg")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("www.youtube.com/pagead/viewthroughconversion")
            .is_blocked()
    );

    // Malformed / non-HTTP URLs and invalid ports never panic and return None from try_evaluate_url
    for invalid in [
        "",
        "   ",
        "not a url",
        "ftp://ads.google.com/file",
        "https://ads.google.com:notaport/file",
        "https://ads.google.com:/file",
        "https://[::1]/api/ad/",
        "https://localhost/api/ad/",
    ] {
        assert_eq!(
            engine.try_evaluate_url(invalid),
            None,
            "expected None for invalid URL `{invalid}`"
        );
        assert!(
            !engine.evaluate_url(invalid).is_blocked(),
            "input: {invalid}"
        );
    }

    // Custom precedence & `^` separator boundary tests
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        "@@||video.example.test^\n\
         ||video.example.test/api/ad^\n\
         @@||video.example.test/api/ad/safe^\n\
         ||video.example.test/api/ad/forced^$important\n",
    );
    builder.add_user_rules("@@||exempt.video.example.test^\n");
    let custom = builder.build().expect("compile");

    // `^` matches end, `/`, or `?`, but NOT `/api/admin`
    assert!(
        custom
            .evaluate_url("https://video.example.test/api/ad")
            .is_blocked()
    );
    assert!(
        custom
            .evaluate_url("https://video.example.test/api/ad?slot=1")
            .is_blocked()
    );
    assert!(
        !custom
            .evaluate_url("https://video.example.test/api/admin")
            .is_blocked()
    );
    // Specific path exception beats path block
    assert!(
        !custom
            .evaluate_url("https://video.example.test/api/ad/safe?ok=1")
            .is_blocked()
    );
    // `$important` path block beats normal allow
    assert!(
        custom
            .evaluate_url("https://video.example.test/api/ad/forced")
            .is_blocked()
    );
    // User domain allowlist (`UserAllow`) beats regular subscription path block
    assert!(
        !custom
            .evaluate_url("https://exempt.video.example.test/api/ad/banner")
            .is_blocked()
    );
}

#[test]
fn video_cname_uncloaking_detects_real_cloaked_video_ad_targets() {
    let engine = FilterEngine::with_builtin_defaults();

    let cloaked_pairs = [
        ("assets.drama-app.test", "zx-vodad-all.volcgtm.com"),
        ("player.video-app.test", "apigw-cupid.iqiyi.com"),
        ("tv.video-app.test", "apigw-cupid-v6.ptqy.gitv.tv"),
        ("feed.short-app.test", "adjs-default-scd.e.kuaishou.com"),
        ("ssp.tv-app.test", "ssp.da.mgtv.com"),
        ("sdk.union-app.test", "mobads.e.shifen.com"),
        ("union.baidu-app.test", "union.e.shifen.com"),
        ("dns.baidu-app.test", "httpdns.n.shifen.com"),
        ("sdns.baidu-app.test", "httpsdns.n.shifen.com"),
        ("bce.baidu-app.test", "bce-httpsdns.n.shifen.com"),
        ("cfg.mediation-app.test", "cn-setting.rayjump.com"),
    ];

    for (first_party, cname) in cloaked_pairs {
        let decision =
            engine.evaluate_cname_chain(first_party, &[cname.to_owned()], DnsRecordType::A);
        assert!(
            matches!(
                decision,
                Decision::Blocked { ref matched_rule }
                    if matches!(
                        &matched_rule.reason,
                        BlockReason::CnameCloaking { target_domain } if target_domain == cname
                    )
            ),
            "expected CNAME uncloaking block for {first_party} -> {cname}, got {decision:?}"
        );
    }
}

#[test]
fn safari_and_shadowrocket_exports_include_video_rules_and_stay_within_ios_memory_budget() {
    let full = FilterEngine::with_builtin_defaults();

    // Verify iOS memory headroom for full engine & slim DNS-only tunnel engine
    let mut slim_builder = FilterEngineBuilder::new();
    slim_builder.disable_export_metadata();
    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        slim_builder.add_subscription_list(preset.id, preset.bundled_rules);
    }
    let slim = slim_builder.build().expect("slim compile");

    assert!(
        full.stats().estimated_memory_bytes < 2 * 1024 * 1024,
        "full built-in engine exceeded 2 MiB: {} bytes",
        full.stats().estimated_memory_bytes
    );
    assert!(
        slim.stats().estimated_memory_bytes < 512 * 1024,
        "slim iOS tunnel engine exceeded 512 KiB (15 MiB ceiling): {} bytes",
        slim.stats().estimated_memory_bytes
    );

    // Safari Content Blocker JSON: strictly WebKit-safe (ASCII, no `|`), contains Hongguo & YouTube rules
    let safari_json =
        export_safari_content_blocker_json(&full, SAFARI_MAX_RULES).expect("safari json");
    let rules: Vec<serde_json::Value> = serde_json::from_str(&safari_json).expect("valid json");
    assert!(rules.len() >= 100);
    for rule in &rules {
        let uf = rule["trigger"]["url-filter"].as_str().expect("url-filter");
        assert!(uf.is_ascii(), "Safari url-filter must be ASCII: {uf}");
        assert!(
            !uf.contains('|'),
            "Safari WebKit forbids `|` alternation: {uf}"
        );
    }
    let url_filters: Vec<&str> = rules
        .iter()
        .filter_map(|r| r["trigger"]["url-filter"].as_str())
        .collect();
    let selectors: Vec<&str> = rules
        .iter()
        .filter_map(|r| r["action"]["selector"].as_str())
        .collect();
    assert!(
        url_filters
            .iter()
            .any(|u| u.contains("pangolin-sdk-toutiao\\.com"))
    );
    assert!(
        url_filters
            .iter()
            .any(|u| u.contains("pglstatp-toutiao\\.com"))
    );
    assert!(
        url_filters
            .iter()
            .any(|u| u.contains("-ad-sign\\.byteimg\\.com"))
    );
    assert!(
        url_filters
            .iter()
            .any(|u| u.contains("youtube\\.com/api/stats/ads"))
    );
    assert!(selectors.contains(&".ytp-ad-module"));
    assert!(
        url_filters
            .iter()
            .any(|u| u.contains("api\\.bilibili\\.com/x/ad/"))
    );
    assert!(
        url_filters
            .iter()
            .any(|u| u.contains("reading\\.snssdk\\.com"))
    );
    assert!(url_filters.iter().any(|u| u.contains("fqnovelvod\\.com")));

    // Shadowrocket export: playback DIRECT rules emitted before REJECT rules
    let sr = export_shadowrocket_rules(&full);
    let direct_reading = sr
        .find("DOMAIN-SUFFIX,reading.snssdk.com,DIRECT")
        .expect("reading.snssdk.com DIRECT");
    let direct_vod = sr
        .find("DOMAIN-SUFFIX,fqnovelvod.com,DIRECT")
        .expect("fqnovelvod.com DIRECT");
    let direct_lf3 = sr
        .find("DOMAIN-SUFFIX,lf3-static.snssdk.com,DIRECT")
        .expect("lf3-static.snssdk.com DIRECT");
    let reject_pangolin = sr
        .find("DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT")
        .expect("pangolin-sdk-toutiao.com REJECT");
    let reject_pglstatp = sr
        .find("DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT")
        .expect("pglstatp-toutiao.com REJECT");
    let reject_adsign = sr
        .find("DOMAIN-SUFFIX,p3-ad-sign.byteimg.com,REJECT")
        .expect("p3-ad-sign.byteimg.com REJECT");

    assert!(direct_reading < reject_pangolin);
    assert!(direct_vod < reject_pglstatp);
    assert!(direct_lf3 < reject_adsign);
}

struct CompiledSafariRule {
    url_filter: Regex,
    if_domain: Option<Vec<String>>,
    unless_domain: Option<Vec<String>>,
    action_type: String,
    selector: Option<String>,
}

struct SafariSimOutcome {
    blocked: bool,
    hidden_selectors: Vec<String>,
}

fn extract_url_host(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    host_port.split_once(':').map_or(host_port, |(h, _)| h)
}

fn safari_domain_list_matches(domains: &[String], host: &str) -> bool {
    let host_lower = host.to_ascii_lowercase();
    domains.iter().any(|entry| {
        if let Some(suffix) = entry.strip_prefix('*') {
            domain_matches_suffix(&host_lower, &suffix.to_ascii_lowercase())
        } else {
            host_lower == entry.to_ascii_lowercase()
        }
    })
}

/// Evaluates a URL against compiled Safari Content Blocker JSON rules using WebKit's
/// sequential semantics: `block`, `css-display-none` (honoring `if-domain` / `unless-domain`),
/// and `ignore-previous-rules` (which cancels ALL preceding actions, including both `block`
/// and `css-display-none`).
fn simulate_webkit_safari_eval(compiled: &[CompiledSafariRule], url: &str) -> SafariSimOutcome {
    let host = extract_url_host(url);
    let mut blocked = false;
    let mut hidden_selectors = Vec::new();
    for rule in compiled {
        if !rule.url_filter.is_match(url) {
            continue;
        }
        if let Some(if_doms) = &rule.if_domain
            && !safari_domain_list_matches(if_doms, host)
        {
            continue;
        }
        if let Some(unless_doms) = &rule.unless_domain
            && safari_domain_list_matches(unless_doms, host)
        {
            continue;
        }
        match rule.action_type.as_str() {
            "block" => blocked = true,
            "css-display-none" => {
                if let Some(sel) = &rule.selector {
                    hidden_selectors.push(sel.clone());
                }
            }
            "ignore-previous-rules" => {
                blocked = false;
                hidden_selectors.clear();
            }
            _ => {}
        }
    }
    SafariSimOutcome {
        blocked,
        hidden_selectors,
    }
}

fn simulate_webkit_safari_blocker(compiled: &[CompiledSafariRule], url: &str) -> bool {
    simulate_webkit_safari_eval(compiled, url).blocked
}

fn compile_safari_rules_for_sim(safari_json: &str) -> Vec<CompiledSafariRule> {
    let raw_rules: Vec<serde_json::Value> = serde_json::from_str(safari_json).expect("valid json");
    let mut compiled = Vec::with_capacity(raw_rules.len());
    for rule in &raw_rules {
        let uf = rule["trigger"]["url-filter"].as_str().expect("url-filter");
        let action = rule["action"]["type"].as_str().expect("action.type");
        assert!(uf.is_ascii(), "Safari url-filter must be ASCII: {uf}");
        assert!(
            !uf.contains('|'),
            "Safari WebKit forbids `|` alternation: {uf}"
        );
        let if_domain = rule["trigger"]["if-domain"].as_array().map(|arr| {
            arr.iter()
                .map(|v| v.as_str().expect("if-domain string").to_owned())
                .collect::<Vec<_>>()
        });
        let unless_domain = rule["trigger"]["unless-domain"].as_array().map(|arr| {
            arr.iter()
                .map(|v| v.as_str().expect("unless-domain string").to_owned())
                .collect::<Vec<_>>()
        });
        assert!(
            !(if_domain.is_some() && unless_domain.is_some()),
            "Safari WebKit forbids both if-domain and unless-domain on the same rule"
        );
        let url_filter = Regex::new(uf)
            .unwrap_or_else(|e| panic!("invalid Safari url-filter regex `{uf}`: {e}"));
        let selector = rule["action"]["selector"].as_str().map(str::to_owned);
        compiled.push(CompiledSafariRule {
            url_filter,
            if_domain,
            unless_domain,
            action_type: action.to_owned(),
            selector,
        });
    }
    compiled
}

#[test]
fn safari_content_blocker_simulator_verifies_real_webkit_regex_execution_and_precedence() {
    let mut builder = FilterEngineBuilder::new();
    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        builder.add_subscription_list(preset.id, preset.bundled_rules);
    }
    // Add edge-case HTTP path, host-wildcard, internal-`^`, keyword, negated cosmetic,
    // and remote subscription DNS/path allowlist rules (`@@||youtube.com^`, `@@||v.qq.com^`,
    // `@@||bilibili.com^`, `@@||youtube.com/watch`) that MUST NOT disable video CSS hiding!
    builder.add_subscription_list(
        "safari-edge",
        "||video.example.test/api/ad^\n\
         ||snssdk.com^/api/promo/\n\
         ||api*-normal-*.fqnovel.com/reading/ad/\n\
         DOMAIN-KEYWORD,adservice,REJECT\n\
         @@||youtube.com^\n\
         @@||youtube.com/watch\n\
         @@||v.qq.com^\n\
         @@||bilibili.com^\n\
         ~safe.example.com##.site-promo\n",
    );
    // User explicitly blocks one subdomain of a built-in playback allowlisted domain (`@@||fqnovelvod.com^`),
    // adds a custom cosmetic rule on `v.qq.com` and `example.org`, and allowlists `v.qq.com`
    // (user allowlist MUST override both subscription `v.qq.com##.txp_ad` and user `v.qq.com##.user-txp-promo`!).
    builder.add_user_rules(
        "||v6-novelapp.fqnovelvod.com^\n\
         v.qq.com##.user-txp-promo\n\
         @@||v.qq.com^\n\
         example.org##.user-custom-banner\n",
    );
    let engine = builder.build().expect("compile");

    let safari_json =
        export_safari_content_blocker_json(&engine, SAFARI_MAX_RULES).expect("safari json");
    let compiled = compile_safari_rules_for_sim(&safari_json);

    // 1. Shared-host Hongguo ad path MUST be blocked in Safari even with `@@||reading.snssdk.com^`!
    assert!(
        simulate_webkit_safari_blocker(
            &compiled,
            "https://reading.snssdk.com/api/ad/v1/splash?aid=1967"
        ),
        "Safari must block Hongguo shared-host splash ad path"
    );
    assert!(
        !simulate_webkit_safari_blocker(
            &compiled,
            "https://reading.snssdk.com/reading/bookapi/detail/v/?book_id=73001"
        ),
        "Safari must allow Hongguo episode detail API"
    );
    // Host-internal `^` (`||snssdk.com^/api/promo/`) must match real URLs instead of literal `\^`
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://reading.snssdk.com/api/promo/banner.json"
    ));

    // 2. Built-in video ad CDNs vs playback CDNs in Safari
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://p3-ad-sign.byteimg.com/creative.jpg"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://p3-novel.byteimg.com/cover.jpg"
    ));
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://p3-ad-sign.douyinpic.com/ad.jpg"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://p3-pc-sign.douyinpic.com/cover.jpg"
    ));
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://www.youtube.com/api/stats/ads?adformat=15_2_1"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    ));
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://api.bilibili.com/x/ad/splash?plat=ios"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://api.bilibili.com/x/web-interface/view?bvid=BV1xx"
    ));

    // 3. Trailing `^` boundary (`||video.example.test/api/ad^`) must NOT overblock `/api/admin`
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://video.example.test/api/ad"
    ));
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://video.example.test/api/ad?slot=1"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://video.example.test/api/admin"
    ));

    // 4. Host wildcard in HTTP path rule must NOT greedily cross `/` into query strings of safe hosts
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://api5-normal-hl.fqnovel.com/reading/ad/reward"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://safe.example.com/?next=api5-normal-hl.fqnovel.com/reading/ad/reward"
    ));

    // 5. `DOMAIN-KEYWORD,adservice,REJECT` must match hosts only, never URL paths on safe domains
    assert!(simulate_webkit_safari_blocker(
        &compiled,
        "https://adservice.example.com/script.js"
    ));
    assert!(!simulate_webkit_safari_blocker(
        &compiled,
        "https://docs.example.com/guide/adservice-overview"
    ));

    // 6. User custom block (`||v6-novelapp.fqnovelvod.com^`) MUST beat built-in `@@||fqnovelvod.com^`
    //    in BOTH Safari Content Blocker JSON AND Shadowrocket export!
    assert!(
        simulate_webkit_safari_blocker(&compiled, "https://v6-novelapp.fqnovelvod.com/clip.mp4"),
        "UserBlock must override SubscriptionAllow in Safari"
    );
    assert!(
        !simulate_webkit_safari_blocker(&compiled, "https://v3-novelapp.fqnovelvod.com/clip.mp4"),
        "Other fqnovelvod subdomains must stay allowed in Safari"
    );

    let sr = export_shadowrocket_rules(&engine);
    let user_reject = sr
        .find("DOMAIN-SUFFIX,v6-novelapp.fqnovelvod.com,REJECT")
        .expect("user custom block in Shadowrocket");
    let sub_allow = sr
        .find("DOMAIN-SUFFIX,fqnovelvod.com,DIRECT")
        .expect("subscription playback allow in Shadowrocket");
    assert!(
        user_reject < sub_allow,
        "Shadowrocket must emit UserBlock REJECT before SubscriptionAllow DIRECT"
    );

    // 7. Cosmetic CSS hiding vs `ignore-previous-rules` WebKit semantics:
    //    - Subscription DNS allowlists (`@@||youtube.com^`, `@@||bilibili.com^`) and subscription
    //      path allowlists (`@@||youtube.com/watch`) MUST NOT cancel video cosmetic hiding rules!
    let yt_watch = simulate_webkit_safari_eval(&compiled, "https://www.youtube.com/watch?v=abc123");
    assert!(!yt_watch.blocked, "YouTube watch page must not be blocked");
    assert!(
        yt_watch
            .hidden_selectors
            .iter()
            .any(|s| s == ".ytp-ad-module"),
        "subscription @@||youtube.com^ & @@||youtube.com/watch must NOT cancel .ytp-ad-module hiding: {:?}",
        yt_watch.hidden_selectors
    );
    assert!(
        yt_watch
            .hidden_selectors
            .iter()
            .any(|s| s == "ytd-ad-slot-renderer")
    );

    //    - `css-display-none` must NEVER cancel a preceding `block` on subresource ad paths
    let yt_ad_stats = simulate_webkit_safari_eval(
        &compiled,
        "https://www.youtube.com/api/stats/ads?adformat=15",
    );
    assert!(
        yt_ad_stats.blocked,
        "YouTube ad stats HTTP path must remain blocked even when cosmetic rules follow"
    );

    let bili_page = simulate_webkit_safari_eval(&compiled, "https://www.bilibili.com/video/BV1xx");
    assert!(!bili_page.blocked);
    assert!(
        bili_page.hidden_selectors.iter().any(|s| s == ".ad-report"),
        "subscription @@||bilibili.com^ must NOT cancel Bilibili .ad-report hiding: {:?}",
        bili_page.hidden_selectors
    );

    //    - Explicit USER allowlist (`@@||v.qq.com^`) MUST cancel `v.qq.com##.txp_ad` via `ignore-previous-rules`!
    let tencent_page = simulate_webkit_safari_eval(&compiled, "https://v.qq.com/x/cover/demo.html");
    assert!(!tencent_page.blocked);
    assert!(
        tencent_page.hidden_selectors.is_empty(),
        "explicit user allowlist @@||v.qq.com^ must override cosmetic hiding on v.qq.com, got: {:?}",
        tencent_page.hidden_selectors
    );

    //    - `if-domain` and `unless-domain` scoping + user custom cosmetic rule
    let non_yt = simulate_webkit_safari_eval(&compiled, "https://notyoutube.com/watch");
    assert!(
        !non_yt
            .hidden_selectors
            .iter()
            .any(|s| s == ".ytp-ad-module"),
        "if-domain *youtube.com must NOT leak onto notyoutube.com"
    );
    let safe_unless = simulate_webkit_safari_eval(&compiled, "https://sub.safe.example.com/");
    assert!(
        !safe_unless
            .hidden_selectors
            .iter()
            .any(|s| s == ".site-promo"),
        "unless-domain *safe.example.com must exclude sub.safe.example.com"
    );
    let other_unless = simulate_webkit_safari_eval(&compiled, "https://news.example.com/");
    assert!(
        other_unless
            .hidden_selectors
            .iter()
            .any(|s| s == ".site-promo")
    );
    let user_cosmetic_page = simulate_webkit_safari_eval(&compiled, "https://example.org/home");
    assert!(
        user_cosmetic_page
            .hidden_selectors
            .iter()
            .any(|s| s == ".user-custom-banner")
    );
}

#[test]
fn url_matcher_edge_cases_path_trie_scale_and_cname_toggle_audit() {
    let mut builder = FilterEngineBuilder::new();
    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        builder.add_subscription_list(preset.id, preset.bundled_rules);
    }
    builder.add_subscription_list(
        "edge-paths",
        "/api/*/ad^\n|https://ads.example.test:8443/v1/\n",
    );
    // Load 5,000 synthetic EasyList-style HTTP path rules to verify O(labels) trie scalability
    let mut bulk = String::with_capacity(180_000);
    for i in 0..5_000 {
        bulk.push_str(&format!("||site{i}.bulk-video.test/ads/slot{i}.js\n"));
    }
    builder.add_subscription_list("bulk-easylist", &bulk);
    let engine = builder.build().expect("compile bulk");

    // Bare `host/path` with `://` embedded in query string (common in YouTube ad redirects!)
    assert!(
        engine
            .evaluate_url("www.youtube.com/pagead/aclk?adurl=https://shop.example.com/")
            .is_blocked(),
        "bare URL with `://` inside query string must still match `||youtube.com/pagead/`"
    );

    // `PathOnly` rule combining `*` and trailing `^` separator boundary
    assert!(
        engine
            .evaluate_url("https://drama.example.test/api/v2/ad")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://drama.example.test/api/v2/ad?slot=top")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://drama.example.test/api/v2/admin")
            .is_blocked(),
        "PathOnly `/api/*/ad^` must NOT match `/api/v2/admin`"
    );

    // Non-default explicit port `AnchoredUrl` works and `:0` is rejected
    assert!(
        engine
            .evaluate_url("https://ads.example.test:8443/v1/splash")
            .is_blocked()
    );
    assert_eq!(engine.try_evaluate_url("https://ads.google.com:0/x"), None);

    // Bulk trie lookup matches both 5,000th synthetic rule and Hongguo shared-host path cleanly
    assert!(
        engine
            .evaluate_url("https://cdn.site4999.bulk-video.test/ads/slot4999.js?v=1")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://cdn.site4999.bulk-video.test/video/stream.m3u8")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://reading.snssdk.com/api/ad/v1/splash?aid=1967")
            .is_blocked()
    );

    // Audit truthfully reflects disabled CNAME uncloaking vs enabled CNAME uncloaking
    let report_without_cname = run_video_shield_audit_with_options(&engine, false);
    assert!(
        !report_without_cname.all_passed(),
        "disabling CNAME uncloaking must surface CNAME-cloaked video ad leaks"
    );
    assert!(
        report_without_cname
            .failures
            .iter()
            .any(|f| f.platform_id == "hongguo" && f.target == "drama-edge.example.test")
    );
    let report_with_cname = run_video_shield_audit_with_options(&engine, true);
    assert!(report_with_cname.all_passed());
}

#[test]
fn video_preset_retains_bundled_core_when_augmented_with_remote_awavenue_feed() {
    let video_preset = preset_by_id("video-ads-shield").expect("video preset");
    assert!(video_preset.retains_bundled_core());
    let cname_preset = preset_by_id("cname-trackers").expect("cname preset");
    assert!(cname_preset.retains_bundled_core());
    assert!(
        cname_preset
            .url
            .ends_with("/data/combined_original_trackers.txt"),
        "cname-trackers must point to compact combined_original_trackers.txt (<= 8 MiB), got {}",
        cname_preset.url
    );

    // Simulate syncing a remote AWAvenue-Ads-Rule.txt update (which lacks bundled HTTP path rules,
    // Safari cosmetics, YouTube/Twitch rules, and playback-safety allowlists) by augmenting core.
    let simulated_awavenue = "! AWAvenue Ads Rule\n\
        ||1500020991.vodplayer.wxamedia.com^\n\
        ||ads3-normal.zijieapi.com^\n\
        ||api-access.pangolin-sdk-toutiao5.com^\n\
        ||extra-remote-shortdrama-ad.test^\n";

    let mut builder = FilterEngineBuilder::new();
    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        builder.add_subscription_list(preset.id, preset.bundled_rules);
        if preset.id == "video-ads-shield" {
            builder.add_subscription_list(preset.id, simulated_awavenue);
        }
    }
    let merged = builder.build().expect("merged compile");

    // 1. New remote AWAvenue rules are active
    assert!(
        merged
            .evaluate("extra-remote-shortdrama-ad.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        merged
            .evaluate("1500020991.vodplayer.wxamedia.com", DnsRecordType::A)
            .is_blocked()
    );
    // 2. ALL 11 built-in video platforms, HTTP paths, CNAMEs & playback allowlists remain 100% intact
    let report = run_video_shield_audit(&merged);
    assert!(
        report.all_passed(),
        "augmenting video-ads-shield broke audit: {:#?}",
        report.failures
    );
}

#[test]
fn safari_export_fair_budget_and_core_video_priority_under_huge_bulk_and_cosmetic_lists() {
    // 1. Huge EasyList-style cosmetic list (60,000 CSS rules) at cap=50,000 MUST NOT starve
    //    subscription domain blocks or built-in video rules!
    let mut cos_builder = FilterEngineBuilder::new();
    for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
        cos_builder.add_subscription_list(preset.id, preset.bundled_rules);
    }
    let mut huge_cosmetics = String::with_capacity(60_000 * 32);
    for i in 0..60_000 {
        huge_cosmetics.push_str(&format!("site{i}.easylist.test##.ad-slot-{i}\n"));
    }
    cos_builder.add_subscription_list("huge-easylist-cosmetics", &huge_cosmetics);
    let cos_engine = cos_builder.build().expect("compile huge cosmetics");

    let cos_safari =
        export_safari_content_blocker_json(&cos_engine, 50_000).expect("export huge cosmetics");
    let cos_rules: Vec<serde_json::Value> = serde_json::from_str(&cos_safari).expect("valid json");
    assert_eq!(cos_rules.len(), 50_000);
    let block_rules = cos_rules
        .iter()
        .filter(|r| r["action"]["type"] == "block")
        .count();
    let cosmetic_rules = cos_rules
        .iter()
        .filter(|r| r["action"]["type"] == "css-display-none")
        .count();
    assert!(
        block_rules >= 300,
        "huge cosmetic list must not starve subscription domain blocks (got only {block_rules} block rules)"
    );
    assert!(
        cosmetic_rules >= 10_000,
        "cosmetic rules must still receive remaining slots (got {cosmetic_rules})"
    );
    let cos_url_filters: Vec<&str> = cos_rules
        .iter()
        .filter_map(|r| r["trigger"]["url-filter"].as_str())
        .collect();
    let cos_selectors: Vec<&str> = cos_rules
        .iter()
        .filter_map(|r| r["action"]["selector"].as_str())
        .collect();
    assert!(
        cos_url_filters
            .iter()
            .any(|u| u.contains("doubleclick\\.net"))
    );
    assert!(
        cos_url_filters
            .iter()
            .any(|u| u.contains("pangolin-sdk-toutiao\\.com"))
    );
    assert!(
        cos_url_filters
            .iter()
            .any(|u| u.contains("p3-ad-sign\\.byteimg\\.com"))
    );
    assert!(cos_selectors.contains(&".ytp-ad-module"));
    assert!(cos_selectors.contains(&".ad-report"));

    // 2. Huge bulk DNS list (`adguard-dns` with 160,000 rules, added BEFORE `video-ads-shield`)
    //    MUST NOT evict built-in `video-ads-shield` or `cname-trackers` domain blocks at cap=50k/150k!
    let mut bulk_builder = FilterEngineBuilder::new();
    let mut bulk_adguard = String::with_capacity(160_000 * 24);
    for i in 0..160_000 {
        bulk_adguard.push_str(&format!("||bulk-ad-{i}.example.test^\n"));
    }
    bulk_builder.add_subscription_list("adguard-dns", &bulk_adguard);
    for preset in BUILTIN_PRESETS
        .iter()
        .filter(|p| p.enabled_by_default && p.id != "adguard-dns")
    {
        bulk_builder.add_subscription_list(preset.id, preset.bundled_rules);
    }
    let bulk_engine = bulk_builder.build().expect("compile huge bulk dns");

    for cap in [50_000usize, SAFARI_MAX_RULES] {
        let bulk_safari =
            export_safari_content_blocker_json(&bulk_engine, cap).expect("export bulk dns");
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&bulk_safari).unwrap();
        assert_eq!(parsed.len(), cap);
        let url_filters: Vec<&str> = parsed
            .iter()
            .filter_map(|r| r["trigger"]["url-filter"].as_str())
            .collect();
        let selectors: Vec<&str> = parsed
            .iter()
            .filter_map(|r| r["action"]["selector"].as_str())
            .collect();
        for critical in [
            "pangolin-sdk-toutiao\\.com",
            "p3-ad-sign\\.byteimg\\.com",
            "cm\\.bilibili\\.com",
            "lives\\.l\\.qq\\.com",
            "cupid\\.iqiyi\\.com",
            "anythinktech\\.com",
            "tradplusad\\.com",
            "doh\\.iqiyi\\.com",
            "youtube\\.com/api/stats/ads",
        ] {
            assert!(
                url_filters.iter().any(|u| u.contains(critical)),
                "core video url-filter `{critical}` was evicted by 160k adguard-dns list at cap={cap}"
            );
        }
        assert!(
            selectors.contains(&".ytp-ad-module"),
            "core video cosmetic `.ytp-ad-module` was evicted at cap={cap}"
        );
    }

    // 3. Three-way contention (30k domain blocks + 20k path blocks + 30k cosmetics at cap=20,000)
    //    shares slots fairly across all three tiers without dropping any tier to zero.
    let mut cont_builder = FilterEngineBuilder::new();
    let mut doms = String::with_capacity(30_000 * 24);
    let mut paths = String::with_capacity(20_000 * 32);
    let mut coss = String::with_capacity(30_000 * 28);
    for i in 0..30_000 {
        doms.push_str(&format!("||dom-{i}.contend.test^\n"));
        coss.push_str(&format!("c{i}.contend.test##.ad-{i}\n"));
    }
    for i in 0..20_000 {
        paths.push_str(&format!("||p{i}.contend.test/ads/slot{i}.js\n"));
    }
    cont_builder.add_subscription_list("contend", &format!("{doms}{paths}{coss}"));
    let cont_engine = cont_builder.build().expect("compile contention");

    let cont_safari =
        export_safari_content_blocker_json(&cont_engine, 20_000).expect("export contention");
    let cont_rules: Vec<serde_json::Value> = serde_json::from_str(&cont_safari).unwrap();
    assert_eq!(cont_rules.len(), 20_000);
    let cont_cos = cont_rules
        .iter()
        .filter(|r| r["action"]["type"] == "css-display-none")
        .count();
    let cont_path = cont_rules
        .iter()
        .filter(|r| {
            r["action"]["type"] == "block"
                && r["trigger"]["url-filter"]
                    .as_str()
                    .is_some_and(|u| u.contains("/ads/slot"))
        })
        .count();
    let cont_dom = cont_rules
        .iter()
        .filter(|r| {
            r["action"]["type"] == "block"
                && r["trigger"]["url-filter"]
                    .as_str()
                    .is_some_and(|u| u.contains("dom-"))
        })
        .count();
    assert_eq!(cont_dom, 10_000, "domain blocks should receive 50% share");
    assert_eq!(cont_path, 5_000, "path blocks should receive 25% share");
    assert_eq!(cont_cos, 5_000, "cosmetics should receive 25% share");
}

#[test]
fn builder_deduplicates_overlapping_rules_preserves_modifiers_and_strips_utf8_bom() {
    // 1. UTF-8 BOM on line 1 parses cleanly in `parse_rule_line` & `validate_subscription_payload`
    let bom_line = "\u{feff}||bom-video-ad.example.test^";
    assert!(matches!(
        parse_rule_line(bom_line),
        ParseLineResult::DnsRules(ref rules)
            if rules.len() == 1
            && rules[0].pattern == MatcherPattern::DomainSuffix("bom-video-ad.example.test".to_owned())
    ));
    let bom_payload = "\u{feff}||bom-video-ad.example.test^\n".as_bytes();
    assert!(
        validate_subscription_payload(Some("text/plain; charset=utf-8"), bom_payload).is_ok(),
        "UTF-8 BOM-prefixed single-rule feed must pass validation"
    );

    // 2. Overlapping rules across bulk & core lists deduplicate while preserving core attribution,
    //    distinct modifiers (`$denyallow`, `$dnstype`, `$important`), and User vs Subscription separation.
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "adguard-dns",
        "\u{feff}||cm.bilibili.com^\n\
         ||shared-pattern*.example.test^\n\
         ||mod-test.example.test^$dnstype=A|AAAA\n\
         ||deny-test.example.test^$denyallow=b.deny-test.example.test|a.deny-test.example.test\n\
         ||example.test/api/ad/\n\
         b.example.test,a.example.test##.promo\n",
    );
    builder.add_subscription_list(
        "video-ads-shield",
        "||cm.bilibili.com^\n\
         ||shared-pattern*.example.test^\n\
         ||mod-test.example.test^$dnstype=AAAA|A\n\
         ||deny-test.example.test^$denyallow=a.deny-test.example.test|b.deny-test.example.test\n\
         ||deny-test.example.test^\n\
         ||example.test/api/ad/\n\
         a.example.test,b.example.test##.promo\n",
    );
    // User custom rule with same pattern as subscription MUST NOT be deduplicated away!
    builder.add_user_rules("||cm.bilibili.com^\n");

    let engine = builder.build().expect("compile dedup");
    let stats = engine.stats();
    // Unique DNS block rules:
    // 1. Sub: ||cm.bilibili.com^ (attributed to core `video-ads-shield`)
    // 2. Sub: ||shared-pattern*.example.test^
    // 3. Sub: ||mod-test.example.test^$dnstype=A|AAAA (deduped regardless of A|AAAA vs AAAA|A)
    // 4. Sub: ||deny-test.example.test^$denyallow=a|b (deduped regardless of a|b vs b|a)
    // 5. Sub: ||deny-test.example.test^ (distinct: no denyallow!)
    // 6. User: ||cm.bilibili.com^ (distinct origin!)
    assert_eq!(stats.block_rules, 6, "unexpected deduped stats: {stats:?}");
    assert_eq!(stats.pattern_rules, 1);
    assert_eq!(stats.http_path_rules, 1);
    assert_eq!(stats.cosmetic_rules, 1);

    // Core preset attribution wins over non-core subscription when deduplicating
    let mut sub_only = FilterEngineBuilder::new();
    sub_only.add_subscription_list("adguard-dns", "||cm.bilibili.com^\n");
    sub_only.add_subscription_list("video-ads-shield", "||cm.bilibili.com^\n");
    let sub_engine = sub_only.build().expect("compile sub_only");
    let matched = sub_engine
        .evaluate("cm.bilibili.com", DnsRecordType::A)
        .matched_rule()
        .cloned()
        .expect("matched");
    assert_eq!(matched.list_id, "video-ads-shield");
}
