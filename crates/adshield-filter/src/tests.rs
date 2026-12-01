use super::*;

#[test]
fn normalizes_and_rejects_invalid_domains() {
    assert_eq!(
        normalize_domain("  TRACKER.Example.TEST.  "),
        Some("tracker.example.test".to_owned())
    );
    assert_eq!(normalize_domain(""), None);
    assert_eq!(normalize_domain(".."), None);
    assert_eq!(normalize_domain("bad..example.test"), None);
    assert_eq!(normalize_domain("has space.test"), None);
    assert_eq!(normalize_domain(&"a".repeat(64)), None);
    assert_eq!(
        normalize_domain("_dns.resolver.arpa"),
        Some("_dns.resolver.arpa".to_owned())
    );
}

#[test]
fn parses_all_supported_syntaxes_and_skips_http_path_overblocks() {
    // Domain-anchor suffix syntax
    assert!(matches!(
        parse_rule_line("||tracker.example.test^"),
        ParseLineResult::DnsRules(ref rules)
            if rules.len() == 1
            && rules[0].pattern == MatcherPattern::DomainSuffix("tracker.example.test".to_owned())
    ));

    // Hosts multi-domain line with inline comment & localhost ignored
    match parse_rule_line("0.0.0.0 localhost ad1.example.test ad2.example.test # tracker") {
        ParseLineResult::DnsRules(rules) => {
            assert_eq!(rules.len(), 2);
            assert_eq!(
                rules[0].pattern,
                MatcherPattern::ExactDomain("ad1.example.test".to_owned())
            );
            assert_eq!(
                rules[1].pattern,
                MatcherPattern::ExactDomain("ad2.example.test".to_owned())
            );
        }
        other => panic!("unexpected parse result: {other:?}"),
    }

    // Comma-delimited domain ruleset syntax
    match parse_rule_line("DOMAIN-SUFFIX,track.example.test,REJECT") {
        ParseLineResult::DnsRules(rules) => {
            assert_eq!(rules[0].format, RuleFormat::DomainRuleset);
            assert_eq!(rules[0].kind, RuleKind::Block);
            assert_eq!(
                rules[0].pattern,
                MatcherPattern::DomainSuffix("track.example.test".to_owned())
            );
        }
        other => panic!("unexpected parse result: {other:?}"),
    }

    // HTTP path rule MUST NOT become a DNS domain block rule!
    assert!(matches!(
        parse_rule_line("||cdn.example.test/telemetry/beacon.js"),
        ParseLineResult::HttpPath(_)
    ));

    // Cosmetic CSS rule preserved for Safari, NOT treated as `#` comment
    assert!(matches!(
        parse_rule_line("example.test##.sponsored-box"),
        ParseLineResult::Cosmetic(ref c) if c.selector == ".sponsored-box"
    ));

    // Browser-only resource modifiers are skipped cleanly so they never overblock in DNS or Safari
    assert_eq!(
        parse_rule_line("||cdn.example.test^$script,third-party"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("||search.example.test^$removeparam=utm"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("||example.test^$csp=default-src 'self'"),
        ParseLineResult::Skipped
    );
}

#[test]
fn honors_precedence_badfilter_denyallow_and_dnstype() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        r#"
||ads.example.test^
@@||safe.ads.example.test^
||blocked-then-cancelled.test^
||blocked-then-cancelled.test^$badfilter
||parent.example.test^$denyallow=api.parent.example.test|cdn.parent.example.test
||https-only.example.test^$dnstype=HTTPS
||no-a-block.example.test^$dnstype=~A
||malware.example.invalid^$important
0.0.0.0 exact-only.test
"#,
    );
    builder.add_user_rules(
        r#"
@@||ads.example.test^
||safe.ads.example.test^
@@||malware.example.invalid^
"#,
    );

    let engine = builder.build().expect("valid rules");

    // User allow overrides subscription block
    let d = engine.evaluate("sub.ads.example.test", DnsRecordType::A);
    assert!(
        !d.is_blocked(),
        "user allow must override subscription block: {d:?}"
    );

    // User allow on ads.example.test (rank 4) beats user block on safe.ads.example.test (rank 3)
    let d = engine.evaluate("safe.ads.example.test", DnsRecordType::A);
    assert!(!d.is_blocked());

    // Subscription `$important` block beats non-important user allow
    let d = engine.evaluate("malware.example.invalid", DnsRecordType::A);
    assert!(d.is_blocked(), "$important must beat non-important allow");

    // `$badfilter` cancels matching rule
    assert!(
        !engine
            .evaluate("blocked-then-cancelled.test", DnsRecordType::A)
            .is_blocked()
    );
    assert_eq!(engine.stats().badfilter_cancelled, 1);

    // `$denyallow` blocks parent & other subdomains, exempts listed subdomains
    assert!(
        engine
            .evaluate("parent.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("ads.parent.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("api.parent.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("v2.cdn.parent.example.test", DnsRecordType::A)
            .is_blocked()
    );

    // `$dnstype=HTTPS` only blocks HTTPS queries
    assert!(
        engine
            .evaluate("https-only.example.test", DnsRecordType::Https)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("https-only.example.test", DnsRecordType::A)
            .is_blocked()
    );

    // `$dnstype=~A` blocks AAAA but allows A
    assert!(
        !engine
            .evaluate("no-a-block.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("no-a-block.example.test", DnsRecordType::Aaaa)
            .is_blocked()
    );

    // Hosts exact match does NOT block unrelated subdomains
    assert!(
        engine
            .evaluate("exact-only.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("sub.exact-only.test", DnsRecordType::A)
            .is_blocked()
    );
}

#[test]
fn detects_cname_cloaking_unless_explicitly_allowlisted() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("cname", "||cloaked-tracker.example.test^\n");
    builder.add_user_rules("@@||exempt-metrics.shop.example.test^\n");
    let engine = builder.build().expect("build");

    let blocked = engine.evaluate_cname_chain(
        "metrics.shop.example.test",
        &["shop.cloaked-tracker.example.test".to_owned()],
        DnsRecordType::A,
    );
    assert!(matches!(
        blocked,
        Decision::Blocked {
            matched_rule: MatchedRule {
                reason: BlockReason::CnameCloaking { ref target_domain },
                ..
            }
        } if target_domain == "shop.cloaked-tracker.example.test"
    ));

    let exempt = engine.evaluate_cname_chain(
        "exempt-metrics.shop.example.test",
        &["shop.cloaked-tracker.example.test".to_owned()],
        DnsRecordType::A,
    );
    assert!(!exempt.is_blocked());
}

#[test]
fn regex_and_wildcard_rules_work_and_invalid_user_regex_errors() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_user_rules("/^ad[0-9]+\\.tracker\\.test$/\n*telemetry*.corp.test\n");
    let engine = builder.build().expect("valid regex");

    assert!(
        engine
            .evaluate("ad42.tracker.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("blog.tracker.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("mobile-telemetry-eu.corp.test", DnsRecordType::A)
            .is_blocked()
    );

    let mut bad = FilterEngineBuilder::new();
    bad.add_user_rules("/([unclosed/\n");
    assert!(matches!(bad.build(), Err(FilterError::InvalidRegex { .. })));
}

#[test]
fn exports_valid_safari_json_and_mobileconfig() {
    assert!(BUILTIN_PRESETS.is_empty());

    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "user-privacy",
        "||tracker-test.example.invalid^\n\
         ||beacon.example.test^\n\
         ##.ad-banner\n\
         ||tracker-path.example.invalid/telemetry/beacon.js\n",
    );
    builder.add_user_rules("@@||allowed.tracker-test.example.invalid^\n");
    let engine = builder.build().expect("user rules compile cleanly");

    let safari_json = export_safari_content_blocker_json(&engine, 1000).expect("safari json");
    let parsed: serde_json::Value = serde_json::from_str(&safari_json).expect("valid JSON array");
    let arr = parsed.as_array().expect("JSON array");
    assert!(!arr.is_empty());
    assert!(arr.iter().any(|r| {
        r["action"]["type"] == "ignore-previous-rules"
            && r["trigger"]["url-filter"]
                .as_str()
                .unwrap_or("")
                .contains("allowed\\.tracker-test\\.example\\.invalid")
    }));

    // Empty BYOL engine exports clean empty Safari JSON array `[]`.
    let empty_safari =
        export_safari_content_blocker_json(&FilterEngine::empty(), 1000).expect("empty safari");
    assert_eq!(empty_safari, "[]");

    let profile = export_ios_mobileconfig(&IosDnsProfileConfig {
        display_name: "AdShield <DNS>".to_owned(),
        identifier: "com.adshield.app.dns".to_owned(),
        protocol: IosDnsProtocol::Doh {
            server_url: "https://cloudflare-dns.com/dns-query".to_owned(),
            bootstrap_ips: vec!["1.1.1.1".to_owned(), "1.0.0.1".to_owned()],
        },
    });
    assert!(profile.contains("com.apple.dnsSettings.managed"));
    assert!(profile.contains("AdShield &lt;DNS&gt;"));
    assert!(profile.contains("https://cloudflare-dns.com/dns-query"));
    assert!(profile.contains("<string>Encrypted DNS privacy profile</string>"));
}

#[test]
fn skips_unsupported_dns_modifiers_and_handles_badfilter_dnstype_order() {
    // Unsupported `$dnsrewrite`, `$client`, `$ctag`, empty `$dnstype=`, empty `$denyallow=` must NOT become unconditional blocks.
    assert_eq!(
        parse_rule_line("||safesearch.example.test^$dnsrewrite=safe.example.test"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("||tv.example.test^$client='192.168.1.5'"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("||tv.example.test^$ctag=device_tv"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("||example.test^$dnstype="),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("||example.test^$denyallow="),
        ParseLineResult::Skipped
    );

    // Plain domain with inline comment containing `$` parses cleanly
    assert!(matches!(
        parse_rule_line("ads.inline.test # costs $5"),
        ParseLineResult::DnsRules(ref rules)
            if rules.len() == 1
            && rules[0].pattern == MatcherPattern::DomainSuffix("ads.inline.test".to_owned())
    ));

    // `$badfilter` cancels regardless of `$dnstype` ordering or duplicates
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        "||order-test.example^$dnstype=A|AAAA\n\
         ||order-test.example^$dnstype=AAAA|A|A,badfilter\n\
         ||ads*.tracker.example^\n",
    );
    let engine = builder.build().expect("compile");
    assert_eq!(engine.stats().badfilter_cancelled, 1);
    assert!(
        !engine
            .evaluate("order-test.example", DnsRecordType::A)
            .is_blocked()
    );
    // `||ads*.tracker.example^` matches exact AND subdomain suffix, but NOT mid-label
    assert!(
        engine
            .evaluate("ads42.tracker.example", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("cdn.ads42.tracker.example", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("myads42.tracker.example", DnsRecordType::A)
            .is_blocked()
    );
}

#[test]
fn vpn_dns_export_keeps_active_dns_rules_and_exceptions() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("vpn", "tracker.test\nDOMAIN,exact.test,REJECT\nDOMAIN-KEYWORD,ads,REJECT\n0.0.0.0 one.test two.test\n||removed.test^\nweb.test##.ad\n||web.test/banner.js");
    builder.add_user_rules("@@||safe.tracker.test^$important\n||removed.test^$badfilter\n/ads[0-9]+$/$dnstype=A\n||scoped.test^$denyallow=ok.scoped.test # comment");
    let engine = builder.build().unwrap();
    let list = export_dns_filter_list(&engine);
    assert_eq!(
        list.lines().collect::<Vec<_>>(),
        [
            "||tracker.test^",
            "|exact.test^",
            "*ads*",
            "|one.test^",
            "|two.test^",
            "@@||safe.tracker.test^$important",
            "/ads[0-9]+$/$dnstype=A",
            "||scoped.test^$denyallow=ok.scoped.test",
        ]
    );
    assert!(export_dns_filter_list(&FilterEngine::empty()).is_empty());
}

#[test]
fn dns_export_matches_local_precedence_and_compiled_modifiers() {
    for important in ["", "$important"] {
        let mut builder = FilterEngineBuilder::new();
        builder.add_subscription_list("sub", &format!("@@||ads.example^{important}"));
        builder.add_user_rules(&format!("||ads.example^{important}"));
        let engine = builder.build().unwrap();
        assert!(
            engine
                .evaluate("ads.example", DnsRecordType::A)
                .is_blocked()
        );
        assert_eq!(
            export_dns_filter_list(&engine),
            format!("||ads.example^{important}\n")
        );
    }
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        "@@||match.test^$dnstype=TYPE1
||scope.test^$denyallow=ok.scope.test|*.invalid
||caa.test^$dnstype=257",
    );
    builder.add_user_rules(
        "||match.test^$dnstype=1|A|~AAAA
@@||exception.test^$denyallow=exception.test",
    );
    let engine = builder.build().unwrap();
    let list = export_dns_filter_list(&engine);
    assert_eq!(
        list,
        "||match.test^$dnstype=A\n||scope.test^$denyallow=ok.scope.test\n||caa.test^$dnstype=CAA\n@@||exception.test^\n"
    );
    assert!(engine.evaluate("match.test", DnsRecordType::A).is_blocked());
    assert!(
        !engine
            .evaluate("match.test", DnsRecordType::Aaaa)
            .is_blocked()
    );

    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("sub", "@@||example.test^");
    builder.add_user_rules(
        "||child.example.test^
||unknown.test^$dnstype=65280",
    );
    let list = export_dns_filter_list(&builder.build().unwrap());
    assert!(list.starts_with(crate::export::DNS_EXPORT_WARNING));
    assert!(list.contains("Some user rules use $important"));
    assert!(list.contains("unsupported DNS record types"));
    assert!(list.contains("@@||example.test^\n||child.example.test^$important"));
    assert!(!list.contains("unknown.test"));

    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        "@@||example.test^\n||blocked.safe.child.example.test^$important",
    );
    builder.add_user_rules("||child.example.test^\n@@||safe.child.example.test^");
    let list = export_dns_filter_list(&builder.build().unwrap());
    assert!(list.starts_with(crate::export::DNS_EXPORT_WARNING));
    assert!(list.contains("subscription exceptions"));
    assert!(list.contains("||child.example.test^\n"));
}

#[test]
fn safari_export_is_webkit_safe_preserves_allowlists_and_respects_modifiers() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        r#"
||ad1.example.test^
||ad2.example.test^
||ad3.example.test^
||ad4.example.test^
||ad5.example.test^
||https-only.example.test^$dnstype=HTTPS
||telemetry.example.test^$denyallow=static.telemetry.example.test
~safe-news.example.test##.ad-slot
blog.example.test##.promo-banner
||malware.critical.test^$important
"#,
    );
    builder.add_user_rules("@@||ad1.example.test^\n");
    let engine = builder.build().expect("build");

    // Tight cap = 4: allowlist (`@@||ad1.example.test^`) and `$denyallow` (`static.telemetry.example.test`)
    // must NEVER be silently truncated away by block rules!
    let small_json = export_safari_content_blocker_json(&engine, 4).expect("safari small");
    let small_arr: Vec<serde_json::Value> = serde_json::from_str(&small_json).unwrap();
    assert_eq!(small_arr.len(), 4);
    assert!(small_arr.iter().any(|r| {
        r["action"]["type"] == "ignore-previous-rules"
            && r["trigger"]["url-filter"]
                .as_str()
                .unwrap_or("")
                .contains("ad1\\.example\\.test")
    }));
    assert!(small_arr.iter().any(|r| {
        r["action"]["type"] == "ignore-previous-rules"
            && r["trigger"]["url-filter"]
                .as_str()
                .unwrap_or("")
                .contains("static\\.telemetry\\.example\\.test")
    }));

    // Full export: verify WebKit regex constraints (NO `|` alternation!) and negated cosmetic `unless-domain`
    let full_json = export_safari_content_blocker_json(&engine, 500).expect("safari full");
    let full_arr: Vec<serde_json::Value> = serde_json::from_str(&full_json).unwrap();
    for rule in &full_arr {
        let uf = rule["trigger"]["url-filter"].as_str().unwrap();
        assert!(uf.is_ascii(), "Safari url-filter must be ASCII: {uf}");
        assert!(
            !uf.contains('|'),
            "Safari WebKit forbids `|` alternation in url-filter: {uf}"
        );
        assert!(
            !uf.contains("https-only\\.example\\.test"),
            "$dnstype=HTTPS rule must NOT block HTTP requests in Safari"
        );
    }
    assert!(full_arr.iter().any(|r| {
        r["action"]["selector"] == ".ad-slot"
            && r["trigger"]["unless-domain"] == serde_json::json!(["*safe-news.example.test"])
            && r["trigger"]["if-domain"].is_null()
    }));
}

#[test]
fn safari_avoids_http_modifier_overblocking_rejects_bad_cosmetic_and_orders_important_tiers() {
    // 1. Invalid cosmetic domain prefixes must be Skipped, never turned into global cosmetic or DNS blocks
    assert_eq!(
        parse_rule_line("invalid..domain##.ad"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("good.example.test,invalid..domain##.ad"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("~invalid..domain##.ad"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line(",example.test##.ad"),
        ParseLineResult::Skipped
    );
    assert_eq!(parse_rule_line("example.test##"), ParseLineResult::Skipped);
    assert_eq!(
        parse_rule_line("media.example.test#?#div:has(.ad)"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("media.example.test#%#//scriptlet('abort')"),
        ParseLineResult::Skipped
    );
    // Scriptlets, HTML filters, and extended procedural CSS must be Skipped
    // so Safari Content Blocker JSON never receives invalid WebKit CSS selectors
    assert_eq!(
        parse_rule_line("media.example.test##+js(set-constant, ads, false)"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("example.test##^script:has-text(ad)"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("example.test##div:has-text(Sponsored)"),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line("example.test##div:xpath(//ad)"),
        ParseLineResult::Skipped
    );
    // HTML tags, JSON error pages, whitespace prose, and multi-`$` modifier leftovers
    // must NEVER be misclassified as HttpPath rules
    assert_eq!(parse_rule_line("</div>"), ParseLineResult::Skipped);
    assert_eq!(
        parse_rule_line(r#"<meta http-equiv="refresh" content="0;url=http://portal/login">"#),
        ParseLineResult::Skipped
    );
    assert_eq!(
        parse_rule_line(r#"{"error":"https://example.test/404"}"#),
        ParseLineResult::Skipped
    );
    assert_eq!(parse_rule_line("hello / world"), ParseLineResult::Skipped);
    assert_eq!(
        parse_rule_line("||example.test^$removeparam=foo$important"),
        ParseLineResult::Skipped
    );
    // Valid path rules still parse as HttpPath
    assert!(matches!(
        parse_rule_line("example.test/ads/banner.js"),
        ParseLineResult::HttpPath(_)
    ));
    assert!(matches!(
        parse_rule_line("||example.test/ads/banner.js$important"),
        ParseLineResult::HttpPath(ref h) if h.important && !h.is_allow
    ));
    // `#` comment containing `##` remains a Comment, not a global cosmetic rule
    assert_eq!(
        parse_rule_line("# Section ## Ads"),
        ParseLineResult::Comment
    );
    // Valid global cosmetic rules still parse cleanly
    assert!(matches!(
        parse_rule_line("###sponsored-id"),
        ParseLineResult::Cosmetic(ref c)
            if c.domains.is_empty() && c.unless_domains.is_empty() && c.selector == "#sponsored-id"
    ));

    // 2. Build engine mixing browser-only modifiers, invalid cosmetic, and all 4 Safari precedence tiers
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "mixed",
        r#"
||search.example.test^$removeparam=utm
||site.example.test^$csp=script-src 'none'
||cdn.example.test^$script,third-party
invalid..domain##.bad-global
||normal-ad.test^
||normal-ad.test/banner.js
##.promo-slot
||denyallow-normal.test^$denyallow=ok.denyallow-normal.test
||critical-malware.test^$important,denyallow=safe.critical-malware.test
"#,
    );
    builder.add_user_rules(
        r#"
@@||normal-ad.test^
@@||critical-malware.test^
@@||override-important.test^$important
"#,
    );
    let engine = builder.build().expect("compile");

    // None of the browser-modifier rules or invalid cosmetic rules may appear in Safari JSON
    let safari_json = export_safari_content_blocker_json(&engine, 500).expect("safari");
    let arr: Vec<serde_json::Value> = serde_json::from_str(&safari_json).unwrap();
    assert!(!safari_json.contains("search\\.example\\.test"));
    assert!(!safari_json.contains("site\\.example\\.test"));
    assert!(!safari_json.contains(".bad-global"));

    let find_idx = |action: &str, needle: &str| -> usize {
        arr.iter()
            .position(|r| {
                r["action"]["type"] == action
                    && (r["trigger"]["url-filter"]
                        .as_str()
                        .unwrap_or("")
                        .contains(needle)
                        || r["action"]["selector"]
                            .as_str()
                            .unwrap_or("")
                            .contains(needle))
            })
            .unwrap_or_else(|| panic!("missing ({action}, {needle}) in {safari_json}"))
    };

    // Tier 1: normal block, normal path block, cosmetic
    let idx_normal_block = find_idx("block", "normal-ad\\.test[:/?#]");
    let idx_path_block = find_idx("block", "normal-ad\\.test/banner\\.js");
    let idx_cosmetic = find_idx("css-display-none", ".promo-slot");
    // Tier 2: normal allow & normal `$denyallow`
    let idx_normal_allow = find_idx("ignore-previous-rules", "critical-malware\\.test");
    let idx_normal_denyallow = find_idx("ignore-previous-rules", "ok\\.denyallow-normal\\.test");
    // Tier 3: `$important` block MUST come AFTER normal allowlists so it overrides them!
    let idx_important_block = find_idx("block", "critical-malware\\.test");
    // Tier 4: `$important` allow & `$important` `$denyallow` MUST come AFTER `$important` blocks!
    let idx_important_denyallow =
        find_idx("ignore-previous-rules", "safe\\.critical-malware\\.test");
    let idx_important_allow = find_idx("ignore-previous-rules", "override-important\\.test");

    assert!(idx_normal_block < idx_normal_allow);
    assert!(idx_path_block < idx_normal_allow);
    assert!(idx_cosmetic < idx_normal_allow);
    assert!(idx_normal_denyallow < idx_important_block);
    assert!(idx_normal_allow < idx_important_block);
    assert!(idx_important_block < idx_important_denyallow);
    assert!(idx_important_block < idx_important_allow);
}

#[test]
fn disable_export_metadata_preserves_dns_matching_while_reducing_memory() {
    let sample_rules = "||tracker-test.example.invalid^\n\
                        ||cname-tracker.example.invalid^\n\
                        ||threat-test.example.invalid^$important\n\
                        ##.ad-banner\n\
                        ||tracker-path.example.invalid/telemetry/beacon.js\n";

    let mut with_meta = FilterEngineBuilder::new();
    let mut without_meta = FilterEngineBuilder::new();
    without_meta.disable_export_metadata();

    with_meta.add_subscription_list("user-list", sample_rules);
    without_meta.add_subscription_list("user-list", sample_rules);

    let full = with_meta.build().expect("full build");
    let slim = without_meta.build().expect("slim build");

    assert!(slim.active_dns_rules().is_empty());
    assert!(slim.cosmetic_rules().is_empty());
    assert!(slim.http_path_rules().is_empty());
    assert_eq!(slim.stats().block_rules, full.stats().block_rules);
    assert!(
        slim.stats().estimated_memory_bytes < full.stats().estimated_memory_bytes,
        "slim ({}) should use less memory than full ({})",
        slim.stats().estimated_memory_bytes,
        full.stats().estimated_memory_bytes
    );
    assert_eq!(
        slim.evaluate("tracker-test.example.invalid", DnsRecordType::A)
            .is_blocked(),
        full.evaluate("tracker-test.example.invalid", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        slim.evaluate("tracker-test.example.invalid", DnsRecordType::A)
            .is_blocked()
    );
}

#[test]
fn compact_dns_rules_preserve_raw_text_export_order_and_match_ties() {
    let first = "|Tie.Unit.Test^\n||tie.unit.test^$dnstype=AAAA|A\n||deep.parent.test^\n@@||safe.test^\nplain.test\n0.0.0.0 one.test two.test\nDOMAIN-KEYWORD,asset,REJECT";
    let second = "||tie.unit.test^$dnstype=A\n||parent.test^\n||a*.wild.test^$important\n||as*.wild.test^$important";
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("first", first);
    builder.add_subscription_list("second", second);
    let engine = builder.build().unwrap();
    let expected: Vec<_> = first
        .lines()
        .chain(second.lines())
        .flat_map(|line| {
            let ParseLineResult::DnsRules(rules) = parse_rule_line(line) else {
                panic!("expected DNS rule: {line}")
            };
            rules
        })
        .collect();
    assert_eq!(engine.active_dns_rules(), expected);
    for (domain, qtype, raw, list) in [
        (
            "tie.unit.test",
            DnsRecordType::A,
            "||tie.unit.test^$dnstype=AAAA|A",
            "first",
        ),
        (
            "tie.unit.test",
            DnsRecordType::Mx,
            "|Tie.Unit.Test^",
            "first",
        ),
        (
            "deep.parent.test",
            DnsRecordType::A,
            "||parent.test^",
            "second",
        ),
        (
            "asset.wild.test",
            DnsRecordType::A,
            "||a*.wild.test^$important",
            "second",
        ),
    ] {
        let decision = engine.evaluate(domain, qtype);
        let matched = decision.matched_rule().unwrap();
        assert_eq!(
            (matched.raw.as_str(), matched.list_id.as_str()),
            (raw, list)
        );
    }
    assert!(
        engine
            .evaluate("child.tie.unit.test", DnsRecordType::Mx)
            .matched_rule()
            .is_none()
    );
}

#[test]
fn full_engine_keeps_large_domain_lists_compact_with_exports_enabled() {
    let count = 4096;
    let list: String = (0..count)
        .map(|i| format!("||ad{i}.example.test^\n"))
        .collect();
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list("privacy", &list);
    let engine = builder.build().unwrap();
    assert_eq!(engine.stats().total_dns_rules(), count);
    assert!(engine.stats().estimated_memory_bytes < count * 150);
    assert_eq!(export_dns_filter_list(&engine), list);
}
