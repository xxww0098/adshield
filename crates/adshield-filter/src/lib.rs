//! `adshield-filter`: High-performance, mobile-memory-friendly ad-blocking filter engine.
//!
//! Supports AdGuard DNS, uBlock Origin, Pi-hole/AdAway `/etc/hosts`, OISD wildcard lists,
//! and Shadowrocket rule syntax, plus CNAME uncloaking and exporters for iOS Safari Content
//! Blocker JSON, Apple `.mobileconfig` encrypted DNS profiles, and Shadowrocket rules.

pub mod engine;
pub mod error;
pub mod export;
pub mod mirror;
pub mod presets;
pub mod rule;
pub mod trie;
pub mod video_audit;

pub use crate::{
    engine::{
        BlockReason, Decision, EngineStats, FilterEngine, FilterEngineBuilder, ListLoadStats,
        MatchedRule,
    },
    error::FilterError,
    export::{
        IosDnsProfileConfig, IosDnsProtocol, SAFARI_MAX_RULES, export_ios_mobileconfig,
        export_safari_content_blocker_json, export_shadowrocket_rules,
    },
    mirror::{
        FetchCandidate, GithubMirrorMode, SmartChannelRanker, is_github_subscription_url,
        normalize_custom_mirror_prefix, prioritize_channel, resolve_subscription_fetch_urls,
    },
    presets::{
        BUILTIN_PRESETS, FilterCategory, FilterPreset, MAX_SUBSCRIPTION_PAYLOAD_BYTES,
        preset_by_id, validate_subscription_payload,
    },
    rule::{
        CosmeticRule, DnsRecordType, HttpPathRule, MatcherPattern, ParseLineResult, ParsedRule,
        RuleFormat, RuleKind, RuleModifiers, RuleOrigin, domain_matches_suffix, normalize_domain,
        parse_rule_line, suffix_wildcard_matches, wildcard_matches,
    },
    video_audit::{
        VIDEO_PLATFORM_SUITES, VideoAuditReport, VideoPlatformReport, VideoPlatformSuite,
        VideoProbeCase, VideoProbeFailure, VideoProbeKind, run_video_shield_audit,
        run_video_shield_audit_with_options,
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects_invalid_domains() {
        assert_eq!(
            normalize_domain("  ADS.Example.COM.  "),
            Some("ads.example.com".to_owned())
        );
        assert_eq!(normalize_domain(""), None);
        assert_eq!(normalize_domain(".."), None);
        assert_eq!(normalize_domain("bad..example.com"), None);
        assert_eq!(normalize_domain("has space.com"), None);
        assert_eq!(normalize_domain(&"a".repeat(64)), None);
        assert_eq!(
            normalize_domain("_dns.resolver.arpa"),
            Some("_dns.resolver.arpa".to_owned())
        );
    }

    #[test]
    fn parses_all_supported_syntaxes_and_skips_http_path_overblocks() {
        // AdGuard domain suffix
        assert!(matches!(
            parse_rule_line("||doubleclick.net^"),
            ParseLineResult::DnsRules(ref rules)
                if rules.len() == 1
                && rules[0].pattern == MatcherPattern::DomainSuffix("doubleclick.net".to_owned())
        ));

        // Hosts multi-domain line with inline comment & localhost ignored
        match parse_rule_line("0.0.0.0 localhost ad1.example.com ad2.example.com # tracker") {
            ParseLineResult::DnsRules(rules) => {
                assert_eq!(rules.len(), 2);
                assert_eq!(
                    rules[0].pattern,
                    MatcherPattern::ExactDomain("ad1.example.com".to_owned())
                );
                assert_eq!(
                    rules[1].pattern,
                    MatcherPattern::ExactDomain("ad2.example.com".to_owned())
                );
            }
            other => panic!("unexpected parse result: {other:?}"),
        }

        // Shadowrocket syntax
        match parse_rule_line("DOMAIN-SUFFIX,track.example.net,REJECT") {
            ParseLineResult::DnsRules(rules) => {
                assert_eq!(rules[0].kind, RuleKind::Block);
                assert_eq!(
                    rules[0].pattern,
                    MatcherPattern::DomainSuffix("track.example.net".to_owned())
                );
            }
            other => panic!("unexpected parse result: {other:?}"),
        }

        // HTTP path rule MUST NOT become a DNS domain block rule!
        assert!(matches!(
            parse_rule_line("||github.com/ads/banner.js"),
            ParseLineResult::HttpPath(_)
        ));

        // Cosmetic CSS rule preserved for Safari, NOT treated as `#` comment
        assert!(matches!(
            parse_rule_line("example.com##.sponsored-box"),
            ParseLineResult::Cosmetic(ref c) if c.selector == ".sponsored-box"
        ));

        // Browser-only resource modifiers are skipped cleanly so they never overblock in DNS or Safari
        assert_eq!(
            parse_rule_line("||cdn.example.com^$script,third-party"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("||google.com^$removeparam=utm"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("||example.com^$csp=default-src 'self'"),
            ParseLineResult::Skipped
        );
    }

    #[test]
    fn honors_adguard_precedence_badfilter_denyallow_and_dnstype() {
        let mut builder = FilterEngineBuilder::new();
        builder.add_subscription_list(
            "sub",
            r#"
||ads.example.com^
@@||safe.ads.example.com^
||blocked-then-cancelled.com^
||blocked-then-cancelled.com^$badfilter
||parent.net^$denyallow=api.parent.net|cdn.parent.net
||https-only.example.org^$dnstype=HTTPS
||no-a-block.example.org^$dnstype=~A
||malware.bad^$important
0.0.0.0 exact-only.test
"#,
        );
        builder.add_user_rules(
            r#"
@@||ads.example.com^
||safe.ads.example.com^
@@||malware.bad^
"#,
        );

        let engine = builder.build().expect("valid rules");

        // User allow overrides subscription block
        let d = engine.evaluate("sub.ads.example.com", DnsRecordType::A);
        assert!(
            !d.is_blocked(),
            "user allow must override subscription block: {d:?}"
        );

        // User allow on ads.example.com (rank 4) beats user block on safe.ads.example.com (rank 3)
        let d = engine.evaluate("safe.ads.example.com", DnsRecordType::A);
        assert!(!d.is_blocked());

        // Subscription `$important` block beats non-important user allow
        let d = engine.evaluate("malware.bad", DnsRecordType::A);
        assert!(d.is_blocked(), "$important must beat non-important allow");

        // `$badfilter` cancels matching rule
        assert!(
            !engine
                .evaluate("blocked-then-cancelled.com", DnsRecordType::A)
                .is_blocked()
        );
        assert_eq!(engine.stats().badfilter_cancelled, 1);

        // `$denyallow` blocks parent & other subdomains, exempts listed subdomains
        assert!(engine.evaluate("parent.net", DnsRecordType::A).is_blocked());
        assert!(
            engine
                .evaluate("ads.parent.net", DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            !engine
                .evaluate("api.parent.net", DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            !engine
                .evaluate("v2.cdn.parent.net", DnsRecordType::A)
                .is_blocked()
        );

        // `$dnstype=HTTPS` only blocks HTTPS queries
        assert!(
            engine
                .evaluate("https-only.example.org", DnsRecordType::Https)
                .is_blocked()
        );
        assert!(
            !engine
                .evaluate("https-only.example.org", DnsRecordType::A)
                .is_blocked()
        );

        // `$dnstype=~A` blocks AAAA but allows A
        assert!(
            !engine
                .evaluate("no-a-block.example.org", DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            engine
                .evaluate("no-a-block.example.org", DnsRecordType::Aaaa)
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
        builder.add_subscription_list("cname", "||eulerian.net^\n");
        builder.add_user_rules("@@||exempt-metrics.shop.com^\n");
        let engine = builder.build().expect("build");

        let blocked = engine.evaluate_cname_chain(
            "metrics.shop.com",
            &["shop.eulerian.net".to_owned()],
            DnsRecordType::A,
        );
        assert!(matches!(
            blocked,
            Decision::Blocked {
                matched_rule: MatchedRule {
                    reason: BlockReason::CnameCloaking { ref target_domain },
                    ..
                }
            } if target_domain == "shop.eulerian.net"
        ));

        let exempt = engine.evaluate_cname_chain(
            "exempt-metrics.shop.com",
            &["shop.eulerian.net".to_owned()],
            DnsRecordType::A,
        );
        assert!(!exempt.is_blocked());
    }

    #[test]
    fn regex_and_wildcard_rules_work_and_invalid_user_regex_errors() {
        let mut builder = FilterEngineBuilder::new();
        builder.add_user_rules("/^ad[0-9]+\\.tracker\\.io$/\n*telemetry*.corp.net\n");
        let engine = builder.build().expect("valid regex");

        assert!(
            engine
                .evaluate("ad42.tracker.io", DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            !engine
                .evaluate("blog.tracker.io", DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            engine
                .evaluate("mobile-telemetry-eu.corp.net", DnsRecordType::A)
                .is_blocked()
        );

        let mut bad = FilterEngineBuilder::new();
        bad.add_user_rules("/([unclosed/\n");
        assert!(matches!(bad.build(), Err(FilterError::InvalidRegex { .. })));
    }

    #[test]
    fn exports_valid_safari_json_mobileconfig_and_shadowrocket() {
        let mut builder = FilterEngineBuilder::new();
        for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
            builder.add_subscription_list(preset.id, preset.bundled_rules);
        }
        builder.add_user_rules("@@||allowed.doubleclick.net^\n");
        let engine = builder.build().expect("presets compile cleanly");

        let safari_json = export_safari_content_blocker_json(&engine, 1000).expect("safari json");
        let parsed: serde_json::Value =
            serde_json::from_str(&safari_json).expect("valid JSON array");
        let arr = parsed.as_array().expect("JSON array");
        assert!(!arr.is_empty());
        // Last entry should be ignore-previous-rules for our user allowlist
        assert_eq!(
            arr.last().unwrap()["action"]["type"],
            "ignore-previous-rules"
        );

        let profile = export_ios_mobileconfig(&IosDnsProfileConfig {
            display_name: "AdShield <DNS>".to_owned(),
            identifier: "com.adshield.app.dns".to_owned(),
            protocol: IosDnsProtocol::Doh {
                server_url: "https://dns.adguard-dns.com/dns-query".to_owned(),
                bootstrap_ips: vec!["94.140.14.14".to_owned(), "94.140.15.15".to_owned()],
            },
        });
        assert!(profile.contains("com.apple.dnsSettings.managed"));
        assert!(profile.contains("AdShield &lt;DNS&gt;"));
        assert!(profile.contains("https://dns.adguard-dns.com/dns-query"));

        let sr = export_shadowrocket_rules(&engine);
        assert!(sr.contains("DOMAIN-SUFFIX,allowed.doubleclick.net,DIRECT"));
        assert!(sr.contains("DOMAIN-SUFFIX,doubleclick.net,REJECT"));
    }

    #[test]
    fn skips_unsupported_dns_modifiers_and_handles_badfilter_dnstype_order() {
        // Unsupported `$dnsrewrite`, `$client`, `$ctag`, empty `$dnstype=`, empty `$denyallow=` must NOT become unconditional blocks.
        assert_eq!(
            parse_rule_line("||safesearch.google.com^$dnsrewrite=forcesafesearch.google.com"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("||tv.example.com^$client='192.168.1.5'"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("||tv.example.com^$ctag=device_tv"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("||example.com^$dnstype="),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("||example.com^$denyallow="),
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
    fn safari_and_shadowrocket_exports_are_webkit_safe_preserve_allowlists_and_respect_modifiers() {
        let mut builder = FilterEngineBuilder::new();
        builder.add_subscription_list(
            "sub",
            r#"
||ad1.example.test^
||ad2.example.test^
||ad3.example.test^
||ad4.example.test^
||ad5.example.test^
||graph.instagram.com^$dnstype=HTTPS
||snssdk.com^$denyallow=lf3-static.snssdk.com
~safe-news.example.com##.ad-slot
blog.example.com##.promo-banner
||malware.critical.test^$important
"#,
        );
        builder.add_user_rules("@@||ad1.example.test^\n");
        let engine = builder.build().expect("build");

        // Tight cap = 4: allowlist (`@@||ad1.example.test^`) and `$denyallow` (`lf3-static.snssdk.com`)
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
                    .contains("lf3-static\\.snssdk\\.com")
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
                !uf.contains("graph\\.instagram\\.com"),
                "$dnstype=HTTPS rule must NOT block HTTP requests in Safari"
            );
        }
        assert!(full_arr.iter().any(|r| {
            r["action"]["selector"] == ".ad-slot"
                && r["trigger"]["unless-domain"] == serde_json::json!(["*safe-news.example.com"])
                && r["trigger"]["if-domain"].is_null()
        }));

        // Shadowrocket: skips `$dnstype=HTTPS`, emits `$denyallow` as DIRECT before REJECT, and orders `$important` REJECT before normal DIRECT
        let sr = export_shadowrocket_rules(&engine);
        assert!(!sr.contains("graph.instagram.com"));
        let important_pos = sr
            .find("DOMAIN-SUFFIX,malware.critical.test,REJECT")
            .expect("important reject");
        let allow_pos = sr
            .find("DOMAIN-SUFFIX,ad1.example.test,DIRECT")
            .expect("normal allow");
        let denyallow_pos = sr
            .find("DOMAIN-SUFFIX,lf3-static.snssdk.com,DIRECT")
            .expect("denyallow direct");
        let block_pos = sr
            .find("DOMAIN-SUFFIX,snssdk.com,REJECT")
            .expect("normal block");
        assert!(important_pos < allow_pos);
        assert!(denyallow_pos < block_pos);
    }

    #[test]
    fn safari_avoids_http_modifier_overblocking_rejects_bad_cosmetic_and_orders_important_tiers() {
        // 1. Invalid cosmetic domain prefixes must be Skipped, never turned into global cosmetic or DNS blocks
        assert_eq!(
            parse_rule_line("invalid..domain##.ad"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("good.example.com,invalid..domain##.ad"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("~invalid..domain##.ad"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line(",example.com##.ad"),
            ParseLineResult::Skipped
        );
        assert_eq!(parse_rule_line("example.com##"), ParseLineResult::Skipped);
        assert_eq!(
            parse_rule_line("youtube.com#?#div:has(.ad)"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("youtube.com#%#//scriptlet('abort')"),
            ParseLineResult::Skipped
        );
        // uBlock Origin scriptlets, HTML filters, and extended procedural CSS must be Skipped
        // so Safari Content Blocker JSON never receives invalid WebKit CSS selectors
        assert_eq!(
            parse_rule_line("youtube.com##+js(set-constant, ads, false)"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("example.com##^script:has-text(ad)"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("example.com##div:has-text(Sponsored)"),
            ParseLineResult::Skipped
        );
        assert_eq!(
            parse_rule_line("example.com##div:xpath(//ad)"),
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
            parse_rule_line(r#"{"error":"https://example.com/404"}"#),
            ParseLineResult::Skipped
        );
        assert_eq!(parse_rule_line("hello / world"), ParseLineResult::Skipped);
        assert_eq!(
            parse_rule_line("||example.com^$removeparam=foo$important"),
            ParseLineResult::Skipped
        );
        // Valid path rules still parse as HttpPath
        assert!(matches!(
            parse_rule_line("example.com/ads/banner.js"),
            ParseLineResult::HttpPath(_)
        ));
        assert!(matches!(
            parse_rule_line("||example.com/ads/banner.js$important"),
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
||google.com^$removeparam=utm
||example.com^$csp=script-src 'none'
||cdn.example.com^$script,third-party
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
        assert!(!safari_json.contains("google\\.com"));
        assert!(!safari_json.contains("example\\.com"));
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
        let idx_normal_denyallow =
            find_idx("ignore-previous-rules", "ok\\.denyallow-normal\\.test");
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
        let mut with_meta = FilterEngineBuilder::new();
        let mut without_meta = FilterEngineBuilder::new();
        without_meta.disable_export_metadata();

        for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
            with_meta.add_subscription_list(preset.id, preset.bundled_rules);
            without_meta.add_subscription_list(preset.id, preset.bundled_rules);
        }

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
            slim.evaluate("ads.google.com", DnsRecordType::A)
                .is_blocked(),
            full.evaluate("ads.google.com", DnsRecordType::A)
                .is_blocked()
        );
    }
}
