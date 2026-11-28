//! Compliance and privacy filter integration tests using RFC-2606 `.test`/`.example`/`.invalid`
//! domains to verify preset hygiene, rule compilation, CNAME uncloaking, `$important`/`$denyallow`
//! precedence, URL path matching, and 4-layer Safari Content Blocker JSON export.

use adshield_filter::{
    BUILTIN_PRESETS, BlockReason, Decision, DnsRecordType, FilterCategory, FilterEngine,
    FilterEngineBuilder, FilterPreset, GithubMirrorMode, IosDnsProfileConfig, IosDnsProtocol,
    ParseLineResult, RuleFormat, SAFARI_MAX_RULES, domain_matches_suffix, export_ios_mobileconfig,
    export_safari_content_blocker_json, normalize_custom_mirror_prefix, parse_rule_line,
    preset_by_id, resolve_subscription_fetch_urls, validate_subscription_payload,
};
use regex::Regex;

#[test]
fn zero_builtin_blocklists_are_bundled_in_byol_mode() {
    assert!(
        BUILTIN_PRESETS.is_empty(),
        "BUILTIN_PRESETS must remain empty (pure BYOL URL-source mode)"
    );
    for legacy_id in [
        "core-trackers",
        "cname-privacy",
        "threat-security",
        "social-beacons",
    ] {
        assert!(
            preset_by_id(legacy_id).is_none(),
            "legacy preset `{legacy_id}` must not exist"
        );
    }

    let synthetic = FilterPreset {
        id: "synthetic",
        name: "Synthetic",
        description: "Test descriptor",
        url: "",
        category: FilterCategory::Privacy,
        enabled_by_default: false,
        bundled_rules: "",
    };
    assert!(!synthetic.retains_bundled_core());

    // Default/empty engine starts with 0 rules, permits all domains, and exports `[]` for Safari.
    let engine = FilterEngine::with_builtin_defaults();
    assert_eq!(engine.stats().total_dns_rules(), 0);
    assert!(
        !engine
            .evaluate("tracker-test.example.invalid", DnsRecordType::A)
            .is_blocked()
    );
    assert_eq!(
        export_safari_content_blocker_json(&engine, SAFARI_MAX_RULES).expect("empty safari json"),
        "[]"
    );

    // Payload validator still accepts valid user-supplied lists and rejects captive portals.
    assert!(
        validate_subscription_payload(
            Some("text/plain; charset=utf-8"),
            b"! User BYOL list\n||tracker-test.example.invalid^\n",
        )
        .is_ok()
    );
    assert!(
        validate_subscription_payload(
            Some("text/html"),
            b"<html><body>Captive Portal</body></html>",
        )
        .is_err()
    );
}

#[test]
fn filter_compilation_cname_uncloaking_and_precedence_with_rfc2606_domains() {
    // Domain ruleset format maps to `RuleFormat::DomainRuleset`.
    match parse_rule_line("DOMAIN-SUFFIX,beacon.example.test,REJECT") {
        ParseLineResult::DnsRules(rules) => {
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].format, RuleFormat::DomainRuleset);
        }
        other => panic!("unexpected parse result: {other:?}"),
    }

    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "privacy-sub",
        r#"
! Subscription rules using RFC-2606 `.test` and `.example` domains
||metrics.tracker.test^
||analytics*.cdn.test^
0.0.0.0 exact-pixel.example.test
DOMAIN-SUFFIX,beacon.example.test,REJECT
||portal.example.test^$denyallow=auth.portal.example.test|status.portal.example.test
||phishing.threat.test^$important
||cname-sink.tracker.test^
||cancelled.example.test^
||cancelled.example.test^$badfilter
||https-beacon.example.test^$dnstype=HTTPS
@@||shared.example.test^
||shared.example.test/api/telemetry^
@@||shared.example.test/api/telemetry/health^
||shared.example.test/api/telemetry/forced^$important
"#,
    );
    builder.add_user_rules(
        r#"
@@||metrics.tracker.test^
@@||phishing.threat.test^
@@||exempt-firstparty.example.test^
||override-blocked.shared.example.test^
"#,
    );

    let engine = builder.build().expect("compile RFC-2606 rules");

    // 1. User allow overrides normal subscription block, but `$important` block still wins.
    assert!(
        !engine
            .evaluate("sub.metrics.tracker.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("phishing.threat.test", DnsRecordType::A)
            .is_blocked()
    );

    // 2. `$denyallow` exempts specific subdomains while blocking parent & siblings.
    assert!(
        engine
            .evaluate("portal.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("ads.portal.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("auth.portal.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("v2.status.portal.example.test", DnsRecordType::A)
            .is_blocked()
    );

    // 3. Suffix wildcard, exact hosts match, `$badfilter`, and `$dnstype`.
    assert!(
        engine
            .evaluate("analytics09.cdn.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("myanalytics09.cdn.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("exact-pixel.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("sub.exact-pixel.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("cancelled.example.test", DnsRecordType::A)
            .is_blocked()
    );
    assert!(
        engine
            .evaluate("https-beacon.example.test", DnsRecordType::Https)
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate("https-beacon.example.test", DnsRecordType::A)
            .is_blocked()
    );

    // 4. CNAME cloaking detection & explicit allowlist exemption.
    let cloaked = engine.evaluate_cname_chain(
        "stats.shop.example.test",
        &[
            "hop1.cdn.example.test".to_owned(),
            "client.cname-sink.tracker.test".to_owned(),
        ],
        DnsRecordType::A,
    );
    assert!(matches!(
        cloaked,
        Decision::Blocked {
            matched_rule: ref rule
        } if matches!(
            &rule.reason,
            BlockReason::CnameCloaking { target_domain }
                if target_domain == "client.cname-sink.tracker.test"
        )
    ));
    let exempt = engine.evaluate_cname_chain(
        "exempt-firstparty.example.test",
        &["client.cname-sink.tracker.test".to_owned()],
        DnsRecordType::A,
    );
    assert!(!exempt.is_blocked());

    // 5. Path-scoped URL evaluation (`^` boundary, path exception, `$important` path, user block).
    assert!(
        engine
            .evaluate_url("https://shared.example.test/api/telemetry?id=1")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://shared.example.test/api/telemetry-docs")
            .is_blocked()
    );
    assert!(
        !engine
            .evaluate_url("https://shared.example.test/api/telemetry/health")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://shared.example.test/api/telemetry/forced")
            .is_blocked()
    );
    assert!(
        engine
            .evaluate_url("https://override-blocked.shared.example.test/home")
            .is_blocked()
    );
    assert_eq!(engine.try_evaluate_url("ftp://shared.example.test/a"), None);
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

fn compile_safari_rules(safari_json: &str) -> Vec<CompiledSafariRule> {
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

fn simulate_safari_eval(compiled: &[CompiledSafariRule], url: &str) -> SafariSimOutcome {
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

#[test]
fn four_layer_safari_export_and_mobileconfig_privacy_compliance() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "user-privacy",
        r#"
||tracker-tier1.example.test^
||site.example.test^$denyallow=ok.site.example.test
@@||portal.example.test^
||portal.example.test/api/telemetry^
portal.example.test##.promo-widget
~trusted.example.test##.banner-slot
||critical-threat.example.test^$important,denyallow=safe.critical-threat.example.test
"#,
    );
    builder.add_user_rules(
        r#"
||blocked-sub.portal.example.test^
@@||tracker-tier1.example.test^
@@||critical-threat.example.test^
@@||important-exempt.critical-threat.example.test^$important
"#,
    );
    let engine = builder.build().expect("compile 4-layer engine");

    let safari_json =
        export_safari_content_blocker_json(&engine, SAFARI_MAX_RULES).expect("export safari");
    let compiled = compile_safari_rules(&safari_json);

    // Layer 1 & 2: normal block overridden by user allow & `$denyallow`.
    assert!(!simulate_safari_eval(&compiled, "https://tracker-tier1.example.test/px.js").blocked);
    assert!(simulate_safari_eval(&compiled, "https://ads.site.example.test/a.js").blocked);
    assert!(!simulate_safari_eval(&compiled, "https://ok.site.example.test/a.js").blocked);

    // Path block + cosmetic hiding survive subscription DNS allowlist on `portal.example.test`.
    let portal_home = simulate_safari_eval(&compiled, "https://portal.example.test/home");
    assert!(!portal_home.blocked);
    assert!(
        portal_home
            .hidden_selectors
            .iter()
            .any(|s| s == ".promo-widget")
    );
    assert!(
        simulate_safari_eval(&compiled, "https://portal.example.test/api/telemetry?e=1").blocked
    );
    assert!(
        !simulate_safari_eval(&compiled, "https://portal.example.test/api/telemetry-help").blocked
    );
    assert!(simulate_safari_eval(&compiled, "https://blocked-sub.portal.example.test/x").blocked);

    // Negated `unless-domain` cosmetic rule.
    assert!(
        !simulate_safari_eval(&compiled, "https://app.trusted.example.test/")
            .hidden_selectors
            .iter()
            .any(|s| s == ".banner-slot")
    );
    assert!(
        simulate_safari_eval(&compiled, "https://other.example.test/")
            .hidden_selectors
            .iter()
            .any(|s| s == ".banner-slot")
    );

    // Layer 3 & 4: `$important` block beats normal user allow; `$important` allow and
    // `$important` `$denyallow` beat `$important` block!
    assert!(
        simulate_safari_eval(&compiled, "https://critical-threat.example.test/payload").blocked
    );
    assert!(
        !simulate_safari_eval(&compiled, "https://safe.critical-threat.example.test/ok").blocked
    );
    assert!(
        !simulate_safari_eval(
            &compiled,
            "https://important-exempt.critical-threat.example.test/ok"
        )
        .blocked
    );

    // `.mobileconfig` uses compliant privacy description.
    let profile = export_ios_mobileconfig(&IosDnsProfileConfig {
        display_name: "Privacy DNS".to_owned(),
        identifier: "com.example.dns.profile".to_owned(),
        protocol: IosDnsProtocol::Doh {
            server_url: "https://cloudflare-dns.com/dns-query".to_owned(),
            bootstrap_ips: vec!["1.1.1.1".to_owned()],
        },
    });
    assert!(profile.contains("<string>Encrypted DNS privacy profile</string>"));
    assert!(!profile.to_ascii_lowercase().contains("ad-blocking"));

    // Mirror compliance check: Auto smart acceleration default, HTTPS-only custom mirror,
    // and strict Direct-HTTPS bypass for sensitive / tokenized / Gist URLs.
    assert_eq!(GithubMirrorMode::default(), GithubMirrorMode::Auto);
    let public_cands = resolve_subscription_fetch_urls(
        "https://raw.githubusercontent.com/example-org/privacy-lists/main/rules.txt",
        GithubMirrorMode::Auto,
        None,
    );
    assert_eq!(public_cands[0].channel, "ghfast.top");
    assert_eq!(public_cands[1].channel, "fastly.jsdelivr.net");
    assert_eq!(public_cands.last().unwrap().channel, "direct");
    assert!(normalize_custom_mirror_prefix("http://mirror.example.test/").is_none());
    assert!(normalize_custom_mirror_prefix("https://mirror.example.test/").is_some());
    for sensitive in [
        "https://gist.githubusercontent.com/user/abc123/raw/list.txt",
        "https://raw.githubusercontent.com/org/private/main/list.txt?token=SECRET",
        "https://user:pass@raw.githubusercontent.com/org/repo/main/list.txt",
    ] {
        for mode in GithubMirrorMode::ALL {
            let cands = resolve_subscription_fetch_urls(
                sensitive,
                mode,
                Some("https://mirror.example.test/"),
            );
            assert_eq!(cands.len(), 1);
            assert_eq!(cands[0].channel, "direct");
        }
    }
}
