//! Exporters for DNS filters, Safari Content Blocker JSON and Apple encrypted DNS profiles.

use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;

use crate::{
    engine::{FilterEngine, RulePriority, is_core_preset_origin},
    error::FilterError,
    rule::{DnsRecordType, MatcherPattern, ParsedRule, RuleKind, RuleOrigin},
};

/// Apple Safari Content Blocker maximum rule limit per extension (iOS 15+).
pub const SAFARI_MAX_RULES: usize = 150_000;

/// Prefix of a comment describing loss of fidelity when importing into another DNS filter.
pub const DNS_EXPORT_WARNING: &str = "! AdShield: ";

fn dns_type_name(qtype: DnsRecordType) -> Option<String> {
    // AdGuard accepts DNS mnemonics, including for types the local parser represents numerically.
    let DnsRecordType::Other(code) = qtype else {
        return Some(qtype.to_string());
    };
    Some(
        match code {
            35 => "NAPTR",
            39 => "DNAME",
            43 => "DS",
            44 => "SSHFP",
            46 => "RRSIG",
            47 => "NSEC",
            48 => "DNSKEY",
            50 => "NSEC3",
            51 => "NSEC3PARAM",
            52 => "TLSA",
            59 => "CDS",
            60 => "CDNSKEY",
            99 => "SPF",
            256 => "URI",
            257 => "CAA",
            _ => return None,
        }
        .into(),
    )
}

// None means the rule cannot match. Err means its scope cannot be expressed safely.
fn dns_scope(rule: &ParsedRule) -> Result<Option<String>, ()> {
    let mods = &rule.modifiers;
    let mut types = Vec::new();
    if mods.dnstypes.is_empty() {
        for &t in &mods.excluded_dnstypes {
            types.push(format!("~{}", dns_type_name(t).ok_or(())?));
        }
    } else {
        for &t in &mods.dnstypes {
            if !mods.excluded_dnstypes.contains(&t) {
                types.push(dns_type_name(t).ok_or(())?);
            }
        }
        if types.is_empty() {
            return Ok(None);
        }
    }
    types.sort_unstable();
    types.dedup();
    let mut parts = Vec::new();
    if !types.is_empty() {
        parts.push(format!("dnstype={}", types.join("|")));
    }
    if rule.kind == RuleKind::Block && !mods.denyallow.is_empty() {
        let mut exemptions: Vec<_> = mods.denyallow.iter().map(String::as_str).collect();
        exemptions.sort_unstable();
        exemptions.dedup();
        parts.push(format!("denyallow={}", exemptions.join("|")));
    }
    Ok(Some(parts.join(",")))
}

/// Exports active DNS rules in AdGuard syntax, resolving equal-scope rules with local precedence.
#[must_use]
pub fn export_dns_filter_list(engine: &FilterEngine) -> String {
    let mut winners = Vec::new();
    let mut by_scope = FxHashMap::default();
    let mut omitted = false;
    for (rule, origin) in engine.exported_dns_rules_with_origin() {
        let scope = match dns_scope(rule) {
            Ok(Some(scope)) => scope,
            Ok(None) => continue,
            Err(()) => {
                omitted = true;
                continue;
            }
        };
        let priority = RulePriority::from_rule(rule.kind, origin, rule.modifiers.important);
        let index = *by_scope
            .entry((&rule.pattern, scope.clone()))
            .or_insert(winners.len());
        if index == winners.len() {
            winners.push((rule, priority, scope));
        } else if priority > winners[index].1 {
            winners[index] = (rule, priority, scope);
        }
    }
    // AdGuard has four precedence levels. Promote only when all surviving local levels
    // still fit in order; blindly promoting a user block can defeat an important exception.
    let mut ranks = [None; 9];
    for (rule, priority, _) in &winners {
        ranks[*priority as usize] =
            Some(2 * u8::from(rule.modifiers.important) + u8::from(rule.kind == RuleKind::Allow));
    }
    let mut highest = 0;
    let mut representable = true;
    for rank in ranks.iter_mut().flatten() {
        if *rank < highest {
            *rank += 2;
        }
        if *rank > 3 || *rank < highest {
            representable = false;
            break;
        }
        highest = *rank;
    }
    let mut promoted = false;
    let mut list = String::new();
    for (rule, priority, scope) in winners {
        let important = rule.modifiers.important
            || (representable && ranks[priority as usize].is_some_and(|r| r >= 2));
        promoted |= important && !rule.modifiers.important;
        let (prefix, pattern, suffix) = match &rule.pattern {
            MatcherPattern::DomainSuffix(s) | MatcherPattern::SuffixWildcard(s) => ("||", s, "^"),
            MatcherPattern::ExactDomain(s) | MatcherPattern::Wildcard(s) => ("|", s, "^"),
            MatcherPattern::Regex(s) => ("/", s, "/"),
            MatcherPattern::Keyword(s) => {
                // Ruleset keywords are literals. Characters outside a DNS name can never match.
                if !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    continue;
                }
                ("*", s, "*")
            }
        };
        if rule.kind == RuleKind::Allow {
            list.push_str("@@");
        }
        list.push_str(prefix);
        list.push_str(pattern);
        list.push_str(suffix);
        if important || !scope.is_empty() {
            list.push('$');
            if important {
                list.push_str("important");
                if !scope.is_empty() {
                    list.push(',');
                }
            }
            list.push_str(&scope);
        }
        list.push('\n');
    }
    let mut warnings = String::new();
    if !representable {
        warnings.push_str(DNS_EXPORT_WARNING);
        warnings.push_str("Where user blocks and subscription exceptions with different scopes overlap, the importing client may allow a locally blocked query.\n");
    }
    if promoted {
        warnings.push_str(DNS_EXPORT_WARNING);
        warnings.push_str("Some user rules use $important to preserve their local priority. Combining the export with other lists may change their precedence.\n");
    }
    if omitted {
        warnings.push_str(DNS_EXPORT_WARNING);
        warnings.push_str("Rules with unsupported DNS record types were omitted.\n");
    }
    if !warnings.is_empty() {
        list.insert_str(0, &warnings);
    }
    list
}

/// Configuration for generating an Apple `.mobileconfig` encrypted DNS profile (`NEDNSSettings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosDnsProfileConfig {
    /// Profile display name shown in iOS Settings -> VPN & Device Management.
    pub display_name: String,
    /// Reverse-DNS profile identifier (e.g. `com.adshield.dns.profile`).
    pub identifier: String,
    /// Encrypted DNS transport protocol and endpoint.
    pub protocol: IosDnsProtocol,
}

/// Encrypted DNS payload protocol for Apple `.mobileconfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IosDnsProtocol {
    /// DNS-over-HTTPS (RFC 8484).
    Doh {
        /// HTTPS endpoint URL (e.g. `https://cloudflare-dns.com/dns-query`).
        server_url: String,
        /// Bootstrap IP addresses so iOS can resolve the DoH host without unencrypted DNS.
        bootstrap_ips: Vec<String>,
    },
    /// DNS-over-TLS (RFC 7858).
    Dot {
        /// TLS server hostname (SNI / certificate subject).
        server_name: String,
        /// Bootstrap IP addresses.
        bootstrap_ips: Vec<String>,
    },
}

#[derive(PartialEq, Eq, Hash)]
struct CosmeticDedupKey {
    if_domain: Option<Vec<String>>,
    unless_domain: Option<Vec<String>>,
    selector: String,
}

#[derive(Serialize)]
struct SafariRule {
    trigger: SafariTrigger,
    action: SafariAction,
}

#[derive(Serialize)]
struct SafariTrigger {
    #[serde(rename = "url-filter")]
    url_filter: String,
    #[serde(rename = "if-domain", skip_serializing_if = "Option::is_none")]
    if_domain: Option<Vec<String>>,
    #[serde(rename = "unless-domain", skip_serializing_if = "Option::is_none")]
    unless_domain: Option<Vec<String>>,
}

#[derive(Serialize)]
struct SafariAction {
    #[serde(rename = "type")]
    action_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<String>,
}

/// Compiles active engine rules (block domains, allowlist exceptions, cosmetic CSS rules,
/// and path-scoped HTTP rules) into Apple WebKit Safari Content Blocker JSON.
///
/// The number of emitted rules is strictly bounded by `max_rules.min(SAFARI_MAX_RULES)`.
/// Rules are emitted in WebKit precedence order (later rules override earlier rules),
/// following the engine's origin-aware priority model:
/// 1. Subscription domain blocks
/// 2. Subscription domain allowlists (`@@`) and `$denyallow` exemptions
/// 3. Subscription HTTP path blocks (specific path blocks override broad DNS allowlists)
/// 4. Subscription HTTP path allowlists
/// 5. Subscription cosmetic CSS hiding rules (emitted after subscription DNS/path allowlists so
///    subscription DNS allowlists never cancel cosmetic hiding rules, while user allowlists
///    still override them)
/// 6. User custom domain, HTTP path, and cosmetic CSS blocks
/// 7. User custom domain & HTTP path allowlists + user `$denyallow` exemptions
/// 8. Subscription `$important` blocks
/// 9. Subscription `$important` allowlists & `$denyallow` exemptions
/// 10. User `$important` blocks
/// 11. User `$important` allowlists & `$denyallow` exemptions
///
/// Allowlist (`ignore-previous-rules`) and user/`$important` budgets are reserved first so
/// allowlists and user overrides are never silently dropped when blocklists hit `max_rules`.
/// Remaining slots are shared fairly across subscription domain blocks, HTTP path blocks, and
/// cosmetic CSS rules (prioritizing `retains_bundled_core()` presets within each tier) so
/// large bulk DNS or cosmetic lists cannot starve one another.
///
/// # Errors
///
/// Returns [`FilterError::Serialization`] if JSON serialization fails.
pub fn export_safari_content_blocker_json(
    engine: &FilterEngine,
    max_rules: usize,
) -> Result<String, FilterError> {
    let cap = max_rules.min(SAFARI_MAX_RULES);
    if cap == 0 {
        return Ok("[]".to_owned());
    }

    let push_rule = |target: &mut Vec<SafariRule>,
                     seen: &mut FxHashSet<String>,
                     url_filter: String,
                     action_type: &'static str| {
        if seen.insert(url_filter.clone()) {
            target.push(SafariRule {
                trigger: SafariTrigger {
                    url_filter,
                    if_domain: None,
                    unless_domain: None,
                },
                action: SafariAction {
                    action_type,
                    selector: None,
                },
            });
        }
    };

    // Pre-collect all allowlist & `$denyallow` tiers first so their slots are reserved
    // before blocklists consume `cap`.
    let mut sub_dom_allows = Vec::new();
    let mut seen_sub_dom_allows = FxHashSet::default();
    let mut sub_path_allows = Vec::new();
    let mut seen_sub_path_allows = FxHashSet::default();
    let mut user_allows = Vec::new();
    let mut seen_user_allows = FxHashSet::default();
    let mut sub_imp_allows = Vec::new();
    let mut seen_sub_imp_allows = FxHashSet::default();
    let mut user_imp_allows = Vec::new();
    let mut seen_user_imp_allows = FxHashSet::default();

    for (rule, origin) in engine.exported_dns_rules_with_origin() {
        if has_dnstype_constraint(rule) {
            continue;
        }
        let is_user = matches!(origin, RuleOrigin::UserCustom);
        let (target, seen) = match (is_user, rule.modifiers.important) {
            (true, true) => (&mut user_imp_allows, &mut seen_user_imp_allows),
            (false, true) => (&mut sub_imp_allows, &mut seen_sub_imp_allows),
            (true, false) => (&mut user_allows, &mut seen_user_allows),
            (false, false) => (&mut sub_dom_allows, &mut seen_sub_dom_allows),
        };
        if rule.kind == RuleKind::Block {
            for exempt_domain in &rule.modifiers.denyallow {
                let pattern = MatcherPattern::DomainSuffix(exempt_domain.clone());
                if let Some(url_filter) = pattern_to_safari_url_filter(&pattern) {
                    push_rule(target, seen, url_filter, "ignore-previous-rules");
                }
            }
        } else if let Some(url_filter) = pattern_to_safari_url_filter(&rule.pattern) {
            push_rule(target, seen, url_filter, "ignore-previous-rules");
        }
    }

    for (http_rule, origin) in engine.http_path_rules_with_origin() {
        if !http_rule.is_allow {
            continue;
        }
        let is_user = matches!(origin, RuleOrigin::UserCustom);
        let (target, seen) = match (is_user, http_rule.important) {
            (true, true) => (&mut user_imp_allows, &mut seen_user_imp_allows),
            (false, true) => (&mut sub_imp_allows, &mut seen_sub_imp_allows),
            (true, false) => (&mut user_allows, &mut seen_user_allows),
            (false, false) => (&mut sub_path_allows, &mut seen_sub_path_allows),
        };
        for url_filter in http_pattern_to_safari_filters(&http_rule.pattern) {
            push_rule(target, seen, url_filter, "ignore-previous-rules");
        }
    }

    // Reserve allowlist slots in descending priority order.
    let mut remaining = cap;
    for tier in [
        &mut user_imp_allows,
        &mut sub_imp_allows,
        &mut user_allows,
        &mut sub_path_allows,
        &mut sub_dom_allows,
    ] {
        if tier.len() > remaining {
            tier.truncate(remaining);
        }
        remaining = remaining.saturating_sub(tier.len());
    }

    // Collect higher-priority block and cosmetic tiers first
    // (user important -> sub important -> user blocks & cosmetics -> sub paths & cosmetics).
    let mut user_imp_blocks = Vec::new();
    let mut seen_user_imp_blocks = FxHashSet::default();
    let mut sub_imp_blocks = Vec::new();
    let mut seen_sub_imp_blocks = FxHashSet::default();
    let mut user_blocks = Vec::new();
    let mut seen_user_blocks = FxHashSet::default();
    let mut sub_path_blocks = Vec::new();
    let mut seen_sub_path_blocks = FxHashSet::default();
    let mut user_cosmetics = Vec::new();
    let mut seen_user_cosmetics: FxHashSet<CosmeticDedupKey> = FxHashSet::default();
    let mut sub_cosmetics = Vec::new();
    let mut seen_sub_cosmetics: FxHashSet<CosmeticDedupKey> = FxHashSet::default();

    for (rule, origin) in engine.exported_dns_rules_with_origin() {
        if rule.kind != RuleKind::Block || has_dnstype_constraint(rule) {
            continue;
        }
        let is_user = matches!(origin, RuleOrigin::UserCustom);
        let (target, seen) = match (is_user, rule.modifiers.important) {
            (true, true) => (&mut user_imp_blocks, &mut seen_user_imp_blocks),
            (false, true) => (&mut sub_imp_blocks, &mut seen_sub_imp_blocks),
            (true, false) => (&mut user_blocks, &mut seen_user_blocks),
            (false, false) => continue,
        };
        if let Some(url_filter) = pattern_to_safari_url_filter(&rule.pattern) {
            push_rule(target, seen, url_filter, "block");
        }
    }

    for (http_rule, origin) in engine.http_path_rules_with_origin() {
        if http_rule.is_allow {
            continue;
        }
        let is_user = matches!(origin, RuleOrigin::UserCustom);
        let (target, seen) = match (is_user, http_rule.important) {
            (true, true) => (&mut user_imp_blocks, &mut seen_user_imp_blocks),
            (false, true) => (&mut sub_imp_blocks, &mut seen_sub_imp_blocks),
            (true, false) => (&mut user_blocks, &mut seen_user_blocks),
            (false, false) => (&mut sub_path_blocks, &mut seen_sub_path_blocks),
        };
        for url_filter in http_pattern_to_safari_filters(&http_rule.pattern) {
            push_rule(target, seen, url_filter, "block");
        }
    }

    for (cosmetic, origin) in engine.cosmetic_rules_with_origin() {
        if cosmetic.is_exception {
            continue;
        }
        // WebKit forbids setting both `if-domain` and `unless-domain` on the same trigger.
        if !cosmetic.domains.is_empty() && !cosmetic.unless_domains.is_empty() {
            continue;
        }
        let if_domain = if cosmetic.domains.is_empty() {
            None
        } else {
            let mut doms: Vec<String> = cosmetic.domains.iter().map(|d| format!("*{d}")).collect();
            if doms.len() > 1 {
                doms.sort_unstable();
                doms.dedup();
            }
            Some(doms)
        };
        let unless_domain = if cosmetic.unless_domains.is_empty() {
            None
        } else {
            let mut doms: Vec<String> = cosmetic
                .unless_domains
                .iter()
                .map(|d| format!("*{d}"))
                .collect();
            if doms.len() > 1 {
                doms.sort_unstable();
                doms.dedup();
            }
            Some(doms)
        };
        let (target, seen) = if matches!(origin, RuleOrigin::UserCustom) {
            (&mut user_cosmetics, &mut seen_user_cosmetics)
        } else {
            (&mut sub_cosmetics, &mut seen_sub_cosmetics)
        };
        let dedup_key = CosmeticDedupKey {
            if_domain: if_domain.clone(),
            unless_domain: unless_domain.clone(),
            selector: cosmetic.selector.clone(),
        };
        if seen.insert(dedup_key) {
            target.push(SafariRule {
                trigger: SafariTrigger {
                    url_filter: ".*".to_owned(),
                    if_domain,
                    unless_domain,
                },
                action: SafariAction {
                    action_type: "css-display-none",
                    selector: Some(cosmetic.selector.clone()),
                },
            });
        }
    }

    // Reserve high-priority `$important` and user block/cosmetic tiers next.
    for tier in [
        &mut user_imp_blocks,
        &mut sub_imp_blocks,
        &mut user_blocks,
        &mut user_cosmetics,
    ] {
        if tier.len() > remaining {
            tier.truncate(remaining);
        }
        remaining = remaining.saturating_sub(tier.len());
    }

    // Tier 1: Subscription normal domain blocks (foundational core presets first so large bulk
    // subscription lists never evict built-in core privacy & CNAME rules at `cap`).
    let mut rules: Vec<SafariRule> = Vec::with_capacity(remaining.min(1024));
    let mut seen_sub_dom_blocks: FxHashSet<String> = FxHashSet::default();

    for want_core in [true, false] {
        for (rule, origin) in engine.exported_dns_rules_with_origin() {
            if rules.len() >= remaining {
                break;
            }
            if rule.kind != RuleKind::Block
                || rule.modifiers.important
                || matches!(origin, RuleOrigin::UserCustom)
                || has_dnstype_constraint(rule)
                || is_core_preset_origin(origin) != want_core
            {
                continue;
            }
            if let Some(url_filter) = pattern_to_safari_url_filter(&rule.pattern) {
                push_rule(&mut rules, &mut seen_sub_dom_blocks, url_filter, "block");
            }
        }
    }

    // Fairly share `remaining` across subscription domain blocks, HTTP path blocks, and
    // cosmetic hiding rules so neither huge cosmetic lists nor huge DNS lists can starve others.
    let (dom_budget, path_budget, cos_budget) = allocate_subscription_budgets(
        remaining,
        rules.len(),
        sub_path_blocks.len(),
        sub_cosmetics.len(),
    );
    rules.truncate(dom_budget);
    sub_path_blocks.truncate(path_budget);
    sub_cosmetics.truncate(cos_budget);

    // Assemble all tiers in ascending WebKit precedence order (later rules override earlier rules).
    rules.extend(sub_dom_allows);
    rules.extend(sub_path_blocks);
    rules.extend(sub_path_allows);
    rules.extend(sub_cosmetics);
    rules.extend(user_blocks);
    rules.extend(user_cosmetics);
    rules.extend(user_allows);
    rules.extend(sub_imp_blocks);
    rules.extend(sub_imp_allows);
    rules.extend(user_imp_blocks);
    rules.extend(user_imp_allows);

    Ok(serde_json::to_string_pretty(&rules)?)
}

/// Shares `budget` across subscription `(domain_blocks, path_blocks, cosmetics)` when their
/// combined count exceeds `budget`, using weighted max-min fairness (50% domain blocks, 25%
/// path blocks, 25% cosmetics) with unused surplus redistributed to contending tiers.
fn allocate_subscription_budgets(
    budget: usize,
    dom_want: usize,
    path_want: usize,
    cos_want: usize,
) -> (usize, usize, usize) {
    if dom_want.saturating_add(path_want).saturating_add(cos_want) <= budget {
        return (dom_want, path_want, cos_want);
    }

    let path_quota = budget / 4;
    let cos_quota = budget / 4;
    let dom_quota = budget.saturating_sub(path_quota + cos_quota);

    let mut dom_alloc = dom_want.min(dom_quota);
    let mut path_alloc = path_want.min(path_quota);
    let mut cos_alloc = cos_want.min(cos_quota);

    let mut surplus = budget.saturating_sub(dom_alloc + path_alloc + cos_alloc);

    let dom_extra = (dom_want - dom_alloc).min(surplus);
    dom_alloc += dom_extra;
    surplus -= dom_extra;

    let path_extra = (path_want - path_alloc).min(surplus);
    path_alloc += path_extra;
    surplus -= path_extra;

    let cos_extra = (cos_want - cos_alloc).min(surplus);
    cos_alloc += cos_extra;

    (dom_alloc, path_alloc, cos_alloc)
}

/// Generates an Apple `.mobileconfig` XML profile configuring system-wide encrypted DNS
/// (`com.apple.dnsSettings.managed`) on iOS 14+ without consuming the VPN slot.
#[must_use]
pub fn export_ios_mobileconfig(config: &IosDnsProfileConfig) -> String {
    let display_name = escape_xml(&config.display_name);
    let identifier = escape_xml(&config.identifier);
    let payload_uuid = deterministic_uuid(&format!("{}:dns", config.identifier));
    let root_uuid = deterministic_uuid(&format!("{}:root", config.identifier));

    let (protocol_xml, ips) = match &config.protocol {
        IosDnsProtocol::Doh {
            server_url,
            bootstrap_ips,
        } => (
            format!(
                "        <key>DNSProtocol</key>\n        <string>HTTPS</string>\n        <key>ServerURL</key>\n        <string>{}</string>",
                escape_xml(server_url)
            ),
            bootstrap_ips.as_slice(),
        ),
        IosDnsProtocol::Dot {
            server_name,
            bootstrap_ips,
        } => (
            format!(
                "        <key>DNSProtocol</key>\n        <string>TLS</string>\n        <key>ServerName</key>\n        <string>{}</string>",
                escape_xml(server_name)
            ),
            bootstrap_ips.as_slice(),
        ),
    };

    let mut addresses_xml = String::new();
    for ip in ips {
        addresses_xml.push_str(&format!("          <string>{}</string>\n", escape_xml(ip)));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
{protocol_xml}
        <key>ServerAddresses</key>
        <array>
{addresses_xml}        </array>
      </dict>
      <key>OnDemandRules</key>
      <array>
        <dict>
          <key>Action</key>
          <string>Connect</string>
        </dict>
      </array>
      <key>PayloadDescription</key>
      <string>Encrypted DNS privacy profile</string>
      <key>PayloadDisplayName</key>
      <string>{display_name} DNS</string>
      <key>PayloadIdentifier</key>
      <string>{identifier}.dns</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{payload_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Encrypted DNS privacy profile</string>
  <key>PayloadDisplayName</key>
  <string>{display_name}</string>
  <key>PayloadIdentifier</key>
  <string>{identifier}</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{root_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

fn has_dnstype_constraint(rule: &crate::rule::ParsedRule) -> bool {
    !rule.modifiers.dnstypes.is_empty() || !rule.modifiers.excluded_dnstypes.is_empty()
}

/// Converts a DNS matcher pattern into an Apple WebKit Safari Content Blocker ASCII regex.
///
/// Strictly avoids unsupported WebKit regex constructs (such as `|` alternation and `$` inside groups).
fn pattern_to_safari_url_filter(pattern: &MatcherPattern) -> Option<String> {
    let filter = match pattern {
        MatcherPattern::DomainSuffix(domain) => {
            let escaped = escape_safari_regex(domain);
            format!("^https?://([a-z0-9_-]+\\.)*{escaped}[:/?#]")
        }
        MatcherPattern::ExactDomain(domain) => {
            let escaped = escape_safari_regex(domain);
            format!("^https?://{escaped}[:/?#]")
        }
        MatcherPattern::Keyword(kw) => {
            let escaped = escape_safari_regex(kw);
            format!("^https?://[a-z0-9_.-]*{escaped}[a-z0-9_.-]*[:/?#]")
        }
        MatcherPattern::Wildcard(glob) => {
            let escaped = escape_safari_regex(glob).replace("\\*", "[a-z0-9_.-]*");
            format!("^https?://{escaped}[:/?#]")
        }
        MatcherPattern::SuffixWildcard(glob) => {
            let escaped = escape_safari_regex(glob).replace("\\*", "[a-z0-9_.-]*");
            format!("^https?://([a-z0-9_-]+\\.)*{escaped}[:/?#]")
        }
        MatcherPattern::Regex(_) => return None,
    };
    filter.is_ascii().then_some(filter)
}

/// Converts an HTTP path rule into one or more WebKit-safe Safari Content Blocker `url-filter`
/// ASCII regexes (zero `|` alternation; host wildcards anchored to `[a-z0-9_.-]*`; trailing `^`
/// separator emitted as both `$` and `[/?#&;=:]` rules so `/api/ad^` never overblocks `/api/admin`).
fn http_pattern_to_safari_filters(pattern: &str) -> Vec<String> {
    let trimmed_raw = pattern.trim();
    if trimmed_raw.is_empty() || !trimmed_raw.is_ascii() {
        return Vec::new();
    }
    let (body_no_trail, end_sep) = match trimmed_raw.strip_suffix('^') {
        Some(b) => (b, true),
        None => (trimmed_raw, false),
    };
    if body_no_trail.is_empty() {
        return Vec::new();
    }

    let finalize = |base: String| -> Vec<String> {
        if end_sep {
            vec![format!("{base}$"), format!("{base}[/?#&;=:]")]
        } else {
            vec![base]
        }
    };

    let encode_host_and_path = |raw_hp: &str, suffix_anchor: bool| -> Option<String> {
        let lower = raw_hp.to_ascii_lowercase();
        let (host_part, path_part) = match lower.find(['/', '?']) {
            Some(idx) => (lower[..idx].trim_end_matches('^'), &lower[idx..]),
            None => (lower.trim_end_matches('^'), ""),
        };
        if host_part.is_empty() {
            return None;
        }
        let escaped_host = escape_safari_regex(host_part).replace("\\*", "[a-z0-9_.-]*");
        let escaped_path = escape_safari_regex(path_part)
            .replace("\\*", ".*")
            .replace("\\^", "[/?#&;=:]");
        if suffix_anchor && !host_part.starts_with('*') {
            Some(format!(
                "^https?://([a-z0-9_-]+\\.)*{escaped_host}{escaped_path}"
            ))
        } else {
            Some(format!("^https?://{escaped_host}{escaped_path}"))
        }
    };

    if let Some(after_dbl) = body_no_trail.strip_prefix("||") {
        return encode_host_and_path(after_dbl, true)
            .map(finalize)
            .unwrap_or_default();
    }

    if let Some(after_pipe) = body_no_trail.strip_prefix('|') {
        let lower = after_pipe.to_ascii_lowercase();
        if let Some(scheme_end) = lower.find("://") {
            let scheme = &lower[..scheme_end];
            let rest = &lower[scheme_end + 3..];
            let (host_part, path_part) = match rest.find(['/', '?']) {
                Some(idx) => (rest[..idx].trim_end_matches('^'), &rest[idx..]),
                None => (rest.trim_end_matches('^'), ""),
            };
            if host_part.is_empty() {
                return Vec::new();
            }
            let escaped_host = escape_safari_regex(host_part).replace("\\*", "[a-z0-9_.-]*");
            let escaped_path = escape_safari_regex(path_part)
                .replace("\\*", ".*")
                .replace("\\^", "[/?#&;=:]");
            return finalize(format!(
                "^{}://{escaped_host}{escaped_path}",
                escape_safari_regex(scheme)
            ));
        }
        return encode_host_and_path(after_pipe, false)
            .map(finalize)
            .unwrap_or_default();
    }

    if body_no_trail.starts_with('/') || body_no_trail.starts_with('*') {
        let escaped = escape_safari_regex(&body_no_trail.to_ascii_lowercase())
            .replace("\\*", ".*")
            .replace("\\^", "[/?#&;=:]");
        return finalize(escaped);
    }

    encode_host_and_path(body_no_trail, true)
        .map(finalize)
        .unwrap_or_default()
}

fn escape_safari_regex(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '.' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\' | '*'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Deterministic RFC 4122-shaped UUID v5-like string derived via FNV-1a 128-bit hash
/// so repeated exports of the same profile ID update cleanly in iOS Settings.
fn deterministic_uuid(seed: &str) -> String {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for byte in seed.bytes() {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    let bytes = hash.to_be_bytes();
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-4{:01X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6] & 0x0f,
        bytes[7],
        (bytes[8] & 0x3f) | 0x80,
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}
