//! Full HTTP, network (`$network`), cosmetic, extended CSS, HTML, and scriptlet rule parser
//! enabled via the `full-http` feature for desktop proxies and macOS NetworkExtension SysExt.

use std::net::IpAddr;

use adshield_proto::{ResourceTypeFlags, RuleTypeFlags};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::rule::{normalize_domain, split_pattern_and_modifiers_unescaped};

/// A `$network` IP/CIDR + optional port + optional `$app` rule evaluated at connection level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkIpRule {
    pub is_exception: bool,
    pub important: bool,
    pub cidr: IpNet,
    pub port: Option<u16>,
    pub apps: Vec<String>,
    pub excluded_apps: Vec<String>,
    pub raw: String,
}

/// Modifier payload attached to an HTTP rule (e.g., `$csp=...`, `$redirect=...`, `$removeparam=...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpModifierParam {
    pub rule_type: RuleTypeFlags,
    pub value: String,
}

/// Full HTTP/URL filtering rule capturing all 23 rule type bits and 12 resource type bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFullRule {
    pub is_exception: bool,
    pub important: bool,
    pub badfilter: bool,
    pub match_case: bool,
    /// `Some(true)` = `$third-party`, `Some(false)` = `$first-party`, `None` = both.
    pub third_party: Option<bool>,
    pub pattern: String,
    pub is_regex: bool,
    pub rule_types: RuleTypeFlags,
    /// Allowed resource mask (`ResourceTypeFlags::ALL` when unrestricted).
    pub resources: ResourceTypeFlags,
    pub excluded_resources: ResourceTypeFlags,
    pub domains: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub apps: Vec<String>,
    pub excluded_apps: Vec<String>,
    pub denyallow: Vec<String>,
    pub modifier_params: Vec<HttpModifierParam>,
    pub raw: String,
}

/// Kind of cosmetic, extended CSS, HTML content, or scriptlet injection rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtendedCosmeticKind {
    /// Standard CSS display-none (`##` / `#@#`).
    StandardCss,
    /// Procedural / extended CSS (`#?#` / `#@?#`, or `:has-text()`/`:upward()`/`:matches-css()`/`:xpath()`).
    ExtendedCss,
    /// Custom CSS style injection (`#$#` / `#@$#`).
    CssInject,
    /// Streaming HTML element removal (`$$` / `$@$` / `##^` / `#@#^`).
    HtmlFilter,
    /// Scriptlet execution (`#%#//scriptlet(...)` / `##+js(...)`).
    Scriptlet,
}

/// Parsed cosmetic, extended CSS, HTML filter, or scriptlet rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedCosmeticRule {
    pub kind: ExtendedCosmeticKind,
    pub is_exception: bool,
    pub domains: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub body: String,
    pub raw: String,
}

/// Result of parsing a single line with the full HTTP/network/cosmetic parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullParseResult {
    Comment,
    Skipped,
    NetworkIp(NetworkIpRule),
    HttpUrl(HttpFullRule),
    Cosmetic(ExtendedCosmeticRule),
}

/// Parses a single filter line supporting all 23 rule type bits, 12 resource type bits,
/// `$network` IP/CIDR rules, `$app=`, extended CSS, HTML filters, and scriptlets.
#[must_use]
pub fn parse_full_rule_line(line: &str) -> FullParseResult {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('!')
        || trimmed.starts_with('[')
        || (trimmed.starts_with('#') && !starts_with_cosmetic_marker(trimmed))
    {
        return FullParseResult::Comment;
    }

    if let Some(cosmetic) = try_parse_extended_cosmetic(trimmed) {
        return FullParseResult::Cosmetic(cosmetic);
    }

    parse_network_or_http_rule(trimmed)
}

fn starts_with_cosmetic_marker(s: &str) -> bool {
    s.starts_with("##")
        || s.starts_with("#@#")
        || s.starts_with("#?#")
        || s.starts_with("#@?#")
        || s.starts_with("#$#")
        || s.starts_with("#@$#")
        || s.starts_with("#%#")
        || s.starts_with("#@%#")
}

fn try_parse_extended_cosmetic(line: &str) -> Option<ExtendedCosmeticRule> {
    // Order longer markers first so `#@?#` matches before `#?#`, `#@#^` before `#@#`, etc.
    const MARKERS: &[(&str, ExtendedCosmeticKind, bool)] = &[
        ("#@?#$", ExtendedCosmeticKind::ExtendedCss, true),
        ("#@?#", ExtendedCosmeticKind::ExtendedCss, true),
        ("#?#", ExtendedCosmeticKind::ExtendedCss, false),
        ("#@$#", ExtendedCosmeticKind::CssInject, true),
        ("#$#", ExtendedCosmeticKind::CssInject, false),
        ("#@%#", ExtendedCosmeticKind::Scriptlet, true),
        ("#%#", ExtendedCosmeticKind::Scriptlet, false),
        ("#@#^", ExtendedCosmeticKind::HtmlFilter, true),
        ("##^", ExtendedCosmeticKind::HtmlFilter, false),
        ("$@$", ExtendedCosmeticKind::HtmlFilter, true),
        ("$$", ExtendedCosmeticKind::HtmlFilter, false),
        ("#@#", ExtendedCosmeticKind::StandardCss, true),
        ("##", ExtendedCosmeticKind::StandardCss, false),
    ];

    let mut best: Option<(usize, &str, ExtendedCosmeticKind, bool)> = None;
    for &(marker, kind, is_exc) in MARKERS {
        if let Some(idx) = line.find(marker) {
            // Avoid mistaking `$` inside URL modifiers for `$$` / `$@$` unless prefix is domain list or empty.
            if (marker == "$$" || marker == "$@$") && !is_valid_domain_prefix(&line[..idx]) {
                continue;
            }
            match best {
                None => best = Some((idx, marker, kind, is_exc)),
                Some((best_idx, best_marker, _, _))
                    if idx < best_idx || (idx == best_idx && marker.len() > best_marker.len()) =>
                {
                    best = Some((idx, marker, kind, is_exc));
                }
                _ => {}
            }
        }
    }

    let (idx, marker, mut kind, is_exception) = best?;
    let prefix = line[..idx].trim();
    let body = line[idx + marker.len()..].trim();
    if body.is_empty() {
        return None;
    }

    let (domains, excluded_domains) = parse_cosmetic_domain_list(prefix)?;

    if kind == ExtendedCosmeticKind::StandardCss {
        if body.starts_with("+js(") {
            kind = ExtendedCosmeticKind::Scriptlet;
        } else if is_procedural_css(body) {
            kind = ExtendedCosmeticKind::ExtendedCss;
        }
    }

    Some(ExtendedCosmeticRule {
        kind,
        is_exception,
        domains,
        excluded_domains,
        body: body.to_owned(),
        raw: line.to_owned(),
    })
}

fn is_valid_domain_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('/') || trimmed.contains('^') || trimmed.contains(' ') {
        return false;
    }
    trimmed.split(',').all(|part| {
        let p = part.trim().strip_prefix('~').unwrap_or(part.trim());
        normalize_domain(p).is_some()
    })
}

fn parse_cosmetic_domain_list(prefix: &str) -> Option<(Vec<String>, Vec<String>)> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    let mut domains = Vec::new();
    let mut excluded = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return None;
        }
        if let Some(neg) = p.strip_prefix('~') {
            excluded.push(normalize_domain(neg)?);
        } else {
            domains.push(normalize_domain(p)?);
        }
    }
    Some((domains, excluded))
}

fn is_procedural_css(selector: &str) -> bool {
    const PROCEDURAL_TOKENS: &[&str] = &[
        ":has-text(",
        ":-abp-contains(",
        ":-abp-has(",
        ":upward(",
        ":matches-css(",
        ":matches-attr(",
        ":matches-property(",
        ":xpath(",
        ":style(",
        ":remove(",
        ":nth-ancestor(",
    ];
    let lower = selector.to_ascii_lowercase();
    PROCEDURAL_TOKENS.iter().any(|tok| lower.contains(tok))
}

fn parse_network_or_http_rule(line: &str) -> FullParseResult {
    let (is_exception, body) = match line.strip_prefix("@@") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    if body.is_empty() {
        return FullParseResult::Skipped;
    }

    let (pattern_raw, mods_opt) = split_pattern_and_modifiers_full(body);
    let pattern_trimmed = pattern_raw.trim();

    let mut rule_types = if is_exception {
        RuleTypeFlags::WHITELIST
    } else {
        RuleTypeFlags::EMPTY
    };
    let mut resources = ResourceTypeFlags::EMPTY;
    let mut excluded_resources = ResourceTypeFlags::EMPTY;
    let mut important = false;
    let mut badfilter = false;
    let mut match_case = false;
    let mut third_party: Option<bool> = None;
    let mut is_network = false;
    let mut domains = Vec::new();
    let mut excluded_domains = Vec::new();
    let mut apps = Vec::new();
    let mut excluded_apps = Vec::new();
    let mut denyallow = Vec::new();
    let mut modifier_params = Vec::new();

    if let Some(raw_mods) = mods_opt {
        for raw_mod in split_modifiers_respecting_escapes(raw_mods) {
            let token = raw_mod.trim();
            if token.is_empty() {
                continue;
            }
            let (name_raw, value_opt) = match token.split_once('=') {
                Some((k, v)) => (k.trim(), Some(v.trim())),
                None => (token, None),
            };
            let (negated, name_clean) = match name_raw.strip_prefix('~') {
                Some(rest) => (true, rest.to_ascii_lowercase()),
                None => (false, name_raw.to_ascii_lowercase()),
            };

            match name_clean.as_str() {
                "network" => is_network = true,
                "important" => important = true,
                "badfilter" => badfilter = true,
                "match-case" => match_case = true,
                "third-party" | "3p" => third_party = Some(!negated),
                "first-party" | "1p" => third_party = Some(negated),
                "all" => {
                    resources = ResourceTypeFlags::ALL;
                    rule_types.insert(RuleTypeFlags::URL_BLOCK);
                    rule_types.insert(RuleTypeFlags::POPUP);
                }
                "document" | "doc" => {
                    apply_resource(
                        &mut resources,
                        &mut excluded_resources,
                        ResourceTypeFlags::DOCUMENT,
                        negated,
                    );
                    if is_exception {
                        rule_types.insert(RuleTypeFlags::WHITELIST);
                    }
                }
                "script" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::SCRIPT,
                    negated,
                ),
                "image" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::IMAGE,
                    negated,
                ),
                "stylesheet" | "css" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::STYLESHEET,
                    negated,
                ),
                "object" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::OBJECT,
                    negated,
                ),
                "xmlhttprequest" | "xhr" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::XMLHTTPREQUEST,
                    negated,
                ),
                "media" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::MEDIA,
                    negated,
                ),
                "font" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::FONT,
                    negated,
                ),
                "websocket" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::WEBSOCKET,
                    negated,
                ),
                "ping" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::PING,
                    negated,
                ),
                "subdocument" | "frame" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::SUBDOCUMENT,
                    negated,
                ),
                "other" => apply_resource(
                    &mut resources,
                    &mut excluded_resources,
                    ResourceTypeFlags::OTHER,
                    negated,
                ),
                "popup" => rule_types.insert(RuleTypeFlags::POPUP),
                "genericblock" => rule_types.insert(RuleTypeFlags::GENERIC_BLOCK),
                "generichide" | "ghide" => rule_types.insert(RuleTypeFlags::GENERIC_HIDE),
                "elemhide" | "ehide" => rule_types.insert(RuleTypeFlags::ELEMHIDE),
                "specifichide" | "shide" => rule_types.insert(RuleTypeFlags::SPECIFIC_HIDE),
                "jsinject" => rule_types.insert(RuleTypeFlags::JS_INJECT),
                "content" => rule_types.insert(RuleTypeFlags::CONTENT),
                "extension" => rule_types.insert(RuleTypeFlags::EXTENSION),
                "stealth" => {
                    rule_types.insert(RuleTypeFlags::STEALTH);
                    if let Some(v) = value_opt {
                        modifier_params.push(HttpModifierParam {
                            rule_type: RuleTypeFlags::STEALTH,
                            value: v.to_owned(),
                        });
                    }
                }
                "csp" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::CSP,
                    value_opt,
                ),
                "cookie" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::COOKIE,
                    value_opt,
                ),
                "redirect" | "redirect-rule" => {
                    push_valued_type(
                        &mut rule_types,
                        &mut modifier_params,
                        RuleTypeFlags::REDIRECT,
                        value_opt,
                    );
                }
                "removeparam" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::REMOVE_PARAM,
                    value_opt,
                ),
                "replace" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::REPLACE,
                    value_opt,
                ),
                "removeheader" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::REMOVE_HEADER,
                    value_opt,
                ),
                "hls" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::HLS,
                    value_opt,
                ),
                "jsonprune" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::JSON_PRUNE,
                    value_opt,
                ),
                "permissions" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::PERMISSIONS,
                    value_opt,
                ),
                "referrerpolicy" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::REFERRER_POLICY,
                    value_opt,
                ),
                "xmlprune" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::XML_PRUNE,
                    value_opt,
                ),
                "urltransform" => push_valued_type(
                    &mut rule_types,
                    &mut modifier_params,
                    RuleTypeFlags::URL_TRANSFORM,
                    value_opt,
                ),
                "domain" | "from" => {
                    if let Some(v) = value_opt {
                        for item in v.split('|') {
                            let item = item.trim();
                            if let Some(neg) = item.strip_prefix('~') {
                                if let Some(d) = normalize_domain(neg) {
                                    excluded_domains.push(d);
                                }
                            } else if let Some(d) = normalize_domain(item) {
                                domains.push(d);
                            }
                        }
                    }
                }
                "app" => {
                    if let Some(v) = value_opt {
                        for item in v.split('|') {
                            let item = item.trim();
                            if item.is_empty() {
                                continue;
                            }
                            if let Some(neg) = item.strip_prefix('~') {
                                if !neg.is_empty() {
                                    excluded_apps.push(neg.to_ascii_lowercase());
                                }
                            } else {
                                apps.push(item.to_ascii_lowercase());
                            }
                        }
                    }
                }
                "denyallow" => {
                    if let Some(v) = value_opt {
                        for item in v.split('|') {
                            if let Some(d) = normalize_domain(item.trim()) {
                                denyallow.push(d);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if is_network {
        if let Some((cidr, port)) = parse_ip_cidr_and_port(pattern_trimmed) {
            return FullParseResult::NetworkIp(NetworkIpRule {
                is_exception,
                important,
                cidr,
                port,
                apps,
                excluded_apps,
                raw: line.to_owned(),
            });
        }
        return FullParseResult::Skipped;
    }

    if pattern_trimmed.is_empty() && rule_types.is_empty() && modifier_params.is_empty() {
        return FullParseResult::Skipped;
    }

    if rule_types.is_empty() || rule_types == RuleTypeFlags::WHITELIST {
        rule_types.insert(RuleTypeFlags::URL_BLOCK);
    }
    if resources.is_empty() {
        resources = ResourceTypeFlags::ALL;
    }

    let is_regex = pattern_trimmed.len() >= 2
        && pattern_trimmed.starts_with('/')
        && pattern_trimmed.ends_with('/');

    FullParseResult::HttpUrl(HttpFullRule {
        is_exception,
        important,
        badfilter,
        match_case,
        third_party,
        pattern: pattern_trimmed.to_owned(),
        is_regex,
        rule_types,
        resources,
        excluded_resources,
        domains,
        excluded_domains,
        apps,
        excluded_apps,
        denyallow,
        modifier_params,
        raw: line.to_owned(),
    })
}

fn apply_resource(
    allowed: &mut ResourceTypeFlags,
    excluded: &mut ResourceTypeFlags,
    flag: ResourceTypeFlags,
    negated: bool,
) {
    if negated {
        excluded.insert(flag);
    } else {
        allowed.insert(flag);
    }
}

fn push_valued_type(
    types: &mut RuleTypeFlags,
    params: &mut Vec<HttpModifierParam>,
    flag: RuleTypeFlags,
    value_opt: Option<&str>,
) {
    types.insert(flag);
    if let Some(v) = value_opt {
        params.push(HttpModifierParam {
            rule_type: flag,
            value: v.to_owned(),
        });
    }
}

/// Splits pattern and `$modifiers` while preserving regex literals like `/foo$/` and `$replace=/a/b/`.
fn split_pattern_and_modifiers_full(body: &str) -> (&str, Option<&str>) {
    split_pattern_and_modifiers_unescaped(body, true)
}

/// Splits comma-separated modifiers while ignoring commas inside `$replace=/.../`, `$csp=...`,
/// `$jsonprune=...`, `$xmlprune=...`, or escaped `\,`.
fn split_modifiers_respecting_escapes(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0;
    let mut i = 0;
    let mut in_regex = false;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'/' && !in_regex && i > start && bytes[i - 1] == b'=' {
            in_regex = true;
            i += 1;
            continue;
        }
        if b == b'/' && in_regex {
            // Closing regex delimiter (may be followed by flags like `g`/`i` or second `/` in replace).
            in_regex = false;
            i += 1;
            continue;
        }
        if b == b',' && !in_regex {
            parts.push(&raw[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start <= raw.len() {
        parts.push(&raw[start..]);
    }
    parts
}

/// Parses an IPv4/IPv6 address, CIDR range, or `[ip]:port` / `ip:port` target for `$network` rules.
#[must_use]
pub fn parse_ip_cidr_and_port(raw: &str) -> Option<(IpNet, Option<u16>)> {
    let cleaned = raw
        .trim()
        .trim_start_matches("||")
        .trim_end_matches('^')
        .trim();
    if cleaned.is_empty() {
        return None;
    }

    // Bracketed IPv6 with optional `:port` (e.g. `[2001:db8::1]:443` or `[2001:db8::/32]:443`).
    if let Some(rest) = cleaned.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            Some(p_str.parse::<u16>().ok()?)
        } else if after.is_empty() {
            None
        } else {
            return None;
        };
        let cidr = parse_ip_or_cidr(inner)?;
        return Some((cidr, port));
    }

    // Direct CIDR or IP without port (covers bare IPv6 like `2001:db8::1` and `2001:db8::/32`).
    if let Some(cidr) = parse_ip_or_cidr(cleaned) {
        return Some((cidr, None));
    }

    // IPv4 (or IPv4 CIDR) with `:port` (single colon).
    if cleaned.matches(':').count() == 1
        && let Some((host, p_str)) = cleaned.split_once(':')
    {
        let port = p_str.parse::<u16>().ok()?;
        let cidr = parse_ip_or_cidr(host)?;
        return Some((cidr, Some(port)));
    }

    None
}

fn parse_ip_or_cidr(raw: &str) -> Option<IpNet> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Some(net.trunc());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_network_ip_cidr_and_port_rules() {
        match parse_full_rule_line("194.105.148.87:443$network,app=Safari|~curl") {
            FullParseResult::NetworkIp(r) => {
                assert!(!r.is_exception);
                assert_eq!(r.port, Some(443));
                assert_eq!(r.cidr.to_string(), "194.105.148.87/32");
                assert_eq!(r.apps, vec!["safari"]);
                assert_eq!(r.excluded_apps, vec!["curl"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        match parse_full_rule_line("@@[2001:db8::1]:8443$network,important") {
            FullParseResult::NetworkIp(r) => {
                assert!(r.is_exception);
                assert!(r.important);
                assert_eq!(r.port, Some(8443));
                assert_eq!(r.cidr.to_string(), "2001:db8::1/128");
            }
            other => panic!("unexpected: {other:?}"),
        }

        match parse_full_rule_line("10.20.0.0/16$network") {
            FullParseResult::NetworkIp(r) => {
                assert_eq!(r.port, None);
                assert_eq!(r.cidr.to_string(), "10.20.0.0/16");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_all_http_modifiers_and_extended_cosmetics() {
        match parse_full_rule_line(
            "||ads.example.test/api$script,xmlhttprequest,third-party,removeparam=utm_source,csp=default-src 'none',domain=news.example.test|~safe.example.test",
        ) {
            FullParseResult::HttpUrl(r) => {
                assert!(r.rule_types.contains(RuleTypeFlags::REMOVE_PARAM));
                assert!(r.rule_types.contains(RuleTypeFlags::CSP));
                assert!(r.resources.contains(ResourceTypeFlags::SCRIPT));
                assert!(r.resources.contains(ResourceTypeFlags::XMLHTTPREQUEST));
                assert_eq!(r.third_party, Some(true));
                assert_eq!(r.domains, vec!["news.example.test"]);
                assert_eq!(r.excluded_domains, vec!["safe.example.test"]);
                assert_eq!(r.modifier_params.len(), 2);
            }
            other => panic!("unexpected: {other:?}"),
        }

        match parse_full_rule_line("example.test#?#div:has-text(Sponsored)") {
            FullParseResult::Cosmetic(c) => {
                assert_eq!(c.kind, ExtendedCosmeticKind::ExtendedCss);
                assert!(!c.is_exception);
                assert_eq!(c.domains, vec!["example.test"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        match parse_full_rule_line("example.test$$script[tag-content=\"ads\"]") {
            FullParseResult::Cosmetic(c) => {
                assert_eq!(c.kind, ExtendedCosmeticKind::HtmlFilter);
                assert!(!c.is_exception);
            }
            other => panic!("unexpected: {other:?}"),
        }

        match parse_full_rule_line("example.test#%#//scriptlet('set-constant', 'ads', 'false')") {
            FullParseResult::Cosmetic(c) => {
                assert_eq!(c.kind, ExtendedCosmeticKind::Scriptlet);
                assert!(!c.is_exception);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
