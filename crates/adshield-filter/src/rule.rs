//! Multi-format DNS and content filter rule parser supporting domain-anchor syntax,
//! `/etc/hosts` files, plain/wildcard domain lists, and comma-delimited domain rulesets.

use std::{fmt, str::FromStr};

use adshield_proto::wildcard_star_matches;
use serde::{Deserialize, Serialize};

/// Maximum length of a single DNS label per RFC 1035.
const MAX_LABEL_LEN: usize = 63;

/// Maximum length of a normalized DNS domain name (without trailing dot) per RFC 1035.
const MAX_DOMAIN_LEN: usize = 253;

/// Hostnames commonly present in system `/etc/hosts` files that must never be blocked.
const IGNORED_HOSTS_ENTRIES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
    "127.0.0.1",
];

/// Browser/HTTP-only modifiers that cannot be enforced safely at the DNS layer.
const HTTP_ONLY_MODIFIERS: &[&str] = &[
    "script",
    "image",
    "stylesheet",
    "object",
    "xmlhttprequest",
    "xhr",
    "subdocument",
    "ping",
    "websocket",
    "webrtc",
    "document",
    "elemhide",
    "generichide",
    "genericblock",
    "popup",
    "media",
    "font",
    "other",
    "third-party",
    "3p",
    "first-party",
    "1p",
    "match-case",
    "csp",
    "redirect",
    "redirect-rule",
    "removeparam",
    "replace",
    "cookie",
    "stealth",
    "domain",
    "app",
];

/// DNS query record types supported by `$dnstype` filtering and the DNS wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DnsRecordType {
    /// IPv4 host address (type 1).
    A,
    /// Authoritative name server (type 2).
    Ns,
    /// Canonical name alias (type 5).
    Cname,
    /// Start of authority (type 6).
    Soa,
    /// Domain name pointer (type 12).
    Ptr,
    /// Mail exchange (type 15).
    Mx,
    /// Text record (type 16).
    Txt,
    /// IPv6 host address (type 28).
    Aaaa,
    /// Service locator (type 33).
    Srv,
    /// Service binding (type 64).
    Svcb,
    /// HTTPS service binding (type 65).
    Https,
    /// Wildcard query (type 255).
    Any,
    /// Any other numeric DNS record type.
    Other(u16),
}

impl DnsRecordType {
    /// Converts a DNS wire-format `QTYPE`/`TYPE` integer into a [`DnsRecordType`].
    #[must_use]
    pub const fn from_wire_u16(value: u16) -> Self {
        match value {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            64 => Self::Svcb,
            65 => Self::Https,
            255 => Self::Any,
            other => Self::Other(other),
        }
    }

    /// Converts this record type back to its DNS wire-format integer value.
    #[must_use]
    pub const fn to_wire_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Any => 255,
            Self::Other(code) => code,
        }
    }
}

impl fmt::Display for DnsRecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A => f.write_str("A"),
            Self::Ns => f.write_str("NS"),
            Self::Cname => f.write_str("CNAME"),
            Self::Soa => f.write_str("SOA"),
            Self::Ptr => f.write_str("PTR"),
            Self::Mx => f.write_str("MX"),
            Self::Txt => f.write_str("TXT"),
            Self::Aaaa => f.write_str("AAAA"),
            Self::Srv => f.write_str("SRV"),
            Self::Svcb => f.write_str("SVCB"),
            Self::Https => f.write_str("HTTPS"),
            Self::Any => f.write_str("ANY"),
            Self::Other(code) => write!(f, "TYPE{code}"),
        }
    }
}

impl FromStr for DnsRecordType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let upper = s.trim().to_ascii_uppercase();
        match upper.as_str() {
            "A" => Ok(Self::A),
            "NS" => Ok(Self::Ns),
            "CNAME" => Ok(Self::Cname),
            "SOA" => Ok(Self::Soa),
            "PTR" => Ok(Self::Ptr),
            "MX" => Ok(Self::Mx),
            "TXT" => Ok(Self::Txt),
            "AAAA" => Ok(Self::Aaaa),
            "SRV" => Ok(Self::Srv),
            "SVCB" => Ok(Self::Svcb),
            "HTTPS" => Ok(Self::Https),
            "ANY" | "*" => Ok(Self::Any),
            _ => {
                if let Some(num) = upper.strip_prefix("TYPE")
                    && let Ok(code) = num.parse::<u16>()
                {
                    return Ok(Self::from_wire_u16(code));
                }
                if let Ok(code) = upper.parse::<u16>() {
                    return Ok(Self::from_wire_u16(code));
                }
                Err(format!("unknown DNS record type `{s}`"))
            }
        }
    }
}

/// Whether a rule blocks or explicitly allows matching domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleKind {
    /// Block matching domains.
    Block,
    /// Allow (exception / whitelist) matching domains.
    Allow,
}

/// Provenance of a rule, used for priority ordering.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleOrigin {
    /// Loaded from a built-in or user-added filter subscription.
    Subscription {
        /// Stable identifier of the filter list (e.g. `core-trackers`).
        list_id: String,
    },
    /// Added directly by the user.
    UserCustom,
}

/// Source syntax detected for a parsed rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleFormat {
    /// Domain-anchor filter syntax (`||domain^`, `@@||domain^`).
    DomainAnchor,
    /// `/etc/hosts` format (`0.0.0.0 domain` / `127.0.0.1 domain`).
    Hosts,
    /// Plain domain or wildcard domain (`tracker.example.test` or `*.tracker.example.test`).
    PlainDomain,
    /// Comma-delimited domain ruleset format (`DOMAIN-SUFFIX,tracker.example.test,REJECT`).
    DomainRuleset,
}

/// Matching strategy for a DNS rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MatcherPattern {
    /// Matches `domain` and any subdomain `*.domain` (`||domain^`, `DOMAIN-SUFFIX`).
    DomainSuffix(String),
    /// Matches only the exact domain (`|domain^`, hosts file entry, `DOMAIN`).
    ExactDomain(String),
    /// Matches any domain containing the ASCII lowercase substring (`DOMAIN-KEYWORD`, `*kw*`).
    Keyword(String),
    /// Glob wildcard pattern using `*` (`*ads*.example.com`).
    Wildcard(String),
    /// Domain-boundary anchored wildcard (`||ads*.example.com^`): matches the pattern
    /// against the full domain or any dot-separated subdomain suffix.
    SuffixWildcard(String),
    /// Regular expression pattern (`/regex/`).
    Regex(String),
}

impl MatcherPattern {
    pub(crate) fn text_storage(&self) -> &String {
        match self {
            Self::DomainSuffix(s)
            | Self::ExactDomain(s)
            | Self::Keyword(s)
            | Self::Wildcard(s)
            | Self::SuffixWildcard(s)
            | Self::Regex(s) => s,
        }
    }
}

/// DNS rule modifiers parsed from `$...`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleModifiers {
    /// `$important` elevates rule priority above regular allow/block rules.
    pub important: bool,
    /// `$badfilter` disables matching block rules from subscriptions.
    pub badfilter: bool,
    /// Positive `$dnstype=...` constraints; empty means any record type matches.
    pub dnstypes: Vec<DnsRecordType>,
    /// Excluded `$dnstype=~...` record types.
    pub excluded_dnstypes: Vec<DnsRecordType>,
    /// `$denyallow=a.com|b.com` domains exempt from this block rule.
    pub denyallow: Vec<String>,
}

impl RuleModifiers {
    /// Returns whether a query of `record_type` satisfies `$dnstype` constraints.
    #[must_use]
    pub fn matches_dnstype(&self, record_type: DnsRecordType) -> bool {
        if self.excluded_dnstypes.contains(&record_type) {
            return false;
        }
        if self.dnstypes.is_empty() {
            return true;
        }
        self.dnstypes.contains(&record_type)
    }

    /// Returns whether `normalized_domain` is exempt via `$denyallow`.
    #[must_use]
    pub fn is_exempt_by_denyallow(&self, normalized_domain: &str) -> bool {
        self.denyallow
            .iter()
            .any(|allowed| domain_matches_suffix(normalized_domain, allowed))
    }
}

/// Canonical identity of a rule used to cancel matching rules with `$badfilter`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalRuleKey {
    /// Block vs Allow.
    pub kind: RuleKind,
    /// Normalized pattern.
    pub pattern: MatcherPattern,
    /// Positive DNS types.
    pub dnstypes: Vec<DnsRecordType>,
    /// Excluded DNS types.
    pub excluded_dnstypes: Vec<DnsRecordType>,
}

/// A parsed DNS-level filtering rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRule {
    /// Original raw rule text (trimmed).
    pub raw: String,
    /// Source syntax.
    pub format: RuleFormat,
    /// Block or Allow.
    pub kind: RuleKind,
    /// Pattern matched against queried domains.
    pub pattern: MatcherPattern,
    /// DNS-level modifiers.
    pub modifiers: RuleModifiers,
}

impl ParsedRule {
    /// Returns the canonical key used to match `$badfilter` cancellations.
    #[must_use]
    pub fn canonical_key(&self) -> CanonicalRuleKey {
        CanonicalRuleKey::new(self.kind, &self.pattern, &self.modifiers)
    }
}

impl CanonicalRuleKey {
    pub(crate) fn new(kind: RuleKind, pattern: &MatcherPattern, modifiers: &RuleModifiers) -> Self {
        let mut dnstypes = modifiers.dnstypes.clone();
        dnstypes.sort_unstable();
        dnstypes.dedup();
        let mut excluded_dnstypes = modifiers.excluded_dnstypes.clone();
        excluded_dnstypes.sort_unstable();
        excluded_dnstypes.dedup();
        Self {
            kind,
            pattern: pattern.clone(),
            dnstypes,
            excluded_dnstypes,
        }
    }
}

/// A cosmetic element-hiding rule (`##.ad-banner`, `example.com##.promo`) preserved for Safari export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticRule {
    /// Original raw rule line.
    pub raw: String,
    /// Domains the rule explicitly applies to (empty means global unless `unless_domains` is set).
    pub domains: Vec<String>,
    /// Negated domains (`~example.com##.ad`) excluded from this cosmetic rule.
    pub unless_domains: Vec<String>,
    /// Whether this is an exception (`#@#`).
    pub is_exception: bool,
    /// CSS selector to hide.
    pub selector: String,
}

/// An HTTP/URL-path rule (`||example.com/ads.js`) skipped at the DNS layer to prevent overblocking,
/// but preserved for Safari Content Blocker export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpPathRule {
    /// Original raw rule line.
    pub raw: String,
    /// Whether this is an exception (`@@...`).
    pub is_allow: bool,
    /// Whether this rule carries `$important` priority.
    #[serde(default)]
    pub important: bool,
    /// Pattern body without `@@` and modifiers.
    pub pattern: String,
}

/// Outcome of parsing one line of a filter list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseLineResult {
    /// One or more DNS-enforceable rules (hosts lines may contain multiple domains).
    DnsRules(Vec<ParsedRule>),
    /// Cosmetic CSS hiding rule (exported to Safari Content Blocker, ignored for DNS).
    Cosmetic(CosmeticRule),
    /// Path-scoped HTTP/browser rule (exported to Safari Content Blocker, ignored for DNS).
    HttpPath(HttpPathRule),
    /// Blank line, comment, or list metadata header.
    Comment,
    /// Unrecognized, HTTP-modifier-only, or malformed rule line safely skipped.
    Skipped,
}

/// Normalizes a domain name for matching: trims whitespace, strips trailing dots,
/// lowercases ASCII, and validates RFC 1035 syntax constraints.
#[must_use]
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut label_len = 0usize;

    for byte in trimmed.bytes() {
        if byte == b'.' {
            if label_len == 0 || label_len > MAX_LABEL_LEN {
                return None;
            }
            label_len = 0;
            out.push('.');
        } else if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
            label_len += 1;
            if label_len > MAX_LABEL_LEN {
                return None;
            }
            out.push(byte.to_ascii_lowercase() as char);
        } else {
            return None;
        }
    }

    if label_len == 0 {
        return None;
    }

    Some(out)
}

/// Returns `true` if `normalized_domain` equals `normalized_suffix` or is a subdomain of it.
#[must_use]
pub fn domain_matches_suffix(normalized_domain: &str, normalized_suffix: &str) -> bool {
    if normalized_domain == normalized_suffix {
        return true;
    }
    normalized_domain.len() > normalized_suffix.len()
        && normalized_domain.ends_with(normalized_suffix)
        && normalized_domain.as_bytes()[normalized_domain.len() - normalized_suffix.len() - 1]
            == b'.'
}

/// Parses a single line from any supported filter list syntax.
#[must_use]
pub fn parse_rule_line(line: &str) -> ParseLineResult {
    let trimmed = line.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return ParseLineResult::Comment;
    }

    // Filter list headers and `!` comments.
    if trimmed.starts_with('!') || trimmed.starts_with('[') {
        return ParseLineResult::Comment;
    }

    // Cosmetic rules must be checked before `#` comments because `##` / `#@#` start with `#`.
    match try_parse_cosmetic(trimmed) {
        CosmeticParse::Valid(cosmetic) => return ParseLineResult::Cosmetic(cosmetic),
        CosmeticParse::Invalid => return ParseLineResult::Skipped,
        CosmeticParse::NotCosmetic => {}
    }

    if trimmed.starts_with('#') || trimmed.starts_with("//") {
        return ParseLineResult::Comment;
    }

    // Comma-delimited domain ruleset syntax (`DOMAIN-SUFFIX,...`).
    if let Some(rule) = try_parse_domain_ruleset(trimmed) {
        return ParseLineResult::DnsRules(vec![rule]);
    }

    // `/etc/hosts` syntax (`0.0.0.0 ...`, `127.0.0.1 ...`, `:: ...`, `::1 ...`).
    if let Some(hosts_rules) = try_parse_hosts_line(trimmed) {
        return if hosts_rules.is_empty() {
            ParseLineResult::Comment
        } else {
            ParseLineResult::DnsRules(hosts_rules)
        };
    }

    // Domain-anchor DNS filter syntax and plain/wildcard domain lists.
    parse_domain_anchor_or_domain_line(trimmed)
}

enum CosmeticParse {
    NotCosmetic,
    Valid(CosmeticRule),
    Invalid,
}

fn try_parse_cosmetic(line: &str) -> CosmeticParse {
    const UNSUPPORTED_MARKERS: &[&str] = &["#?#", "#$#", "#%#", "#@?#", "#@$#", "#@%#"];

    // Leading `#` is only cosmetic when starting directly with a cosmetic marker;
    // regular `# comment` lines (even containing `##` inside the comment) remain comments.
    if line.starts_with('#')
        && !line.starts_with("##")
        && !line.starts_with("#@#")
        && !UNSUPPORTED_MARKERS.iter().any(|m| line.starts_with(m))
    {
        return CosmeticParse::NotCosmetic;
    }

    // Reject scriptlet / extended CSS markers we do not translate to Safari CSS hiding,
    // without letting them fall through to plain-domain DNS rules.
    for unsupported in UNSUPPORTED_MARKERS {
        if let Some(idx) = line.find(unsupported)
            && !line[..idx].contains('#')
        {
            return CosmeticParse::Invalid;
        }
    }

    // Split on the earliest valid cosmetic separator (`#@#` or `##`).
    let split = match (line.find("#@#"), line.find("##")) {
        (Some(exc_idx), Some(blk_idx)) if exc_idx <= blk_idx => {
            Some((&line[..exc_idx], true, &line[exc_idx + 3..]))
        }
        (Some(_), Some(blk_idx)) => Some((&line[..blk_idx], false, &line[blk_idx + 2..])),
        (Some(exc_idx), None) => Some((&line[..exc_idx], true, &line[exc_idx + 3..])),
        (None, Some(blk_idx)) => Some((&line[..blk_idx], false, &line[blk_idx + 2..])),
        (None, None) => None,
    };

    let Some((domains_part, is_exception, selector)) = split else {
        return CosmeticParse::NotCosmetic;
    };

    // An inline `#` comment before `##` (e.g. `0.0.0.0 ad.com # section ## 1`) is not cosmetic.
    if domains_part.contains('#') {
        return CosmeticParse::NotCosmetic;
    }

    let selector = selector.trim();
    if selector.is_empty() || is_unsupported_cosmetic_selector(selector) {
        return CosmeticParse::Invalid;
    }

    let mut domains = Vec::new();
    let mut unless_domains = Vec::new();
    if !domains_part.is_empty() {
        for part in domains_part.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return CosmeticParse::Invalid;
            }
            if let Some(negated) = trimmed.strip_prefix('~') {
                let Some(norm) = normalize_domain(negated) else {
                    return CosmeticParse::Invalid;
                };
                unless_domains.push(norm);
            } else {
                let Some(norm) = normalize_domain(trimmed) else {
                    return CosmeticParse::Invalid;
                };
                domains.push(norm);
            }
        }
        if domains.is_empty() && unless_domains.is_empty() {
            return CosmeticParse::Invalid;
        }
    }

    CosmeticParse::Valid(CosmeticRule {
        raw: line.to_owned(),
        domains,
        unless_domains,
        is_exception,
        selector: selector.to_owned(),
    })
}

/// Rejects scriptlet (`+js(...)`), HTML filtering (`^...`), and extended
/// procedural CSS pseudo-classes that are not valid WebKit Safari Content Blocker CSS selectors.
fn is_unsupported_cosmetic_selector(selector: &str) -> bool {
    if selector.starts_with("+js(") || selector.starts_with('^') {
        return true;
    }
    let lower = selector.to_ascii_lowercase();
    const PROCEDURAL_PSEUDOS: &[&str] = &[
        ":has-text(",
        ":-abp-",
        ":xpath(",
        ":style(",
        ":remove(",
        ":upward(",
        ":matches-css(",
        ":matches-path(",
        ":min-text-length(",
        ":watch-attr(",
    ];
    PROCEDURAL_PSEUDOS.iter().any(|p| lower.contains(p))
}

fn try_parse_domain_ruleset(line: &str) -> Option<ParsedRule> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }

    let directive = parts[0].to_ascii_uppercase();
    let target = parts[1];
    let action = parts.get(2).map(|s| s.to_ascii_uppercase());

    let kind = match action.as_deref() {
        Some("DIRECT" | "ALLOW") => RuleKind::Allow,
        Some("REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" | "REJECT-NO-DROP" | "BLOCK") | None => {
            RuleKind::Block
        }
        Some(_) => return None,
    };

    let pattern = match directive.as_str() {
        "DOMAIN-SUFFIX" => MatcherPattern::DomainSuffix(normalize_domain(target)?),
        "DOMAIN" => MatcherPattern::ExactDomain(normalize_domain(target)?),
        "DOMAIN-KEYWORD" => {
            let kw = target.trim().to_ascii_lowercase();
            if kw.is_empty() {
                return None;
            }
            MatcherPattern::Keyword(kw)
        }
        _ => return None,
    };

    Some(ParsedRule {
        raw: line.to_owned(),
        format: RuleFormat::DomainRuleset,
        kind,
        pattern,
        modifiers: RuleModifiers::default(),
    })
}

fn try_parse_hosts_line(line: &str) -> Option<Vec<ParsedRule>> {
    // Strip inline `#` comment.
    let without_comment = line.split('#').next().unwrap_or("").trim();
    let mut tokens = without_comment.split_whitespace();
    let first = tokens.next()?;

    if !matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return None;
    }

    let mut rules = Vec::new();
    for host_token in tokens {
        let Some(domain) = normalize_domain(host_token) else {
            continue;
        };
        if IGNORED_HOSTS_ENTRIES.contains(&domain.as_str()) {
            continue;
        }
        // Single-label local names without dots (except known TLDs) are usually LAN hosts.
        if !domain.contains('.') {
            continue;
        }
        rules.push(ParsedRule {
            raw: format!("{first} {domain}"),
            format: RuleFormat::Hosts,
            kind: RuleKind::Block,
            pattern: MatcherPattern::ExactDomain(domain),
            modifiers: RuleModifiers::default(),
        });
    }

    Some(rules)
}

fn parse_domain_anchor_or_domain_line(line: &str) -> ParseLineResult {
    let raw_trimmed = line.trim();
    // Strip trailing inline comment separated by whitespace + `#` (e.g. `ads.example.com # note $5`),
    // while leaving `/regex/` rules untouched.
    let without_inline_comment = strip_inline_hash_comment(raw_trimmed);

    let (kind, body_with_mods) = if let Some(rest) = without_inline_comment.strip_prefix("@@") {
        (RuleKind::Allow, rest)
    } else {
        (RuleKind::Block, without_inline_comment)
    };

    let (pattern_part, modifiers_part) = split_pattern_and_modifiers(body_with_mods);

    let modifiers = match modifiers_part {
        Some(raw_mods) => match parse_modifiers(raw_mods) {
            ModifierParseResult::Dns(mods) => mods,
            // Browser/HTTP-only modifiers (e.g. `$removeparam`, `$csp`, `$script,third-party`)
            // cannot be translated safely into unconditional DNS or Safari full-domain blocks.
            ModifierParseResult::HttpOnly | ModifierParseResult::Invalid => {
                return ParseLineResult::Skipped;
            }
        },
        None => RuleModifiers::default(),
    };

    let build_http_path =
        |raw: &str, kind: RuleKind, pattern: &str, mods: &RuleModifiers, anchored: bool| {
            if mods.badfilter
                || !mods.dnstypes.is_empty()
                || !mods.excluded_dnstypes.is_empty()
                || !mods.denyallow.is_empty()
            {
                return ParseLineResult::Skipped;
            }
            if !is_valid_http_path_pattern(pattern, anchored) {
                return ParseLineResult::Skipped;
            }
            ParseLineResult::HttpPath(HttpPathRule {
                raw: raw.to_owned(),
                is_allow: kind == RuleKind::Allow,
                important: mods.important,
                pattern: pattern.to_owned(),
            })
        };

    // Regex rule: `/pattern/`
    if pattern_part.len() >= 2 && pattern_part.starts_with('/') && pattern_part.ends_with('/') {
        let regex_body = &pattern_part[1..pattern_part.len() - 1];
        if regex_body.is_empty() {
            return ParseLineResult::Skipped;
        }
        return ParseLineResult::DnsRules(vec![ParsedRule {
            raw: raw_trimmed.to_owned(),
            format: RuleFormat::DomainAnchor,
            kind,
            pattern: MatcherPattern::Regex(regex_body.to_owned()),
            modifiers,
        }]);
    }

    // Domain suffix anchor: `||...`
    if let Some(after_anchor) = pattern_part.strip_prefix("||") {
        // Distinguish domain-level `||example.com^` from HTTP path rules `||example.com/ads.js`.
        let stripped = after_anchor.strip_suffix('^').unwrap_or(after_anchor);
        if stripped.contains('/') || stripped.contains('?') || stripped.contains('=') {
            return build_http_path(raw_trimmed, kind, pattern_part, &modifiers, true);
        }
        if stripped.contains('*') {
            return build_wildcard_or_keyword_rule(raw_trimmed, kind, stripped, modifiers, true);
        }
        let Some(domain) = normalize_domain(stripped) else {
            return ParseLineResult::Skipped;
        };
        return ParseLineResult::DnsRules(vec![ParsedRule {
            raw: raw_trimmed.to_owned(),
            format: RuleFormat::DomainAnchor,
            kind,
            pattern: MatcherPattern::DomainSuffix(domain),
            modifiers,
        }]);
    }

    // Exact domain anchor: `|example.com^`
    if let Some(after_anchor) = pattern_part.strip_prefix('|') {
        let stripped = after_anchor.strip_suffix('^').unwrap_or(after_anchor);
        if stripped.contains('/') || stripped.contains(':') {
            return build_http_path(raw_trimmed, kind, pattern_part, &modifiers, true);
        }
        let Some(domain) = normalize_domain(stripped) else {
            return ParseLineResult::Skipped;
        };
        return ParseLineResult::DnsRules(vec![ParsedRule {
            raw: raw_trimmed.to_owned(),
            format: RuleFormat::DomainAnchor,
            kind,
            pattern: MatcherPattern::ExactDomain(domain),
            modifiers,
        }]);
    }

    // Wildcard domain syntax: `*.tracker.example.test`
    if let Some(after_star_dot) = pattern_part.strip_prefix("*.")
        && !after_star_dot.contains('*')
        && !after_star_dot.contains('/')
    {
        let stripped = after_star_dot.strip_suffix('^').unwrap_or(after_star_dot);
        let Some(domain) = normalize_domain(stripped) else {
            return ParseLineResult::Skipped;
        };
        return ParseLineResult::DnsRules(vec![ParsedRule {
            raw: raw_trimmed.to_owned(),
            format: RuleFormat::PlainDomain,
            kind,
            pattern: MatcherPattern::DomainSuffix(domain),
            modifiers,
        }]);
    }

    // Generic wildcard or `*` (used with `$denyallow=...`).
    if pattern_part.contains('*') {
        if pattern_part.contains('/') || pattern_part.contains('?') {
            return build_http_path(raw_trimmed, kind, pattern_part, &modifiers, false);
        }
        return build_wildcard_or_keyword_rule(raw_trimmed, kind, pattern_part, modifiers, false);
    }

    // Plain domain line (inline whitespace `#` comments were already stripped above).
    let candidate = pattern_part
        .trim()
        .strip_suffix('^')
        .unwrap_or_else(|| pattern_part.trim());

    if candidate.contains('/') || candidate.contains('?') {
        return build_http_path(raw_trimmed, kind, pattern_part, &modifiers, false);
    }

    if let Some(domain) = normalize_domain(candidate)
        && domain.contains('.')
    {
        return ParseLineResult::DnsRules(vec![ParsedRule {
            raw: raw_trimmed.to_owned(),
            format: if kind == RuleKind::Allow || modifiers_part.is_some() {
                RuleFormat::DomainAnchor
            } else {
                RuleFormat::PlainDomain
            },
            kind,
            pattern: MatcherPattern::DomainSuffix(domain),
            modifiers,
        }]);
    }

    ParseLineResult::Skipped
}

fn strip_inline_hash_comment(line: &str) -> &str {
    let body = line.strip_prefix("@@").unwrap_or(line);
    if body.starts_with('/') {
        return line;
    }
    let bytes = line.as_bytes();
    for idx in 1..bytes.len() {
        if bytes[idx] == b'#' && bytes[idx - 1].is_ascii_whitespace() {
            return line[..idx].trim_end();
        }
    }
    line
}

/// Validates that a candidate HTTP path rule is syntactically plausible and never accepts
/// HTML tags (`</div>`, `<meta ...>`), JSON error bodies, whitespace prose, or multi-`$`
/// modifier leftovers (`||example.com^$removeparam=foo$important`).
fn is_valid_http_path_pattern(pattern: &str, anchored: bool) -> bool {
    if pattern.is_empty() || !pattern.is_ascii() {
        return false;
    }
    if pattern.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b.is_ascii_control()
            || matches!(
                b,
                b'<' | b'>' | b'"' | b'\'' | b'{' | b'}' | b'\\' | b'$' | b'`'
            )
    }) {
        return false;
    }

    if anchored {
        if let Some(after_dbl) = pattern.strip_prefix("||") {
            let host = after_dbl
                .split(['/', '?', '^', ':', '='])
                .next()
                .unwrap_or("");
            if host.is_empty() {
                return false;
            }
            return host.contains('*') || normalize_domain(host).is_some();
        }
        if let Some(after_pipe) = pattern.strip_prefix('|') {
            return !after_pipe.is_empty();
        }
        return false;
    }

    if pattern.starts_with('/') || pattern.starts_with('*') {
        return pattern.len() >= 2;
    }

    let before_sep = pattern.split(['/', '?', ':']).next().unwrap_or("");
    if before_sep.contains('*') {
        return !before_sep.is_empty();
    }
    normalize_domain(before_sep).is_some_and(|d| d.contains('.'))
}

fn build_wildcard_or_keyword_rule(
    raw: &str,
    kind: RuleKind,
    pattern_body: &str,
    modifiers: RuleModifiers,
    anchored_suffix: bool,
) -> ParseLineResult {
    let cleaned = pattern_body
        .trim()
        .trim_end_matches('^')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return ParseLineResult::Skipped;
    }

    // Reject characters that can never appear in a valid RFC 1035 DNS wildcard pattern.
    if !cleaned
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*'))
    {
        return ParseLineResult::Skipped;
    }

    // `*` alone is only safe when paired with `$denyallow` or `$dnstype` to avoid accidental global blackhole.
    if cleaned == "*" && modifiers.denyallow.is_empty() && modifiers.dnstypes.is_empty() {
        return ParseLineResult::Skipped;
    }

    let pattern = if let Some(inner) = cleaned.strip_prefix('*').and_then(|s| s.strip_suffix('*'))
        && !inner.is_empty()
        && !inner.contains('*')
    {
        MatcherPattern::Keyword(inner.to_owned())
    } else if anchored_suffix && !cleaned.starts_with('*') {
        MatcherPattern::SuffixWildcard(cleaned)
    } else {
        MatcherPattern::Wildcard(cleaned)
    };

    ParseLineResult::DnsRules(vec![ParsedRule {
        raw: raw.to_owned(),
        format: RuleFormat::DomainAnchor,
        kind,
        pattern,
        modifiers,
    }])
}

/// Splits `pattern$modifiers` while preserving `$` anchors inside `/regex/` rules
/// and ignoring escaped `\$` / `\/`.
#[cfg_attr(not(feature = "full-http"), allow(dead_code))]
pub(crate) fn split_pattern_and_modifiers_unescaped(
    body: &str,
    allow_empty_pattern: bool,
) -> (&str, Option<&str>) {
    if body.starts_with('/') {
        let bytes = body.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'/' {
                let rest = &body[i + 1..];
                if let Some(mods) = rest.strip_prefix('$') {
                    return (&body[..=i], Some(mods));
                }
                return (body, None);
            }
            i += 1;
        }
        return (body, None);
    }

    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' {
            let pattern = &body[..i];
            let mods = &body[i + 1..];
            if allow_empty_pattern || (!pattern.is_empty() && !mods.is_empty()) {
                return (pattern, Some(mods));
            }
            return (body, None);
        }
        i += 1;
    }
    (body, None)
}

/// Splits `pattern$modifiers` while preserving `$` anchors inside `/regex/` rules.
fn split_pattern_and_modifiers(input: &str) -> (&str, Option<&str>) {
    split_pattern_and_modifiers_unescaped(input, false)
}

enum ModifierParseResult {
    Dns(RuleModifiers),
    HttpOnly,
    Invalid,
}

fn parse_modifiers(raw_mods: &str) -> ModifierParseResult {
    let mut mods = RuleModifiers::default();

    for token in raw_mods.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }

        let lower = token.to_ascii_lowercase();
        let (key, value) = match lower.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (lower.as_str(), None),
        };

        let bare_key = key.strip_prefix('~').unwrap_or(key);

        match key {
            "important" => mods.important = true,
            "badfilter" => mods.badfilter = true,
            "dnstype" => {
                let Some(val) = value else {
                    return ModifierParseResult::Invalid;
                };
                let mut parsed_any = false;
                for part in val.split('|') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if let Some(neg) = part.strip_prefix('~') {
                        let Ok(dt) = DnsRecordType::from_str(neg) else {
                            return ModifierParseResult::Invalid;
                        };
                        mods.excluded_dnstypes.push(dt);
                        parsed_any = true;
                    } else {
                        let Ok(dt) = DnsRecordType::from_str(part) else {
                            return ModifierParseResult::Invalid;
                        };
                        mods.dnstypes.push(dt);
                        parsed_any = true;
                    }
                }
                if !parsed_any {
                    return ModifierParseResult::Invalid;
                }
            }
            "denyallow" => {
                let Some(val) = value else {
                    return ModifierParseResult::Invalid;
                };
                let mut parsed_any = false;
                for part in val.split('|') {
                    if let Some(domain) = normalize_domain(part) {
                        mods.denyallow.push(domain);
                        parsed_any = true;
                    }
                }
                if !parsed_any {
                    return ModifierParseResult::Invalid;
                }
            }
            // Client-scoped (`$client`, `$ctag`) and DNS rewrite (`$dnsrewrite`) rules cannot be
            // safely flattened into unconditional global block rules, so skip them cleanly.
            "client" | "ctag" | "dnsrewrite" => return ModifierParseResult::Invalid,
            _ => {
                if HTTP_ONLY_MODIFIERS.contains(&bare_key) {
                    return ModifierParseResult::HttpOnly;
                }
                return ModifierParseResult::Invalid;
            }
        }
    }

    ModifierParseResult::Dns(mods)
}

/// Evaluates an anchored domain-boundary wildcard (`||ads*.example.com^`) against `domain`,
/// matching `domain` itself or any dot-separated subdomain suffix without matching mid-label.
#[must_use]
pub fn suffix_wildcard_matches(pattern: &str, domain: &str) -> bool {
    if wildcard_star_matches(pattern, domain) {
        return true;
    }
    for (idx, byte) in domain.bytes().enumerate() {
        if byte == b'.' && wildcard_star_matches(pattern, &domain[idx + 1..]) {
            return true;
        }
    }
    false
}
