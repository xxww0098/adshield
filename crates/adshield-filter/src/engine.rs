//! Immutable, thread-safe DNS & domain filtering engine built from parsed rules.

use adshield_proto::wildcard_star_matches;
use regex::{Regex, RegexBuilder};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::{
    error::FilterError,
    presets::{BUILTIN_PRESETS, FilterPreset, preset_by_id},
    rule::{
        CanonicalRuleKey, CosmeticRule, DnsRecordType, HttpPathRule, MatcherPattern,
        ParseLineResult, ParsedRule, RuleKind, RuleModifiers, RuleOrigin, domain_matches_suffix,
        normalize_domain, parse_rule_line, suffix_wildcard_matches,
    },
    trie::DomainTrie,
};

/// Returns `true` when `origin` belongs to a preset flagged with `retains_bundled_core()`
/// (always `false` in pure BYOL mode where zero built-in blocklists are bundled).
pub(crate) fn is_core_preset_origin(origin: &RuleOrigin) -> bool {
    matches!(
        origin,
        RuleOrigin::Subscription { list_id }
            if preset_by_id(list_id).is_some_and(FilterPreset::retains_bundled_core)
    )
}

#[derive(PartialEq, Eq, Hash)]
struct DnsRuleDedupKey {
    is_user: bool,
    kind: RuleKind,
    important: bool,
    pattern: MatcherPattern,
    dnstypes: Vec<DnsRecordType>,
    excluded_dnstypes: Vec<DnsRecordType>,
    denyallow: Vec<String>,
}

impl DnsRuleDedupKey {
    fn from_staged(parsed: &ParsedRule, origin: &RuleOrigin) -> Self {
        let mut dnstypes = parsed.modifiers.dnstypes.clone();
        if dnstypes.len() > 1 {
            dnstypes.sort_unstable();
            dnstypes.dedup();
        }
        let mut excluded_dnstypes = parsed.modifiers.excluded_dnstypes.clone();
        if excluded_dnstypes.len() > 1 {
            excluded_dnstypes.sort_unstable();
            excluded_dnstypes.dedup();
        }
        let mut denyallow = parsed.modifiers.denyallow.clone();
        if denyallow.len() > 1 {
            denyallow.sort_unstable();
            denyallow.dedup();
        }
        Self {
            is_user: matches!(origin, RuleOrigin::UserCustom),
            kind: parsed.kind,
            important: parsed.modifiers.important,
            pattern: parsed.pattern.clone(),
            dnstypes,
            excluded_dnstypes,
            denyallow,
        }
    }
}

#[derive(PartialEq, Eq, Hash)]
struct CosmeticRuleDedupKey {
    is_user: bool,
    is_exception: bool,
    domains: Vec<String>,
    unless_domains: Vec<String>,
    selector: String,
}

impl CosmeticRuleDedupKey {
    fn from_rule(rule: &CosmeticRule, origin: &RuleOrigin) -> Self {
        let mut domains = rule.domains.clone();
        if domains.len() > 1 {
            domains.sort_unstable();
            domains.dedup();
        }
        let mut unless_domains = rule.unless_domains.clone();
        if unless_domains.len() > 1 {
            unless_domains.sort_unstable();
            unless_domains.dedup();
        }
        Self {
            is_user: matches!(origin, RuleOrigin::UserCustom),
            is_exception: rule.is_exception,
            domains,
            unless_domains,
            selector: rule.selector.clone(),
        }
    }
}

/// Upper bound on compiled DFA/NFA size for regex rules to prevent ReDoS and OOM on mobile.
const MAX_REGEX_SIZE_BYTES: usize = 256 * 1024;

/// Why a domain query was allowed or blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockReason {
    /// Blocked by a subscription filter list.
    Blocklist,
    /// Blocked by a user-defined custom rule.
    UserBlocklist,
    /// Blocked by an `$important` rule.
    ImportantBlock,
    /// Blocked because a DNS response CNAME chain pointed to a blocked tracker domain.
    CnameCloaking {
        /// The blocked domain discovered in the CNAME chain.
        target_domain: String,
    },
    /// Explicitly allowed by a subscription exception (`@@...`) rule.
    Allowlist,
    /// Explicitly allowed by a user-defined exception rule.
    UserAllowlist,
    /// Explicitly allowed by an `$important` exception rule.
    ImportantAllow,
}

/// Details of the winning rule for an evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedRule {
    /// Raw text of the matching rule.
    pub raw: String,
    /// Source list identifier (`"user"` for custom rules).
    pub list_id: String,
    /// Provenance of the rule.
    pub origin: RuleOrigin,
    /// Whether the rule carried `$important`.
    pub is_important: bool,
    /// Human- and machine-readable reason classification.
    pub reason: BlockReason,
}

/// Evaluation verdict for a DNS query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    /// Permit the query.
    Allowed {
        /// Populated if an explicit exception (`@@...`) rule matched.
        matched_rule: Option<MatchedRule>,
    },
    /// Block the query.
    Blocked {
        /// The rule responsible for blocking.
        matched_rule: MatchedRule,
    },
}

impl Decision {
    /// Returns `true` if this verdict blocks the domain.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    /// Returns the matched rule, if any.
    #[must_use]
    pub const fn matched_rule(&self) -> Option<&MatchedRule> {
        match self {
            Self::Allowed { matched_rule } => matched_rule.as_ref(),
            Self::Blocked { matched_rule } => Some(matched_rule),
        }
    }
}

/// Per-list parse counters returned when adding a filter list to [`FilterEngineBuilder`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListLoadStats {
    /// DNS-enforceable rules accepted from this list.
    pub dns_rules: usize,
    /// Cosmetic CSS rules preserved for Safari Content Blocker export.
    pub cosmetic_rules: usize,
    /// Path-scoped HTTP rules preserved for Safari Content Blocker export.
    pub http_path_rules: usize,
    /// Comment and blank lines ignored.
    pub comments: usize,
    /// Unsupported or malformed lines skipped safely.
    pub skipped: usize,
}

/// Summary metrics of a compiled [`FilterEngine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStats {
    /// Active DNS block rules after `$badfilter` cancellation.
    pub block_rules: usize,
    /// Active DNS allowlist (`@@`) rules.
    pub allow_rules: usize,
    /// Active keyword/wildcard/regex pattern rules.
    pub pattern_rules: usize,
    /// Rules cancelled by `$badfilter`.
    pub badfilter_cancelled: usize,
    /// Cosmetic rules preserved for Safari Content Blocker export.
    pub cosmetic_rules: usize,
    /// Path-scoped HTTP rules preserved for Safari Content Blocker export.
    pub http_path_rules: usize,
    /// Estimated heap memory footprint of the trie and rule tables in bytes.
    pub estimated_memory_bytes: usize,
}

impl EngineStats {
    /// Total active DNS rules (block + allow).
    #[must_use]
    pub const fn total_dns_rules(&self) -> usize {
        self.block_rules + self.allow_rules
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RulePriority {
    SubscriptionBlock = 1,
    SubscriptionAllow = 2,
    UserBlock = 3,
    UserAllow = 4,
    SubscriptionImportantBlock = 5,
    SubscriptionImportantAllow = 6,
    UserImportantBlock = 7,
    UserImportantAllow = 8,
}

impl RulePriority {
    pub(crate) fn from_rule(kind: RuleKind, origin: &RuleOrigin, important: bool) -> Self {
        match (origin, important, kind) {
            (RuleOrigin::Subscription { .. }, false, RuleKind::Block) => Self::SubscriptionBlock,
            (RuleOrigin::Subscription { .. }, false, RuleKind::Allow) => Self::SubscriptionAllow,
            (RuleOrigin::UserCustom, false, RuleKind::Block) => Self::UserBlock,
            (RuleOrigin::UserCustom, false, RuleKind::Allow) => Self::UserAllow,
            (RuleOrigin::Subscription { .. }, true, RuleKind::Block) => {
                Self::SubscriptionImportantBlock
            }
            (RuleOrigin::Subscription { .. }, true, RuleKind::Allow) => {
                Self::SubscriptionImportantAllow
            }
            (RuleOrigin::UserCustom, true, RuleKind::Block) => Self::UserImportantBlock,
            (RuleOrigin::UserCustom, true, RuleKind::Allow) => Self::UserImportantAllow,
        }
    }

    const fn is_block(self) -> bool {
        matches!(
            self,
            Self::SubscriptionBlock
                | Self::UserBlock
                | Self::SubscriptionImportantBlock
                | Self::UserImportantBlock
        )
    }

    const fn to_reason(self) -> BlockReason {
        match self {
            Self::SubscriptionBlock => BlockReason::Blocklist,
            Self::UserBlock => BlockReason::UserBlocklist,
            Self::SubscriptionImportantBlock | Self::UserImportantBlock => {
                BlockReason::ImportantBlock
            }
            Self::SubscriptionAllow => BlockReason::Allowlist,
            Self::UserAllow => BlockReason::UserAllowlist,
            Self::SubscriptionImportantAllow | Self::UserImportantAllow => {
                BlockReason::ImportantAllow
            }
        }
    }
}

#[derive(Debug, Clone)]
struct StoredRule {
    raw: Box<str>,
    list_id: Box<str>,
    origin: RuleOrigin,
    kind: RuleKind,
    modifiers: RuleModifiers,
    priority: RulePriority,
}

impl StoredRule {
    fn matches(&self, normalized_domain: &str, record_type: DnsRecordType) -> bool {
        if !self.modifiers.matches_dnstype(record_type) {
            return false;
        }
        if self.kind == RuleKind::Block && self.modifiers.is_exempt_by_denyallow(normalized_domain)
        {
            return false;
        }
        true
    }

    fn to_matched_rule(&self) -> MatchedRule {
        MatchedRule {
            raw: self.raw.to_string(),
            list_id: self.list_id.to_string(),
            origin: self.origin.clone(),
            is_important: self.modifiers.important,
            reason: self.priority.to_reason(),
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledPattern {
    Keyword(Box<str>),
    Wildcard(Box<str>),
    SuffixWildcard(Box<str>),
    Regex(Regex),
}

#[derive(Debug, Clone)]
struct PatternRule {
    pattern: CompiledPattern,
    rule: StoredRule,
}

impl PatternRule {
    fn matches(&self, normalized_domain: &str, record_type: DnsRecordType) -> bool {
        if !self.rule.matches(normalized_domain, record_type) {
            return false;
        }
        match &self.pattern {
            CompiledPattern::Keyword(kw) => normalized_domain.contains(kw.as_ref()),
            CompiledPattern::Wildcard(glob) => wildcard_star_matches(glob, normalized_domain),
            CompiledPattern::SuffixWildcard(glob) => {
                suffix_wildcard_matches(glob, normalized_domain)
            }
            CompiledPattern::Regex(re) => re.is_match(normalized_domain),
        }
    }
}

#[derive(Debug, Clone)]
struct StagedRule {
    parsed: ParsedRule,
    list_id: String,
    origin: RuleOrigin,
}

#[derive(Debug, Clone)]
struct StagedHttpPathRule {
    rule: HttpPathRule,
    list_id: String,
    origin: RuleOrigin,
}

#[derive(Debug, Clone)]
enum HttpPathMatcher {
    /// `||host/path` or `host/path`: domain-suffix host match + path/query match.
    HostAndPath {
        host: Box<str>,
        host_has_wildcard: bool,
        path_prefix: Box<str>,
        end_separator: bool,
    },
    /// `|https://...` or `|http://...`: anchored URL prefix match.
    AnchoredUrl {
        prefix: Box<str>,
        end_separator: bool,
    },
    /// `/ads/...` or `*...`: path/query substring or wildcard match.
    PathOnly {
        pattern: Box<str>,
        end_separator: bool,
    },
}

impl HttpPathMatcher {
    fn compile(pattern: &str) -> Option<Self> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (body, end_separator) = match trimmed.strip_suffix('^') {
            Some(stripped) => (stripped, true),
            None => (trimmed, false),
        };
        if body.is_empty() {
            return None;
        }

        if let Some(after_dbl) = body.strip_prefix("||") {
            return Self::compile_host_and_path(after_dbl, end_separator);
        }

        if let Some(after_pipe) = body.strip_prefix('|') {
            let lower = after_pipe.to_ascii_lowercase();
            if lower.contains("://") {
                return Some(Self::AnchoredUrl {
                    prefix: lower.into_boxed_str(),
                    end_separator,
                });
            }
            return Self::compile_host_and_path(after_pipe, end_separator);
        }

        if body.starts_with('/') || body.starts_with('*') {
            return Some(Self::PathOnly {
                pattern: body.to_ascii_lowercase().into_boxed_str(),
                end_separator,
            });
        }

        Self::compile_host_and_path(body, end_separator)
    }

    fn compile_host_and_path(input: &str, end_separator: bool) -> Option<Self> {
        let lower = input.to_ascii_lowercase();
        let sep_idx = lower.find(['/', '?'])?;
        let host_part = lower[..sep_idx].trim_end_matches('^');
        let path_part = &lower[sep_idx..];
        if host_part.is_empty() || path_part.is_empty() {
            return None;
        }
        let host_has_wildcard = host_part.contains('*');
        let normalized_host = if host_has_wildcard {
            host_part.to_owned()
        } else {
            normalize_domain(host_part)?
        };
        Some(Self::HostAndPath {
            host: normalized_host.into_boxed_str(),
            host_has_wildcard,
            path_prefix: path_part.to_owned().into_boxed_str(),
            end_separator,
        })
    }

    fn matches(&self, host: &str, path_and_query: &str, normalized_url: &str) -> bool {
        match self {
            Self::HostAndPath {
                host: rule_host,
                host_has_wildcard,
                path_prefix,
                end_separator,
            } => {
                let host_ok = if *host_has_wildcard {
                    suffix_wildcard_matches(rule_host, host)
                } else {
                    domain_matches_suffix(host, rule_host)
                };
                host_ok && path_pattern_matches(path_prefix, path_and_query, *end_separator)
            }
            Self::AnchoredUrl {
                prefix,
                end_separator,
            } => path_pattern_matches(prefix, normalized_url, *end_separator),
            Self::PathOnly {
                pattern,
                end_separator,
            } => {
                if pattern.contains('*') {
                    if *end_separator {
                        let glob = format!("*{pattern}");
                        if wildcard_star_matches(&glob, path_and_query) {
                            return true;
                        }
                        for (idx, byte) in path_and_query.bytes().enumerate() {
                            if is_url_separator(byte)
                                && wildcard_star_matches(&glob, &path_and_query[..idx])
                            {
                                return true;
                            }
                        }
                        false
                    } else {
                        let glob = format!("*{pattern}*");
                        wildcard_star_matches(&glob, path_and_query)
                    }
                } else if *end_separator {
                    path_and_query
                        .match_indices(pattern.as_ref())
                        .any(|(idx, _)| {
                            let end = idx + pattern.len();
                            end == path_and_query.len()
                                || is_url_separator(path_and_query.as_bytes()[end])
                        })
                } else {
                    path_and_query.contains(pattern.as_ref())
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledHttpPathRule {
    matcher: HttpPathMatcher,
    raw: Box<str>,
    list_id: Box<str>,
    origin: RuleOrigin,
    important: bool,
    priority: RulePriority,
}

impl CompiledHttpPathRule {
    fn to_matched_rule(&self) -> MatchedRule {
        MatchedRule {
            raw: self.raw.to_string(),
            list_id: self.list_id.to_string(),
            origin: self.origin.clone(),
            is_important: self.important,
            reason: self.priority.to_reason(),
        }
    }
}

fn is_url_separator(byte: u8) -> bool {
    matches!(byte, b'/' | b'?' | b'&' | b'=' | b'#' | b':' | b';')
}

fn path_pattern_matches(pattern: &str, target: &str, end_separator: bool) -> bool {
    if pattern.contains('*') {
        if end_separator {
            if wildcard_star_matches(pattern, target) {
                return true;
            }
            for (idx, byte) in target.bytes().enumerate() {
                if is_url_separator(byte) && wildcard_star_matches(pattern, &target[..idx]) {
                    return true;
                }
            }
            false
        } else {
            let glob = format!("{pattern}*");
            wildcard_star_matches(&glob, target)
        }
    } else if let Some(rest) = target.strip_prefix(pattern) {
        if end_separator {
            rest.is_empty() || is_url_separator(rest.as_bytes()[0])
        } else {
            true
        }
    } else {
        false
    }
}

/// Parses an HTTP/HTTPS URL (or bare `host/path`) into `(normalized_host, lower_path_and_query, normalized_full_url)`.
fn parse_url_parts(raw_url: &str) -> Option<(String, String, String)> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }

    // Only recognize `scheme://` when `://` precedes any path/query/fragment delimiter
    // so bare `host/path?redirect=https://...` URLs do not misparse the query as a scheme.
    let (scheme, after_scheme) = if let Some(scheme_sep) = trimmed.find("://")
        && !trimmed[..scheme_sep].contains(['/', '?', '#'])
    {
        let lower_s = trimmed[..scheme_sep].to_ascii_lowercase();
        if !matches!(lower_s.as_str(), "http" | "https" | "ws" | "wss") {
            return None;
        }
        (lower_s, &trimmed[scheme_sep + 3..])
    } else {
        ("https".to_owned(), trimmed)
    };

    let (authority_raw, suffix_raw) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };

    // Strip optional userinfo (`user:pass@host`) and validate optional numeric `:port`.
    let host_port = authority_raw
        .rsplit_once('@')
        .map_or(authority_raw, |(_, h)| h);
    if host_port.starts_with('[') {
        return None;
    }
    let (host_raw, explicit_port) = match host_port.split_once(':') {
        Some((h, port_str)) => {
            let port_num: u16 = port_str.parse().ok()?;
            if port_num == 0 {
                return None;
            }
            let is_default = matches!(
                (scheme.as_str(), port_num),
                ("http" | "ws", 80) | ("https" | "wss", 443)
            );
            (h, (!is_default).then_some(port_num))
        }
        None => (host_port, None),
    };
    let host = normalize_domain(host_raw)?;
    if !host.contains('.') {
        return None;
    }

    let without_fragment = suffix_raw.split_once('#').map_or(suffix_raw, |(p, _)| p);
    let path_and_query = if without_fragment.is_empty() {
        "/".to_owned()
    } else if without_fragment.starts_with('?') {
        format!("/{}", without_fragment.to_ascii_lowercase())
    } else {
        without_fragment.to_ascii_lowercase()
    };

    let normalized_full_url = match explicit_port {
        Some(port) => format!("{scheme}://{host}:{port}{path_and_query}"),
        None => format!("{scheme}://{host}{path_and_query}"),
    };
    Some((host, path_and_query, normalized_full_url))
}

/// Builder that parses filter lists and compiles them into an immutable [`FilterEngine`].
#[derive(Debug)]
pub struct FilterEngineBuilder {
    staged: Vec<StagedRule>,
    cosmetic_rules: Vec<CosmeticRule>,
    cosmetic_rule_origins: Vec<RuleOrigin>,
    staged_http_paths: Vec<StagedHttpPathRule>,
    retain_export_metadata: bool,
}

impl Default for FilterEngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl FilterEngineBuilder {
    /// Creates an empty [`FilterEngineBuilder`] with export metadata retention enabled.
    #[must_use]
    pub fn new() -> Self {
        Self {
            staged: Vec::new(),
            cosmetic_rules: Vec::new(),
            cosmetic_rule_origins: Vec::new(),
            staged_http_paths: Vec::new(),
            retain_export_metadata: true,
        }
    }

    /// Discards export-only metadata (`active_dns_rules`, cosmetic rules, and HTTP path rules)
    /// during parsing and compilation to minimize RAM usage in DNS-only tunnel extensions.
    pub fn disable_export_metadata(&mut self) -> &mut Self {
        self.retain_export_metadata = false;
        self.cosmetic_rules.clear();
        self.cosmetic_rule_origins.clear();
        self.staged_http_paths.clear();
        self
    }

    /// Parses and stages all lines from a subscription filter list.
    pub fn add_subscription_list(&mut self, list_id: &str, source: &str) -> ListLoadStats {
        let origin = RuleOrigin::Subscription {
            list_id: list_id.to_owned(),
        };
        self.add_source(list_id, source, &origin)
    }

    /// Parses and stages user-defined custom rules (higher priority than subscriptions).
    pub fn add_user_rules(&mut self, source: &str) -> ListLoadStats {
        self.add_source("user", source, &RuleOrigin::UserCustom)
    }

    fn add_source(&mut self, list_id: &str, source: &str, origin: &RuleOrigin) -> ListLoadStats {
        let mut stats = ListLoadStats::default();

        for line in source.lines() {
            match parse_rule_line(line) {
                ParseLineResult::DnsRules(rules) => {
                    stats.dns_rules += rules.len();
                    for parsed in rules {
                        self.staged.push(StagedRule {
                            parsed,
                            list_id: list_id.to_owned(),
                            origin: origin.clone(),
                        });
                    }
                }
                ParseLineResult::Cosmetic(rule) => {
                    stats.cosmetic_rules += 1;
                    if self.retain_export_metadata {
                        self.cosmetic_rules.push(rule);
                        self.cosmetic_rule_origins.push(origin.clone());
                    }
                }
                ParseLineResult::HttpPath(rule) => {
                    stats.http_path_rules += 1;
                    if self.retain_export_metadata {
                        self.staged_http_paths.push(StagedHttpPathRule {
                            rule,
                            list_id: list_id.to_owned(),
                            origin: origin.clone(),
                        });
                    }
                }
                ParseLineResult::Comment => stats.comments += 1,
                ParseLineResult::Skipped => stats.skipped += 1,
            }
        }

        stats
    }

    /// Compiles staged rules into a compact, immutable [`FilterEngine`].
    ///
    /// Applies `$badfilter` cancellations and compiles regex patterns with safe size bounds.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError::InvalidRegex`] if a user regex rule is invalid (subscription
    /// regexes that fail to compile are skipped safely rather than aborting list compilation).
    pub fn build(self) -> Result<FilterEngine, FilterError> {
        let mut badfilter_keys: FxHashSet<CanonicalRuleKey> = FxHashSet::default();
        for item in &self.staged {
            if item.parsed.modifiers.badfilter {
                badfilter_keys.insert(item.parsed.canonical_key());
            }
        }

        // Process foundational core presets (`retains_bundled_core()`) ahead of bulk lists so
        // overlapping rules keep core-preset attribution and stay prioritized in bounded exports.
        let (core_staged, other_staged): (Vec<_>, Vec<_>) = self
            .staged
            .into_iter()
            .partition(|item| is_core_preset_origin(&item.origin));

        let mut trie = DomainTrie::new();
        let mut pattern_rules = Vec::new();
        let mut exported_rules = Vec::new();
        let mut exported_rule_origins = Vec::new();
        let mut seen_dns: FxHashSet<DnsRuleDedupKey> = FxHashSet::default();
        let mut block_rules = 0usize;
        let mut allow_rules = 0usize;
        let mut badfilter_cancelled = 0usize;

        for item in core_staged.into_iter().chain(other_staged) {
            if item.parsed.modifiers.badfilter {
                continue;
            }
            if badfilter_keys.contains(&item.parsed.canonical_key()) {
                badfilter_cancelled += 1;
                continue;
            }
            if !seen_dns.insert(DnsRuleDedupKey::from_staged(&item.parsed, &item.origin)) {
                continue;
            }

            let priority = RulePriority::from_rule(
                item.parsed.kind,
                &item.origin,
                item.parsed.modifiers.important,
            );
            let export_origin = self.retain_export_metadata.then(|| item.origin.clone());
            let stored = StoredRule {
                raw: item.parsed.raw.clone().into_boxed_str(),
                list_id: item.list_id.into_boxed_str(),
                origin: item.origin,
                kind: item.parsed.kind,
                modifiers: item.parsed.modifiers.clone(),
                priority,
            };

            match &item.parsed.pattern {
                MatcherPattern::DomainSuffix(domain) => {
                    trie.insert_suffix(domain, stored);
                }
                MatcherPattern::ExactDomain(domain) => {
                    trie.insert_exact(domain, stored);
                }
                MatcherPattern::Keyword(kw) => {
                    pattern_rules.push(PatternRule {
                        pattern: CompiledPattern::Keyword(kw.clone().into_boxed_str()),
                        rule: stored,
                    });
                }
                MatcherPattern::Wildcard(glob) => {
                    pattern_rules.push(PatternRule {
                        pattern: CompiledPattern::Wildcard(glob.clone().into_boxed_str()),
                        rule: stored,
                    });
                }
                MatcherPattern::SuffixWildcard(glob) => {
                    pattern_rules.push(PatternRule {
                        pattern: CompiledPattern::SuffixWildcard(glob.clone().into_boxed_str()),
                        rule: stored,
                    });
                }
                MatcherPattern::Regex(regex_src) => {
                    let compiled = RegexBuilder::new(regex_src)
                        .case_insensitive(true)
                        .size_limit(MAX_REGEX_SIZE_BYTES)
                        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
                        .build();
                    match compiled {
                        Ok(re) => {
                            pattern_rules.push(PatternRule {
                                pattern: CompiledPattern::Regex(re),
                                rule: stored,
                            });
                        }
                        Err(err) => {
                            if matches!(stored.origin, RuleOrigin::UserCustom) {
                                return Err(FilterError::InvalidRegex {
                                    pattern: regex_src.clone(),
                                    message: err.to_string(),
                                });
                            }
                            continue;
                        }
                    }
                }
            }

            match item.parsed.kind {
                RuleKind::Block => block_rules += 1,
                RuleKind::Allow => allow_rules += 1,
            }
            if let Some(origin) = export_origin {
                exported_rules.push(item.parsed);
                exported_rule_origins.push(origin);
            }
        }
        drop(seen_dns);

        let (core_http, other_http): (Vec<_>, Vec<_>) = self
            .staged_http_paths
            .into_iter()
            .partition(|staged| is_core_preset_origin(&staged.origin));
        let mut http_path_rules = Vec::with_capacity(core_http.len() + other_http.len());
        let mut http_path_origins = Vec::with_capacity(core_http.len() + other_http.len());
        let mut seen_http: FxHashSet<(bool, bool, bool, String)> = FxHashSet::default();
        let mut http_path_trie = DomainTrie::new();
        let mut fallback_http_paths = Vec::new();
        for staged in core_http.into_iter().chain(other_http) {
            let dedup_key = (
                matches!(staged.origin, RuleOrigin::UserCustom),
                staged.rule.is_allow,
                staged.rule.important,
                staged.rule.pattern.trim().to_ascii_lowercase(),
            );
            if !seen_http.insert(dedup_key) {
                continue;
            }
            let kind = if staged.rule.is_allow {
                RuleKind::Allow
            } else {
                RuleKind::Block
            };
            let priority = RulePriority::from_rule(kind, &staged.origin, staged.rule.important);
            let export_origin = staged.origin.clone();
            if let Some(matcher) = HttpPathMatcher::compile(&staged.rule.pattern) {
                let exact_host_key = match &matcher {
                    HttpPathMatcher::HostAndPath {
                        host,
                        host_has_wildcard: false,
                        ..
                    } => Some(host.to_string()),
                    _ => None,
                };
                let compiled = CompiledHttpPathRule {
                    matcher,
                    raw: staged.rule.raw.clone().into_boxed_str(),
                    list_id: staged.list_id.into_boxed_str(),
                    origin: staged.origin,
                    important: staged.rule.important,
                    priority,
                };
                if let Some(host_key) = exact_host_key {
                    http_path_trie.insert_suffix(&host_key, compiled);
                } else {
                    fallback_http_paths.push(compiled);
                }
            }
            http_path_rules.push(staged.rule);
            http_path_origins.push(export_origin);
        }
        drop(seen_http);

        let (core_cosmetics, other_cosmetics): (Vec<_>, Vec<_>) = self
            .cosmetic_rules
            .into_iter()
            .zip(self.cosmetic_rule_origins)
            .partition(|(_, origin)| is_core_preset_origin(origin));
        let mut cosmetic_rules = Vec::with_capacity(core_cosmetics.len() + other_cosmetics.len());
        let mut cosmetic_rule_origins =
            Vec::with_capacity(core_cosmetics.len() + other_cosmetics.len());
        let mut seen_cosmetic: FxHashSet<CosmeticRuleDedupKey> = FxHashSet::default();
        for (rule, origin) in core_cosmetics.into_iter().chain(other_cosmetics) {
            if !seen_cosmetic.insert(CosmeticRuleDedupKey::from_rule(&rule, &origin)) {
                continue;
            }
            cosmetic_rules.push(rule);
            cosmetic_rule_origins.push(origin);
        }
        drop(seen_cosmetic);

        trie.shrink_to_fit();
        pattern_rules.shrink_to_fit();
        exported_rules.shrink_to_fit();
        exported_rule_origins.shrink_to_fit();
        cosmetic_rules.shrink_to_fit();
        cosmetic_rule_origins.shrink_to_fit();
        http_path_rules.shrink_to_fit();
        http_path_origins.shrink_to_fit();
        http_path_trie.shrink_to_fit();
        fallback_http_paths.shrink_to_fit();

        let estimated_memory_bytes = trie.estimated_bytes()
            + pattern_rules.capacity() * std::mem::size_of::<PatternRule>()
            + http_path_trie.estimated_bytes()
            + fallback_http_paths.capacity() * std::mem::size_of::<CompiledHttpPathRule>()
            + exported_rules.len() * 64
            + cosmetic_rules.len() * 64
            + http_path_rules.len() * 64;

        let stats = EngineStats {
            block_rules,
            allow_rules,
            pattern_rules: pattern_rules.len(),
            badfilter_cancelled,
            cosmetic_rules: cosmetic_rules.len(),
            http_path_rules: http_path_rules.len(),
            estimated_memory_bytes,
        };

        Ok(FilterEngine {
            trie,
            pattern_rules,
            exported_rules,
            exported_rule_origins,
            cosmetic_rules,
            cosmetic_rule_origins,
            http_path_rules,
            http_path_origins,
            http_path_trie,
            fallback_http_paths,
            stats,
        })
    }
}

/// Immutable, thread-safe DNS and URL privacy-filtering engine.
#[derive(Debug, Clone)]
pub struct FilterEngine {
    trie: DomainTrie<StoredRule>,
    pattern_rules: Vec<PatternRule>,
    exported_rules: Vec<ParsedRule>,
    exported_rule_origins: Vec<RuleOrigin>,
    cosmetic_rules: Vec<CosmeticRule>,
    cosmetic_rule_origins: Vec<RuleOrigin>,
    http_path_rules: Vec<HttpPathRule>,
    http_path_origins: Vec<RuleOrigin>,
    http_path_trie: DomainTrie<CompiledHttpPathRule>,
    fallback_http_paths: Vec<CompiledHttpPathRule>,
    stats: EngineStats,
}

impl Default for FilterEngine {
    fn default() -> Self {
        Self::empty()
    }
}

impl FilterEngine {
    /// Creates an empty [`FilterEngine`] that permits all domains.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            trie: DomainTrie::new(),
            pattern_rules: Vec::new(),
            exported_rules: Vec::new(),
            exported_rule_origins: Vec::new(),
            cosmetic_rules: Vec::new(),
            cosmetic_rule_origins: Vec::new(),
            http_path_rules: Vec::new(),
            http_path_origins: Vec::new(),
            http_path_trie: DomainTrie::new(),
            fallback_http_paths: Vec::new(),
            stats: EngineStats::default(),
        }
    }

    /// Compiles all default-enabled built-in presets.
    ///
    /// Because AdShield ships zero bundled blocklist rules (`BUILTIN_PRESETS` is empty), this
    /// returns an empty [`FilterEngine`] until user-provided HTTPS subscription lists, local rule
    /// files, or custom rules are loaded.
    #[must_use]
    pub fn with_builtin_defaults() -> Self {
        let mut builder = FilterEngineBuilder::new();
        for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
            builder.add_subscription_list(preset.id, preset.bundled_rules);
        }
        builder
            .build()
            .expect("built-in default presets must compile without invalid regexes")
    }

    /// Evaluates a single domain and DNS record type against all compiled rules.
    #[must_use]
    pub fn evaluate(&self, domain: &str, record_type: DnsRecordType) -> Decision {
        let Some(normalized) = normalize_domain(domain) else {
            return Decision::Allowed { matched_rule: None };
        };
        self.evaluate_normalized(&normalized, record_type)
    }

    /// Evaluates an HTTP/HTTPS URL (or bare `host/path`) against BOTH DNS domain rules and
    /// path-scoped HTTP rules (`||cdn.example.test/telemetry/beacon.js`, etc.).
    ///
    /// Returns `None` if `raw_url` is malformed or uses an unsupported scheme/port.
    ///
    /// Path-scoped subscription rules take precedence over non-`$important` domain-wide
    /// subscription rules (so a DNS allowlist such as `@@||app.example.test^` still permits
    /// path-level blocking of `||app.example.test/telemetry/`), while user-defined rules
    /// and `$important` modifiers continue to override according to the engine's priority tiers.
    #[must_use]
    pub fn try_evaluate_url(&self, raw_url: &str) -> Option<Decision> {
        let (host, path_and_query, normalized_url) = parse_url_parts(raw_url)?;

        let best_domain = self.best_domain_rule(&host, DnsRecordType::A);

        let mut best_path: Option<&CompiledHttpPathRule> = None;
        self.http_path_trie.visit_matches(&host, |candidate| {
            if best_path.is_none_or(|current| candidate.priority > current.priority)
                && candidate
                    .matcher
                    .matches(&host, &path_and_query, &normalized_url)
            {
                best_path = Some(candidate);
            }
            false
        });
        for candidate in &self.fallback_http_paths {
            if best_path.is_some_and(|current| candidate.priority <= current.priority) {
                continue;
            }
            if candidate
                .matcher
                .matches(&host, &path_and_query, &normalized_url)
            {
                best_path = Some(candidate);
            }
        }

        let decision = match (best_domain, best_path) {
            (None, None) => Decision::Allowed { matched_rule: None },
            (Some(dom), None) => decision_from_stored(dom),
            (None, Some(path)) => decision_from_http_path(path),
            (Some(dom), Some(path)) => {
                let both_regular_subscription = matches!(
                    dom.priority,
                    RulePriority::SubscriptionBlock | RulePriority::SubscriptionAllow
                ) && matches!(
                    path.priority,
                    RulePriority::SubscriptionBlock | RulePriority::SubscriptionAllow
                );
                if both_regular_subscription || path.priority >= dom.priority {
                    decision_from_http_path(path)
                } else {
                    decision_from_stored(dom)
                }
            }
        };
        Some(decision)
    }

    /// Evaluates an HTTP/HTTPS URL (or bare `host/path`) against BOTH DNS domain rules and
    /// path-scoped HTTP rules, returning `Allowed` on malformed inputs.
    #[must_use]
    pub fn evaluate_url(&self, raw_url: &str) -> Decision {
        self.try_evaluate_url(raw_url)
            .unwrap_or(Decision::Allowed { matched_rule: None })
    }

    /// Evaluates the queried domain and, if allowed without an explicit allowlist exception,
    /// inspects every `CNAME` target in the DNS response chain (CNAME uncloaking).
    #[must_use]
    pub fn evaluate_cname_chain(
        &self,
        queried_domain: &str,
        cname_targets: &[String],
        record_type: DnsRecordType,
    ) -> Decision {
        let primary = self.evaluate(queried_domain, record_type);
        match &primary {
            Decision::Blocked { .. } => return primary,
            Decision::Allowed {
                matched_rule: Some(_),
            } => return primary,
            Decision::Allowed { matched_rule: None } => {}
        }

        for target in cname_targets {
            let Some(normalized_target) = normalize_domain(target) else {
                continue;
            };
            if let Decision::Blocked { mut matched_rule } =
                self.evaluate_normalized(&normalized_target, record_type)
            {
                matched_rule.reason = BlockReason::CnameCloaking {
                    target_domain: normalized_target,
                };
                return Decision::Blocked { matched_rule };
            }
        }

        primary
    }

    /// Returns compiled rule counts and estimated RAM usage.
    #[must_use]
    pub const fn stats(&self) -> EngineStats {
        self.stats
    }

    /// Returns all active DNS rules retained for export (Safari Content Blocker).
    #[must_use]
    pub fn active_dns_rules(&self) -> &[ParsedRule] {
        &self.exported_rules
    }

    /// Returns cosmetic CSS hiding rules preserved for Safari Content Blocker export.
    #[must_use]
    pub fn cosmetic_rules(&self) -> &[CosmeticRule] {
        &self.cosmetic_rules
    }

    /// Returns path-scoped HTTP rules preserved for Safari Content Blocker export.
    #[must_use]
    pub fn http_path_rules(&self) -> &[HttpPathRule] {
        &self.http_path_rules
    }

    pub(crate) fn exported_dns_rules_with_origin(
        &self,
    ) -> impl Iterator<Item = (&ParsedRule, &RuleOrigin)> {
        self.exported_rules
            .iter()
            .zip(self.exported_rule_origins.iter())
    }

    pub(crate) fn http_path_rules_with_origin(
        &self,
    ) -> impl Iterator<Item = (&HttpPathRule, &RuleOrigin)> {
        self.http_path_rules
            .iter()
            .zip(self.http_path_origins.iter())
    }

    pub(crate) fn cosmetic_rules_with_origin(
        &self,
    ) -> impl Iterator<Item = (&CosmeticRule, &RuleOrigin)> {
        self.cosmetic_rules
            .iter()
            .zip(self.cosmetic_rule_origins.iter())
    }

    fn best_domain_rule(
        &self,
        normalized: &str,
        record_type: DnsRecordType,
    ) -> Option<&StoredRule> {
        let mut best: Option<&StoredRule> = None;

        self.trie.visit_matches(normalized, |candidate| {
            if candidate.matches(normalized, record_type)
                && best.is_none_or(|current| candidate.priority > current.priority)
            {
                best = Some(candidate);
            }
            false
        });

        for candidate in &self.pattern_rules {
            if best.is_some_and(|current| candidate.rule.priority <= current.priority) {
                continue;
            }
            if candidate.matches(normalized, record_type) {
                best = Some(&candidate.rule);
            }
        }

        best
    }

    fn evaluate_normalized(&self, normalized: &str, record_type: DnsRecordType) -> Decision {
        match self.best_domain_rule(normalized, record_type) {
            Some(winner) => decision_from_stored(winner),
            None => Decision::Allowed { matched_rule: None },
        }
    }
}

fn decision_from_stored(winner: &StoredRule) -> Decision {
    if winner.priority.is_block() {
        Decision::Blocked {
            matched_rule: winner.to_matched_rule(),
        }
    } else {
        Decision::Allowed {
            matched_rule: Some(winner.to_matched_rule()),
        }
    }
}

fn decision_from_http_path(winner: &CompiledHttpPathRule) -> Decision {
    if winner.priority.is_block() {
        Decision::Blocked {
            matched_rule: winner.to_matched_rule(),
        }
    } else {
        Decision::Allowed {
            matched_rule: Some(winner.to_matched_rule()),
        }
    }
}
