//! Immutable, thread-safe DNS & domain filtering engine built from parsed rules.

mod domain_index;

use std::sync::{Arc, OnceLock};

use adshield_proto::wildcard_star_matches;
use domain_index::DomainIndex;
use regex::{Regex, RegexBuilder};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::{
    error::FilterError,
    presets::{BUILTIN_PRESETS, FilterPreset, preset_by_id},
    rule::{
        CanonicalRuleKey, CosmeticRule, DnsRecordType, HttpPathRule, MatcherPattern,
        ParseLineResult, ParsedRule, RuleFormat, RuleKind, RuleModifiers, RuleOrigin,
        domain_matches_suffix, normalize_domain, parse_rule_line, suffix_wildcard_matches,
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
struct DnsRuleDedupKey<'a> {
    is_user: bool,
    kind: RuleKind,
    pattern: &'a MatcherPattern,
    modifiers: Arc<RuleModifiers>,
}

impl<'a> DnsRuleDedupKey<'a> {
    fn new(rule: &'a StoredRule, origin: &RuleOrigin) -> Self {
        let mut modifiers = Arc::clone(&rule.modifiers);
        if modifiers.dnstypes.len() > 1
            || modifiers.excluded_dnstypes.len() > 1
            || modifiers.denyallow.len() > 1
        {
            let mods = Arc::make_mut(&mut modifiers);
            mods.dnstypes.sort_unstable();
            mods.dnstypes.dedup();
            mods.excluded_dnstypes.sort_unstable();
            mods.excluded_dnstypes.dedup();
            mods.denyallow.sort_unstable();
            mods.denyallow.dedup();
        }
        Self {
            is_user: matches!(origin, RuleOrigin::UserCustom),
            kind: rule.kind,
            pattern: &rule.pattern,
            modifiers,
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
    /// Estimated heap bytes after compilation. Allocator overhead and the optional owned slice
    /// returned by [`FilterEngine::active_dns_rules`] can add to this footprint.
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
pub(crate) struct StoredRule {
    raw: Option<Box<str>>,
    source: usize,
    format: RuleFormat,
    pub(crate) kind: RuleKind,
    pub(crate) pattern: MatcherPattern,
    pub(crate) modifiers: Arc<RuleModifiers>,
    priority: RulePriority,
}

impl StoredRule {
    // Omit the original text only when these affixes reproduce it byte for byte.
    fn raw_affixes(format: RuleFormat, kind: RuleKind) -> (&'static str, &'static str) {
        match (format, kind) {
            (RuleFormat::DomainAnchor, RuleKind::Block) => ("||", "^"),
            (RuleFormat::DomainAnchor, RuleKind::Allow) => ("@@||", "^"),
            _ => ("", ""),
        }
    }

    fn raw_text(&self) -> String {
        self.raw.as_deref().map_or_else(
            || {
                let (prefix, suffix) = Self::raw_affixes(self.format, self.kind);
                [prefix, self.pattern.text_storage().as_str(), suffix].concat()
            },
            str::to_owned,
        )
    }

    fn matches(&self, normalized_domain: &str, record_type: DnsRecordType) -> bool {
        self.modifiers.matches_dnstype(record_type)
            && !(self.kind == RuleKind::Block
                && self.modifiers.is_exempt_by_denyallow(normalized_domain))
    }

    fn domain_key(&self) -> Option<(&str, bool)> {
        match &self.pattern {
            MatcherPattern::DomainSuffix(domain) => Some((domain, false)),
            MatcherPattern::ExactDomain(domain) => Some((domain, true)),
            _ => None,
        }
    }

    fn canonical_key(&self) -> CanonicalRuleKey {
        CanonicalRuleKey::new(self.kind, &self.pattern, &self.modifiers)
    }

    fn to_parsed(&self) -> ParsedRule {
        ParsedRule {
            raw: self.raw_text(),
            format: self.format,
            kind: self.kind,
            pattern: self.pattern.clone(),
            modifiers: (*self.modifiers).clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct PatternRule {
    rule: usize,
    regex: Option<Regex>,
    wildcard_tail: usize,
}

impl PatternRule {
    fn matches(&self, pattern: &MatcherPattern, domain: &str) -> bool {
        match pattern {
            MatcherPattern::Keyword(kw) => domain.contains(kw.as_str()),
            MatcherPattern::Wildcard(glob) => {
                domain.ends_with(&glob[self.wildcard_tail..]) && wildcard_star_matches(glob, domain)
            }
            MatcherPattern::SuffixWildcard(glob) => {
                domain.ends_with(&glob[self.wildcard_tail..])
                    && suffix_wildcard_matches(glob, domain)
            }
            MatcherPattern::Regex(_) => self.regex.as_ref().is_some_and(|re| re.is_match(domain)),
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct StagedHttpPathRule {
    rule: HttpPathRule,
    source: usize,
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
    fn text_bytes(&self) -> usize {
        match self {
            Self::HostAndPath {
                host, path_prefix, ..
            } => host.len() + path_prefix.len(),
            Self::AnchoredUrl { prefix, .. } => prefix.len(),
            Self::PathOnly { pattern, .. } => pattern.len(),
        }
    }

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
    rule: usize,
    priority: RulePriority,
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
    staged: Vec<StoredRule>,
    origins: Vec<RuleOrigin>,
    modifiers: FxHashSet<Arc<RuleModifiers>>,
    cosmetic_rules: Vec<CosmeticRule>,
    cosmetic_rule_origins: Vec<usize>,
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
            origins: Vec::new(),
            modifiers: FxHashSet::default(),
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
        self.add_source(source, origin)
    }

    /// Parses and stages user-defined custom rules (higher priority than subscriptions).
    pub fn add_user_rules(&mut self, source: &str) -> ListLoadStats {
        self.add_source(source, RuleOrigin::UserCustom)
    }

    fn add_source(&mut self, source: &str, origin: RuleOrigin) -> ListLoadStats {
        let source_id = self.origins.len();
        let mut stats = ListLoadStats::default();

        for line in source.lines() {
            match parse_rule_line(line) {
                ParseLineResult::DnsRules(rules) => {
                    stats.dns_rules += rules.len();
                    for parsed in rules {
                        let modifiers = if let Some(shared) = self.modifiers.get(&parsed.modifiers)
                        {
                            Arc::clone(shared)
                        } else {
                            let shared = Arc::new(parsed.modifiers);
                            self.modifiers.insert(Arc::clone(&shared));
                            shared
                        };
                        let (prefix, suffix) = StoredRule::raw_affixes(parsed.format, parsed.kind);
                        let canonical = parsed
                            .raw
                            .strip_prefix(prefix)
                            .and_then(|s| s.strip_suffix(suffix))
                            == Some(parsed.pattern.text_storage().as_str());
                        self.staged.push(StoredRule {
                            raw: (!canonical).then(|| parsed.raw.into_boxed_str()),
                            source: source_id,
                            format: parsed.format,
                            kind: parsed.kind,
                            pattern: parsed.pattern,
                            priority: RulePriority::from_rule(
                                parsed.kind,
                                &origin,
                                modifiers.important,
                            ),
                            modifiers,
                        });
                    }
                }
                ParseLineResult::Cosmetic(rule) => {
                    stats.cosmetic_rules += 1;
                    if self.retain_export_metadata {
                        self.cosmetic_rules.push(rule);
                        self.cosmetic_rule_origins.push(source_id);
                    }
                }
                ParseLineResult::HttpPath(rule) => {
                    stats.http_path_rules += 1;
                    if self.retain_export_metadata {
                        self.staged_http_paths.push(StagedHttpPathRule {
                            rule,
                            source: source_id,
                        });
                    }
                }
                ParseLineResult::Comment => stats.comments += 1,
                ParseLineResult::Skipped => stats.skipped += 1,
            }
        }

        if stats.dns_rules > 0
            || (self.retain_export_metadata && stats.cosmetic_rules + stats.http_path_rules > 0)
        {
            self.origins.push(origin);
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
    pub fn build(mut self) -> Result<FilterEngine, FilterError> {
        let badfilter_keys: FxHashSet<_> = self
            .staged
            .iter()
            .filter(|rule| rule.modifiers.badfilter)
            .map(StoredRule::canonical_key)
            .collect();
        // A core preset must win attribution even when it was added after a bulk list.
        let is_core = |rule: &StoredRule| is_core_preset_origin(&self.origins[rule.source]);
        if self.staged.iter().any(is_core) {
            self.staged.sort_by_key(|rule| !is_core(rule));
        }
        // The staging buffer and the deduplication table coexist until screening finishes.
        self.staged.shrink_to_fit();
        let mut seen_dns = FxHashSet::default();
        let mut keep = vec![false; self.staged.len()];
        let mut pattern_rules = Vec::new();
        let mut block_rules = 0;
        let mut allow_rules = 0;
        let mut badfilter_cancelled = 0;
        for (rule, keep) in self.staged.iter().zip(&mut keep) {
            if rule.modifiers.badfilter {
                continue;
            }
            if !badfilter_keys.is_empty() && badfilter_keys.contains(&rule.canonical_key()) {
                badfilter_cancelled += 1;
                continue;
            }
            let origin = &self.origins[rule.source];
            if !seen_dns.insert(DnsRuleDedupKey::new(rule, origin)) {
                continue;
            }
            if rule.domain_key().is_none() {
                let regex = if let MatcherPattern::Regex(pattern) = &rule.pattern {
                    match RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .size_limit(MAX_REGEX_SIZE_BYTES)
                        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
                        .build()
                    {
                        Ok(regex) => Some(regex),
                        Err(err) if matches!(origin, RuleOrigin::UserCustom) => {
                            return Err(FilterError::InvalidRegex {
                                pattern: pattern.clone(),
                                message: err.to_string(),
                            });
                        }
                        Err(_) => continue,
                    }
                } else {
                    None
                };
                // A full name and every suffix of it must end in the literal after the last '*'.
                let wildcard_tail = match &rule.pattern {
                    MatcherPattern::Wildcard(glob) | MatcherPattern::SuffixWildcard(glob) => {
                        glob.rfind('*').map_or(0, |i| i + 1)
                    }
                    _ => 0,
                };
                pattern_rules.push(PatternRule {
                    rule: block_rules + allow_rules,
                    regex,
                    wildcard_tail,
                });
            }
            match rule.kind {
                RuleKind::Block => block_rules += 1,
                RuleKind::Allow => allow_rules += 1,
            }
            *keep = true;
        }
        drop(seen_dns);
        drop(badfilter_keys);
        let mut keep = keep.into_iter();
        self.staged
            .retain(|_| keep.next().expect("one decision per staged rule"));
        drop(keep);
        self.staged.shrink_to_fit();
        let rules = self.staged;
        let domains = DomainIndex::new(&rules, rules.len() - pattern_rules.len());
        // Stable order keeps the first matching pattern when priorities tie.
        pattern_rules.sort_by_key(|p| std::cmp::Reverse(rules[p.rule].priority));

        let (core_http, other_http): (Vec<_>, Vec<_>) = self
            .staged_http_paths
            .into_iter()
            .partition(|staged| is_core_preset_origin(&self.origins[staged.source]));
        let mut http_path_rules = Vec::with_capacity(core_http.len() + other_http.len());
        let mut http_path_origins = Vec::with_capacity(core_http.len() + other_http.len());
        let mut seen_http: FxHashSet<(bool, bool, bool, String)> = FxHashSet::default();
        let mut http_path_trie = DomainTrie::new();
        let mut http_matcher_bytes = 0;
        let mut fallback_http_paths = Vec::new();
        for staged in core_http.into_iter().chain(other_http) {
            let dedup_key = (
                matches!(self.origins[staged.source], RuleOrigin::UserCustom),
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
            let priority =
                RulePriority::from_rule(kind, &self.origins[staged.source], staged.rule.important);
            if let Some(matcher) = HttpPathMatcher::compile(&staged.rule.pattern) {
                http_matcher_bytes += matcher.text_bytes();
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
                    rule: http_path_rules.len(),
                    priority,
                };
                if let Some(host_key) = exact_host_key {
                    http_path_trie.insert_suffix(&host_key, compiled);
                } else {
                    fallback_http_paths.push(compiled);
                }
            }
            http_path_rules.push(staged.rule);
            http_path_origins.push(staged.source);
        }
        drop(seen_http);

        let (core_cosmetics, other_cosmetics): (Vec<_>, Vec<_>) = self
            .cosmetic_rules
            .into_iter()
            .zip(self.cosmetic_rule_origins)
            .partition(|(_, source)| is_core_preset_origin(&self.origins[*source]));
        let mut cosmetic_rules = Vec::with_capacity(core_cosmetics.len() + other_cosmetics.len());
        let mut cosmetic_rule_origins =
            Vec::with_capacity(core_cosmetics.len() + other_cosmetics.len());
        let mut seen_cosmetic: FxHashSet<CosmeticRuleDedupKey> = FxHashSet::default();
        for (rule, origin) in core_cosmetics.into_iter().chain(other_cosmetics) {
            if !seen_cosmetic.insert(CosmeticRuleDedupKey::from_rule(
                &rule,
                &self.origins[origin],
            )) {
                continue;
            }
            cosmetic_rules.push(rule);
            cosmetic_rule_origins.push(origin);
        }
        drop(seen_cosmetic);

        self.origins.shrink_to_fit();
        pattern_rules.shrink_to_fit();
        cosmetic_rules.shrink_to_fit();
        cosmetic_rule_origins.shrink_to_fit();
        http_path_rules.shrink_to_fit();
        http_path_origins.shrink_to_fit();
        http_path_trie.shrink_to_fit();
        fallback_http_paths.shrink_to_fit();

        let shared_modifier_bytes = self
            .modifiers
            .iter()
            .filter(|mods| Arc::strong_count(mods) > 1)
            .map(|mods| {
                2 * size_of::<usize>()
                    + size_of::<RuleModifiers>()
                    + (mods.dnstypes.capacity() + mods.excluded_dnstypes.capacity())
                        * size_of::<DnsRecordType>()
                    + table_bytes(&mods.denyallow, String::capacity)
            })
            .sum::<usize>();
        let estimated_memory_bytes = shared_modifier_bytes
            + domains.estimated_bytes()
            + table_bytes(&rules, |r| {
                r.raw.as_deref().map_or(0, str::len) + r.pattern.text_storage().capacity()
            })
            + table_bytes(&self.origins, |origin| match origin {
                RuleOrigin::Subscription { list_id } => list_id.capacity(),
                RuleOrigin::UserCustom => 0,
            })
            + size_of_val(pattern_rules.as_slice())
            + http_path_trie.estimated_bytes()
            + http_matcher_bytes
            + size_of_val(fallback_http_paths.as_slice())
            + size_of_val(cosmetic_rule_origins.as_slice())
            + table_bytes(&cosmetic_rules, |r| {
                r.raw.capacity()
                    + r.selector.capacity()
                    + table_bytes(&r.domains, String::capacity)
                    + table_bytes(&r.unless_domains, String::capacity)
            })
            + size_of_val(http_path_origins.as_slice())
            + table_bytes(&http_path_rules, |r| {
                r.raw.capacity() + r.pattern.capacity()
            });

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
            rules,
            domains,
            origins: self.origins,
            pattern_rules,
            parsed_rules: self.retain_export_metadata.then(OnceLock::new),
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
    rules: Vec<StoredRule>,
    domains: DomainIndex,
    origins: Vec<RuleOrigin>,
    pattern_rules: Vec<PatternRule>,
    parsed_rules: Option<OnceLock<Box<[ParsedRule]>>>,
    cosmetic_rules: Vec<CosmeticRule>,
    cosmetic_rule_origins: Vec<usize>,
    http_path_rules: Vec<HttpPathRule>,
    http_path_origins: Vec<usize>,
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
            rules: Vec::new(),
            domains: DomainIndex::default(),
            origins: Vec::new(),
            pattern_rules: Vec::new(),
            parsed_rules: None,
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
            (Some(dom), None) => self.decision_from_stored(dom),
            (None, Some(path)) => self.decision_from_http_path(path),
            (Some(dom), Some(path)) => {
                let both_regular_subscription = matches!(
                    dom.priority,
                    RulePriority::SubscriptionBlock | RulePriority::SubscriptionAllow
                ) && matches!(
                    path.priority,
                    RulePriority::SubscriptionBlock | RulePriority::SubscriptionAllow
                );
                if both_regular_subscription || path.priority >= dom.priority {
                    self.decision_from_http_path(path)
                } else {
                    self.decision_from_stored(dom)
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

    /// Returns all exportable DNS rules, materializing the owned slice on first use.
    /// Built-in exporters read the compiled rules directly.
    #[must_use]
    pub fn active_dns_rules(&self) -> &[ParsedRule] {
        self.parsed_rules.as_ref().map_or(&[], |cache| {
            cache.get_or_init(|| self.rules.iter().map(StoredRule::to_parsed).collect())
        })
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
    ) -> impl Iterator<Item = (&StoredRule, &RuleOrigin)> {
        self.parsed_rules
            .iter()
            .flat_map(|_| &self.rules)
            .map(|r| (r, &self.origins[r.source]))
    }

    pub(crate) fn http_path_rules_with_origin(
        &self,
    ) -> impl Iterator<Item = (&HttpPathRule, &RuleOrigin)> {
        self.http_path_rules
            .iter()
            .zip(self.http_path_origins.iter().map(|&id| &self.origins[id]))
    }

    pub(crate) fn cosmetic_rules_with_origin(
        &self,
    ) -> impl Iterator<Item = (&CosmeticRule, &RuleOrigin)> {
        self.cosmetic_rules.iter().zip(
            self.cosmetic_rule_origins
                .iter()
                .map(|&id| &self.origins[id]),
        )
    }

    fn best_domain_rule(
        &self,
        normalized: &str,
        record_type: DnsRecordType,
    ) -> Option<&StoredRule> {
        let best = self
            .domains
            .best_match(&self.rules, normalized, record_type);
        for candidate in &self.pattern_rules {
            let rule = &self.rules[candidate.rule];
            if best.is_some_and(|current| rule.priority <= current.priority) {
                break;
            }
            if rule.matches(normalized, record_type) && candidate.matches(&rule.pattern, normalized)
            {
                return Some(rule);
            }
        }
        best
    }

    fn evaluate_normalized(&self, normalized: &str, record_type: DnsRecordType) -> Decision {
        match self.best_domain_rule(normalized, record_type) {
            Some(winner) => self.decision_from_stored(winner),
            None => Decision::Allowed { matched_rule: None },
        }
    }

    fn decision_from_stored(&self, rule: &StoredRule) -> Decision {
        decision(
            rule.raw_text(),
            &self.origins[rule.source],
            rule.modifiers.important,
            rule.priority,
        )
    }

    fn decision_from_http_path(&self, matched: &CompiledHttpPathRule) -> Decision {
        let rule = &self.http_path_rules[matched.rule];
        let origin = &self.origins[self.http_path_origins[matched.rule]];
        decision(rule.raw.clone(), origin, rule.important, matched.priority)
    }
}

fn decision(raw: String, origin: &RuleOrigin, important: bool, priority: RulePriority) -> Decision {
    let list_id = match origin {
        RuleOrigin::Subscription { list_id } => list_id.clone(),
        RuleOrigin::UserCustom => "user".to_owned(),
    };
    let matched = MatchedRule {
        raw,
        list_id,
        origin: origin.clone(),
        is_important: important,
        reason: priority.to_reason(),
    };
    if priority.is_block() {
        Decision::Blocked {
            matched_rule: matched,
        }
    } else {
        Decision::Allowed {
            matched_rule: Some(matched),
        }
    }
}

fn table_bytes<T>(table: &Vec<T>, heap_bytes: impl Fn(&T) -> usize) -> usize {
    table.capacity() * size_of::<T>() + table.iter().map(heap_bytes).sum::<usize>()
}
