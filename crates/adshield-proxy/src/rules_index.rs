//! Full 23-bit HTTP/URL/Cosmetic/HTML/Scriptlet runtime rule index (`HttpRuleIndex`).
//!
//! Built cleanly from pure BYOL user subscriptions and custom rules via
//! [`adshield_filter::parse_full_rule_line`] (0 bundled ad/tracker blocklists).

use std::collections::HashSet;

use adshield_filter::{
    ExtendedCosmeticKind, ExtendedCosmeticRule, FullParseResult, HttpFullRule, NetworkIpRule,
    NetworkRuleEngine, domain_matches_suffix, normalize_domain, parse_full_rule_line,
};
use adshield_proto::{AppliedRuleRef, ResourceTypeFlags, RuleTypeFlags};
use regex::{Regex, RegexBuilder};
use rustc_hash::FxHashMap;

/// Benign Apache-2.0 redirect resource payload returned for `$redirect=<name>` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectResource {
    pub content_type: &'static str,
    pub body: &'static [u8],
}

/// Minimal valid silent MPEG-1 Layer III (MP3) frame (32 kbps, 44.1 kHz, mono, ~26 ms).
const SILENT_MP3_FRAME: &[u8] = &[
    0xFF, 0xFB, 0x10, 0xC4, 0x00, 0x00, 0x00, 0x03, 0x48, 0x00, 0x00, 0x00, 0x00, 0x4C, 0x41, 0x4D,
    0x45, 0x33, 0x2E, 0x39, 0x39, 0x2E, 0x35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Minimal empty MP4 container (`ftyp` + empty `moov` header) for `$redirect=noopmp4-1s`.
const SILENT_MP4_STUB: &[u8] = &[
    0x00, 0x00, 0x00, 0x14, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0x00, 0x00, 0x02, 0x00,
    b'i', b's', b'o', b'm', 0x00, 0x00, 0x00, 0x08, b'm', b'o', b'o', b'v',
];

/// Resolves standard AdGuard/uBO `$redirect=` resource aliases to minimal benign payloads.
#[must_use]
pub fn resolve_redirect_resource(name: &str) -> Option<RedirectResource> {
    match name.trim().to_ascii_lowercase().as_str() {
        "noopjs" | "noop.js" | "empty" => Some(RedirectResource {
            content_type: "application/javascript; charset=utf-8",
            body: b"(function(){})();",
        }),
        "nooptext" | "noop.txt" => Some(RedirectResource {
            content_type: "text/plain; charset=utf-8",
            body: b"",
        }),
        "noopcss" | "noop.css" => Some(RedirectResource {
            content_type: "text/css; charset=utf-8",
            body: b"",
        }),
        "noopframe" | "noop.html" => Some(RedirectResource {
            content_type: "text/html; charset=utf-8",
            body: b"<!doctype html><html><head></head><body></body></html>",
        }),
        "noop-0.1s.mp3" | "noopmp3-0.1s" | "noop-0.5s.mp3" => Some(RedirectResource {
            content_type: "audio/mpeg",
            body: SILENT_MP3_FRAME,
        }),
        "noop-1s.mp4" | "noopmp4-1s" => Some(RedirectResource {
            content_type: "video/mp4",
            body: SILENT_MP4_STUB,
        }),
        "noopvast-2.0" | "noopvast-3.0" | "noopvast-4.0" => Some(RedirectResource {
            content_type: "application/xml; charset=utf-8",
            body: b"<VAST version=\"2.0\"/>",
        }),
        "1x1-transparent.gif" | "1x1.gif" => Some(RedirectResource {
            content_type: "image/gif",
            body: &[
                0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xFF,
                0xFF, 0xFF, 0x00, 0x00, 0x00, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2C,
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00,
                0x3B,
            ],
        }),
        "2x2-transparent.png" | "2x2.png" => Some(RedirectResource {
            content_type: "image/png",
            body: &[
                0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
                0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
                0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78,
                0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
                0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
            ],
        }),
        "noopjson" | "noop.json" => Some(RedirectResource {
            content_type: "application/json; charset=utf-8",
            body: b"{}",
        }),
        _ => None,
    }
}

/// Request metadata supplied to [`HttpRuleIndex::evaluate_request`].
#[derive(Debug, Clone)]
pub struct HttpEvalContext<'a> {
    pub url: &'a str,
    pub host: &'a str,
    pub document_host: Option<&'a str>,
    pub resource_type: ResourceTypeFlags,
    pub third_party: bool,
    pub app_name: Option<&'a str>,
}

/// Comprehensive 23-bit evaluation outcome for one HTTP request.
#[derive(Debug, Clone, Default)]
pub struct HttpEvalOutcome {
    pub blocked: bool,
    pub important_block: bool,
    pub whitelisted_all: bool,
    pub disable_generic_block: bool,
    pub disable_elemhide: bool,
    pub disable_generic_hide: bool,
    pub disable_specific_hide: bool,
    pub disable_jsinject: bool,
    pub disable_content: bool,
    pub disable_stealth: bool,
    /// `true` when at least one matched `$stealth` exception had no sub-option restriction
    /// (i.e. blanket `@@||site^$stealth`), disabling all Stealth + AntiDPI features.
    pub blanket_stealth_exempt: bool,
    pub stealth_exempt_options: Vec<String>,
    pub redirect_resource: Option<String>,
    pub csp_directives: Vec<String>,
    pub permissions_directives: Vec<String>,
    pub referrer_policies: Vec<String>,
    pub cookie_rules: Vec<String>,
    pub remove_params: Vec<String>,
    pub url_transforms: Vec<String>,
    pub remove_request_headers: Vec<String>,
    pub remove_response_headers: Vec<String>,
    pub replace_rules: Vec<String>,
    pub jsonprune_rules: Vec<String>,
    pub xmlprune_rules: Vec<String>,
    pub hls_rules: Vec<String>,
    pub applied_rules: Vec<AppliedRuleRef>,
}

/// Cosmetic, ExtendedCss, CssInject, HTML element removal, and Scriptlet rules applicable to a page.
#[derive(Debug, Clone, Default)]
pub struct CosmeticPlan {
    pub standard_css_selectors: Vec<String>,
    pub extended_css_selectors: Vec<String>,
    pub css_inject_rules: Vec<String>,
    pub html_filter_rules: Vec<String>,
    pub scriptlet_invocations: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledHttpEntry {
    list_id: String,
    rule: HttpFullRule,
    compiled_regex: Option<Regex>,
    is_generic: bool,
}

#[derive(Debug, Clone)]
struct CompiledCosmeticEntry {
    rule: ExtendedCosmeticRule,
    is_generic: bool,
}

/// Token-indexed full HTTP + cosmetic + network rule engine (pure BYOL: empty by default).
#[derive(Debug, Default)]
pub struct HttpRuleIndex {
    entries: Vec<CompiledHttpEntry>,
    token_postings: FxHashMap<String, Vec<usize>>,
    unindexed: Vec<usize>,
    cosmetics_global: Vec<CompiledCosmeticEntry>,
    cosmetics_by_domain: FxHashMap<String, Vec<CompiledCosmeticEntry>>,
    network_engine: NetworkRuleEngine,
}

impl HttpRuleIndex {
    /// Creates an empty pure-BYOL [`HttpRuleIndex`] with 0 rules.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles one or more `(list_id, rules_text)` pairs into an [`HttpRuleIndex`].
    #[must_use]
    pub fn from_sources<'a, I>(sources: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut raw_http: Vec<(String, HttpFullRule)> = Vec::new();
        let mut badfilter_keys: HashSet<String> = HashSet::new();
        let mut cosmetics: Vec<ExtendedCosmeticRule> = Vec::new();
        let mut net_rules: Vec<(String, NetworkIpRule)> = Vec::new();

        for (list_id, text) in sources {
            for line in text.lines() {
                match parse_full_rule_line(line) {
                    FullParseResult::Comment | FullParseResult::Skipped => {}
                    FullParseResult::NetworkIp(nr) => net_rules.push((list_id.to_owned(), nr)),
                    FullParseResult::Cosmetic(cr) => cosmetics.push(cr),
                    FullParseResult::HttpUrl(hr) => {
                        if hr.badfilter {
                            badfilter_keys.insert(badfilter_signature(&hr));
                        } else {
                            raw_http.push((list_id.to_owned(), hr));
                        }
                    }
                }
            }
        }

        let mut network_engine = NetworkRuleEngine::empty();
        for (list_id, nr) in net_rules {
            let is_user = list_id == "user-rules";
            network_engine.insert(nr, list_id, is_user);
        }

        let mut index = Self {
            network_engine,
            ..Self::default()
        };

        for (list_id, hr) in raw_http {
            if badfilter_keys.contains(&badfilter_signature(&hr)) {
                continue;
            }
            let compiled_regex = if hr.is_regex {
                let inner = hr
                    .pattern
                    .strip_prefix('/')
                    .and_then(|s| s.strip_suffix('/'))
                    .unwrap_or(&hr.pattern);
                RegexBuilder::new(inner)
                    .case_insensitive(!hr.match_case)
                    .size_limit(256 * 1024)
                    .build()
                    .ok()
            } else {
                None
            };
            if hr.is_regex && compiled_regex.is_none() {
                continue;
            }
            let is_generic = hr.domains.is_empty();
            let tokens = extract_rule_tokens(&hr.pattern, hr.is_regex);
            let idx = index.entries.len();
            index.entries.push(CompiledHttpEntry {
                list_id,
                rule: hr,
                compiled_regex,
                is_generic,
            });
            if tokens.is_empty() {
                index.unindexed.push(idx);
            } else {
                for tok in tokens.into_iter().take(2) {
                    index.token_postings.entry(tok).or_default().push(idx);
                }
            }
        }

        for cr in cosmetics {
            let is_generic = cr.domains.is_empty();
            let entry = CompiledCosmeticEntry {
                is_generic,
                rule: cr.clone(),
            };
            if is_generic {
                index.cosmetics_global.push(entry);
            } else {
                for dom in &cr.domains {
                    index
                        .cosmetics_by_domain
                        .entry(dom.clone())
                        .or_default()
                        .push(entry.clone());
                }
            }
        }

        index
    }

    /// Returns the total number of indexed HTTP/URL rules.
    #[must_use]
    pub fn http_rule_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the underlying `$network` IP/CIDR engine.
    #[must_use]
    pub const fn network_engine(&self) -> &NetworkRuleEngine {
        &self.network_engine
    }

    /// Evaluates a request against all 23 rule type bits and 12 resource type bits.
    #[must_use]
    pub fn evaluate_request(&self, ctx: &HttpEvalContext<'_>) -> HttpEvalOutcome {
        let mut out = HttpEvalOutcome::default();
        if self.entries.is_empty() {
            return out;
        }

        let url_lower = ctx.url.to_ascii_lowercase();
        let host_lower =
            normalize_domain(ctx.host).unwrap_or_else(|| ctx.host.to_ascii_lowercase());
        let doc_host_lower = ctx
            .document_host
            .and_then(normalize_domain)
            .unwrap_or_else(|| host_lower.clone());

        let mut candidates: Vec<usize> = self.unindexed.clone();
        for tok in extract_url_tokens(&url_lower) {
            if let Some(postings) = self.token_postings.get(&tok) {
                candidates.extend_from_slice(postings);
            }
        }
        candidates.sort_unstable();
        candidates.dedup();

        // Pass 1: Collect matching exceptions & document-level flags first (`@@...`).
        let mut block_matched = false;
        let mut block_important = false;
        let mut allow_url_matched = false;
        let mut allow_url_important = false;
        let mut matched_blocks: Vec<&CompiledHttpEntry> = Vec::new();
        let mut matched_allows: Vec<&CompiledHttpEntry> = Vec::new();

        for idx in candidates {
            let entry = &self.entries[idx];
            if !entry_matches_context(entry, ctx, &url_lower, &host_lower, &doc_host_lower) {
                continue;
            }
            if entry.rule.is_exception {
                matched_allows.push(entry);
            } else {
                matched_blocks.push(entry);
            }
        }

        for entry in &matched_allows {
            let rt = entry.rule.rule_types;
            if rt.contains(RuleTypeFlags::GENERIC_BLOCK) {
                out.disable_generic_block = true;
            }
            if rt.contains(RuleTypeFlags::ELEMHIDE) {
                out.disable_elemhide = true;
            }
            if rt.contains(RuleTypeFlags::GENERIC_HIDE) {
                out.disable_generic_hide = true;
            }
            if rt.contains(RuleTypeFlags::SPECIFIC_HIDE) {
                out.disable_specific_hide = true;
            }
            if rt.contains(RuleTypeFlags::JS_INJECT) {
                out.disable_jsinject = true;
            }
            if rt.contains(RuleTypeFlags::CONTENT) {
                out.disable_content = true;
            }
            if rt.contains(RuleTypeFlags::STEALTH) {
                out.disable_stealth = true;
                let mut had_specific_opt = false;
                for p in &entry.rule.modifier_params {
                    if p.rule_type == RuleTypeFlags::STEALTH && !p.value.is_empty() {
                        had_specific_opt = true;
                        out.stealth_exempt_options.push(p.value.clone());
                    }
                }
                if !had_specific_opt {
                    out.blanket_stealth_exempt = true;
                }
            }
            // Full document whitelist (`@@||site^$document`) disables all filtering.
            if entry.rule.resources == ResourceTypeFlags::DOCUMENT
                && (rt == RuleTypeFlags::WHITELIST
                    || rt.bits()
                        == (RuleTypeFlags::WHITELIST.bits() | RuleTypeFlags::URL_BLOCK.bits()))
            {
                out.whitelisted_all = true;
                out.disable_elemhide = true;
                out.disable_jsinject = true;
                out.disable_content = true;
                out.disable_stealth = true;
                out.blanket_stealth_exempt = true;
            }
            // Pure URL block exception (`@@||domain^`)
            if is_plain_url_exception(rt) {
                allow_url_matched = true;
                if entry.rule.important {
                    allow_url_important = true;
                }
            }
            out.applied_rules.push(AppliedRuleRef {
                raw: entry.rule.raw.clone(),
                list_id: entry.list_id.clone(),
                rule_types: rt,
            });
        }

        if out.whitelisted_all {
            return out;
        }

        // Pass 2: Evaluate blocking & modifying rules, honoring `$genericblock` and `$important`.
        for entry in &matched_blocks {
            if out.disable_generic_block && entry.is_generic {
                continue;
            }
            let rt = entry.rule.rule_types;
            if rt.contains(RuleTypeFlags::URL_BLOCK) || rt.contains(RuleTypeFlags::POPUP) {
                block_matched = true;
                if entry.rule.important {
                    block_important = true;
                }
            }

            for param in &entry.rule.modifier_params {
                match param.rule_type {
                    RuleTypeFlags::REDIRECT => {
                        if out.redirect_resource.is_none() {
                            out.redirect_resource = Some(param.value.clone());
                        }
                    }
                    RuleTypeFlags::CSP => out.csp_directives.push(param.value.clone()),
                    RuleTypeFlags::PERMISSIONS => {
                        out.permissions_directives.push(param.value.clone())
                    }
                    RuleTypeFlags::REFERRER_POLICY => {
                        out.referrer_policies.push(param.value.clone())
                    }
                    RuleTypeFlags::COOKIE => out.cookie_rules.push(param.value.clone()),
                    RuleTypeFlags::REMOVE_PARAM => out.remove_params.push(param.value.clone()),
                    RuleTypeFlags::URL_TRANSFORM => out.url_transforms.push(param.value.clone()),
                    RuleTypeFlags::REMOVE_HEADER => {
                        if let Some(req_hdr) = param.value.strip_prefix("request:") {
                            out.remove_request_headers.push(req_hdr.trim().to_owned());
                        } else {
                            out.remove_response_headers
                                .push(param.value.trim().to_owned());
                        }
                    }
                    RuleTypeFlags::REPLACE if !out.disable_content => {
                        out.replace_rules.push(param.value.clone());
                    }
                    RuleTypeFlags::JSON_PRUNE if !out.disable_content => {
                        out.jsonprune_rules.push(param.value.clone());
                    }
                    RuleTypeFlags::XML_PRUNE if !out.disable_content => {
                        out.xmlprune_rules.push(param.value.clone());
                    }
                    RuleTypeFlags::HLS if !out.disable_content => {
                        out.hls_rules.push(param.value.clone());
                    }
                    _ => {}
                }
            }

            out.applied_rules.push(AppliedRuleRef {
                raw: entry.rule.raw.clone(),
                list_id: entry.list_id.clone(),
                rule_types: rt,
            });
        }

        // Resolve final block verdict with `$important` precedence:
        // `$important` allow > `$important` block > normal allow > normal block.
        out.blocked = if allow_url_important {
            false
        } else if block_important {
            true
        } else if allow_url_matched {
            false
        } else {
            block_matched
        };
        out.important_block = out.blocked && block_important;
        out
    }

    /// Computes the cosmetic, ExtendedCss, CssInject, HTML removal, and scriptlet injection
    /// plan for a document served from `host`, honoring exception flags from `eval`.
    #[must_use]
    pub fn cosmetic_plan_for_host(&self, host: &str, eval: &HttpEvalOutcome) -> CosmeticPlan {
        let mut plan = CosmeticPlan::default();
        if eval.whitelisted_all {
            return plan;
        }
        let Some(norm_host) = normalize_domain(host) else {
            return plan;
        };

        let mut applicable: Vec<&CompiledCosmeticEntry> = Vec::new();
        for entry in &self.cosmetics_global {
            if !cosmetic_excluded_on_host(&entry.rule, &norm_host) {
                applicable.push(entry);
            }
        }
        // Walk domain suffixes from exact host up to TLD.
        let mut cursor: &str = &norm_host;
        loop {
            if let Some(bucket) = self.cosmetics_by_domain.get(cursor) {
                for entry in bucket {
                    if !cosmetic_excluded_on_host(&entry.rule, &norm_host) {
                        applicable.push(entry);
                    }
                }
            }
            match cursor.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => cursor = parent,
                _ => break,
            }
        }

        let mut disabled_bodies: HashSet<(ExtendedCosmeticKind, String)> = HashSet::new();
        for entry in &applicable {
            if entry.rule.is_exception {
                disabled_bodies.insert((entry.rule.kind, entry.rule.body.clone()));
            }
        }

        let mut seen: HashSet<(ExtendedCosmeticKind, String)> = HashSet::new();
        for entry in &applicable {
            if entry.rule.is_exception {
                continue;
            }
            if disabled_bodies.contains(&(entry.rule.kind, entry.rule.body.clone())) {
                continue;
            }
            if !seen.insert((entry.rule.kind, entry.rule.body.clone())) {
                continue;
            }
            match entry.rule.kind {
                ExtendedCosmeticKind::StandardCss => {
                    if eval.disable_elemhide
                        || (entry.is_generic && eval.disable_generic_hide)
                        || (!entry.is_generic && eval.disable_specific_hide)
                    {
                        continue;
                    }
                    plan.standard_css_selectors.push(entry.rule.body.clone());
                }
                ExtendedCosmeticKind::ExtendedCss => {
                    if eval.disable_elemhide
                        || (entry.is_generic && eval.disable_generic_hide)
                        || (!entry.is_generic && eval.disable_specific_hide)
                    {
                        continue;
                    }
                    plan.extended_css_selectors.push(entry.rule.body.clone());
                }
                ExtendedCosmeticKind::CssInject => {
                    if eval.disable_elemhide {
                        continue;
                    }
                    plan.css_inject_rules.push(entry.rule.body.clone());
                }
                ExtendedCosmeticKind::HtmlFilter => {
                    if eval.disable_content {
                        continue;
                    }
                    plan.html_filter_rules.push(entry.rule.body.clone());
                }
                ExtendedCosmeticKind::Scriptlet => {
                    if eval.disable_jsinject {
                        continue;
                    }
                    plan.scriptlet_invocations.push(entry.rule.body.clone());
                }
            }
        }

        plan
    }
}

fn is_plain_url_exception(rt: RuleTypeFlags) -> bool {
    let only_whitelist = rt == RuleTypeFlags::WHITELIST;
    let url_exc = rt.contains(RuleTypeFlags::URL_BLOCK);
    only_whitelist || url_exc
}

fn cosmetic_excluded_on_host(rule: &ExtendedCosmeticRule, host: &str) -> bool {
    rule.excluded_domains
        .iter()
        .any(|ex| domain_matches_suffix(host, ex))
}

fn entry_matches_context(
    entry: &CompiledHttpEntry,
    ctx: &HttpEvalContext<'_>,
    url_lower: &str,
    host_lower: &str,
    doc_host_lower: &str,
) -> bool {
    let r = &entry.rule;

    // 1. Resource type bitmask check
    if !r.resources.contains(ctx.resource_type) || r.excluded_resources.contains(ctx.resource_type)
    {
        return false;
    }

    // 2. Third-party / first-party check
    if let Some(expected_3p) = r.third_party
        && expected_3p != ctx.third_party
    {
        return false;
    }

    // 3. `$domain=` / `$from=` check against document host
    if !r.domains.is_empty()
        && !r
            .domains
            .iter()
            .any(|d| domain_matches_suffix(doc_host_lower, d))
    {
        return false;
    }
    if r.excluded_domains
        .iter()
        .any(|d| domain_matches_suffix(doc_host_lower, d))
    {
        return false;
    }

    // 4. `$denyallow=` check against target host
    if r.denyallow
        .iter()
        .any(|d| domain_matches_suffix(host_lower, d))
    {
        return false;
    }

    // 5. `$app=` check
    if !r.apps.is_empty() {
        let Some(app) = ctx.app_name else {
            return false;
        };
        let app_lower = app.to_ascii_lowercase();
        if !r
            .apps
            .iter()
            .any(|a| app_lower == *a || app_lower.contains(a))
        {
            return false;
        }
    }
    if let Some(app) = ctx.app_name {
        let app_lower = app.to_ascii_lowercase();
        if r.excluded_apps
            .iter()
            .any(|a| app_lower == *a || app_lower.contains(a))
        {
            return false;
        }
    }

    // 6. Pattern matching
    if r.pattern.is_empty() || r.pattern == "*" {
        return true;
    }
    if let Some(re) = &entry.compiled_regex {
        let target = if r.match_case { ctx.url } else { url_lower };
        return re.is_match(target);
    }

    let (pat, target) = if r.match_case {
        (r.pattern.as_str(), ctx.url)
    } else {
        (r.pattern.as_str(), url_lower)
    };
    let pat_cmp = if r.match_case {
        pat.to_owned()
    } else {
        pat.to_ascii_lowercase()
    };
    adblock_pattern_matches(&pat_cmp, target, host_lower)
}

/// Evaluates AdGuard/ABP URL patterns (`||domain^`, `|prefix`, `suffix|`, `*`, `^`).
#[must_use]
pub fn adblock_pattern_matches(pattern: &str, url: &str, host: &str) -> bool {
    if let Some(rest) = pattern.strip_prefix("||") {
        // Fast domain-anchor check: strip leading scheme `http://` or `https://`
        let after_scheme = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or(url);
        // Check exact start OR any subdomain boundary inside the host portion.
        let host_end = after_scheme
            .find(['/', '?', '#', ':'])
            .unwrap_or(after_scheme.len());
        let candidate_host = &after_scheme[..host_end];
        if wildcard_caret_matches(rest, after_scheme, true) {
            return true;
        }
        // Walk subdomain boundaries: `sub.tracker.test/a` -> `tracker.test/a`
        for (dot_idx, _) in candidate_host.match_indices('.') {
            if wildcard_caret_matches(rest, &after_scheme[dot_idx + 1..], true) {
                return true;
            }
        }
        // Fallback for bare domain patterns when URL didn't carry scheme
        let _ = host;
        return false;
    }

    let anchored_start = pattern.starts_with('|');
    let anchored_end = pattern.ends_with('|');
    let core = pattern
        .strip_prefix('|')
        .unwrap_or(pattern)
        .strip_suffix('|')
        .unwrap_or_else(|| pattern.strip_prefix('|').unwrap_or(pattern));

    if anchored_start && anchored_end {
        return wildcard_caret_matches(core, url, true) && url.len() == core.len();
    }
    if anchored_start {
        return wildcard_caret_matches(core, url, true);
    }
    if anchored_end {
        let stripped_wild = format!("*{core}");
        return wildcard_caret_matches_full(&stripped_wild, url);
    }
    let wrapped = format!("*{core}*");
    wildcard_caret_matches_full(&wrapped, url)
}

fn wildcard_caret_matches(pattern: &str, text: &str, must_match_prefix: bool) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    if !must_match_prefix {
        return wildcard_caret_matches_full(pattern, text);
    }

    while pi < p.len() {
        if p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if p[pi] == b'^' {
            if ti == t.len() || is_separator(t[ti]) {
                pi += 1;
                if ti < t.len() {
                    ti += 1;
                }
            } else if let Some(sp) = star_p {
                pi = sp + 1;
                star_t += 1;
                ti = star_t;
                if ti > t.len() {
                    return false;
                }
            } else {
                return false;
            }
        } else if ti < t.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
            if ti > t.len() {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

fn wildcard_caret_matches_full(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if pi < p.len() && ((p[pi] == b'^' && is_separator(t[ti])) || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && (p[pi] == b'*' || p[pi] == b'^') {
        pi += 1;
    }
    pi == p.len()
}

const fn is_separator(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'%')
}

fn badfilter_signature(hr: &HttpFullRule) -> String {
    format!(
        "{}|{}|{}",
        if hr.is_exception { "@@" } else { "" },
        hr.pattern.to_ascii_lowercase(),
        hr.rule_types.bits()
    )
}

fn extract_rule_tokens(pattern: &str, is_regex: bool) -> Vec<String> {
    if is_regex || pattern.is_empty() {
        return Vec::new();
    }
    let lower = pattern.to_ascii_lowercase();
    let mut tokens: Vec<String> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| tok.len() >= 3 && !matches!(*tok, "http" | "https" | "www" | "com"))
        .map(str::to_owned)
        .collect();
    tokens.sort_by_key(|t| std::cmp::Reverse(t.len()));
    tokens
}

fn extract_url_tokens(url_lower: &str) -> Vec<String> {
    url_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| tok.len() >= 3)
        .map(str::to_owned)
        .collect()
}
