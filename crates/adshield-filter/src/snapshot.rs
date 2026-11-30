//! Compact, aligned, BLAKE3-verified immutable binary snapshot format (`ADSHSNAP`) for
//! million-rule scale zero-copy lookups and container-safe `mmap` loading.
//!
//! Security model:
//! - Main app compiles `rules.stage.bin` and passes a read-only FD/path over XPC.
//! - SysExt streams & verifies the magic, version, and full BLAKE3 payload digest while copying
//!   into its own root-owned immutable container (`rules.<gen>.bin`, mode `0444`), and only then
//!   `mmap`s that immutable file — preventing external truncation `SIGBUS` or TOCTOU tampering.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
};

use adshield_proto::{ResourceTypeFlags, RuleTypeFlags, fnv1a_64, hex_encode};
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use rustc_hash::{FxHashMap, FxHashSet};
use thiserror::Error;

use crate::{
    engine::{FilterEngine, FilterEngineBuilder},
    error::FilterError,
    full_rule::{ExtendedCosmeticKind, FullParseResult, parse_full_rule_line},
    rule::{
        MatcherPattern, ParseLineResult, RuleFormat, RuleKind, normalize_domain, parse_rule_line,
    },
};

/// 8-byte snapshot file magic.
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"ADSHSNAP";

/// Current binary snapshot format version.
pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;

/// Fixed 64-byte header size:
/// - `[0..8]`   magic `ADSHSNAP`
/// - `[8..12]`  format_version (`u32` LE)
/// - `[12..16]` flags (`u32` LE)
/// - `[16..24]` generation (`u64` LE)
/// - `[24..32]` total_rule_count (`u64` LE)
/// - `[32..40]` payload_len (`u64` LE)
/// - `[40..72]` payload BLAKE3 digest (`[u8; 32]`)
///
/// Header is 72 bytes total (8-byte aligned).
pub const SNAPSHOT_HEADER_LEN: usize = 72;

const DIRECTORY_LEN: usize = 12 * 4; // 12 u32 fields = 48 bytes
const DOMAIN_RECORD_LEN: usize = 16; // u64 hash + u32 str_off + u16 str_len + u16 flags
const NET4_RECORD_LEN: usize = 12; // [u8; 4] addr + u8 prefix + u8 flags + u16 port + u32 raw_off
const NET6_RECORD_LEN: usize = 24; // [u8; 16] addr + u8 prefix + u8 flags + u16 port + u32 raw_off
const HTTP_RECORD_LEN: usize = 16; // u32 rule_types + u16 resources + u16 flags + u32 pat_off + u16 pat_len + u16 _pad
const TOKEN_RECORD_LEN: usize = 16; // u64 token_hash + u32 posting_off + u32 posting_len

const DOMAIN_FLAG_ALLOW: u16 = 1 << 0;
const DOMAIN_FLAG_IMPORTANT: u16 = 1 << 1;
const DOMAIN_FLAG_EXACT: u16 = 1 << 2;
const DOMAIN_FLAG_USER: u16 = 1 << 3;
const DOMAIN_FLAG_HOSTS: u16 = 1 << 4;

const NET_FLAG_ALLOW: u8 = 1 << 0;
const NET_FLAG_IMPORTANT: u8 = 1 << 1;
const NET_FLAG_HAS_PORT: u8 = 1 << 2;
const NET_FLAG_HAS_APP: u8 = 1 << 3;

const SNAPSHOT_FLAG_HAS_EXTRA_RULES: u32 = 1 << 0;
const EXTRA_RULES_FOOTER_MAGIC: &[u8; 4] = b"XTR1";
const EXTRA_RULES_FOOTER_LEN: usize = 12;

const HTTP_FLAG_ALLOW: u16 = 1 << 0;
const HTTP_FLAG_IMPORTANT: u16 = 1 << 1;
const HTTP_FLAG_REGEX: u16 = 1 << 2;
const HTTP_FLAG_THIRD_PARTY: u16 = 1 << 3;
const HTTP_FLAG_FIRST_PARTY: u16 = 1 << 4;

const MAX_LAZY_REGEX_SIZE_BYTES: usize = 256 * 1024;
const DEFAULT_REGEX_LRU_CAPACITY: usize = 256;

/// Errors raised when decoding, verifying, or staging a binary filter snapshot.
#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot truncated: expected at least {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
    #[error("invalid snapshot magic")]
    InvalidMagic,
    #[error("unsupported snapshot format version {0}")]
    UnsupportedVersion(u32),
    #[error("snapshot BLAKE3 integrity check failed")]
    IntegrityMismatch,
    #[error("corrupt snapshot section table: {0}")]
    CorruptLayout(&'static str),
    #[error("I/O error while staging or mapping snapshot: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed snapshot header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub version: u32,
    pub generation: u64,
    pub total_rule_count: u64,
    pub payload_len: u64,
    pub blake3_digest: [u8; 32],
}

impl SnapshotHeader {
    /// Returns lowercase hex string of the BLAKE3 digest.
    #[must_use]
    pub fn blake3_hex(&self) -> String {
        hex_encode(&self.blake3_digest)
    }
}

/// Fast evaluation outcome returned directly from a zero-copy [`RuleSnapshotView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotVerdict {
    Blocked { important: bool },
    Allowed { important: bool },
    NoMatch,
}

impl SnapshotVerdict {
    /// Returns `true` when the query or request should be blocked.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked { .. })
    }
}

/// Builder compiling raw BYOL filter lists and user rules into a deterministic flat binary snapshot.
#[derive(Debug, Default)]
pub struct SnapshotBuilder {
    generation: u64,
    domains: Vec<(String, u16)>,
    net4: Vec<(Ipv4Addr, u8, Option<u16>, u8)>,
    net6: Vec<(Ipv6Addr, u8, Option<u16>, u8)>,
    http_rules: Vec<StagedHttpSnapRule>,
    extra_rules: Vec<(String, bool)>,
    extra_dns_only_count: u64,
    cosmetic_count: u64,
}

#[derive(Debug, Clone)]
struct StagedHttpSnapRule {
    rule_types: RuleTypeFlags,
    resources: ResourceTypeFlags,
    flags: u16,
    pattern: String,
    tokens: Vec<u64>,
}

impl SnapshotBuilder {
    /// Creates a new snapshot builder stamped with `generation`.
    #[must_use]
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            ..Self::default()
        }
    }

    /// Parses and ingests a raw rule text payload (subscription or user custom rules).
    pub fn add_rules_text(&mut self, rules_text: &str, is_user: bool) {
        for line in rules_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // 1. Fast DNS/domain path using the battle-tested slim parser.
            match parse_rule_line(trimmed) {
                ParseLineResult::DnsRules(dns_rules) => {
                    let mut pushed_raw_extra = false;
                    for rule in dns_rules {
                        let has_complex_dns_mods = rule.modifiers.badfilter
                            || !rule.modifiers.dnstypes.is_empty()
                            || !rule.modifiers.excluded_dnstypes.is_empty()
                            || !rule.modifiers.denyallow.is_empty();
                        if has_complex_dns_mods {
                            if !pushed_raw_extra {
                                self.extra_rules.push((trimmed.to_owned(), is_user));
                                pushed_raw_extra = true;
                            }
                            if !rule.modifiers.badfilter {
                                self.extra_dns_only_count += 1;
                            }
                            continue;
                        }
                        let mut flags: u16 = 0;
                        if rule.kind == RuleKind::Allow {
                            flags |= DOMAIN_FLAG_ALLOW;
                        }
                        if rule.modifiers.important {
                            flags |= DOMAIN_FLAG_IMPORTANT;
                        }
                        if is_user {
                            flags |= DOMAIN_FLAG_USER;
                        }
                        if rule.format == RuleFormat::Hosts {
                            flags |= DOMAIN_FLAG_HOSTS;
                        }
                        match rule.pattern {
                            MatcherPattern::ExactDomain(d) => {
                                flags |= DOMAIN_FLAG_EXACT;
                                self.domains.push((d, flags));
                            }
                            MatcherPattern::DomainSuffix(d) => {
                                self.domains.push((d, flags));
                            }
                            MatcherPattern::Wildcard(pat)
                            | MatcherPattern::Keyword(pat)
                            | MatcherPattern::SuffixWildcard(pat) => {
                                if !pushed_raw_extra {
                                    self.extra_rules.push((trimmed.to_owned(), is_user));
                                    pushed_raw_extra = true;
                                }
                                self.push_http_pattern(
                                    pat,
                                    false,
                                    rule.kind == RuleKind::Allow,
                                    rule.modifiers.important,
                                    None,
                                    RuleTypeFlags::URL_BLOCK,
                                    ResourceTypeFlags::ALL,
                                );
                            }
                            MatcherPattern::Regex(pat) => {
                                if !pushed_raw_extra {
                                    self.extra_rules.push((trimmed.to_owned(), is_user));
                                    pushed_raw_extra = true;
                                }
                                self.push_http_pattern(
                                    format!("/{pat}/"),
                                    true,
                                    rule.kind == RuleKind::Allow,
                                    rule.modifiers.important,
                                    None,
                                    RuleTypeFlags::URL_BLOCK,
                                    ResourceTypeFlags::ALL,
                                );
                            }
                        }
                    }
                    continue;
                }
                ParseLineResult::Comment => continue,
                ParseLineResult::HttpPath(_)
                | ParseLineResult::Cosmetic(_)
                | ParseLineResult::Skipped => {}
            }

            // 2. Full HTTP / `$network` / extended cosmetic / scriptlet path.
            match parse_full_rule_line(trimmed) {
                FullParseResult::Comment | FullParseResult::Skipped => {}
                FullParseResult::NetworkIp(net_rule) => {
                    let mut flags: u8 = 0;
                    if net_rule.is_exception {
                        flags |= NET_FLAG_ALLOW;
                    }
                    if net_rule.important {
                        flags |= NET_FLAG_IMPORTANT;
                    }
                    if net_rule.port.is_some() {
                        flags |= NET_FLAG_HAS_PORT;
                    }
                    if !net_rule.apps.is_empty() || !net_rule.excluded_apps.is_empty() {
                        flags |= NET_FLAG_HAS_APP;
                        self.extra_rules.push((trimmed.to_owned(), is_user));
                    }
                    match net_rule.cidr {
                        IpNet::V4(v4) => {
                            self.net4
                                .push((v4.network(), v4.prefix_len(), net_rule.port, flags));
                        }
                        IpNet::V6(v6) => {
                            self.net6
                                .push((v6.network(), v6.prefix_len(), net_rule.port, flags));
                        }
                    }
                }
                FullParseResult::HttpUrl(http) => {
                    // Preserve the exact full HTTP rule line (including `$redirect`, `$removeparam`,
                    // `$csp`, `$replace`, `$domain`, `$app`, `$badfilter`, `$stealth`, etc.).
                    self.extra_rules.push((trimmed.to_owned(), is_user));
                    if http.badfilter {
                        continue;
                    }
                    self.push_http_pattern(
                        http.pattern,
                        http.is_regex,
                        http.is_exception,
                        http.important,
                        http.third_party,
                        http.rule_types,
                        http.resources,
                    );
                }
                FullParseResult::Cosmetic(c) => {
                    // Preserve cosmetic, extended CSS, CSS inject, HTML filter, and scriptlet rules verbatim.
                    let _ = matches!(
                        c.kind,
                        ExtendedCosmeticKind::StandardCss
                            | ExtendedCosmeticKind::ExtendedCss
                            | ExtendedCosmeticKind::CssInject
                            | ExtendedCosmeticKind::HtmlFilter
                            | ExtendedCosmeticKind::Scriptlet
                    );
                    self.extra_rules.push((trimmed.to_owned(), is_user));
                    self.cosmetic_count += 1;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_http_pattern(
        &mut self,
        pattern: String,
        is_regex: bool,
        is_allow: bool,
        important: bool,
        third_party: Option<bool>,
        rule_types: RuleTypeFlags,
        resources: ResourceTypeFlags,
    ) {
        let mut flags: u16 = 0;
        if is_allow {
            flags |= HTTP_FLAG_ALLOW;
        }
        if important {
            flags |= HTTP_FLAG_IMPORTANT;
        }
        if is_regex {
            flags |= HTTP_FLAG_REGEX;
        }
        match third_party {
            Some(true) => flags |= HTTP_FLAG_THIRD_PARTY,
            Some(false) => flags |= HTTP_FLAG_FIRST_PARTY,
            None => {}
        }
        let tokens = extract_pattern_tokens(&pattern, is_regex);
        self.http_rules.push(StagedHttpSnapRule {
            rule_types,
            resources,
            flags,
            pattern,
            tokens,
        });
    }

    /// Serializes all staged rules into a BLAKE3-verified flat binary buffer.
    #[must_use]
    pub fn build_bytes(mut self) -> Vec<u8> {
        // Deduplicate & sort strings into a compact flat pool.
        let mut string_pool = Vec::<u8>::new();
        let mut pool_index: FxHashMap<String, (u32, u16)> = FxHashMap::default();
        let mut intern = |s: &str| -> (u32, u16) {
            if let Some(&loc) = pool_index.get(s) {
                return loc;
            }
            let capped = if s.len() > u16::MAX as usize {
                &s[..u16::MAX as usize]
            } else {
                s
            };
            let off = u32::try_from(string_pool.len()).unwrap_or(u32::MAX);
            let len = u16::try_from(capped.len()).unwrap_or(u16::MAX);
            string_pool.extend_from_slice(capped.as_bytes());
            pool_index.insert(capped.to_owned(), (off, len));
            (off, len)
        };

        // 1. Deduplicate and sort domain records by (hash, flags).
        self.domains.sort_unstable();
        self.domains.dedup();
        let mut domain_entries: Vec<(u64, u32, u16, u16)> = Vec::with_capacity(self.domains.len());
        for (dom, flags) in &self.domains {
            let hash = fnv1a_64(dom.as_bytes());
            let (off, len) = intern(dom);
            domain_entries.push((hash, off, len, *flags));
        }
        domain_entries.sort_unstable_by_key(|&(h, off, len, f)| (h, f, off, len));

        // 2. Build HTTP rule records + token inverted index.
        let mut http_records: Vec<(u32, u16, u16, u32, u16)> =
            Vec::with_capacity(self.http_rules.len());
        let mut token_map: FxHashMap<u64, Vec<u32>> = FxHashMap::default();
        for (idx, rule) in self.http_rules.iter().enumerate() {
            let rule_id = u32::try_from(idx).unwrap_or(u32::MAX);
            let (off, len) = intern(&rule.pattern);
            http_records.push((
                rule.rule_types.bits(),
                rule.resources.bits(),
                rule.flags,
                off,
                len,
            ));
            if rule.tokens.is_empty() {
                token_map.entry(0).or_default().push(rule_id);
            } else {
                // Index by the most selective (first) token for compact posting lists.
                let mut seen = FxHashSet::default();
                for &tok in rule.tokens.iter().take(2) {
                    if seen.insert(tok) {
                        token_map.entry(tok).or_default().push(rule_id);
                    }
                }
            }
        }

        let mut token_entries: Vec<(u64, u32, u32)> = Vec::with_capacity(token_map.len());
        let mut postings: Vec<u32> = Vec::new();
        let mut sorted_tokens: Vec<(u64, Vec<u32>)> = token_map.into_iter().collect();
        sorted_tokens.sort_unstable_by_key(|(h, _)| *h);
        for (tok_hash, mut ids) in sorted_tokens {
            ids.sort_unstable();
            ids.dedup();
            let off = u32::try_from(postings.len()).unwrap_or(u32::MAX);
            let len = u32::try_from(ids.len()).unwrap_or(u32::MAX);
            postings.extend_from_slice(&ids);
            token_entries.push((tok_hash, off, len));
        }

        // Compute section offsets inside payload (immediately after 48-byte directory).
        let domains_off = DIRECTORY_LEN;
        let domains_count = domain_entries.len();
        let net4_off = domains_off + domains_count * DOMAIN_RECORD_LEN;
        let net4_count = self.net4.len();
        let net6_off = net4_off + net4_count * NET4_RECORD_LEN;
        let net6_count = self.net6.len();
        let http_off = net6_off + net6_count * NET6_RECORD_LEN;
        let http_count = http_records.len();
        let tokens_off = http_off + http_count * HTTP_RECORD_LEN;
        let tokens_count = token_entries.len();
        let postings_off = tokens_off + tokens_count * TOKEN_RECORD_LEN;
        let postings_count = postings.len();
        let pool_off = postings_off + postings_count * 4;
        let payload_len = pool_off + string_pool.len();

        let mut payload = Vec::with_capacity(payload_len);
        let dir_fields: [u32; 12] = [
            u32::try_from(domains_off).unwrap_or(0),
            u32::try_from(domains_count).unwrap_or(0),
            u32::try_from(net4_off).unwrap_or(0),
            u32::try_from(net4_count).unwrap_or(0),
            u32::try_from(net6_off).unwrap_or(0),
            u32::try_from(net6_count).unwrap_or(0),
            u32::try_from(http_off).unwrap_or(0),
            u32::try_from(http_count).unwrap_or(0),
            u32::try_from(tokens_off).unwrap_or(0),
            u32::try_from(tokens_count).unwrap_or(0),
            u32::try_from(postings_off).unwrap_or(0),
            u32::try_from(pool_off).unwrap_or(0),
        ];
        for f in dir_fields {
            payload.extend_from_slice(&f.to_le_bytes());
        }

        for (hash, off, len, flags) in domain_entries {
            payload.extend_from_slice(&hash.to_le_bytes());
            payload.extend_from_slice(&off.to_le_bytes());
            payload.extend_from_slice(&len.to_le_bytes());
            payload.extend_from_slice(&flags.to_le_bytes());
        }

        for (addr, prefix, port, flags) in &self.net4 {
            payload.extend_from_slice(&addr.octets());
            payload.push(*prefix);
            payload.push(*flags);
            payload.extend_from_slice(&port.unwrap_or(0).to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
        }

        for (addr, prefix, port, flags) in &self.net6 {
            payload.extend_from_slice(&addr.octets());
            payload.push(*prefix);
            payload.push(*flags);
            payload.extend_from_slice(&port.unwrap_or(0).to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
        }

        for (rule_types, resources, flags, off, len) in http_records {
            payload.extend_from_slice(&rule_types.to_le_bytes());
            payload.extend_from_slice(&resources.to_le_bytes());
            payload.extend_from_slice(&flags.to_le_bytes());
            payload.extend_from_slice(&off.to_le_bytes());
            payload.extend_from_slice(&len.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
        }

        for (tok_hash, post_off, post_len) in token_entries {
            payload.extend_from_slice(&tok_hash.to_le_bytes());
            payload.extend_from_slice(&post_off.to_le_bytes());
            payload.extend_from_slice(&post_len.to_le_bytes());
        }

        for id in postings {
            payload.extend_from_slice(&id.to_le_bytes());
        }

        payload.extend_from_slice(&string_pool);

        // Optional trailing raw extra-rules section preserving full HTTP modifiers, cosmetics,
        // scriptlets, HTML filters, `$app=` network rules, and complex DNS modifiers.
        let mut header_flags: u32 = 0;
        let mut seen_extra: FxHashSet<(String, bool)> = FxHashSet::default();
        let mut deduped_extra: Vec<(String, bool)> = Vec::new();
        for item in self.extra_rules {
            if seen_extra.insert(item.clone()) {
                deduped_extra.push(item);
            }
        }
        if !deduped_extra.is_empty() {
            header_flags |= SNAPSHOT_FLAG_HAS_EXTRA_RULES;
            let extra_off = payload.len();
            let extra_count = deduped_extra.len();
            for (line, is_user) in &deduped_extra {
                payload.push(u8::from(*is_user));
                payload.extend_from_slice(
                    &u32::try_from(line.len()).unwrap_or(u32::MAX).to_le_bytes(),
                );
                payload.extend_from_slice(line.as_bytes());
            }
            payload.extend_from_slice(&u32::try_from(extra_off).unwrap_or(u32::MAX).to_le_bytes());
            payload
                .extend_from_slice(&u32::try_from(extra_count).unwrap_or(u32::MAX).to_le_bytes());
            payload.extend_from_slice(EXTRA_RULES_FOOTER_MAGIC);
        }

        let digest = blake3::hash(&payload);
        let total_rules = (domains_count + net4_count + net6_count + http_count) as u64
            + self.cosmetic_count
            + self.extra_dns_only_count;

        let mut out = Vec::with_capacity(SNAPSHOT_HEADER_LEN + payload.len());
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&header_flags.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&total_rules.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(digest.as_bytes());
        out.extend_from_slice(&payload);
        out
    }
}

/// Bounded LRU cache for lazy-compiled regex rules referenced from an immutable snapshot.
#[derive(Debug)]
pub struct LazyRegexCache {
    capacity: usize,
    inner: Mutex<RegexLruInner>,
}

#[derive(Debug, Default)]
struct RegexLruInner {
    map: FxHashMap<String, Option<Regex>>,
    order: VecDeque<String>,
}

impl Default for LazyRegexCache {
    fn default() -> Self {
        Self::new(DEFAULT_REGEX_LRU_CAPACITY)
    }
}

impl LazyRegexCache {
    /// Creates a bounded lazy regex cache holding at most `capacity` compiled entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            inner: Mutex::new(RegexLruInner::default()),
        }
    }

    /// Tests whether `haystack` matches the `/regex/` pattern, compiling lazily on first miss.
    #[must_use]
    pub fn is_match(&self, pattern_with_slashes: &str, haystack: &str) -> bool {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(entry) = guard.map.get(pattern_with_slashes) {
            return entry.as_ref().is_some_and(|re| re.is_match(haystack));
        }
        let body = pattern_with_slashes
            .strip_prefix('/')
            .and_then(|s| s.strip_suffix('/'))
            .unwrap_or(pattern_with_slashes);
        let compiled = RegexBuilder::new(body)
            .size_limit(MAX_LAZY_REGEX_SIZE_BYTES)
            .build()
            .ok();
        let matched = compiled.as_ref().is_some_and(|re| re.is_match(haystack));

        if guard.order.len() >= self.capacity
            && let Some(oldest) = guard.order.pop_front()
        {
            guard.map.remove(&oldest);
        }
        let key = pattern_with_slashes.to_owned();
        guard.order.push_back(key.clone());
        guard.map.insert(key, compiled);
        matched
    }
}

/// Zero-copy read-only view over a verified binary snapshot slice (memory buffer or `mmap`).
#[derive(Debug, Clone, Copy)]
pub struct RuleSnapshotView<'a> {
    header_version: u32,
    generation: u64,
    total_rule_count: u64,
    blake3_digest: [u8; 32],
    payload: &'a [u8],
    domains_off: usize,
    domains_count: usize,
    net4_off: usize,
    net4_count: usize,
    net6_off: usize,
    net6_count: usize,
    http_off: usize,
    http_count: usize,
    tokens_off: usize,
    tokens_count: usize,
    postings_off: usize,
    pool_off: usize,
    pool_end: usize,
    has_extra_rules: bool,
    extra_off: usize,
    extra_end: usize,
    extra_count: usize,
}

impl<'a> RuleSnapshotView<'a> {
    /// Verifies header magic, format version, section bounds, and full BLAKE3 payload digest.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] if the buffer is truncated, malformed, or fails BLAKE3 verification.
    pub fn open(bytes: &'a [u8]) -> Result<Self, SnapshotError> {
        Self::open_inner(bytes, true)
    }

    fn open_preverified(bytes: &'a [u8]) -> Result<Self, SnapshotError> {
        Self::open_inner(bytes, false)
    }

    fn open_inner(bytes: &'a [u8], verify_digest: bool) -> Result<Self, SnapshotError> {
        if bytes.len() < SNAPSHOT_HEADER_LEN {
            return Err(SnapshotError::Truncated {
                expected: SNAPSHOT_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        if &bytes[0..8] != SNAPSHOT_MAGIC {
            return Err(SnapshotError::InvalidMagic);
        }
        let version = read_u32_le(bytes, 8);
        if version != SNAPSHOT_FORMAT_VERSION {
            return Err(SnapshotError::UnsupportedVersion(version));
        }
        let header_flags = read_u32_le(bytes, 12);
        let generation = read_u64_le(bytes, 16);
        let total_rule_count = read_u64_le(bytes, 24);
        let payload_len = usize::try_from(read_u64_le(bytes, 32))
            .map_err(|_| SnapshotError::CorruptLayout("payload length overflow"))?;
        let mut expected_digest = [0u8; 32];
        expected_digest.copy_from_slice(&bytes[40..72]);

        let total_expected = SNAPSHOT_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(SnapshotError::CorruptLayout("header+payload overflow"))?;
        if bytes.len() < total_expected {
            return Err(SnapshotError::Truncated {
                expected: total_expected,
                actual: bytes.len(),
            });
        }

        let payload = &bytes[SNAPSHOT_HEADER_LEN..total_expected];
        if verify_digest {
            let actual_digest = blake3::hash(payload);
            if actual_digest.as_bytes() != &expected_digest {
                return Err(SnapshotError::IntegrityMismatch);
            }
        }

        if payload.len() < DIRECTORY_LEN {
            return Err(SnapshotError::CorruptLayout("missing directory"));
        }

        let domains_off = read_u32_le(payload, 0) as usize;
        let domains_count = read_u32_le(payload, 4) as usize;
        let net4_off = read_u32_le(payload, 8) as usize;
        let net4_count = read_u32_le(payload, 12) as usize;
        let net6_off = read_u32_le(payload, 16) as usize;
        let net6_count = read_u32_le(payload, 20) as usize;
        let http_off = read_u32_le(payload, 24) as usize;
        let http_count = read_u32_le(payload, 28) as usize;
        let tokens_off = read_u32_le(payload, 32) as usize;
        let tokens_count = read_u32_le(payload, 36) as usize;
        let postings_off = read_u32_le(payload, 40) as usize;
        let pool_off = read_u32_le(payload, 44) as usize;

        check_range(payload.len(), domains_off, domains_count, DOMAIN_RECORD_LEN)?;
        check_range(payload.len(), net4_off, net4_count, NET4_RECORD_LEN)?;
        check_range(payload.len(), net6_off, net6_count, NET6_RECORD_LEN)?;
        check_range(payload.len(), http_off, http_count, HTTP_RECORD_LEN)?;
        check_range(payload.len(), tokens_off, tokens_count, TOKEN_RECORD_LEN)?;
        if postings_off > pool_off || pool_off > payload.len() {
            return Err(SnapshotError::CorruptLayout(
                "invalid postings/pool offsets",
            ));
        }

        let has_extra_rules = (header_flags & SNAPSHOT_FLAG_HAS_EXTRA_RULES) != 0;
        let (pool_end, extra_off, extra_end, extra_count) = if has_extra_rules {
            if payload.len() < pool_off.saturating_add(EXTRA_RULES_FOOTER_LEN) {
                return Err(SnapshotError::CorruptLayout("truncated extra rules footer"));
            }
            let footer_off = payload.len() - EXTRA_RULES_FOOTER_LEN;
            if &payload[footer_off + 8..footer_off + 12] != EXTRA_RULES_FOOTER_MAGIC {
                return Err(SnapshotError::CorruptLayout(
                    "invalid extra rules footer magic",
                ));
            }
            let e_off = read_u32_le(payload, footer_off) as usize;
            let e_count = read_u32_le(payload, footer_off + 4) as usize;
            if e_off < pool_off || e_off > footer_off {
                return Err(SnapshotError::CorruptLayout(
                    "extra rules offset out of bounds",
                ));
            }
            // Validate every extra rule record boundary and UTF-8 integrity upfront.
            let mut cursor = e_off;
            for _ in 0..e_count {
                if cursor.saturating_add(5) > footer_off {
                    return Err(SnapshotError::CorruptLayout("truncated extra rule header"));
                }
                let line_len = read_u32_le(payload, cursor + 1) as usize;
                let line_start = cursor + 5;
                let line_end = line_start
                    .checked_add(line_len)
                    .ok_or(SnapshotError::CorruptLayout("extra rule length overflow"))?;
                if line_end > footer_off {
                    return Err(SnapshotError::CorruptLayout(
                        "extra rule body out of bounds",
                    ));
                }
                if std::str::from_utf8(&payload[line_start..line_end]).is_err() {
                    return Err(SnapshotError::CorruptLayout("non-UTF-8 extra rule"));
                }
                cursor = line_end;
            }
            (e_off, e_off, footer_off, e_count)
        } else {
            (payload.len(), payload.len(), payload.len(), 0)
        };

        Ok(Self {
            header_version: version,
            generation,
            total_rule_count,
            blake3_digest: expected_digest,
            payload,
            domains_off,
            domains_count,
            net4_off,
            net4_count,
            net6_off,
            net6_count,
            http_off,
            http_count,
            tokens_off,
            tokens_count,
            postings_off,
            pool_off,
            pool_end,
            has_extra_rules,
            extra_off,
            extra_end,
            extra_count,
        })
    }

    /// Returns parsed snapshot header metadata.
    #[must_use]
    pub const fn header(&self) -> SnapshotHeader {
        SnapshotHeader {
            version: self.header_version,
            generation: self.generation,
            total_rule_count: self.total_rule_count,
            payload_len: self.payload.len() as u64,
            blake3_digest: self.blake3_digest,
        }
    }

    /// Evaluates a domain against exact and suffix rules directly over the flat binary slice.
    #[must_use]
    pub fn evaluate_domain(&self, raw_domain: &str) -> SnapshotVerdict {
        let Some(domain) = normalize_domain(raw_domain) else {
            return SnapshotVerdict::NoMatch;
        };
        if self.domains_count == 0 {
            return SnapshotVerdict::NoMatch;
        }

        let mut best_rank: u8 = 0;
        let mut best_verdict = SnapshotVerdict::NoMatch;

        // Walk the full domain and every parent suffix (e.g. `a.b.example.test`, `b.example.test`, `example.test`).
        let mut candidate: &str = &domain;
        let mut is_exact_query = true;
        loop {
            let hash = fnv1a_64(candidate.as_bytes());
            self.visit_domain_hash(hash, |stored_dom, flags| {
                let is_exact_rule = (flags & DOMAIN_FLAG_EXACT) != 0;
                if is_exact_rule && !is_exact_query {
                    return;
                }
                if stored_dom != candidate {
                    return;
                }
                let is_allow = (flags & DOMAIN_FLAG_ALLOW) != 0;
                let important = (flags & DOMAIN_FLAG_IMPORTANT) != 0;
                let is_user = (flags & DOMAIN_FLAG_USER) != 0;
                let rank = match (important, is_user, is_allow) {
                    (true, _, true) => 6,
                    (true, _, false) => 5,
                    (false, true, true) => 4,
                    (false, true, false) => 3,
                    (false, false, true) => 2,
                    (false, false, false) => 1,
                };
                if rank > best_rank {
                    best_rank = rank;
                    best_verdict = if is_allow {
                        SnapshotVerdict::Allowed { important }
                    } else {
                        SnapshotVerdict::Blocked { important }
                    };
                }
            });

            match candidate.find('.') {
                Some(dot) => {
                    candidate = &candidate[dot + 1..];
                    is_exact_query = false;
                }
                None => break,
            }
        }

        best_verdict
    }

    /// Evaluates a remote `(ip, port)` directly against the flat `$network` CIDR table.
    #[must_use]
    pub fn evaluate_network_ip(&self, ip: IpAddr, port: u16) -> SnapshotVerdict {
        let mut best_rank: u8 = 0;
        let mut best_verdict = SnapshotVerdict::NoMatch;

        match ip {
            IpAddr::V4(v4) => {
                let target_bits = u32::from(v4);
                for idx in 0..self.net4_count {
                    let base = self.net4_off + idx * NET4_RECORD_LEN;
                    let net_bits = u32::from_be_bytes([
                        self.payload[base],
                        self.payload[base + 1],
                        self.payload[base + 2],
                        self.payload[base + 3],
                    ]);
                    let prefix = self.payload[base + 4];
                    let flags = self.payload[base + 5];
                    let rule_port = read_u16_le(self.payload, base + 6);
                    if (flags & NET_FLAG_HAS_PORT) != 0 && rule_port != port {
                        continue;
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
                    };
                    if (target_bits & mask) == (net_bits & mask) {
                        update_net_verdict(flags, &mut best_rank, &mut best_verdict);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let target_bits = u128::from(v6);
                for idx in 0..self.net6_count {
                    let base = self.net6_off + idx * NET6_RECORD_LEN;
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&self.payload[base..base + 16]);
                    let net_bits = u128::from_be_bytes(octets);
                    let prefix = self.payload[base + 16];
                    let flags = self.payload[base + 17];
                    let rule_port = read_u16_le(self.payload, base + 18);
                    if (flags & NET_FLAG_HAS_PORT) != 0 && rule_port != port {
                        continue;
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
                    };
                    if (target_bits & mask) == (net_bits & mask) {
                        update_net_verdict(flags, &mut best_rank, &mut best_verdict);
                    }
                }
            }
        }

        best_verdict
    }

    /// Evaluates a full URL against token-indexed HTTP rules with lazy regex compilation.
    #[must_use]
    pub fn evaluate_http_url(
        &self,
        url: &str,
        resource: ResourceTypeFlags,
        third_party: bool,
        regex_cache: &LazyRegexCache,
    ) -> SnapshotVerdict {
        if self.http_count == 0 {
            return SnapshotVerdict::NoMatch;
        }
        let lower_url = url.to_ascii_lowercase();
        let mut token_hashes = extract_url_tokens(&lower_url);
        token_hashes.push(0); // Always inspect unindexed fallback bucket (e.g. short regexes).
        token_hashes.sort_unstable();
        token_hashes.dedup();

        let mut best_rank: u8 = 0;
        let mut best_verdict = SnapshotVerdict::NoMatch;

        for tok in token_hashes {
            self.visit_token_postings(tok, |rule_id| {
                let idx = rule_id as usize;
                if idx >= self.http_count {
                    return;
                }
                let base = self.http_off + idx * HTTP_RECORD_LEN;
                let rule_types = RuleTypeFlags::from_bits(read_u32_le(self.payload, base));
                if !rule_types.intersects(RuleTypeFlags::URL_BLOCK.union(RuleTypeFlags::WHITELIST))
                {
                    return;
                }
                let res_mask = ResourceTypeFlags::from_bits(read_u16_le(self.payload, base + 4));
                if !resource.is_empty() && !res_mask.intersects(resource) {
                    return;
                }
                let flags = read_u16_le(self.payload, base + 6);
                if (flags & HTTP_FLAG_THIRD_PARTY) != 0 && !third_party {
                    return;
                }
                if (flags & HTTP_FLAG_FIRST_PARTY) != 0 && third_party {
                    return;
                }
                let pat_off = read_u32_le(self.payload, base + 8) as usize;
                let pat_len = read_u16_le(self.payload, base + 12) as usize;
                let Some(pattern) = self.read_pool_str(pat_off, pat_len) else {
                    return;
                };

                let matched = if (flags & HTTP_FLAG_REGEX) != 0 {
                    regex_cache.is_match(pattern, &lower_url)
                } else {
                    simple_url_pattern_match(pattern, &lower_url)
                };
                if !matched {
                    return;
                }

                let is_allow = (flags & HTTP_FLAG_ALLOW) != 0;
                let important = (flags & HTTP_FLAG_IMPORTANT) != 0;
                let rank = match (important, is_allow) {
                    (true, true) => 4,
                    (true, false) => 3,
                    (false, true) => 2,
                    (false, false) => 1,
                };
                if rank > best_rank {
                    best_rank = rank;
                    best_verdict = if is_allow {
                        SnapshotVerdict::Allowed { important }
                    } else {
                        SnapshotVerdict::Blocked { important }
                    };
                }
            });
        }

        best_verdict
    }

    fn visit_domain_hash(&self, target_hash: u64, mut f: impl FnMut(&str, u16)) {
        // Binary search for lower bound of `target_hash`.
        let mut lo = 0usize;
        let mut hi = self.domains_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let h = read_u64_le(self.payload, self.domains_off + mid * DOMAIN_RECORD_LEN);
            if h < target_hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut i = lo;
        while i < self.domains_count {
            let base = self.domains_off + i * DOMAIN_RECORD_LEN;
            let h = read_u64_le(self.payload, base);
            if h != target_hash {
                break;
            }
            let off = read_u32_le(self.payload, base + 8) as usize;
            let len = read_u16_le(self.payload, base + 12) as usize;
            let flags = read_u16_le(self.payload, base + 14);
            if let Some(s) = self.read_pool_str(off, len) {
                f(s, flags);
            }
            i += 1;
        }
    }

    fn visit_token_postings(&self, token_hash: u64, mut f: impl FnMut(u32)) {
        let mut lo = 0usize;
        let mut hi = self.tokens_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let h = read_u64_le(self.payload, self.tokens_off + mid * TOKEN_RECORD_LEN);
            match h.cmp(&token_hash) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let base = self.tokens_off + mid * TOKEN_RECORD_LEN;
                    let post_off = read_u32_le(self.payload, base + 8) as usize;
                    let post_len = read_u32_le(self.payload, base + 12) as usize;
                    for j in 0..post_len {
                        let byte_off = self.postings_off + (post_off + j) * 4;
                        if byte_off + 4 <= self.pool_off {
                            f(read_u32_le(self.payload, byte_off));
                        }
                    }
                    return;
                }
            }
        }
    }

    fn read_pool_str(&self, off: usize, len: usize) -> Option<&'a str> {
        let start = self.pool_off.checked_add(off)?;
        let end = start.checked_add(len)?;
        if end > self.pool_end {
            return None;
        }
        std::str::from_utf8(&self.payload[start..end]).ok()
    }

    /// Reconstructs subscription and user rule texts (`(subscription_rules, user_rules)`) from
    /// this verified immutable snapshot with full DNS, HTTP modifier, `$network`, cosmetic,
    /// HTML filter, and scriptlet fidelity so live [`FilterEngine`] and `HttpRuleIndex` instances
    /// can be rebuilt cleanly on boot and hot-reload.
    #[must_use]
    pub fn reconstruct_rule_texts(&self) -> (String, String) {
        use std::fmt::Write as _;

        let mut sub_rules = String::new();
        let mut user_rules = String::new();

        // 1. Domain rules (exact/suffix/hosts/allow/important/user).
        for idx in 0..self.domains_count {
            let base = self.domains_off + idx * DOMAIN_RECORD_LEN;
            let off = read_u32_le(self.payload, base + 8) as usize;
            let len = read_u16_le(self.payload, base + 12) as usize;
            let flags = read_u16_le(self.payload, base + 14);
            let Some(domain) = self.read_pool_str(off, len) else {
                continue;
            };
            let is_allow = (flags & DOMAIN_FLAG_ALLOW) != 0;
            let important = (flags & DOMAIN_FLAG_IMPORTANT) != 0;
            let is_exact = (flags & DOMAIN_FLAG_EXACT) != 0;
            let is_user = (flags & DOMAIN_FLAG_USER) != 0;
            let is_hosts = (flags & DOMAIN_FLAG_HOSTS) != 0;
            let target = if is_user {
                &mut user_rules
            } else {
                &mut sub_rules
            };

            if is_hosts && !is_allow && !important && is_exact {
                let _ = writeln!(target, "0.0.0.0 {domain}");
            } else {
                let allow_prefix = if is_allow { "@@" } else { "" };
                let anchor = if is_exact { "|" } else { "||" };
                let imp_suffix = if important { "$important" } else { "" };
                let _ = writeln!(target, "{allow_prefix}{anchor}{domain}^{imp_suffix}");
            }
        }

        // 2. `$network` IPv4 rules (rules with `$app=` are emitted verbatim from extra_rules).
        for idx in 0..self.net4_count {
            let base = self.net4_off + idx * NET4_RECORD_LEN;
            let addr = Ipv4Addr::new(
                self.payload[base],
                self.payload[base + 1],
                self.payload[base + 2],
                self.payload[base + 3],
            );
            let prefix = self.payload[base + 4];
            let flags = self.payload[base + 5];
            if (flags & NET_FLAG_HAS_APP) != 0 && self.has_extra_rules {
                continue;
            }
            let rule_port = read_u16_le(self.payload, base + 6);
            let allow_prefix = if (flags & NET_FLAG_ALLOW) != 0 {
                "@@"
            } else {
                ""
            };
            let imp_suffix = if (flags & NET_FLAG_IMPORTANT) != 0 {
                ",important"
            } else {
                ""
            };
            if (flags & NET_FLAG_HAS_PORT) != 0 {
                if prefix == 32 {
                    let _ = writeln!(
                        sub_rules,
                        "{allow_prefix}{addr}:{rule_port}$network{imp_suffix}"
                    );
                } else {
                    let _ = writeln!(
                        sub_rules,
                        "{allow_prefix}{addr}/{prefix}:{rule_port}$network{imp_suffix}"
                    );
                }
            } else if prefix == 32 {
                let _ = writeln!(sub_rules, "{allow_prefix}{addr}$network{imp_suffix}");
            } else {
                let _ = writeln!(
                    sub_rules,
                    "{allow_prefix}{addr}/{prefix}$network{imp_suffix}"
                );
            }
        }

        // 3. `$network` IPv6 rules.
        for idx in 0..self.net6_count {
            let base = self.net6_off + idx * NET6_RECORD_LEN;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&self.payload[base..base + 16]);
            let addr = Ipv6Addr::from(octets);
            let prefix = self.payload[base + 16];
            let flags = self.payload[base + 17];
            if (flags & NET_FLAG_HAS_APP) != 0 && self.has_extra_rules {
                continue;
            }
            let rule_port = read_u16_le(self.payload, base + 18);
            let allow_prefix = if (flags & NET_FLAG_ALLOW) != 0 {
                "@@"
            } else {
                ""
            };
            let imp_suffix = if (flags & NET_FLAG_IMPORTANT) != 0 {
                ",important"
            } else {
                ""
            };
            if (flags & NET_FLAG_HAS_PORT) != 0 {
                if prefix == 128 {
                    let _ = writeln!(
                        sub_rules,
                        "{allow_prefix}[{addr}]:{rule_port}$network{imp_suffix}"
                    );
                } else {
                    let _ = writeln!(
                        sub_rules,
                        "{allow_prefix}{addr}/{prefix}:{rule_port}$network{imp_suffix}"
                    );
                }
            } else if prefix == 128 {
                let _ = writeln!(sub_rules, "{allow_prefix}{addr}$network{imp_suffix}");
            } else {
                let _ = writeln!(
                    sub_rules,
                    "{allow_prefix}{addr}/{prefix}$network{imp_suffix}"
                );
            }
        }

        // 4. Preserved raw HTTP / cosmetic / HTML / scriptlet / complex DNS rules.
        if self.has_extra_rules {
            let mut cursor = self.extra_off;
            for _ in 0..self.extra_count {
                if cursor.saturating_add(5) > self.extra_end {
                    break;
                }
                let is_user = self.payload[cursor] != 0;
                let line_len = read_u32_le(self.payload, cursor + 1) as usize;
                let line_start = cursor + 5;
                let line_end = line_start + line_len;
                if line_end > self.extra_end {
                    break;
                }
                if let Ok(line) = std::str::from_utf8(&self.payload[line_start..line_end]) {
                    let target = if is_user {
                        &mut user_rules
                    } else {
                        &mut sub_rules
                    };
                    let _ = writeln!(target, "{line}");
                }
                cursor = line_end;
            }
        } else {
            // Backwards-compatible fallback for v1 snapshots built without the extra-rules section.
            for idx in 0..self.http_count {
                let base = self.http_off + idx * HTTP_RECORD_LEN;
                let flags = read_u16_le(self.payload, base + 6);
                let pat_off = read_u32_le(self.payload, base + 8) as usize;
                let pat_len = read_u16_le(self.payload, base + 12) as usize;
                let Some(pattern) = self.read_pool_str(pat_off, pat_len) else {
                    continue;
                };
                let allow_prefix = if (flags & HTTP_FLAG_ALLOW) != 0 {
                    "@@"
                } else {
                    ""
                };
                let mut mods = Vec::new();
                if (flags & HTTP_FLAG_IMPORTANT) != 0 {
                    mods.push("important");
                }
                if (flags & HTTP_FLAG_THIRD_PARTY) != 0 {
                    mods.push("third-party");
                } else if (flags & HTTP_FLAG_FIRST_PARTY) != 0 {
                    mods.push("~third-party");
                }
                if mods.is_empty() {
                    let _ = writeln!(sub_rules, "{allow_prefix}{pattern}");
                } else {
                    let _ = writeln!(sub_rules, "{allow_prefix}{pattern}${}", mods.join(","));
                }
            }
        }

        (sub_rules, user_rules)
    }

    /// Reconstructs a live [`FilterEngine`] from all DNS/domain rules stored in this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if building the engine fails.
    pub fn build_filter_engine(&self) -> Result<FilterEngine, FilterError> {
        let (sub_rules, user_rules) = self.reconstruct_rule_texts();
        let mut builder = FilterEngineBuilder::new();
        if !sub_rules.is_empty() {
            builder.add_subscription_list("snapshot", &sub_rules);
        }
        if !user_rules.is_empty() {
            builder.add_user_rules(&user_rules);
        }
        builder.build()
    }
}

/// Owned backing storage for a verified immutable snapshot (in-memory bytes or read-only `mmap`).
pub enum SnapshotBacking {
    Bytes(Vec<u8>),
    #[cfg(not(target_arch = "wasm32"))]
    Mmap(memmap2::Mmap),
}

impl SnapshotBacking {
    /// Returns the underlying immutable byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Bytes(v) => v.as_slice(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Mmap(m) => m.as_ref(),
        }
    }
}

/// Thread-safe handle combining verified snapshot backing with a lazy regex LRU cache.
pub struct OwnedSnapshot {
    backing: SnapshotBacking,
    header: SnapshotHeader,
    regex_cache: LazyRegexCache,
}

impl OwnedSnapshot {
    /// Verifies and wraps an in-memory binary snapshot buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] if magic, version, layout, or BLAKE3 verification fails.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, SnapshotError> {
        let header = RuleSnapshotView::open(&bytes)?.header();
        Ok(Self {
            backing: SnapshotBacking::Bytes(bytes),
            header,
            regex_cache: LazyRegexCache::default(),
        })
    }

    /// Streams, BLAKE3-verifies, atomically persists into `container_dir/rules.<gen>.bin` with
    /// read-only permissions, and `mmap`s the container-owned immutable file.
    ///
    /// This eliminates `SIGBUS`/TOCTOU risks when crossing user-space → root SysExt trust boundaries.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] on integrity mismatch or filesystem errors.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stage_immutable_and_mmap(
        raw_bytes: &[u8],
        container_dir: &std::path::Path,
    ) -> Result<(Self, std::path::PathBuf), SnapshotError> {
        use std::io::Write;

        let header = RuleSnapshotView::open(raw_bytes)?.header();
        std::fs::create_dir_all(container_dir)?;

        let final_path = container_dir.join(format!("rules.{}.bin", header.generation));
        let tmp_path = container_dir.join(format!(
            ".rules.{}.{}.tmp",
            header.generation,
            std::process::id()
        ));

        {
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(raw_bytes)?;
            file.sync_all()?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o444))?;
        }

        std::fs::rename(&tmp_path, &final_path)?;

        let file = std::fs::File::open(&final_path)?;
        // SAFETY: `final_path` resides inside our private container directory, was atomically
        // renamed after `sync_all()`, has read-only (`0444`) permissions, and is never mutated
        // or truncated after creation (generations are strictly append-only filenames).
        let mmap = unsafe { memmap2::Mmap::map(&file)? };

        // Re-verify header & BLAKE3 over the mapped pages.
        let verified_header = RuleSnapshotView::open(&mmap)?.header();
        Ok((
            Self {
                backing: SnapshotBacking::Mmap(mmap),
                header: verified_header,
                regex_cache: LazyRegexCache::default(),
            },
            final_path,
        ))
    }

    /// Returns verified header metadata.
    #[must_use]
    pub const fn header(&self) -> &SnapshotHeader {
        &self.header
    }

    /// Returns a zero-copy O(1) [`RuleSnapshotView`] borrowing this snapshot's pre-verified immutable backing.
    #[must_use]
    pub fn view(&self) -> RuleSnapshotView<'_> {
        // Unwrap is infallible because the backing was verified at construction and is immutable.
        RuleSnapshotView::open_preverified(self.backing.as_slice())
            .expect("verified immutable snapshot backing must remain valid")
    }

    /// Evaluates a domain against this snapshot.
    #[must_use]
    pub fn evaluate_domain(&self, domain: &str) -> SnapshotVerdict {
        self.view().evaluate_domain(domain)
    }

    /// Evaluates a remote `(ip, port)` against this snapshot's `$network` table.
    #[must_use]
    pub fn evaluate_network_ip(&self, ip: IpAddr, port: u16) -> SnapshotVerdict {
        self.view().evaluate_network_ip(ip, port)
    }

    /// Evaluates an HTTP URL using token pre-filtering and bounded lazy regex compilation.
    #[must_use]
    pub fn evaluate_http_url(
        &self,
        url: &str,
        resource: ResourceTypeFlags,
        third_party: bool,
    ) -> SnapshotVerdict {
        self.view()
            .evaluate_http_url(url, resource, third_party, &self.regex_cache)
    }

    /// Reconstructs subscription and user rule texts (`(subscription_rules, user_rules)`) from
    /// this verified immutable snapshot with full DNS, HTTP, `$network`, and cosmetic fidelity.
    #[must_use]
    pub fn reconstruct_rule_texts(&self) -> (String, String) {
        self.view().reconstruct_rule_texts()
    }

    /// Rebuilds a live [`FilterEngine`] from all DNS/domain rules stored in this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if building the engine fails.
    pub fn build_filter_engine(&self) -> Result<FilterEngine, FilterError> {
        self.view().build_filter_engine()
    }
}

fn update_net_verdict(flags: u8, best_rank: &mut u8, best_verdict: &mut SnapshotVerdict) {
    let is_allow = (flags & NET_FLAG_ALLOW) != 0;
    let important = (flags & NET_FLAG_IMPORTANT) != 0;
    let rank = match (important, is_allow) {
        (true, true) => 4,
        (true, false) => 3,
        (false, true) => 2,
        (false, false) => 1,
    };
    if rank > *best_rank {
        *best_rank = rank;
        *best_verdict = if is_allow {
            SnapshotVerdict::Allowed { important }
        } else {
            SnapshotVerdict::Blocked { important }
        };
    }
}

fn simple_url_pattern_match(pattern: &str, lower_url: &str) -> bool {
    let p_lower = pattern.to_ascii_lowercase();
    let trimmed = p_lower.trim_start_matches("||").trim_end_matches('^');
    if trimmed.is_empty() {
        return false;
    }
    if !trimmed.contains('*') {
        return lower_url.contains(trimmed);
    }
    let mut cursor = 0usize;
    for part in trimmed.split('*').filter(|s| !s.is_empty()) {
        match lower_url[cursor..].find(part) {
            Some(pos) => cursor += pos + part.len(),
            None => return false,
        }
    }
    true
}

fn extract_pattern_tokens(pattern: &str, is_regex: bool) -> Vec<u64> {
    if is_regex {
        return Vec::new();
    }
    extract_url_tokens(&pattern.to_ascii_lowercase())
}

fn extract_url_tokens(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        let is_word = b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
        if is_word {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= 3
        {
            let tok = &bytes[s..i];
            if tok != b"http" && tok != b"https" && tok != b"www" {
                out.push(fnv1a_64(tok));
            }
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= 3
    {
        let tok = &bytes[s..];
        if tok != b"http" && tok != b"https" && tok != b"www" {
            out.push(fnv1a_64(tok));
        }
    }
    out
}

fn check_range(
    total: usize,
    offset: usize,
    count: usize,
    stride: usize,
) -> Result<(), SnapshotError> {
    let bytes = count
        .checked_mul(stride)
        .ok_or(SnapshotError::CorruptLayout("section byte size overflow"))?;
    let end = offset
        .checked_add(bytes)
        .ok_or(SnapshotError::CorruptLayout("section end overflow"))?;
    if end > total {
        return Err(SnapshotError::CorruptLayout("section out of bounds"));
    }
    Ok(())
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_verifies_and_evaluates_flat_snapshot_and_detects_tampering() {
        let mut builder = SnapshotBuilder::new(7);
        builder.add_rules_text(
            r#"
||tracker.example.invalid^
@@||safe.tracker.example.invalid^
0.0.0.0 exact-only.example.invalid
194.105.148.87:443$network
2001:db8:cafe::/48$network
||cdn.example.invalid/telemetry/beacon.js$script,third-party
/\/adserver\/v[0-9]+\.js/$script
"#,
            false,
        );
        builder.add_rules_text("||override-block.example.invalid^$important\n", true);

        let bytes = builder.build_bytes();
        let snap = OwnedSnapshot::from_bytes(bytes.clone()).expect("valid snapshot");
        assert_eq!(snap.header().generation, 7);
        assert!(
            snap.evaluate_domain("sub.tracker.example.invalid")
                .is_blocked()
        );
        assert!(
            !snap
                .evaluate_domain("safe.tracker.example.invalid")
                .is_blocked()
        );
        assert!(
            snap.evaluate_domain("exact-only.example.invalid")
                .is_blocked()
        );
        assert!(
            !snap
                .evaluate_domain("sub.exact-only.example.invalid")
                .is_blocked()
        );
        assert!(
            snap.evaluate_network_ip("194.105.148.87".parse().unwrap(), 443)
                .is_blocked()
        );
        assert!(
            !snap
                .evaluate_network_ip("194.105.148.87".parse().unwrap(), 80)
                .is_blocked()
        );
        assert!(
            snap.evaluate_network_ip("2001:db8:cafe::1".parse().unwrap(), 443)
                .is_blocked()
        );
        assert!(
            snap.evaluate_http_url(
                "https://cdn.example.invalid/telemetry/beacon.js",
                ResourceTypeFlags::SCRIPT,
                true,
            )
            .is_blocked()
        );
        assert!(
            !snap
                .evaluate_http_url(
                    "https://cdn.example.invalid/telemetry/beacon.js",
                    ResourceTypeFlags::IMAGE,
                    true,
                )
                .is_blocked()
        );
        assert!(
            snap.evaluate_http_url(
                "https://shop.example.invalid/adserver/v42.js",
                ResourceTypeFlags::SCRIPT,
                false,
            )
            .is_blocked()
        );

        // Tampering a single payload byte must fail BLAKE3 verification.
        let mut tampered = bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(matches!(
            OwnedSnapshot::from_bytes(tampered),
            Err(SnapshotError::IntegrityMismatch)
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn stages_immutable_mmap_snapshot_and_handles_large_ruleset_compactly() {
        let mut builder = SnapshotBuilder::new(12);
        let mut bulk = String::with_capacity(200_000);
        for i in 0..50_000u32 {
            bulk.push_str(&format!("||tracker-{i}.bulk.example.invalid^\n"));
        }
        builder.add_rules_text(&bulk, false);
        let bytes = builder.build_bytes();

        let dir = std::env::temp_dir().join(format!("adshield-snap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (snap, path) =
            OwnedSnapshot::stage_immutable_and_mmap(&bytes, &dir).expect("stage and mmap");
        assert!(path.exists());
        assert_eq!(snap.header().total_rule_count, 50_000);
        assert!(
            snap.evaluate_domain("sub.tracker-49999.bulk.example.invalid")
                .is_blocked()
        );
        assert!(!snap.evaluate_domain("clean.example.invalid").is_blocked());
        // Compactness sanity check: 50,000 rules well under 4 MB serialized.
        assert!(bytes.len() < 4 * 1024 * 1024, "size={}", bytes.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_preserves_full_dns_http_modifier_cosmetic_and_scriptlet_fidelity() {
        let mut builder = SnapshotBuilder::new(9);
        builder.add_rules_text(
            r#"
||dns-blocked.example.test^
0.0.0.0 hosts-blocked.example.test
198.51.100.0/24$network
||shop.example.test/ad.js$redirect=noopjs
||shop.example.test^$removeparam=fbclid
shop.example.test##.promo-banner
shop.example.test#%#//scriptlet('abort-on-property-read', 'adCheck')
"#,
            false,
        );
        builder.add_rules_text("@@||user-allowed.example.test^\n", true);

        let bytes = builder.build_bytes();
        let snap = OwnedSnapshot::from_bytes(bytes.clone()).expect("valid snapshot");
        let (sub_text, user_text) = snap.reconstruct_rule_texts();

        assert!(sub_text.contains("||dns-blocked.example.test^"));
        assert!(sub_text.contains("0.0.0.0 hosts-blocked.example.test"));
        assert!(sub_text.contains("198.51.100.0/24$network"));
        assert!(sub_text.contains("||shop.example.test/ad.js$redirect=noopjs"));
        assert!(sub_text.contains("||shop.example.test^$removeparam=fbclid"));
        assert!(sub_text.contains("shop.example.test##.promo-banner"));
        assert!(
            sub_text
                .contains("shop.example.test#%#//scriptlet('abort-on-property-read', 'adCheck')")
        );
        assert!(user_text.contains("@@||user-allowed.example.test^"));

        let engine = snap.build_filter_engine().expect("rebuild filter engine");
        assert!(
            engine
                .evaluate("sub.dns-blocked.example.test", crate::DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            engine
                .evaluate("hosts-blocked.example.test", crate::DnsRecordType::A)
                .is_blocked()
        );
        assert!(
            !engine
                .evaluate("user-allowed.example.test", crate::DnsRecordType::A)
                .is_blocked()
        );

        // Tampering inside the trailing extra-rules section must still fail BLAKE3 verification.
        let mut tampered = bytes;
        let idx = tampered.len() - 16;
        tampered[idx] ^= 0xAA;
        assert!(matches!(
            OwnedSnapshot::from_bytes(tampered),
            Err(SnapshotError::IntegrityMismatch)
        ));
    }
}
