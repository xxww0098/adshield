//! Filter list metadata, payload validation, and BYOL (Bring Your Own List) subscription helpers.
//!
//! AdShield ships with **zero built-in blocklist rules** compiled into the binary. All filtering
//! rules are loaded exclusively from user-provided `https://` subscription URLs, locally imported
//! rule files, or user-authored custom rules.

use serde::{Deserialize, Serialize};

use crate::rule::{ParseLineResult, parse_rule_line};

/// Maximum remote filter list download payload size (8 MiB) accepted during live refresh
/// to protect mobile memory and reject unexpected large responses.
pub const MAX_SUBSCRIPTION_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Validates a downloaded remote filter subscription payload before compiling or storing it.
///
/// Rejects empty bodies, payloads over [`MAX_SUBSCRIPTION_PAYLOAD_BYTES`] (8 MiB), binary NUL
/// payloads, captive-portal HTML/XML/JSON responses (via `Content-Type` header or body sniffing),
/// and files containing zero parseable filter rules.
///
/// # Errors
///
/// Returns a static diagnostic reason string when the payload is rejected.
pub fn validate_subscription_payload(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<String, &'static str> {
    if body.is_empty() {
        return Err("empty subscription payload");
    }
    if body.len() > MAX_SUBSCRIPTION_PAYLOAD_BYTES {
        return Err("subscription payload exceeds 8 MiB limit");
    }
    if body.contains(&0) {
        return Err("binary payload rejected");
    }
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("text/html")
            || lower.contains("application/xhtml")
            || lower.contains("text/xml")
            || lower.contains("application/xml")
            || lower.contains("application/json")
        {
            return Err("HTML/XML/JSON content-type rejected (possible captive portal)");
        }
    }

    let text = String::from_utf8_lossy(body).into_owned();
    let trimmed_start = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed_start.starts_with('<') || trimmed_start.starts_with('{') {
        return Err("HTML/XML/JSON document rejected (possible captive portal)");
    }

    let has_valid_rule = text.lines().any(|line| {
        match parse_rule_line(line) {
            ParseLineResult::DnsRules(rules) => !rules.is_empty(),
            ParseLineResult::Cosmetic(_) | ParseLineResult::HttpPath(_) => true,
            ParseLineResult::Comment => false,
            ParseLineResult::Skipped => is_advanced_http_filter_rule_line(line),
        }
    });
    if !has_valid_rule {
        return Err("payload contained zero valid filter rules");
    }

    Ok(text)
}

/// Recognizes valid desktop full-HTTP / privacy-parameter / scriptlet / IP rules (e.g.
/// `$removeparam=`, `$network`, `#%#//scriptlet(...)`, `$$`) that the slim mobile DNS parser skips,
/// so pure URL-tracking or IP lists are never falsely rejected as empty payloads.
fn is_advanced_http_filter_rule_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('!')
        || trimmed.starts_with('#') && !trimmed.starts_with("#%#") && !trimmed.starts_with("#$#") && !trimmed.starts_with("#?#")
        || trimmed.starts_with('[')
    {
        return false;
    }
    if trimmed.contains("#%#//scriptlet(")
        || trimmed.contains("#$#")
        || trimmed.contains("#?#")
        || trimmed.contains("$$")
    {
        return true;
    }
    if let Some((_, modifiers)) = trimmed.rsplit_once('$') {
        return modifiers.split(',').any(|m| {
            let key = m.trim().trim_start_matches('~');
            let name = key.split('=').next().unwrap_or("");
            matches!(
                name,
                "removeparam"
                    | "removeheader"
                    | "replace"
                    | "csp"
                    | "cookie"
                    | "redirect"
                    | "redirect-rule"
                    | "network"
                    | "jsonprune"
                    | "xmlprune"
                    | "hls"
                    | "permissions"
                    | "referrerpolicy"
                    | "stealth"
                    | "urltransform"
                    | "dnsrewrite"
            )
        });
    }
    false
}

/// Category of a filter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FilterCategory {
    /// General privacy and domain filter lists.
    General,
    /// Cross-site trackers, analytics telemetry, and first-party CNAME cloaking.
    Privacy,
    /// Malware, phishing, and threat domains.
    Security,
    /// Social media widgets and cross-site tracking beacons.
    Social,
}

impl FilterCategory {
    /// Short display label for UI badges.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Privacy => "Privacy",
            Self::Security => "Security",
            Self::Social => "Social",
        }
    }
}

/// Metadata descriptor for a filter list preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterPreset {
    /// Stable identifier.
    pub id: &'static str,
    /// Human-readable list name.
    pub name: &'static str,
    /// Short description of what the list filters.
    pub description: &'static str,
    /// Optional remote HTTPS download URL.
    pub url: &'static str,
    /// Primary filter category.
    pub category: FilterCategory,
    /// Whether this preset would be enabled by default.
    pub enabled_by_default: bool,
    /// Static rule text (unused in BYOL-only builds).
    pub bundled_rules: &'static str,
}

impl FilterPreset {
    /// Always returns `false`: AdShield ships zero built-in blocklist rules in the binary and
    /// compiles rules strictly from user-supplied HTTPS subscription URLs, local file imports,
    /// and custom user rules.
    #[must_use]
    pub const fn retains_bundled_core(&self) -> bool {
        false
    }
}

/// Built-in filter presets — intentionally empty.
///
/// AdShield operates purely in Bring-Your-Own-List (BYOL) mode with zero hardcoded third-party
/// ad, tracker, or blocklist domains compiled into the binary.
pub const BUILTIN_PRESETS: &[FilterPreset] = &[];

/// Looks up a built-in preset by its identifier (always returns `None` in BYOL mode).
#[must_use]
pub fn preset_by_id(id: &str) -> Option<&'static FilterPreset> {
    BUILTIN_PRESETS.iter().find(|preset| preset.id == id)
}

/// Platform suitability scope for a recommended community open-source filter list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecommendedPlatformScope {
    /// Compact DNS-safe list suitable for iOS (`< 15 MiB` RAM / Safari 150k rules), Android, Web, and Desktop.
    AllPlatforms,
    /// Richer HTTP / `$removeparam` / cosmetic list recommended primarily on Desktop builds.
    DesktopRecommended,
}

/// Pure-metadata entry in the curated open-source filter catalog.
///
/// Contains **zero bundled rules** and is **never auto-enabled or auto-fetched** at startup;
/// users opt in with one tap from the Filters screen, which runs the standard HTTPS BYOL sync flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecommendedListEntry {
    pub id: &'static str,
    pub name: &'static str,
    pub summary_en: &'static str,
    pub summary_zh: &'static str,
    pub url: &'static str,
    pub license: &'static str,
    pub category: FilterCategory,
    pub scope: RecommendedPlatformScope,
}

/// Curated open-source filter catalog (pure HTTPS metadata, 0 bundled rules, 0 auto-enabled).
///
/// Focused on general privacy, telemetry protection, and malware/phishing safety with clear
/// upstream license attribution and platform-appropriate sizing.
pub const RECOMMENDED_LIST_CATALOG: &[RecommendedListEntry] = &[
    RecommendedListEntry {
        id: "rec-hagezi-light",
        name: "HaGeZi Multi LIGHT (DNS)",
        summary_en: "Lightweight tracker & telemetry DNS list with minimal false positives.",
        summary_zh: "轻量级追踪器与遥测 DNS 防护列表，误杀极低，移动端友好。",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
        license: "GPL-3.0",
        category: FilterCategory::Privacy,
        scope: RecommendedPlatformScope::AllPlatforms,
    },
    RecommendedListEntry {
        id: "rec-oisd-small",
        name: "OISD Small (DNS)",
        summary_en: "Balanced low-breakage DNS privacy & tracker list for mobile and desktop.",
        summary_zh: "兼顾拦截与兼容性的精简 DNS 隐私列表，全平台适用。",
        url: "https://small.oisd.nl/",
        license: "OISD Free",
        category: FilterCategory::General,
        scope: RecommendedPlatformScope::AllPlatforms,
    },
    RecommendedListEntry {
        id: "rec-adguard-dns",
        name: "AdGuard DNS Filter",
        summary_en: "Well-maintained open-source DNS privacy & tracker filter.",
        summary_zh: "维护活跃的开源 DNS 隐私与追踪防护列表。",
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        license: "GPL-3.0",
        category: FilterCategory::Privacy,
        scope: RecommendedPlatformScope::AllPlatforms,
    },
    RecommendedListEntry {
        id: "rec-hagezi-tif-mini",
        name: "HaGeZi Threat Intelligence Mini",
        summary_en: "Compact malware, phishing, scam, and cryptojacking domain protection.",
        summary_zh: "精简版恶意软件、钓鱼诈骗与挖矿域名安全防护列表。",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
        license: "GPL-3.0",
        category: FilterCategory::Security,
        scope: RecommendedPlatformScope::AllPlatforms,
    },
    RecommendedListEntry {
        id: "rec-anti-ad-cn",
        name: "Anti-AD (CN DNS)",
        summary_en: "Community DNS tracker & telemetry filter tuned for Chinese apps and sites.",
        summary_zh: "面向中文应用与站点的社区 DNS 追踪与遥测防护列表。",
        url: "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt",
        license: "GPL-3.0",
        category: FilterCategory::General,
        scope: RecommendedPlatformScope::AllPlatforms,
    },
    RecommendedListEntry {
        id: "rec-adguard-url-tracking",
        name: "AdGuard URL Tracking Filter",
        summary_en: "Strips cross-site tracking query parameters ($removeparam) on desktop HTTP filtering.",
        summary_zh: "桌面端 HTTP 追踪参数（$removeparam）深度清理列表。",
        url: "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_17_TrackParam/filter.txt",
        license: "GPL-3.0",
        category: FilterCategory::Privacy,
        scope: RecommendedPlatformScope::DesktopRecommended,
    },
    RecommendedListEntry {
        id: "rec-easyprivacy",
        name: "EasyPrivacy",
        summary_en: "Comprehensive web tracker, analytics, and telemetry blocking rules for desktop browsers.",
        summary_zh: "桌面浏览器全站追踪器、统计分析与遥测拦截规则列表。",
        url: "https://easylist.to/easylist/easyprivacy.txt",
        license: "GPL-3.0 / CC-BY-SA",
        category: FilterCategory::Privacy,
        scope: RecommendedPlatformScope::DesktopRecommended,
    },
];
