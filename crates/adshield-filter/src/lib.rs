//! `adshield-filter`: High-performance, mobile-memory-friendly DNS and content filter engine.
//!
//! Supports domain-anchor rules, `/etc/hosts` files, plain/wildcard domain lists, and
//! comma-delimited domain rulesets, plus CNAME uncloaking and exporters for iOS Safari
//! Content Blocker JSON and Apple `.mobileconfig` encrypted DNS profiles.

pub mod engine;
pub mod error;
pub mod export;
#[cfg(feature = "full-http")]
pub mod full_rule;
pub mod mihomo;
pub mod mirror;
#[cfg(feature = "full-http")]
pub mod network_rule;
pub mod presets;
pub mod rule;
#[cfg(feature = "full-http")]
pub mod snapshot;
pub mod trie;

#[cfg(feature = "full-http")]
pub use crate::{
    full_rule::{
        ExtendedCosmeticKind, ExtendedCosmeticRule, FullParseResult, HttpFullRule,
        HttpModifierParam, NetworkIpRule, parse_full_rule_line, parse_ip_cidr_and_port,
    },
    network_rule::{NetworkDecision, NetworkRuleEngine},
    snapshot::{
        LazyRegexCache, OwnedSnapshot, RuleSnapshotView, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_MAGIC,
        SnapshotBuilder, SnapshotError, SnapshotHeader, SnapshotVerdict,
    },
};

pub use crate::{
    engine::{
        BlockReason, Decision, EngineStats, FilterEngine, FilterEngineBuilder, ListLoadStats,
        MatchedRule,
    },
    error::FilterError,
    export::{
        IosDnsProfileConfig, IosDnsProtocol, SAFARI_MAX_RULES, export_dns_filter_list,
        export_ios_mobileconfig, export_safari_content_blocker_json,
    },
    mirror::{
        FetchCandidate, GithubMirrorMode, SmartChannelRanker, is_github_subscription_url,
        normalize_custom_mirror_prefix, prioritize_channel, resolve_subscription_fetch_urls,
    },
    presets::{
        BUILTIN_PRESETS, FilterCategory, FilterPreset, MAX_SUBSCRIPTION_PAYLOAD_BYTES,
        RECOMMENDED_LIST_CATALOG, RecommendedListEntry, RecommendedPlatformScope, preset_by_id,
        validate_subscription_payload,
    },
    rule::{
        CosmeticRule, DnsRecordType, HttpPathRule, MatcherPattern, ParseLineResult, ParsedRule,
        RuleFormat, RuleKind, RuleModifiers, RuleOrigin, domain_matches_suffix, normalize_domain,
        parse_rule_line, suffix_wildcard_matches,
    },
};

#[cfg(test)]
mod tests;
