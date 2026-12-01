//! Reactive application state, persistent configuration (`nsh_core::storage::Storage`),
//! and live integration with [`adshield_filter::FilterEngine`] and [`adshield_dns::DnsResolver`].

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::Arc,
};

pub use adshield_dns::{
    BlockMode, DomainHitCount, QueryLogEntry, QueryOutcome, UPSTREAM_PRESETS, UpstreamPreset,
    upstream_preset_by_id,
};
use adshield_dns::{
    CacheStats, DnsResolver, DomainInspection, NetworkUpstream, ResolverConfig, TrafficStats,
};
pub use adshield_filter::export::DNS_EXPORT_WARNING;
use adshield_filter::{
    Decision, DnsRecordType, EngineStats, FetchCandidate, FilterEngine, FilterEngineBuilder,
    IosDnsProfileConfig, IosDnsProtocol, ParseLineResult, SAFARI_MAX_RULES, SmartChannelRanker,
    export_ios_mobileconfig, export_safari_content_blocker_json, is_github_subscription_url,
    normalize_custom_mirror_prefix, normalize_domain, parse_rule_line,
    resolve_subscription_fetch_urls,
};
pub use adshield_filter::{
    GithubMirrorMode, MAX_SUBSCRIPTION_PAYLOAD_BYTES, RecommendedListEntry,
    validate_subscription_payload,
};
pub use adshield_proto::FilteredAppEntry;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use adshield_proxy::HttpRuleIndex;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use adshield_tls::{
    RootCaMaterial, SslExclusionPolicy, TlsMitmEngine, ca::DEFAULT_INTERMEDIATE_CA_TTL,
};
use std::time::Duration;

use nsh_base::{
    AlertDialog, AlertDialogAction, AlertDialogOptions, AlertDialogPresentation, AlertDialogRole,
};
#[cfg(not(target_arch = "wasm32"))]
use nsh_core::file_dialog::{FileFilter, OpenDialog, SaveDialog};
use nsh_core::{
    element::{
        Spawned,
        desktop::{WindowRef, set_launch_at_login},
    },
    host_channel::HostError,
    notifications::{Notification, NotificationPermission},
    platform::{Lifecycle, Os},
    prelude::*,
    share::ShareRequest,
    storage::Storage,
    time::{Instant, now},
};
use serde::{Deserialize, Serialize};

use crate::i18n::{AppLanguage, Lang};
use crate::mobile_platform::{host_call, host_post};

mod activity_feedback;
mod compatibility;
mod filters;
pub(crate) use compatibility::{CompatibilityMode, CompatibilityStatus, MobilePairing};
mod persistence;
mod protection;
mod rules;
mod settings;

use self::activity_feedback::status_toast_duration_ms;
pub use self::activity_feedback::{format_query_log_detail, has_packaged_updater};
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
pub use self::activity_feedback::{is_newer_semver, parse_github_release_version};
pub use self::filters::{
    build_local_import_metadata, can_quick_override_domain, classify_custom_rule,
    derive_subscription_name_from_url, display_url_without_query, domain_matches_important_rule,
    format_user_rule_input, validate_custom_subscription_url,
};
use self::persistence::load_persisted_state;
pub use self::persistence::parse_persisted_state;
#[cfg(any(test, target_os = "android"))]
pub(crate) use self::persistence::safe_subscription_cache_stem;
pub use self::protection::percent_decode_simple;
use self::rules::{SubscriptionPayload, build_subscription_rows, compile_engine};
pub use self::settings::default_upstream_id_for_lang;
use self::settings::default_upstream_id_for_locale;
pub(crate) use self::settings::parse_validated_sdns_stamp;

/// Semantic version compiled into this build (`Cargo.toml`).
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Embedded Apache-2.0 & third-party open-source attribution notice shown in-app.
pub const OPEN_SOURCE_NOTICES_TEXT: &str = include_str!("../../NOTICE");
/// Upstream GitHub repository (`owner/repo`) used by desktop and Android update checks.
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
pub const GITHUB_REPO: &str = "xxww0098/adshield";
/// Required HTTPS URL prefix for verified GitHub release links.
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
const GITHUB_RELEASE_URL_PREFIX: &str = "https://github.com/xxww0098/adshield/";
/// Public GitHub Releases landing page.
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
pub const GITHUB_RELEASES_URL: &str = "https://github.com/xxww0098/adshield/releases/latest";
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
const GITHUB_LATEST_MANIFEST_URL: &str =
    "https://github.com/xxww0098/adshield/releases/latest/download/latest.json";
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
const GITHUB_LATEST_API_URL: &str =
    "https://api.github.com/repos/xxww0098/adshield/releases/latest";

/// Key under which AdShield persists its user configuration in NSH key-value storage.
const STORAGE_KEY: &str = "adshield_state_v1";

/// Top-level bottom navigation tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppTab {
    /// Shield toggle, KPIs, quick domain checker, and platform tunnel status.
    Protection,
    /// User HTTPS/local filter list sources, custom rules, and Safari / encrypted DNS exporters.
    Filters,
    /// Live in-memory DNS query log with search, filtering, and one-tap allow/block actions.
    Activity,
    /// Encrypted upstream DNS, blocking mode, privacy controls, Android app bypass, and theme settings.
    Settings,
}

impl AppTab {
    /// Visual ordinal index used for directional Shared-Axis navigation transitions.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Protection => 0,
            Self::Filters => 1,
            Self::Activity => 2,
            Self::Settings => 3,
        }
    }
}

/// Sub-tabs inside the Filters screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterSubTab {
    /// User-added HTTPS URL filter sources and imported local rule files.
    Subscriptions,
    /// User-defined allow (`@@||...^`) and block (`||...^`) rules.
    CustomRules,
    /// Exporters for Safari Content Blocker JSON and Apple `.mobileconfig` encrypted DNS profiles.
    Export,
}

impl FilterSubTab {
    /// Visual ordinal index used for directional Shared-Axis sub-tab transitions.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Subscriptions => 0,
            Self::CustomRules => 1,
            Self::Export => 2,
        }
    }
}

/// Activity log filter pill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFilter {
    /// Show every query.
    All,
    /// Show only blocked queries (direct + CNAME cloaking).
    Blocked,
    /// Show only allowed queries.
    Allowed,
}

/// Quick-add mode for custom user rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustomRuleMode {
    /// Wrap bare domains as `||domain^`.
    Block,
    /// Wrap bare domains as `@@||domain^`.
    Allow,
}

/// Visual classification of an existing user custom rule for filter list badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustomRuleKind {
    Cosmetic,
    Allow,
    Block,
}

/// Number of rolling telemetry samples rendered in the Protection Shield Activity wave canvas.
pub const TELEMETRY_WAVE_BUCKETS: usize = 20;

/// One rolling traffic bucket (blocked vs. allowed DNS queries) for the telemetry wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TelemetryBucket {
    pub blocked: u64,
    pub allowed: u64,
}

impl TelemetryBucket {
    /// Total DNS queries captured in this bucket.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.blocked + self.allowed
    }
}

/// Fixed-capacity rolling time-series ring buffer for the Protection telemetry canvas.
/// Holds only anonymous aggregate query counts (zero domain names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetryWaveHistory {
    pub buckets: [TelemetryBucket; TELEMETRY_WAVE_BUCKETS],
    pub rev: u64,
}

impl Default for TelemetryWaveHistory {
    fn default() -> Self {
        Self {
            buckets: [TelemetryBucket::default(); TELEMETRY_WAVE_BUCKETS],
            rev: 0,
        }
    }
}

impl TelemetryWaveHistory {
    /// Records a positive traffic delta either by shifting a new rightmost bucket or
    /// accumulating into the active rightmost bucket, and bumps `rev`.
    pub fn record_delta(&mut self, blocked: u64, allowed: u64, start_new_bucket: bool) {
        if blocked == 0 && allowed == 0 {
            return;
        }
        if start_new_bucket {
            self.buckets.copy_within(1.., 0);
            self.buckets[TELEMETRY_WAVE_BUCKETS - 1] = TelemetryBucket { blocked, allowed };
        } else {
            let last = &mut self.buckets[TELEMETRY_WAVE_BUCKETS - 1];
            last.blocked += blocked;
            last.allowed += allowed;
        }
        self.rev = self.rev.wrapping_add(1);
    }

    /// Returns `true` when at least one bucket contains traffic.
    #[must_use]
    pub fn has_activity(&self) -> bool {
        self.buckets.iter().any(|b| b.total() > 0)
    }

    /// Peak single-series bucket value (minimum `1` to prevent division by zero).
    #[must_use]
    pub fn peak(&self) -> u64 {
        self.buckets
            .iter()
            .map(|b| b.blocked.max(b.allowed))
            .max()
            .unwrap_or(1)
            .max(1)
    }
}

/// Tri-state permission/readiness indicator for mobile status notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MobileNotifStatusKind {
    Ready,
    Denied,
    Pending,
}

// Leave room for UTF-16 text and the chooser's other extras in Android's Binder transaction.
pub(crate) const MOBILE_EXPORT_TEXT_LIMIT: usize = nsh_core::share::MAX_TEXT_BYTES / 4;

/// Export format selectable on the Filters -> Export screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// AdGuard-compatible DNS filter list for a user's existing VPN.
    DnsRules,
    /// Apple WebKit Safari Content Blocker JSON.
    SafariJson,
    /// Apple `.mobileconfig` encrypted DNS profile (`NEDNSSettings`).
    IosMobileConfig,
}

impl ExportFormat {
    /// Display title shown in UI tabs and copy confirmation messages.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DnsRules => "DNS Rules",
            Self::SafariJson => "Safari JSON",
            Self::IosMobileConfig => "iOS Profile",
        }
    }

    /// Suggested default filename for native Save File dialogs and Share sheets.
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::DnsRules => "adshield-dns-rules.txt",
            Self::SafariJson => "adshield-safari-blocker.json",
            Self::IosMobileConfig => "adshield-encrypted-dns.mobileconfig",
        }
    }

    /// File extension filter for native Save File dialogs.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::DnsRules => "txt",
            Self::SafariJson => "json",
            Self::IosMobileConfig => "mobileconfig",
        }
    }
}

/// Persisted UI color scheme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppAppearance {
    /// Follow the device OS appearance.
    #[default]
    System,
    /// Force light mode.
    Light,
    /// Force dark mode.
    Dark,
}

impl AppAppearance {
    /// Converts into NSH's [`Appearance`].
    #[must_use]
    pub const fn to_nsh(self) -> Appearance {
        match self {
            Self::System => Appearance::System,
            Self::Light => Appearance::Light,
            Self::Dark => Appearance::Dark,
        }
    }
}

/// Persisted Material You accent seed palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeAccent {
    /// Adaptive pairing: Azure Blue in Light mode, Warm Amber in Dark mode.
    #[default]
    Adaptive,
    /// Cobalt / Azure Blue accent in both light and dark modes.
    Blue,
    /// Warm Tangerine / Amber accent in both light and dark modes.
    Amber,
    /// Emerald Shield accent in both light and dark modes.
    Emerald,
    /// Material You Violet accent in both light and dark modes.
    Violet,
}

impl ThemeAccent {
    /// All selectable accent presets in display order.
    pub const ALL: [Self; 5] = [
        Self::Adaptive,
        Self::Blue,
        Self::Amber,
        Self::Emerald,
        Self::Violet,
    ];

    /// Short display name for Settings swatches.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Adaptive => "Auto",
            Self::Blue => "Blue",
            Self::Amber => "Amber",
            Self::Emerald => "Emerald",
            Self::Violet => "Violet",
        }
    }
}

/// Action attached to an Action or Progress-result toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToastActionKind {
    UndoRemoveUserRule {
        rule: String,
        index: usize,
    },
    UndoRemoveCustomSub {
        row: SubscriptionRow,
        rules_text: Option<String>,
        channel: Option<String>,
        index: usize,
    },
    UndoRemoveBypassApp {
        pkg: String,
        index: usize,
    },
    UndoQuickRule {
        domain: String,
        added_rule: String,
        removed_rules: Vec<(usize, String)>,
    },
    RefreshSubscriptions,
    RetryVpnEnable,
    OpenFilters,
    OpenActivity,
    OpenUrl(String),
}

/// Visual & behavioral category of a top-center toast.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ToastKind {
    /// Confirms a completed user action (done check on soft accent tile, no buttons).
    Status,
    /// Action already performed; holds one follow-up button (e.g. Undo) + countdown ring + close.
    Action {
        action_label: String,
        action: ToastActionKind,
    },
    /// Ongoing work; shows progress ring and morphs in place into result.
    Progress,
    /// Brief post-Undo confirmation (~1.5s) after reverting an action.
    Restored,
}

/// Active top-center toast state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastItem {
    pub id: u64,
    pub content_rev: u64,
    pub message: String,
    pub kind: ToastKind,
    pub duration_ms: u64,
    pub remaining_ms: u64,
    pub exiting: bool,
    pub play_sheen: bool,
}

/// Pending mutating or sensitive `adshield://`, `abp:`, or `sdns://` deep-link action requiring explicit user approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingDeepLink {
    /// Toggle protection active/paused state.
    ToggleProtection { currently_enabled: bool },
    /// Pause active protection.
    PauseProtection,
    /// Resume paused protection.
    ResumeProtection,
    /// Inspect a domain locally in Rule Inspector.
    CheckDomain { domain: String },
    /// Add a validated `https://` remote filter list subscription (from `adshield://add-list` or `abp:subscribe`).
    AddSubscription { name: String, url: String },
    /// Apply a validated `sdns://` DNS Stamp as the active encrypted upstream resolver.
    ApplyDnsStamp { stamp: String, summary: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsentPendingAction {
    StartCompatibility,
    EnableProtection {
        show_toast: bool,
    },
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    StartLocalProxy {
        from_shell: bool,
    },
}

/// User-added remote filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSubscription {
    /// Persisted list identity. Existing identifiers are opaque to readers.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Upstream HTTPS list URL or basename-only `local://<filename>` identifier.
    pub url: String,
    /// Whether this list is active.
    pub enabled: bool,
}

/// Display view-model for a user-added HTTPS URL or local-file filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionRow {
    /// Stable list identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Short description (sanitized HTTPS URL without query string, or local filename).
    pub description: String,
    /// Upstream `https://` URL, or `local://<filename>` for local files.
    pub url: String,
    /// Category badge text (`"URL"` or `"Local"`).
    pub category_label: String,
    /// Whether this list is currently enabled.
    pub enabled: bool,
    /// Whether this is a user-added list (deletable; always `true` in pure BYOL mode).
    pub is_custom: bool,
    /// Compiled DNS rules currently contributed by this list.
    pub rule_count: usize,
    /// Whether live remote rules have been fetched or imported locally during this session.
    pub synced_live: bool,
    /// Active GitHub mirror/CDN channel used for the latest live sync (e.g.
    /// `"ghfast.top"` or `"fastly.jsdelivr.net"`), or `None` when synced direct / imported locally.
    pub synced_via: Option<String>,
}

impl SubscriptionRow {
    /// Returns `true` when this subscription originates from a local imported file (`local://...`).
    #[must_use]
    pub fn is_local_import(&self) -> bool {
        self.url.starts_with("local://")
    }
}

/// Serializable snapshot stored in `nsh_core::storage::Storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    #[serde(
        default,
        deserialize_with = "MobilePairing::restore",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) mobile_pairing: Option<MobilePairing>,
    /// Master protection switch (defaults to `false` until explicit privacy consent is accepted).
    pub protection_enabled: bool,
    /// Whether the user has reviewed and explicitly accepted the on-device privacy & data-handling disclosure.
    #[serde(default)]
    pub privacy_consent_accepted: bool,
    /// Whether the user has completed or skipped the first-run Getting Started checklist on Home.
    #[serde(default)]
    pub onboarding_dismissed: bool,
    /// Blocking wire synthesis mode.
    pub block_mode: BlockMode,
    /// Selected upstream preset ID.
    pub upstream_id: String,
    /// CNAME cloaking protection flag.
    pub cname_uncloaking: bool,
    /// DNS cache flag.
    pub cache_enabled: bool,
    /// Retain recent queried domains in RAM for the Activity tab (`false` = zero domain retention).
    #[serde(default = "default_true")]
    pub query_logging_enabled: bool,
    /// Theme appearance preference.
    pub appearance: AppAppearance,
    /// Material You accent color seed.
    pub accent: ThemeAccent,
    /// Selected UI language (`System` follows OS locale reactively).
    pub language: AppLanguage,
    /// Routing strategy for user-added GitHub-hosted filter subscriptions (`Auto` by default).
    pub github_mirror_mode: GithubMirrorMode,
    /// Optional user-defined HTTPS GitHub mirror prefix (e.g. `https://mirror.example.com`).
    pub custom_github_mirror: String,
    /// Enabled built-in preset IDs.
    pub enabled_presets: Vec<String>,
    /// Built-in preset IDs already known to this persisted snapshot so newly shipped
    /// default-enabled presets activate cleanly on upgrade without overriding explicit opt-outs.
    #[serde(default = "Vec::new")]
    pub known_presets: Vec<String>,
    /// User-added remote subscription URLs.
    pub custom_subscriptions: Vec<CustomSubscription>,
    /// User-defined allow/block filter rules.
    pub user_rules: Vec<String>,
    /// Android package names bypassed from the local VPN tunnel.
    pub bypassed_apps: Vec<String>,
    /// Optional silent protection status notification on mobile (off by default).
    #[serde(default)]
    pub show_status_notification: bool,
    /// Keep mobile filtering running in the background. iOS VPN On-Demand is opt-in.
    pub background_silent_mode: bool,
    /// Whether the user has completed or folded the Home mobile background guidance card.
    #[serde(default)]
    pub mobile_guide_dismissed: bool,
    /// Whether the user manually confirmed "Unrestricted" battery policy on OEM Android ROMs
    /// that do not reflect their setting back to stock `PowerManager.isIgnoringBatteryOptimizations()`.
    #[serde(default)]
    pub battery_unrestricted_confirmed: bool,
    /// Layer 2 opt-in desktop HTTPS MITM filtering switch (strictly `false` by default — zero CA).
    #[serde(default)]
    pub https_mitm_enabled: bool,
    /// Explicit Layer 2 high-risk confirmation before any local personal Root CA may be generated.
    #[serde(default)]
    pub https_mitm_consent_accepted: bool,
    /// Optional HTTP/3 (QUIC) MITM filtering when Layer 2 HTTPS filtering is enabled.
    #[serde(default)]
    pub https_filter_http3: bool,
    /// Strip `ech` SvcParam from HTTPS DNS records when Layer 2 HTTPS filtering is active.
    #[serde(default)]
    pub https_strip_ech: bool,
    /// Transparent, user-editable SSL compatibility exclusion patterns (never an ad blocklist).
    #[serde(default = "default_ssl_exclusions")]
    pub ssl_exclusions: Vec<String>,
    /// Master desktop Stealth Mode privacy toggle (`false` by default).
    #[serde(default)]
    pub stealth_enabled: bool,
    /// Strip URL tracking query parameters (`utm_*`, `fbclid`, etc.) when Stealth Mode is active.
    #[serde(default = "default_true")]
    pub stealth_strip_tracking: bool,
    /// Send `DNT: 1` and `Sec-GPC: 1` headers when Stealth Mode is active.
    #[serde(default = "default_true")]
    pub stealth_dnt_gpc: bool,
    /// Hide `Referer` header from third-party origins when Stealth Mode is active.
    #[serde(default = "default_true")]
    pub stealth_hide_referrer: bool,
    /// Block WebRTC IP leak JS surface when Stealth Mode is active.
    #[serde(default)]
    pub stealth_block_webrtc: bool,
    /// Opt-in AntiDPI ClientHello fragmentation (`false` by default).
    #[serde(default)]
    pub antidpi_enabled: bool,
    /// Intercept browser-initiated DoH on TCP/443 and route through local AdShield DNS.
    #[serde(default = "default_true")]
    pub dns_filter_browser_doh: bool,
    /// macOS Sequoia Apple Private Relay canary NXDOMAIN workaround.
    #[serde(default = "default_true")]
    pub dns_sequoia_private_relay: bool,
    /// Transparent, editable local/router/VoWiFi fallback domains bypassing encrypted upstream.
    #[serde(default = "default_fallback_domains")]
    pub dns_fallback_domains: Vec<String>,
    /// Optional validated `sdns://` custom upstream DNS stamp overriding preset selection.
    #[serde(default)]
    pub custom_sdns_stamp: Option<String>,
    /// Desktop per-application filtering allowlist entries.
    #[serde(default)]
    pub filtered_apps: Vec<adshield_proto::FilteredAppEntry>,
    /// Strictly opt-in local HAR traffic recording (`false` by default, `0600` file permissions).
    #[serde(default)]
    pub har_recording_enabled: bool,
}

const fn default_true() -> bool {
    true
}

fn default_ssl_exclusions() -> Vec<String> {
    [
        "*.apple.com",
        "*.icloud.com",
        "*.mzstatic.com",
        "ocsp.digicert.com",
        "ocsp.sectigo.com",
        "ocsp.pki.goog",
        "r3.o.lencr.org",
        "e5.o.lencr.org",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_fallback_domains() -> Vec<String> {
    adshield_proto::DEFAULT_FALLBACK_DOMAINS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            mobile_pairing: None,
            protection_enabled: false,
            privacy_consent_accepted: false,
            onboarding_dismissed: false,
            block_mode: BlockMode::NullIp,
            upstream_id: UPSTREAM_PRESETS[0].id.to_owned(),
            cname_uncloaking: true,
            cache_enabled: true,
            query_logging_enabled: true,
            appearance: AppAppearance::System,
            accent: ThemeAccent::Adaptive,
            language: AppLanguage::System,
            github_mirror_mode: GithubMirrorMode::Auto,
            custom_github_mirror: String::new(),
            enabled_presets: Vec::new(),
            known_presets: Vec::new(),
            custom_subscriptions: Vec::new(),
            user_rules: Vec::new(),
            bypassed_apps: vec!["com.android.vending".to_owned()],
            show_status_notification: false,
            background_silent_mode: try_os().map_or(!cfg!(target_os = "ios"), |os| os != Os::Ios),
            mobile_guide_dismissed: false,
            battery_unrestricted_confirmed: false,
            https_mitm_enabled: false,
            https_mitm_consent_accepted: false,
            https_filter_http3: false,
            https_strip_ech: false,
            ssl_exclusions: default_ssl_exclusions(),
            stealth_enabled: false,
            stealth_strip_tracking: true,
            stealth_dnt_gpc: true,
            stealth_hide_referrer: true,
            stealth_block_webrtc: false,
            antidpi_enabled: false,
            dns_filter_browser_doh: true,
            dns_sequoia_private_relay: true,
            dns_fallback_domains: default_fallback_domains(),
            custom_sdns_stamp: None,
            filtered_apps: Vec::new(),
            har_recording_enabled: false,
        }
    }
}

/// Platform tunnel capabilities summary shown in the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformSummary {
    /// Active operating system reported by NSH.
    pub os: Os,
    /// Short OS badge (`iOS`, `Android`, `macOS`, `Linux`, `Windows`, `Web`).
    pub os_badge: &'static str,
    /// Primary blocking architecture name on this platform.
    pub tunnel_mode: &'static str,
    /// Concise guidance explaining how AdShield intercepts ads on this OS.
    pub detail: &'static str,
    /// True when running on iOS.
    pub is_ios: bool,
    /// True when running on Android.
    pub is_android: bool,
    /// True when running on macOS, Windows, or Linux desktop.
    pub is_desktop: bool,
    /// True when running inside a WebAssembly browser host.
    pub is_web: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MobileStatusNotifSignature {
    should_show: bool,
    silent_bg: bool,
    will_post_os_notif: bool,
    title: String,
    body: String,
}

/// Shared reactive controller for UI signals, the live [`DnsResolver`], rule sources
/// and the active [`ControlPlaneBackend`](crate::control_plane::ControlPlaneBackend).
#[derive(Clone)]
pub struct AppController {
    // Navigation & transient UI state
    pub active_tab: Signal<AppTab>,
    pub filter_subtab: Signal<FilterSubTab>,
    pub log_filter: Signal<LogFilter>,
    pub log_search: Signal<String>,
    pub test_domain_input: Signal<String>,
    pub last_inspection: Signal<Option<DomainInspection>>,
    pub custom_rule_input: Signal<String>,
    pub custom_rule_mode: Signal<CustomRuleMode>,
    pub new_sub_name: Signal<String>,
    pub new_sub_url: Signal<String>,
    pub custom_mirror_input: Signal<String>,
    pub new_bypass_app: Signal<String>,
    pub export_format: Signal<ExportFormat>,
    pub export_content: Signal<String>,
    pub refreshing_lists: Signal<bool>,
    pub checking_updates: Signal<bool>,
    pub available_update_version: Signal<Option<String>>,

    // Progressive-disclosure panel toggles (collapsed by default for a clean out-of-the-box UX)
    pub show_diagnostics: Signal<bool>,
    pub diagnostics_reveal_seq: Signal<u64>,
    pub show_export_preview: Signal<bool>,
    pub show_advanced_settings: Signal<bool>,

    // Toast state
    pub active_toast: Signal<Option<ToastItem>>,
    pub toast_hovered: Signal<bool>,
    pub toast_focused: Signal<bool>,
    pub header_bottom_y: Signal<f32>,

    // Inline field errors & card-level persistent failure states
    pub domain_input_error: Signal<Option<String>>,
    pub sub_input_error: Signal<Option<String>>,
    pub mirror_input_error: Signal<Option<String>>,
    pub custom_rule_input_error: Signal<Option<String>>,
    pub bypass_input_error: Signal<Option<String>>,
    pub vpn_error: Signal<Option<String>>,
    pub subscriptions_error: Signal<Option<String>>,
    pub export_error: Signal<Option<String>>,
    pub launch_login_error: Signal<Option<String>>,
    pub proxy_error: Signal<Option<String>>,
    pub system_proxy_error: Signal<Option<String>>,

    // Core persisted & reactive protection settings
    pub(crate) mobile_pairing: Signal<Option<MobilePairing>>,
    pub(crate) compatibility_status: Signal<CompatibilityStatus>,
    pub(crate) compatibility_limited: Signal<usize>,
    pub(crate) compatibility_error: Signal<Option<String>>,
    #[cfg(not(target_arch = "wasm32"))]
    rule_feed: Rc<RefCell<Option<crate::rule_feed::RuleFeed>>>,
    #[cfg(not(target_arch = "wasm32"))]
    rule_feed_generation: Rc<Cell<u64>>,
    #[cfg(any(target_os = "ios", target_os = "android"))]
    last_compat_source_check: Rc<Cell<Option<std::time::Instant>>>,
    pub protection_enabled: Signal<bool>,
    pub privacy_consent_accepted: Signal<bool>,
    pub onboarding_dismissed: Signal<bool>,
    pub show_privacy_consent_modal: Signal<bool>,
    pub show_open_source_notices_modal: Signal<bool>,
    pub pending_deep_link: Signal<Option<PendingDeepLink>>,
    pub block_mode: Signal<BlockMode>,
    pub upstream_id: Signal<String>,
    pub cname_uncloaking: Signal<bool>,
    pub cache_enabled: Signal<bool>,
    pub query_logging_enabled: Signal<bool>,
    pub appearance: Signal<AppAppearance>,
    pub accent: Signal<ThemeAccent>,
    pub language: Signal<AppLanguage>,
    pub github_mirror_mode: Signal<GithubMirrorMode>,
    pub custom_github_mirror: Signal<String>,
    pub active_github_channel: Signal<Option<String>>,
    pub subscriptions: Signal<Vec<SubscriptionRow>>,
    pub user_rules: Signal<Vec<String>>,
    pub bypassed_apps: Signal<Vec<String>>,
    pub show_status_notification: Signal<bool>,
    pub background_silent_mode: Signal<bool>,
    pub mobile_guide_dismissed: Signal<bool>,
    pub notif_permission: Signal<NotificationPermission>,
    pub battery_unrestricted: Signal<Option<bool>>,
    pub battery_unrestricted_confirmed: Signal<bool>,
    pub battery_setup_visited: Signal<bool>,
    pub private_dns_host: Signal<Option<String>>,

    // Desktop Layer 2 HTTPS MITM, Stealth & AntiDPI, Advanced DNS, Filtered Apps & opt-in HAR
    pub https_mitm_enabled: Signal<bool>,
    pub https_mitm_consent_accepted: Signal<bool>,
    pub show_https_mitm_wizard_modal: Signal<bool>,
    pub https_ca_cert_path: Signal<Option<String>>,
    pub https_filter_http3: Signal<bool>,
    pub https_strip_ech: Signal<bool>,
    pub ssl_exclusions: Signal<Vec<String>>,
    pub new_ssl_exclusion_input: Signal<String>,
    pub stealth_enabled: Signal<bool>,
    pub stealth_strip_tracking: Signal<bool>,
    pub stealth_dnt_gpc: Signal<bool>,
    pub stealth_hide_referrer: Signal<bool>,
    pub stealth_block_webrtc: Signal<bool>,
    pub antidpi_enabled: Signal<bool>,
    pub dns_filter_browser_doh: Signal<bool>,
    pub dns_sequoia_private_relay: Signal<bool>,
    pub dns_fallback_domains: Signal<Vec<String>>,
    pub custom_sdns_stamp: Signal<Option<String>>,
    pub sdns_stamp_input: Signal<String>,
    pub sdns_input_error: Signal<Option<String>>,
    pub filtered_apps: Signal<Vec<adshield_proto::FilteredAppEntry>>,
    pub har_recording_enabled: Signal<bool>,

    // Live telemetry & engine snapshots
    pub engine_stats: Signal<EngineStats>,
    pub traffic_stats: Signal<TrafficStats>,
    pub telemetry_wave: Signal<TelemetryWaveHistory>,
    pub cache_stats: Signal<CacheStats>,
    pub logs: Signal<Vec<QueryLogEntry>>,
    pub top_blocked: Signal<Vec<DomainHitCount>>,
    pub tray_blocked_queries: Signal<u64>,
    pub window_open: Signal<bool>,
    pub ui_visible: Signal<bool>,
    pub local_proxy_addr: Signal<Option<String>>,
    pub system_proxy_addr: Signal<Option<String>>,
    pub system_proxy_active: Signal<bool>,
    pub chained_upstream_proxy: Signal<Option<String>>,
    pub launch_at_login: Signal<bool>,
    pub platform: PlatformSummary,

    // Internal handles
    root_owner: Owner,
    resolver: Arc<DnsResolver>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    flm: Option<Arc<adshield_flm::FilterListManager>>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pending_rule_preferences: Rc<Cell<Option<i64>>>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    tls_mitm_engine: Arc<TlsMitmEngine>,
    fetched_rules: Rc<RefCell<BTreeMap<String, SubscriptionPayload>>>,
    download_owners: Rc<RefCell<BTreeMap<String, Rc<()>>>>,
    github_channel_ranker: Rc<RefCell<SmartChannelRanker>>,
    main_window_ref: Rc<RefCell<Option<WindowRef>>>,
    toast_timer: Rc<RefCell<Option<Spawned<()>>>>,
    toast_exit_timer: Rc<RefCell<Option<Spawned<()>>>>,
    battery_recheck_timer: Rc<RefCell<Option<Spawned<()>>>>,
    last_toast_tick: Rc<Cell<Option<Instant>>>,
    last_wave_traffic: Rc<Cell<TrafficStats>>,
    last_wave_bucket_at: Rc<Cell<Option<Instant>>>,
    last_status_notif_sig: Rc<RefCell<Option<MobileStatusNotifSignature>>>,
    control_plane: Rc<RefCell<Box<dyn crate::control_plane::ControlPlaneBackend>>>,
    #[cfg(not(target_arch = "wasm32"))]
    proxy_watcher_stop: Rc<RefCell<Option<tokio::sync::watch::Sender<bool>>>>,
    toggle_seq: Rc<Cell<u64>>,
    pub ios_requested: Signal<Option<bool>>,
    toast_seq: Rc<Cell<u64>>,
    diagnostics_reveal_handled: Rc<Cell<u64>>,
    diagnostics_focus_handled: Rc<Cell<u64>>,
    syncing_count: Rc<Cell<usize>>,
    last_dns_error_notified: Rc<Cell<u64>>,
    export_dirty: Rc<Cell<bool>>,
    pending_consent_action: Rc<Cell<Option<ConsentPendingAction>>>,
    system_proxy_retry_enable: Rc<Cell<Option<bool>>>,
}

impl AppController {
    /// Initializes the application controller, restoring persisted settings from NSH storage
    /// and compiling any user-configured rules into the live Rust engine (0 built-in rules).
    #[must_use]
    pub fn init() -> Self {
        let persisted = load_persisted_state();
        let platform = detect_platform();
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        let flm = persistence::open_desktop_flm();
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        let (persisted, pending_preferences) = {
            let mut prefs = persisted;
            let pending = persistence::recover_rule_preferences(&mut prefs, flm.as_deref());
            (prefs, pending)
        };
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        let payloads = persistence::restore_desktop_flm_payloads(
            flm.as_ref(),
            &persisted.custom_subscriptions,
        );
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let payloads =
            persistence::restore_mobile_subscription_payloads(&persisted.custom_subscriptions)
                .into_iter()
                .map(|(id, text)| {
                    (
                        id,
                        SubscriptionPayload {
                            text: Rc::new(text),
                            channel: None,
                            needs_save: false,
                        },
                    )
                })
                .collect();
        #[cfg(target_arch = "wasm32")]
        let payloads = BTreeMap::new();
        let mut initial_subs = build_subscription_rows(&persisted.custom_subscriptions, &payloads);
        let (engine, counts) = compile_engine(&initial_subs, &persisted.user_rules, &payloads)
            .unwrap_or_else(|_| (FilterEngine::empty(), BTreeMap::new()));
        for row in &mut initial_subs {
            row.rule_count = counts.get(&row.id).copied().unwrap_or(0);
        }
        let fetched_rules = Rc::new(RefCell::new(payloads));
        let github_channel_ranker: Rc<RefCell<SmartChannelRanker>> =
            Rc::new(RefCell::new(SmartChannelRanker::new()));

        let engine_stats_val = engine.stats();
        let upstream_preset =
            upstream_preset_by_id(&persisted.upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
        let initial_protection_enabled = persisted.privacy_consent_accepted
            && if platform.is_ios {
                false
            } else if platform.is_android {
                crate::mobile_platform::android_is_vpn_running()
            } else {
                persisted.protection_enabled
            };
        let initial_https_mitm_enabled =
            persisted.https_mitm_enabled && persisted.https_mitm_consent_accepted;
        let (initial_upstream_label, initial_upstream_proto) = persisted
            .custom_sdns_stamp
            .as_deref()
            .and_then(parse_validated_sdns_stamp)
            .unwrap_or_else(|| {
                (
                    upstream_preset.name.to_owned(),
                    upstream_preset.to_protocol(),
                )
            });
        let resolver_cfg = ResolverConfig {
            protection_enabled: initial_protection_enabled,
            block_mode: persisted.block_mode,
            cname_uncloaking: persisted.cname_uncloaking,
            cache_enabled: persisted.cache_enabled,
            strip_ech_param: initial_https_mitm_enabled && persisted.https_strip_ech,
            strip_h3_alpn: initial_https_mitm_enabled && !persisted.https_filter_http3,
            sequoia_private_relay_workaround: persisted.dns_sequoia_private_relay,
            fallback_domains: persisted.dns_fallback_domains.clone(),
            query_logging_enabled: persisted.query_logging_enabled,
            upstream_label: initial_upstream_label,
            ..ResolverConfig::default()
        };
        let upstream = Arc::new(NetworkUpstream::new(initial_upstream_proto));
        let resolver = Arc::new(DnsResolver::new(Arc::new(engine), upstream, resolver_cfg));
        #[cfg(not(target_arch = "wasm32"))]
        if !crate::system_proxy::is_headless_fake()
            && let Some(os_fallback) = build_os_fallback_upstream()
        {
            resolver.set_fallback_upstream(Some(os_fallback));
        }

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        let (tls_mitm_engine, initial_root_ca_der, initial_ca_cert_path) = {
            let tls = Arc::new(TlsMitmEngine::new());
            tls.set_exclusion_policy(SslExclusionPolicy::from_rules(
                persisted.ssl_exclusions.clone(),
                std::iter::empty(),
            ));
            let mut root_ca_der = None;
            let mut cert_path = None;
            if initial_https_mitm_enabled
                && !crate::system_proxy::is_headless_fake()
                && let Some(persisted_ca) = persistence::load_or_create_desktop_root_ca()
                && let Ok(inter) = persisted_ca
                    .material
                    .mint_intermediate_ca(DEFAULT_INTERMEDIATE_CA_TTL)
            {
                tls.install_intermediate_ca(inter);
                root_ca_der = Some(persisted_ca.cert_der);
                cert_path = persisted_ca.cert_path.map(|p| p.display().to_string());
            }
            (tls, root_ca_der, cert_path)
        };
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        let initial_ca_cert_path: Option<String> = None;

        // Apply saved appearance immediately.
        set_color_scheme(persisted.appearance.to_nsh());

        tracing::info!(
            os = platform.os_badge,
            protection_enabled = initial_protection_enabled,
            privacy_consent_accepted = persisted.privacy_consent_accepted,
            query_logging_enabled = persisted.query_logging_enabled,
            block_mode = ?persisted.block_mode,
            upstream = upstream_preset.id,
            dns_rules = engine_stats_val.total_dns_rules(),
            http_path_rules = engine_stats_val.http_path_rules,
            cosmetic_rules = engine_stats_val.cosmetic_rules,
            engine_mem_kb = engine_stats_val.estimated_memory_bytes / 1024,
            "AdShield controller initialized"
        );

        #[cfg(not(target_arch = "wasm32"))]
        let headless = crate::system_proxy::is_headless_fake();
        #[cfg(target_arch = "wasm32")]
        let headless = false;
        let is_mobile = platform.is_ios || platform.is_android;
        let control_plane = Rc::new(RefCell::new(crate::control_plane::create_backend(
            platform.is_desktop,
            is_mobile,
            headless,
        )));
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if initial_root_ca_der.is_some() {
            control_plane
                .borrow_mut()
                .set_root_ca_der(initial_root_ca_der);
        }

        let controller = Self {
            active_tab: signal(AppTab::Protection),
            filter_subtab: signal(FilterSubTab::Subscriptions),
            log_filter: signal(LogFilter::All),
            log_search: signal(String::new()),
            test_domain_input: signal(String::new()),
            last_inspection: signal(None),
            custom_rule_input: signal(String::new()),
            custom_rule_mode: signal(CustomRuleMode::Block),
            new_sub_name: signal(String::new()),
            new_sub_url: signal(String::new()),
            custom_mirror_input: signal(persisted.custom_github_mirror.clone()),
            new_bypass_app: signal(String::new()),
            export_format: signal(ExportFormat::SafariJson),
            // Built lazily when Export is opened or an export action is triggered.
            export_content: signal(String::new()),
            refreshing_lists: signal(false),
            checking_updates: signal(false),
            available_update_version: signal(None),

            show_diagnostics: signal(false),
            diagnostics_reveal_seq: signal(0),
            show_export_preview: signal(false),
            show_advanced_settings: signal(false),

            active_toast: signal(None),
            toast_hovered: signal(false),
            toast_focused: signal(false),
            header_bottom_y: signal(56.0),

            domain_input_error: signal(None),
            sub_input_error: signal(None),
            mirror_input_error: signal(None),
            custom_rule_input_error: signal(None),
            bypass_input_error: signal(None),
            vpn_error: signal(None),
            subscriptions_error: signal(None),
            export_error: signal(None),
            launch_login_error: signal(None),
            proxy_error: signal(None),
            system_proxy_error: signal(None),

            mobile_pairing: signal(persisted.mobile_pairing.clone()),
            compatibility_status: signal(CompatibilityStatus::Waiting),
            compatibility_limited: signal(0),
            compatibility_error: signal(None),
            #[cfg(not(target_arch = "wasm32"))]
            rule_feed: Rc::default(),
            #[cfg(not(target_arch = "wasm32"))]
            rule_feed_generation: Rc::default(),
            #[cfg(any(target_os = "ios", target_os = "android"))]
            last_compat_source_check: Rc::default(),
            protection_enabled: signal(initial_protection_enabled),
            privacy_consent_accepted: signal(persisted.privacy_consent_accepted),
            onboarding_dismissed: signal(persisted.onboarding_dismissed),
            show_privacy_consent_modal: signal(false),
            show_open_source_notices_modal: signal(false),
            pending_deep_link: signal(None),
            block_mode: signal(persisted.block_mode),
            upstream_id: signal(upstream_preset.id.to_owned()),
            cname_uncloaking: signal(persisted.cname_uncloaking),
            cache_enabled: signal(persisted.cache_enabled),
            query_logging_enabled: signal(persisted.query_logging_enabled),
            appearance: signal(persisted.appearance),
            accent: signal(persisted.accent),
            language: signal(persisted.language),
            github_mirror_mode: signal(persisted.github_mirror_mode),
            custom_github_mirror: signal(persisted.custom_github_mirror),
            active_github_channel: signal(None),
            subscriptions: signal(initial_subs),
            user_rules: signal(persisted.user_rules),
            bypassed_apps: signal(persisted.bypassed_apps),
            show_status_notification: signal(persisted.show_status_notification),
            background_silent_mode: signal(persisted.background_silent_mode),
            mobile_guide_dismissed: signal(persisted.mobile_guide_dismissed),
            notif_permission: signal(NotificationPermission::Default),
            battery_unrestricted: signal(
                crate::mobile_platform::android_is_ignoring_battery_optimizations(),
            ),
            battery_unrestricted_confirmed: signal(persisted.battery_unrestricted_confirmed),
            battery_setup_visited: signal(false),
            private_dns_host: signal(crate::mobile_platform::android_is_private_dns_active()),

            https_mitm_enabled: signal(initial_https_mitm_enabled),
            https_mitm_consent_accepted: signal(persisted.https_mitm_consent_accepted),
            show_https_mitm_wizard_modal: signal(false),
            https_ca_cert_path: signal(initial_ca_cert_path),
            https_filter_http3: signal(persisted.https_filter_http3),
            https_strip_ech: signal(persisted.https_strip_ech),
            ssl_exclusions: signal(persisted.ssl_exclusions),
            new_ssl_exclusion_input: signal(String::new()),
            stealth_enabled: signal(persisted.stealth_enabled),
            stealth_strip_tracking: signal(persisted.stealth_strip_tracking),
            stealth_dnt_gpc: signal(persisted.stealth_dnt_gpc),
            stealth_hide_referrer: signal(persisted.stealth_hide_referrer),
            stealth_block_webrtc: signal(persisted.stealth_block_webrtc),
            antidpi_enabled: signal(persisted.antidpi_enabled),
            dns_filter_browser_doh: signal(persisted.dns_filter_browser_doh),
            dns_sequoia_private_relay: signal(persisted.dns_sequoia_private_relay),
            dns_fallback_domains: signal(persisted.dns_fallback_domains),
            sdns_stamp_input: signal(persisted.custom_sdns_stamp.clone().unwrap_or_default()),
            custom_sdns_stamp: signal(persisted.custom_sdns_stamp),
            sdns_input_error: signal(None),
            filtered_apps: signal(persisted.filtered_apps),
            har_recording_enabled: signal(persisted.har_recording_enabled),

            engine_stats: signal(engine_stats_val),
            traffic_stats: signal(resolver.traffic_stats()),
            telemetry_wave: signal(TelemetryWaveHistory::default()),
            cache_stats: signal(resolver.cache_stats()),
            logs: signal(Vec::new()),
            top_blocked: signal(Vec::new()),
            tray_blocked_queries: signal(0),
            window_open: signal(true),
            ui_visible: signal(true),
            local_proxy_addr: signal(None),
            system_proxy_addr: signal(None),
            system_proxy_active: signal(false),
            chained_upstream_proxy: signal(None),
            launch_at_login: signal(false),
            platform,

            root_owner: Owner::current(),
            resolver,
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            flm,
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            pending_rule_preferences: Rc::new(Cell::new(pending_preferences)),
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            tls_mitm_engine,
            fetched_rules,
            download_owners: Rc::default(),
            github_channel_ranker,
            main_window_ref: Rc::new(RefCell::new(None)),
            toast_timer: Rc::new(RefCell::new(None)),
            toast_exit_timer: Rc::new(RefCell::new(None)),
            battery_recheck_timer: Rc::new(RefCell::new(None)),
            last_toast_tick: Rc::new(Cell::new(None)),
            last_wave_traffic: Rc::new(Cell::new(TrafficStats::default())),
            last_wave_bucket_at: Rc::new(Cell::new(None)),
            last_status_notif_sig: Rc::new(RefCell::new(None)),
            control_plane,
            #[cfg(not(target_arch = "wasm32"))]
            proxy_watcher_stop: Rc::new(RefCell::new(None)),
            toggle_seq: Rc::new(Cell::new(0)),
            ios_requested: signal(None),
            toast_seq: Rc::new(Cell::new(0)),
            diagnostics_reveal_handled: Rc::new(Cell::new(0)),
            diagnostics_focus_handled: Rc::new(Cell::new(0)),
            syncing_count: Rc::new(Cell::new(0)),
            last_dns_error_notified: Rc::new(Cell::new(0)),
            export_dirty: Rc::new(Cell::new(true)),
            pending_consent_action: Rc::new(Cell::new(None)),
            system_proxy_retry_enable: Rc::new(Cell::new(None)),
        };

        // Clear inline field validation errors as soon as the user edits the field.
        clear_error_on_edit(controller.test_domain_input, controller.domain_input_error);
        clear_error_on_edit(controller.new_sub_name, controller.sub_input_error);
        clear_error_on_edit(controller.new_sub_url, controller.sub_input_error);
        clear_error_on_edit(
            controller.custom_mirror_input,
            controller.mirror_input_error,
        );
        clear_error_on_edit(
            controller.custom_rule_input,
            controller.custom_rule_input_error,
        );
        clear_error_on_edit(controller.new_bypass_app, controller.bypass_input_error);
        clear_error_on_edit(controller.sdns_stamp_input, controller.sdns_input_error);

        // Keep Activity/Home telemetry synchronized when switching visible tabs (on demand,
        // without polling when on other tabs or in quiet background mode).
        {
            let tab_ctrl = controller.clone();
            let prev_tab = Cell::new(AppTab::Protection);
            effect(move || {
                let next = tab_ctrl.active_tab.get();
                if prev_tab.replace(next) != next
                    && tab_ctrl.ui_visible.get_untracked()
                    && matches!(
                        next,
                        AppTab::Protection | AppTab::Activity | AppTab::Settings
                    )
                {
                    if next == AppTab::Protection {
                        tab_ctrl.refresh_proxy_ownership();
                    }
                    tab_ctrl.refresh_telemetry();
                }
            });
        }

        // Stream live resolver events (system proxy + local UDP proxy + Android VpnService) with
        // foreground burst coalescing (leading-edge immediate, max ~8 Hz under flood) and quiet
        // background mode (zero UI log cloning; lightweight 2s coalesced tray + error-burst check).
        #[cfg(not(target_arch = "wasm32"))]
        {
            crate::mobile_platform::register_live_vpn_engine(Arc::clone(&controller.resolver));
            let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
            let mut vpn_stop_rx = stop_tx.subscribe();
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            if controller.platform.os == Os::MacOs {
                let mut changes = crate::system_proxy::observe_changes();
                let mut stop = stop_tx.subscribe();
                let ctrl = controller.clone();
                drop(spawn(async move {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => break,
                            changed = changes.events.changed() => {
                                if changed.is_err() { break; }
                                tokio::select! {
                                    _ = stop.changed() => break,
                                    _ = ctrl.refresh_proxy_ownership_once() => {}
                                }
                            }
                        }
                    }
                    drop(changes);
                }));
            }
            *controller.proxy_watcher_stop.borrow_mut() = Some(stop_tx);
            let mut events_rx = controller.resolver.subscribe_query_events();
            let watch_ctrl = controller.clone();
            drop(spawn(async move {
                // Install the termination restore hook inside NSH's active Tokio runtime so it
                // reuses the shared runtime without spawning an extra OS thread or runtime.
                watch_ctrl.control_plane.borrow().install_exit_hooks();
                const FOREGROUND_COALESCE: Duration = Duration::from_millis(120);
                const BACKGROUND_COALESCE: Duration = Duration::from_secs(2);
                let mut last_fg_refresh: Option<tokio::time::Instant> = None;
                let mut auto_refresh_tick = {
                    let mut iv = tokio::time::interval(Duration::from_secs(3600));
                    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    // Consume tick 0 immediately so app startup NEVER triggers unsolicited fetches.
                    let _ = iv.tick().await;
                    iv
                };

                loop {
                    let refresh_fut = auto_refresh_tick.tick();

                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                        _ = refresh_fut => {
                            #[cfg(any(target_os = "ios", target_os = "android"))]
                            watch_ctrl.refresh_compatibility_subscriptions();
                            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                            if !crate::system_proxy::is_headless_fake() {
                                watch_ctrl.refresh_stale_desktop_subscriptions_silently();
                            }
                        }
                        changed = events_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            if !watch_ctrl.ui_visible.get_untracked() {
                                // Quiet background mode: coalesce filter bursts for 2s, then
                                // only check upstream errors in-place and sync tray blocked count.
                                let sleep = tokio::time::sleep(BACKGROUND_COALESCE);
                                tokio::pin!(sleep);
                                let mut stopped = false;
                                loop {
                                    tokio::select! {
                                        _ = &mut sleep => break,
                                        _ = stop_rx.changed() => {
                                            if *stop_rx.borrow() {
                                                stopped = true;
                                                break;
                                            }
                                        }
                                        res = events_rx.changed() => {
                                            if res.is_err() {
                                                stopped = true;
                                                break;
                                            }
                                            if watch_ctrl.ui_visible.get_untracked() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                if stopped {
                                    break;
                                }
                                let _ = events_rx.borrow_and_update();
                                if watch_ctrl.ui_visible.get_untracked() {
                                    watch_ctrl.refresh_telemetry();
                                    last_fg_refresh = Some(tokio::time::Instant::now());
                                } else {
                                    watch_ctrl.refresh_background_tick();
                                }
                            } else {
                                // Foreground: refresh immediately on leading edge (0 ms latency for
                                // interactive queries), then coalesce rapid floods to <= ~8 Hz.
                                let now_inst = tokio::time::Instant::now();
                                if let Some(prev) = last_fg_refresh {
                                    let elapsed = now_inst.saturating_duration_since(prev);
                                    if elapsed < FOREGROUND_COALESCE {
                                        let wait = FOREGROUND_COALESCE - elapsed;
                                        tokio::select! {
                                            _ = tokio::time::sleep(wait) => {}
                                            _ = stop_rx.changed() => {
                                                if *stop_rx.borrow() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                let _ = events_rx.borrow_and_update();
                                if watch_ctrl.ui_visible.get_untracked() {
                                    watch_ctrl.refresh_telemetry();
                                    last_fg_refresh = Some(tokio::time::Instant::now());
                                } else {
                                    watch_ctrl.refresh_background_tick();
                                }
                            }
                        }
                    }
                }
            }));

            let cp_cleanup = controller.control_plane.clone();
            let feed_cleanup = controller.rule_feed.clone();
            let watcher_cleanup = controller.proxy_watcher_stop.clone();
            let toast_timer_cleanup = controller.toast_timer.clone();
            let toast_exit_cleanup = controller.toast_exit_timer.clone();
            cleanup(move || {
                feed_cleanup.borrow_mut().take();
                if let Some(t) = toast_timer_cleanup.borrow_mut().take() {
                    t.cancel();
                }
                if let Some(t) = toast_exit_cleanup.borrow_mut().take() {
                    t.cancel();
                }
                if let Some(stop_tx) = watcher_cleanup.borrow_mut().take() {
                    let _ = stop_tx.send(true);
                }
                let _ = cp_cleanup.borrow_mut().stop();
            });

            #[cfg(target_os = "ios")]
            {
                let mut status = crate::mobile_platform::ios::subscribe();
                let mut stop = vpn_stop_rx.clone();
                let ctrl = controller.clone();
                drop(spawn(async move {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => break,
                            update = status.changed() => {
                                if update.is_err() { break; }
                                if let Some((request, value)) = *status.borrow_and_update()
                                    && (ctrl.ios_requested.get_untracked().is_none() || request == ctrl.toggle_seq.get()) {
                                    ctrl.receive_ios_status(value == 1, matches!(value, 2 | 3));
                                }
                            }
                        }
                    }
                }));
            }

            if let Some(mut vpn_rx) = crate::mobile_platform::subscribe_android_vpn_state() {
                let vpn_ctrl = controller.clone();
                if let Some(active) = *vpn_rx.borrow_and_update()
                    && active != vpn_ctrl.protection_enabled.get_untracked()
                {
                    vpn_ctrl.apply_vpn_status_update(active);
                }
                drop(spawn(async move {
                    loop {
                        tokio::select! {
                            _ = vpn_stop_rx.changed() => {
                                if *vpn_stop_rx.borrow() {
                                    break;
                                }
                            }
                            changed = vpn_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                let Some(active) = *vpn_rx.borrow_and_update() else {
                                    continue;
                                };
                                vpn_ctrl.apply_vpn_status_update(active);
                            }
                        }
                    }
                }));
            }

            // An upgraded install may still have a stage from before its last rule edit.
            #[cfg(target_os = "macos")]
            if controller.is_tier1_netext() {
                let publisher = controller.clone();
                drop(controller.spawn_root(async move {
                    publisher.publish_desktop_snapshot();
                }));
            }

            if controller.platform.is_desktop
                && persisted.privacy_consent_accepted
                && initial_protection_enabled
            {
                controller.sync_desktop_system_proxy(true);
            }
        }

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if controller.pending_rule_preferences.get().is_some() {
            controller.persist();
        }

        // Listen for host-pushed telemetry events when embedded in a native iOS/Android shell.
        let telemetry_ctrl = controller.clone();
        on_host_event("vpn.status", move |payload| {
            if let Some(active) = payload.get("active").and_then(nsh_core::JsonValue::as_bool) {
                if telemetry_ctrl.platform.is_ios {
                    telemetry_ctrl
                        .receive_ios_status(active, payload["pending"].as_bool() == Some(true));
                } else {
                    telemetry_ctrl.apply_vpn_status_update(active);
                }
            }
        });

        // Sync initial rules, resolver config, Safari JSON (iOS), and split-tunnel bypass apps
        // to the native host bridge so the VPN tunnel starts with exact persisted state.
        controller.push_safari_rules_sync(&controller.resolver.engine());
        controller.push_vpn_config_sync();
        controller.push_bypass_apps_sync();
        controller.refresh_mobile_runtime_status();
        controller.refresh_ios_vpn_status();
        controller.restore_compatibility();

        controller
    }

    fn refresh_ios_vpn_status(&self) {
        if !self.platform.is_ios {
            return;
        }
        let ctrl = self.clone();
        let seq = self.toggle_seq.get();
        drop(self.spawn_root(async move {
            let response = host_call("vpn.getStatus", serde_json::json!({})).await;
            if seq == ctrl.toggle_seq.get() {
                if let Ok(status) = response {
                    if let Some(active) = status["active"].as_bool() {
                        ctrl.receive_ios_status(active, status["pending"].as_bool() == Some(true));
                    }
                } else if ctrl.protection_enabled.get_untracked() {
                    ctrl.receive_ios_status(false, false);
                }
            }
        }));
    }

    pub(crate) fn receive_ios_status(&self, active: bool, pending: bool) {
        if active && !self.privacy_consent_accepted.get_untracked() {
            return;
        }
        let requested = self.ios_requested.get_untracked();
        if pending {
            if self.protection_enabled.get_untracked() {
                self.protection_enabled.set(false);
                self.resolver
                    .update_config(|cfg| cfg.protection_enabled = false);
                self.persist();
                self.sync_mobile_status_notification(false);
            }
            return;
        }
        self.ios_requested.set(None);
        if requested == Some(false) && !active {
            self.protection_enabled.set(false);
        }
        self.apply_vpn_status_update(active);
        if requested == Some(true) && !active {
            self.vpn_error
                .set(Some(self.lang_untracked().ios_vpn_unavailable().to_owned()));
        }
    }

    /// Returns true on iOS and Android phone/tablet targets.
    #[must_use]
    pub const fn is_mobile(&self) -> bool {
        self.platform.is_ios || self.platform.is_android
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn apply_vpn_status_update(&self, active: bool) {
        let was_enabled = self.protection_enabled.get_untracked();
        self.toggle_seq.set(self.toggle_seq.get().wrapping_add(1));
        self.protection_enabled.set(active);
        self.resolver.update_config(|cfg| {
            cfg.protection_enabled = active;
        });
        self.persist();

        if active {
            self.vpn_error.set(None);
        } else if was_enabled {
            let lang = self.lang_untracked();
            self.vpn_error
                .set(Some(lang.notif_vpn_disconnected_body().to_owned()));
            self.show_action_toast(
                lang.notif_vpn_disconnected_title(),
                lang.btn_reconnect(),
                ToastActionKind::RetryVpnEnable,
            );
            self.send_os_notification_if_backgrounded(
                "vpn.error",
                lang.notif_vpn_disconnected_title(),
                lang.notif_vpn_disconnected_body(),
            );
        }
        self.sync_mobile_status_notification(false);
    }

    /// Spawns an async task attached to the root `App` reactive owner so switching tabs or
    /// deleting list rows never accidentally cancels controller-owned work.
    fn spawn_root<T: 'static>(&self, future: impl Future<Output = T> + 'static) -> Spawned<T> {
        self.root_owner.run(|| spawn(future))
    }

    /// Schedules a one-shot timer attached to the root `App` reactive owner.
    fn set_root_timeout(&self, delay: Duration, f: impl FnOnce() + 'static) -> Spawned<()> {
        self.root_owner.run(|| set_timeout(delay, f))
    }

    /// Schedules a repeating interval timer attached to the root `App` reactive owner.
    fn set_root_interval(&self, period: Duration, f: impl Fn() + 'static) -> Spawned<()> {
        self.root_owner.run(|| set_interval(period, f))
    }

    /// Returns the active resolved UI [`Lang`] reactively (tracks both user override
    /// and NSH's OS [`locale_settings`] / [`locale`] when set to [`AppLanguage::System`]).
    #[must_use]
    pub fn lang(&self) -> Lang {
        self.language.get().resolve()
    }

    /// Returns the active resolved UI [`Lang`] without subscribing to `self.language`.
    #[must_use]
    pub fn lang_untracked(&self) -> Lang {
        self.language.get_untracked().resolve()
    }

    /// Switches the UI language (`System` / `En` / `ZhHans` / `ZhHant` / `Ja` / `Ko`),
    /// persists it in NSH storage, and updates all screens, menus, and system tray live.
    pub fn select_language(&self, next: AppLanguage) {
        self.language.set(next);
        self.persist();
        self.sync_mobile_status_notification(false);
        haptic(Haptic::Selection);
    }

    /// Returns the preferred data-plane [`adshield_proto::RuntimeTier`] for the current host.
    #[must_use]
    pub fn runtime_tier(&self) -> adshield_proto::RuntimeTier {
        self.control_plane.borrow().tier()
    }

    /// Returns `true` when the active control-plane tier is signed macOS Tier 1 System Extension.
    #[must_use]
    pub fn is_tier1_netext(&self) -> bool {
        self.runtime_tier() == adshield_proto::RuntimeTier::MacOsNetExt
    }

    /// Snapshots the live reactive controller state into the unified [`adshield_proto::ServiceConfig`]
    /// schema exchanged with the macOS System Extension and cross-platform data-plane backends.
    #[must_use]
    pub fn build_service_config(&self) -> adshield_proto::ServiceConfig {
        let block_mode = adshield_proto::DnsBlockModeConfig::from(self.block_mode.get_untracked());
        let mut cfg = adshield_proto::ServiceConfig {
            protection_enabled: self.protection_enabled.get_untracked(),
            ..adshield_proto::ServiceConfig::default()
        };
        let https_mitm = self.https_mitm_enabled.get_untracked()
            && self.https_mitm_consent_accepted.get_untracked();
        let filter_h3 = self.https_filter_http3.get_untracked();
        let strip_ech = self.https_strip_ech.get_untracked();

        cfg.dns.upstreams = vec![
            self.custom_sdns_stamp
                .get_untracked()
                .unwrap_or_else(|| self.upstream_id.get_untracked()),
        ];
        cfg.dns.adblock_block_mode = block_mode.clone();
        cfg.dns.hosts_block_mode = block_mode;
        cfg.dns.cname_uncloaking = self.cname_uncloaking.get_untracked();
        cfg.dns.cache_enabled = self.cache_enabled.get_untracked();
        cfg.dns.filter_browser_doh = self.dns_filter_browser_doh.get_untracked();
        cfg.dns.strip_ech_param = https_mitm && strip_ech;
        cfg.dns.strip_h3_alpn = https_mitm && !filter_h3;
        cfg.dns.sequoia_private_relay_workaround = self.dns_sequoia_private_relay.get_untracked();
        cfg.dns.fallback_domains = self.dns_fallback_domains.get_untracked();

        cfg.https.enabled = https_mitm;
        cfg.https.filter_http3 = https_mitm && filter_h3;
        cfg.https.ssl_exclusions = self.ssl_exclusions.get_untracked();

        cfg.stealth.enabled = self.stealth_enabled.get_untracked();
        cfg.stealth.strip_tracking_params = self.stealth_strip_tracking.get_untracked();
        cfg.stealth.send_do_not_track = self.stealth_dnt_gpc.get_untracked();
        cfg.stealth.send_gpc = self.stealth_dnt_gpc.get_untracked();
        cfg.stealth.hide_referrer_from_third_parties = self.stealth_hide_referrer.get_untracked();
        cfg.stealth.block_webrtc = self.stealth_block_webrtc.get_untracked();
        cfg.stealth.anti_dpi.enabled = self.antidpi_enabled.get_untracked();

        cfg.apps.filtered_apps = self.filtered_apps.get_untracked();
        cfg.apps.bypass_packages = self.bypassed_apps.get_untracked();
        cfg.diagnostics.query_logging_enabled = self.query_logging_enabled.get_untracked();
        cfg.diagnostics.har_recording_enabled = self.har_recording_enabled.get_untracked();
        cfg
    }
}

fn detect_platform() -> PlatformSummary {
    match try_os().unwrap_or(Os::Ios) {
        Os::Ios => PlatformSummary {
            os: Os::Ios,
            os_badge: "iOS",
            tunnel_mode: "NEPacketTunnelProvider + Safari Blocker",
            detail: "Local VPN DNS firewall (<15 MiB budget) + Safari Content Blocker JSON + encrypted .mobileconfig DNS profile.",
            is_ios: true,
            is_android: false,
            is_desktop: false,
            is_web: false,
        },
        Os::Android => PlatformSummary {
            os: Os::Android,
            os_badge: "Android",
            tunnel_mode: "VpnService Local TUN (Non-Root)",
            detail: "System-wide IPv4/IPv6 TUN DNS interception across all apps with per-app split-tunnel bypass.",
            is_ios: false,
            is_android: true,
            is_desktop: false,
            is_web: false,
        },
        Os::MacOs => PlatformSummary {
            os: Os::MacOs,
            os_badge: "macOS",
            tunnel_mode: "Native macOS Shield + System Tray",
            detail: "AppKit desktop app with Menu Bar tray, global hotkey (Cmd+Shift+A), local UDP DNS proxy, and .mobileconfig/Safari exporter.",
            is_ios: false,
            is_android: false,
            is_desktop: true,
            is_web: false,
        },
        Os::Linux => PlatformSummary {
            os: Os::Linux,
            os_badge: "Linux",
            tunnel_mode: "Native Linux Shield + System Tray",
            detail: "GTK desktop app with StatusNotifier tray, global hotkey (Ctrl+Shift+A), local UDP DNS proxy, and XDG autostart.",
            is_ios: false,
            is_android: false,
            is_desktop: true,
            is_web: false,
        },
        Os::Windows => PlatformSummary {
            os: Os::Windows,
            os_badge: "Windows",
            tunnel_mode: "Native Windows Shield + System Tray",
            detail: "Win32 desktop app with notification-area tray, global hotkey (Ctrl+Shift+A), local UDP DNS proxy, and login startup.",
            is_ios: false,
            is_android: false,
            is_desktop: true,
            is_web: false,
        },
        Os::Web => PlatformSummary {
            os: Os::Web,
            os_badge: "Web",
            tunnel_mode: "WebAssembly Filter Engine Studio",
            detail: "In-browser Rust/WASM filter compiler, rule inspector, HTTPS subscription sync, and Safari / Apple .mobileconfig DNS exporter.",
            is_ios: false,
            is_android: false,
            is_desktop: false,
            is_web: true,
        },
    }
}

fn clear_error_on_edit(input: Signal<String>, err: Signal<Option<String>>) {
    let prev = RefCell::new(input.get_untracked());
    effect(move || {
        let next = input.get();
        let mut guard = prev.borrow_mut();
        if *guard != next {
            *guard = next;
            if err.get_untracked().is_some() {
                err.set(None);
            }
        }
    });
}

/// Discovers the host OS's non-loopback local DNS servers (for local/router/VoWiFi fallback domains)
/// so `fallback_domains` bypass encrypted public DNS (`1.1.1.1`) and resolve LAN portals cleanly.
#[cfg(not(target_arch = "wasm32"))]
fn build_os_fallback_upstream() -> Option<Arc<NetworkUpstream>> {
    use std::net::SocketAddr;

    let mut addrs: Vec<SocketAddr> = Vec::new();
    #[cfg(target_os = "macos")]
    {
        for raw in crate::control_plane::macos_netext::query_macos_system_dns_servers() {
            if let Ok(ip) = raw.trim().parse::<std::net::IpAddr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                let sock = SocketAddr::new(ip, 53);
                if !addrs.contains(&sock) {
                    addrs.push(sock);
                }
            }
        }
    }
    if addrs.is_empty() {
        for sock in adshield_dns::discover_system_dns_servers() {
            if !sock.ip().is_loopback() && !sock.ip().is_unspecified() && !addrs.contains(&sock) {
                addrs.push(sock);
            }
        }
    }
    let primary = *addrs.first()?;
    Some(Arc::new(NetworkUpstream::new(
        adshield_dns::UpstreamProtocol::Udp {
            addr: primary,
            fallback_addrs: addrs[1..].to_vec(),
        },
    )))
}
