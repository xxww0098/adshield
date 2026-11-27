//! Reactive application state, persistent configuration (`nsh_core::storage::Storage`),
//! and live integration with [`adshield_filter::FilterEngine`] and [`adshield_dns::DnsResolver`].

#[cfg(not(target_arch = "wasm32"))]
use std::net::SocketAddr;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashSet},
    rc::Rc,
    sync::Arc,
};

#[cfg(not(target_arch = "wasm32"))]
use adshield_dns::{DEFAULT_SYSTEM_PROXY_PORT, HttpFilterProxy, LocalDnsServer};
use adshield_dns::{
    BlockMode, CacheStats, DnsResolver, DomainHitCount, DomainInspection, NetworkUpstream,
    QueryLogEntry, QueryOutcome, ResolverConfig, TrafficStats, UPSTREAM_PRESETS,
    upstream_preset_by_id,
};
use adshield_filter::{
    BUILTIN_PRESETS, Decision, DnsRecordType, EngineStats, FetchCandidate, FilterEngine,
    FilterEngineBuilder, GithubMirrorMode, IosDnsProfileConfig, IosDnsProtocol, ParseLineResult,
    SAFARI_MAX_RULES, SmartChannelRanker, VideoAuditReport, export_ios_mobileconfig,
    export_safari_content_blocker_json, export_shadowrocket_rules, is_github_subscription_url,
    normalize_custom_mirror_prefix, normalize_domain, parse_rule_line, preset_by_id,
    resolve_subscription_fetch_urls, run_video_shield_audit_with_options,
};
pub use adshield_filter::{MAX_SUBSCRIPTION_PAYLOAD_BYTES, validate_subscription_payload};
use std::time::Duration;

use nsh_base::{
    AlertDialog, AlertDialogAction, AlertDialogOptions, AlertDialogPresentation, AlertDialogRole,
    ToastManager, ToastMotion, ToastOptions, ToastTransitionStatus,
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
    time::now,
};
use serde::{Deserialize, Serialize};

use crate::i18n::{AppLanguage, Lang};

/// Semantic version compiled into this build (`Cargo.toml`).
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Upstream GitHub repository (`owner/repo`) used for Releases and self-updates.
pub const GITHUB_REPO: &str = "xxww0098/adshield";
/// Public GitHub Releases landing page.
pub const GITHUB_RELEASES_URL: &str = "https://github.com/xxww0098/adshield/releases/latest";
const GITHUB_LATEST_MANIFEST_URL: &str =
    "https://github.com/xxww0098/adshield/releases/latest/download/latest.json";
const GITHUB_LATEST_API_URL: &str =
    "https://api.github.com/repos/xxww0098/adshield/releases/latest";

/// Key under which AdShield persists its user configuration in NSH key-value storage.
const STORAGE_KEY: &str = "adshield_state_v1";

/// Top-level bottom navigation tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppTab {
    /// Shield toggle, KPIs, quick domain checker, and platform tunnel status.
    Protection,
    /// Open-source filter subscriptions, user custom rules, and iOS/Shadowrocket exporters.
    Filters,
    /// Live DNS query log with search, filtering, and one-tap allow/block actions.
    Activity,
    /// Encrypted upstream DNS, blocking mode, cache, Android app bypass, and theme settings.
    Settings,
}

/// Sub-tabs inside the Filters screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterSubTab {
    /// Curated open-source & custom remote filter subscriptions.
    Subscriptions,
    /// User-defined allow (`@@||...^`) and block (`||...^`) rules.
    CustomRules,
    /// Exporters for Safari Content Blocker JSON, iOS `.mobileconfig`, and Shadowrocket.
    Export,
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

/// Export format selectable on the Filters -> Export screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// Apple WebKit Safari Content Blocker JSON.
    SafariJson,
    /// Apple `.mobileconfig` encrypted DNS profile (`NEDNSSettings`).
    IosMobileConfig,
    /// Shadowrocket / Surge `[Rule]` ruleset.
    Shadowrocket,
}

impl ExportFormat {
    /// Display title shown in UI tabs and copy confirmation messages.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SafariJson => "Safari JSON",
            Self::IosMobileConfig => "iOS Profile",
            Self::Shadowrocket => "Shadowrocket",
        }
    }

    /// Suggested default filename for native Save File dialogs and Share sheets.
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::SafariJson => "adshield-safari-blocker.json",
            Self::IosMobileConfig => "adshield-encrypted-dns.mobileconfig",
            Self::Shadowrocket => "adshield-shadowrocket.conf",
        }
    }

    /// File extension filter for native Save File dialogs.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::SafariJson => "json",
            Self::IosMobileConfig => "mobileconfig",
            Self::Shadowrocket => "conf",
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

/// Persisted FlClash-inspired Material You accent seed palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeAccent {
    /// FlClash signature pairing: Azure Blue in Light mode, Warm Amber in Dark mode.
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

/// Severity of a stacked top-right / inbox notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationSeverity {
    Info,
    Success,
    Warning,
    Error,
}

/// Action attached to a notification card (up to 2 per card).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationActionKind {
    RetryVpnEnable,
    RetrySyncLists,
    OpenFilters,
    OpenSettings,
    OpenActivity,
}

/// Action button metadata on a notification card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationAction {
    pub label: String,
    pub kind: NotificationActionKind,
    pub primary: bool,
}

/// Notification shown in the top-right stack and kept in the header bell inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationItem {
    pub id: u64,
    pub key: Option<String>,
    pub title: String,
    pub body: String,
    pub time_label: String,
    pub severity: NotificationSeverity,
    pub needs_decision: bool,
    pub handled: bool,
    pub actions: Vec<NotificationAction>,
}

/// User-added remote filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSubscription {
    /// Unique identifier (`custom-<slug>`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Upstream HTTPS/HTTP list URL.
    pub url: String,
    /// Whether this list is active.
    pub enabled: bool,
}

/// Display view-model for a built-in or user-added filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionRow {
    /// Stable list identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Short description.
    pub description: String,
    /// Upstream URL.
    pub url: String,
    /// Category badge text.
    pub category_label: String,
    /// Whether this list is currently enabled.
    pub enabled: bool,
    /// Whether this is a user-added list (deletable).
    pub is_custom: bool,
    /// Compiled DNS rules currently contributed by this list.
    pub rule_count: usize,
    /// Whether live remote rules have been fetched during this session.
    pub synced_live: bool,
    /// Active acceleration channel used for the latest live sync (e.g. `"ghfast.top"`,
    /// `"fastly.jsdelivr.net"`), or `None` when synced direct / using bundled rules.
    pub synced_via: Option<String>,
}

/// Serializable snapshot stored in `nsh_core::storage::Storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    /// Master protection switch.
    pub protection_enabled: bool,
    /// Blocking wire synthesis mode.
    pub block_mode: BlockMode,
    /// Selected upstream preset ID.
    pub upstream_id: String,
    /// CNAME cloaking protection flag.
    pub cname_uncloaking: bool,
    /// DNS cache flag.
    pub cache_enabled: bool,
    /// Theme appearance preference.
    pub appearance: AppAppearance,
    /// FlClash-inspired Material You accent color seed.
    pub accent: ThemeAccent,
    /// Selected UI language (`System` follows OS locale reactively).
    pub language: AppLanguage,
    /// Routing strategy for GitHub-hosted filter subscriptions (`Auto` uses smart acceleration).
    pub github_mirror_mode: GithubMirrorMode,
    /// Optional user-defined GitHub mirror prefix (e.g. `https://ghfast.top` or `...?url={url}`).
    pub custom_github_mirror: String,
    /// Enabled built-in preset IDs.
    pub enabled_presets: Vec<String>,
    /// Built-in preset IDs already known to this persisted snapshot so newly shipped
    /// default-enabled built-in shields (like `video-ads-shield`) activate cleanly on upgrade
    /// without overriding explicit user opt-outs.
    #[serde(default = "Vec::new")]
    pub known_presets: Vec<String>,
    /// User-added remote subscription URLs.
    pub custom_subscriptions: Vec<CustomSubscription>,
    /// User-defined allow/block filter rules.
    pub user_rules: Vec<String>,
    /// Android package names bypassed from the local VPN tunnel.
    pub bypassed_apps: Vec<String>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            protection_enabled: true,
            block_mode: BlockMode::NullIp,
            upstream_id: UPSTREAM_PRESETS[0].id.to_owned(),
            cname_uncloaking: true,
            cache_enabled: true,
            appearance: AppAppearance::System,
            accent: ThemeAccent::Adaptive,
            language: AppLanguage::System,
            github_mirror_mode: GithubMirrorMode::Auto,
            custom_github_mirror: String::new(),
            enabled_presets: BUILTIN_PRESETS
                .iter()
                .filter(|p| p.enabled_by_default)
                .map(|p| p.id.to_owned())
                .collect(),
            known_presets: BUILTIN_PRESETS.iter().map(|p| p.id.to_owned()).collect(),
            custom_subscriptions: Vec::new(),
            user_rules: Vec::new(),
            bypassed_apps: vec!["com.android.vending".to_owned()],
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

/// Shared reactive controller holding UI signals, the live Rust [`DnsResolver`],
/// fetched remote rule payloads, and optional desktop [`LocalDnsServer`].
#[derive(Clone)]
pub struct AppController {
    // Navigation & transient UI state
    pub active_tab: Signal<AppTab>,
    pub filter_subtab: Signal<FilterSubTab>,
    pub log_filter: Signal<LogFilter>,
    pub log_search: Signal<String>,
    pub test_domain_input: Signal<String>,
    pub last_inspection: Signal<Option<DomainInspection>>,
    pub video_audit_report: Signal<Option<VideoAuditReport>>,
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
    pub show_add_subscription: Signal<bool>,
    pub show_export_preview: Signal<bool>,
    pub show_advanced_settings: Signal<bool>,

    // Toast & Notification Center state
    pub active_toast: Signal<Option<ToastItem>>,
    pub toast_hovered: Signal<bool>,
    pub toast_focused: Signal<bool>,
    pub visible_notifications: Signal<Vec<(u64, NotificationItem, ToastTransitionStatus)>>,
    pub inbox_notifications: Signal<Vec<NotificationItem>>,
    pub unread_notifications: Signal<usize>,
    pub notif_expanded: Signal<bool>,
    pub notif_inbox_open: Signal<bool>,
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
    pub protection_enabled: Signal<bool>,
    pub block_mode: Signal<BlockMode>,
    pub upstream_id: Signal<String>,
    pub cname_uncloaking: Signal<bool>,
    pub cache_enabled: Signal<bool>,
    pub appearance: Signal<AppAppearance>,
    pub accent: Signal<ThemeAccent>,
    pub language: Signal<AppLanguage>,
    pub github_mirror_mode: Signal<GithubMirrorMode>,
    pub custom_github_mirror: Signal<String>,
    pub active_github_channel: Signal<Option<String>>,
    pub subscriptions: Signal<Vec<SubscriptionRow>>,
    pub user_rules: Signal<Vec<String>>,
    pub bypassed_apps: Signal<Vec<String>>,

    // Live telemetry & engine snapshots
    pub engine_stats: Signal<EngineStats>,
    pub traffic_stats: Signal<TrafficStats>,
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
    resolver: Arc<DnsResolver>,
    fetched_rules: Rc<RefCell<BTreeMap<String, String>>>,
    synced_channels: Rc<RefCell<BTreeMap<String, String>>>,
    github_channel_ranker: Rc<RefCell<SmartChannelRanker>>,
    notif_manager: Rc<RefCell<ToastManager<u64, NotificationItem>>>,
    main_window_ref: Rc<RefCell<Option<WindowRef>>>,
    toast_timer: Rc<RefCell<Option<Spawned<()>>>>,
    notif_timer: Rc<RefCell<Option<Spawned<()>>>>,
    #[cfg(not(target_arch = "wasm32"))]
    local_server: Rc<RefCell<Option<LocalDnsServer>>>,
    #[cfg(not(target_arch = "wasm32"))]
    http_proxy_server: Rc<RefCell<Option<HttpFilterProxy>>>,
    #[cfg(not(target_arch = "wasm32"))]
    starting_proxy: Rc<Cell<bool>>,
    #[cfg(not(target_arch = "wasm32"))]
    system_proxy_seq: Rc<Cell<u64>>,
    #[cfg(not(target_arch = "wasm32"))]
    proxy_watcher_stop: Rc<RefCell<Option<tokio::sync::watch::Sender<bool>>>>,
    toggle_seq: Rc<Cell<u64>>,
    toast_seq: Rc<Cell<u64>>,
    notif_seq: Rc<Cell<u64>>,
    last_dns_error_notified: Rc<Cell<u64>>,
    export_dirty: Rc<Cell<bool>>,
}

impl AppController {
    /// Initializes the application controller, restoring persisted settings from NSH storage
    /// and compiling all enabled open-source filter lists into the live Rust engine.
    #[must_use]
    pub fn init() -> Self {
        let persisted = load_persisted_state();
        let platform = detect_platform();
        let fetched_rules: Rc<RefCell<BTreeMap<String, String>>> =
            Rc::new(RefCell::new(BTreeMap::new()));
        let synced_channels: Rc<RefCell<BTreeMap<String, String>>> =
            Rc::new(RefCell::new(BTreeMap::new()));
        let github_channel_ranker: Rc<RefCell<SmartChannelRanker>> =
            Rc::new(RefCell::new(SmartChannelRanker::new()));

        let enabled_set: HashSet<String> = persisted.enabled_presets.iter().cloned().collect();
        let mut initial_subs = build_subscription_rows(
            &enabled_set,
            &persisted.custom_subscriptions,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );

        let (engine, counts) =
            compile_engine(&initial_subs, &persisted.user_rules, &BTreeMap::new())
                .unwrap_or_else(|_| (FilterEngine::empty(), BTreeMap::new()));
        for row in &mut initial_subs {
            row.rule_count = counts.get(&row.id).copied().unwrap_or(0);
        }

        let engine_stats_val = engine.stats();
        let upstream_preset =
            upstream_preset_by_id(&persisted.upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
        let resolver_cfg = ResolverConfig {
            protection_enabled: persisted.protection_enabled,
            block_mode: persisted.block_mode,
            cname_uncloaking: persisted.cname_uncloaking,
            cache_enabled: persisted.cache_enabled,
            upstream_label: upstream_preset.name.to_owned(),
        };
        let upstream = Arc::new(NetworkUpstream::new(upstream_preset.to_protocol()));
        let resolver = Arc::new(DnsResolver::new(Arc::new(engine), upstream, resolver_cfg));

        // Apply saved appearance immediately.
        set_color_scheme(persisted.appearance.to_nsh());

        tracing::info!(
            os = platform.os_badge,
            protection_enabled = persisted.protection_enabled,
            block_mode = ?persisted.block_mode,
            upstream = upstream_preset.id,
            dns_rules = engine_stats_val.total_dns_rules(),
            http_path_rules = engine_stats_val.http_path_rules,
            cosmetic_rules = engine_stats_val.cosmetic_rules,
            engine_mem_kb = engine_stats_val.estimated_memory_bytes / 1024,
            "AdShield controller initialized"
        );

        let controller = Self {
            active_tab: signal(AppTab::Protection),
            filter_subtab: signal(FilterSubTab::Subscriptions),
            log_filter: signal(LogFilter::All),
            log_search: signal(String::new()),
            test_domain_input: signal(String::new()),
            last_inspection: signal(None),
            video_audit_report: signal(None),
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
            show_add_subscription: signal(false),
            show_export_preview: signal(false),
            show_advanced_settings: signal(false),

            active_toast: signal(None),
            toast_hovered: signal(false),
            toast_focused: signal(false),
            visible_notifications: signal(Vec::new()),
            inbox_notifications: signal(Vec::new()),
            unread_notifications: signal(0),
            notif_expanded: signal(false),
            notif_inbox_open: signal(false),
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

            protection_enabled: signal(persisted.protection_enabled),
            block_mode: signal(persisted.block_mode),
            upstream_id: signal(upstream_preset.id.to_owned()),
            cname_uncloaking: signal(persisted.cname_uncloaking),
            cache_enabled: signal(persisted.cache_enabled),
            appearance: signal(persisted.appearance),
            accent: signal(persisted.accent),
            language: signal(persisted.language),
            github_mirror_mode: signal(persisted.github_mirror_mode),
            custom_github_mirror: signal(persisted.custom_github_mirror),
            active_github_channel: signal(None),
            subscriptions: signal(initial_subs),
            user_rules: signal(persisted.user_rules),
            bypassed_apps: signal(persisted.bypassed_apps),

            engine_stats: signal(engine_stats_val),
            traffic_stats: signal(resolver.traffic_stats()),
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

            resolver,
            fetched_rules,
            synced_channels,
            github_channel_ranker,
            notif_manager: Rc::new(RefCell::new(ToastManager::new(notification_stack_motion()))),
            main_window_ref: Rc::new(RefCell::new(None)),
            toast_timer: Rc::new(RefCell::new(None)),
            notif_timer: Rc::new(RefCell::new(None)),
            #[cfg(not(target_arch = "wasm32"))]
            local_server: Rc::new(RefCell::new(None)),
            #[cfg(not(target_arch = "wasm32"))]
            http_proxy_server: Rc::new(RefCell::new(None)),
            #[cfg(not(target_arch = "wasm32"))]
            starting_proxy: Rc::new(Cell::new(false)),
            #[cfg(not(target_arch = "wasm32"))]
            system_proxy_seq: Rc::new(Cell::new(0)),
            #[cfg(not(target_arch = "wasm32"))]
            proxy_watcher_stop: Rc::new(RefCell::new(None)),
            toggle_seq: Rc::new(Cell::new(0)),
            toast_seq: Rc::new(Cell::new(0)),
            notif_seq: Rc::new(Cell::new(0)),
            last_dns_error_notified: Rc::new(Cell::new(0)),
            export_dirty: Rc::new(Cell::new(true)),
        };

        // Clear inline field validation errors as soon as the user edits the field.
        clear_error_on_edit(controller.test_domain_input, controller.domain_input_error);
        clear_error_on_edit(controller.new_sub_name, controller.sub_input_error);
        clear_error_on_edit(controller.new_sub_url, controller.sub_input_error);
        clear_error_on_edit(controller.custom_mirror_input, controller.mirror_input_error);
        clear_error_on_edit(controller.custom_rule_input, controller.custom_rule_input_error);
        clear_error_on_edit(controller.new_bypass_app, controller.bypass_input_error);

        // Keep Activity/Home telemetry synchronized when switching visible tabs (on demand,
        // without polling when on other tabs or in quiet background mode).
        {
            let tab_ctrl = controller.clone();
            let prev_tab = Cell::new(AppTab::Protection);
            effect(move || {
                let next = tab_ctrl.active_tab.get();
                if prev_tab.replace(next) != next
                    && tab_ctrl.ui_visible.get_untracked()
                    && matches!(next, AppTab::Protection | AppTab::Activity | AppTab::Settings)
                {
                    tab_ctrl.refresh_telemetry();
                }
            });
        }

        // Stream live resolver events (system proxy + local UDP proxy) with foreground burst
        // coalescing (leading-edge immediate, max ~8 Hz under flood) and quiet background mode
        // (zero UI log cloning; lightweight 2s coalesced tray + error-burst check only).
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
            *controller.proxy_watcher_stop.borrow_mut() = Some(stop_tx);
            let mut events_rx = controller.resolver.subscribe_query_events();
            let watch_ctrl = controller.clone();
            let install_signal_hook = controller.platform.is_desktop;
            drop(spawn(async move {
                // Install the termination restore hook inside NSH's active Tokio runtime so it
                // reuses the shared runtime without spawning an extra OS thread or runtime.
                if install_signal_hook {
                    crate::system_proxy::install_exit_restore_handler();
                }
                const FOREGROUND_COALESCE: Duration = Duration::from_millis(120);
                const BACKGROUND_COALESCE: Duration = Duration::from_secs(2);
                let mut last_fg_refresh: Option<tokio::time::Instant> = None;

                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                        changed = events_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            if !watch_ctrl.ui_visible.get_untracked() {
                                // Quiet background mode: coalesce ad-blocking bursts for 2s, then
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

            let is_desktop_cleanup = controller.platform.is_desktop;
            let server_cleanup = controller.local_server.clone();
            let http_cleanup = controller.http_proxy_server.clone();
            let watcher_cleanup = controller.proxy_watcher_stop.clone();
            let toast_timer_cleanup = controller.toast_timer.clone();
            let notif_timer_cleanup = controller.notif_timer.clone();
            cleanup(move || {
                if let Some(t) = toast_timer_cleanup.borrow_mut().take() {
                    t.cancel();
                }
                if let Some(t) = notif_timer_cleanup.borrow_mut().take() {
                    t.cancel();
                }
                if let Some(stop_tx) = watcher_cleanup.borrow_mut().take() {
                    let _ = stop_tx.send(true);
                }
                let _ = server_cleanup.borrow_mut().take();
                let _ = http_cleanup.borrow_mut().take();
                if is_desktop_cleanup {
                    crate::system_proxy::restore_system_proxy();
                }
            });

            if controller.platform.is_desktop && persisted.protection_enabled {
                controller.sync_desktop_system_proxy(true);
            }
        }

        // Listen for host-pushed telemetry events when embedded in a native iOS/Android shell.
        let telemetry_ctrl = controller.clone();
        on_host_event("vpn.status", move |payload| {
            if let Some(active) = payload.get("active").and_then(nsh_core::JsonValue::as_bool) {
                let was_enabled = telemetry_ctrl.protection_enabled.get_untracked();
                telemetry_ctrl
                    .toggle_seq
                    .set(telemetry_ctrl.toggle_seq.get().wrapping_add(1));
                telemetry_ctrl.protection_enabled.set(active);
                telemetry_ctrl.resolver.update_config(|cfg| {
                    cfg.protection_enabled = active;
                });
                telemetry_ctrl.persist();

                if active {
                    telemetry_ctrl.vpn_error.set(None);
                    telemetry_ctrl.resolve_notification_by_key("vpn.error");
                } else if was_enabled {
                    let lang = telemetry_ctrl.lang_untracked();
                    telemetry_ctrl
                        .vpn_error
                        .set(Some(lang.notif_vpn_disconnected_body().to_owned()));
                    telemetry_ctrl.push_notification(
                        Some("vpn.error"),
                        lang.notif_vpn_disconnected_title(),
                        lang.notif_vpn_disconnected_body(),
                        NotificationSeverity::Warning,
                        true,
                        vec![NotificationAction {
                            label: lang.btn_reconnect().to_owned(),
                            kind: NotificationActionKind::RetryVpnEnable,
                            primary: true,
                        }],
                    );
                }
            }
        });

        // Sync initial rules, resolver config, Safari JSON (iOS), and split-tunnel bypass apps
        // to the native host bridge so the VPN tunnel starts with exact persisted state.
        controller.push_safari_rules_sync(&controller.resolver.engine());
        controller.push_vpn_config_sync();
        controller.push_bypass_apps_sync();

        controller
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
        haptic(Haptic::Selection);
    }

    /// Toggles system ad-blocking protection from the on-screen Protection hero card (silent in-place feedback).
    pub fn toggle_protection(&self) {
        self.toggle_protection_inner(false);
    }

    /// Toggles system ad-blocking protection from external triggers (global hotkey, menu, tray, deep link)
    /// and confirms via a brief Status toast.
    pub fn toggle_protection_from_shell(&self) {
        self.toggle_protection_inner(true);
    }

    fn toggle_protection_inner(&self, show_toast: bool) {
        let prev = self.protection_enabled.get_untracked();
        let next = !prev;
        let seq = self.toggle_seq.get().wrapping_add(1);
        self.toggle_seq.set(seq);
        tracing::info!(enabled = next, from_shell = show_toast, "Protection state toggled");

        self.protection_enabled.set(next);
        self.vpn_error.set(None);
        if next {
            self.resolve_notification_by_key("vpn.error");
        }
        self.resolver.update_config(|cfg| {
            cfg.protection_enabled = next;
        });
        haptic(Haptic::Impact(HapticImpact::Medium));
        self.persist();

        // Always sync latest config & active rules BEFORE requesting the native tunnel start/stop.
        self.push_vpn_config_sync();
        if self.platform.is_desktop {
            self.sync_desktop_system_proxy(next);
        }

        if show_toast {
            let lang = self.lang_untracked();
            self.show_status_toast(lang.notice_shield_toggled(next));
        }

        // Notify native iOS/Android embedding shell if present (standalone returns `Unavailable`).
        let ctrl = self.clone();
        drop(spawn(async move {
            let call_res =
                host_call("vpn.setEnabled", serde_json::json!({ "enabled": next })).await;
            let rejection_reason: Option<String> = match call_res {
                Ok(val) => {
                    let explicitly_failed =
                        val.get("ok").and_then(nsh_core::JsonValue::as_bool) == Some(false);
                    let mismatched_enabled = val
                        .get("enabled")
                        .and_then(nsh_core::JsonValue::as_bool)
                        .is_some_and(|actual| actual != next);
                    if explicitly_failed || mismatched_enabled {
                        let detail = val
                            .get("error")
                            .or_else(|| val.get("reason"))
                            .or_else(|| val.get("message"))
                            .and_then(nsh_core::JsonValue::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| {
                                ctrl.lang_untracked()
                                    .default_vpn_rejected_reason()
                                    .to_owned()
                            });
                        Some(detail)
                    } else {
                        None
                    }
                }
                // Standalone desktop / headless mode has no native embedding host; keep local toggle.
                Err(HostError::Unavailable) => None,
                Err(err) => Some(err.to_string()),
            };

            if let Some(reason) = rejection_reason
                && ctrl.toggle_seq.get() == seq
            {
                tracing::warn!(reason = %reason, "Native host rejected protection toggle");
                ctrl.protection_enabled.set(prev);
                ctrl.resolver.update_config(|cfg| {
                    cfg.protection_enabled = prev;
                });
                ctrl.persist();
                ctrl.push_vpn_config_sync();
                haptic(Haptic::Notification(HapticNotification::Error));
                let lang = ctrl.lang_untracked();
                let msg = lang.notice_vpn_rejected(&reason);
                ctrl.vpn_error.set(Some(msg.clone()));
                ctrl.push_notification(
                    Some("vpn.error"),
                    lang.notif_vpn_rejected_title(),
                    msg,
                    NotificationSeverity::Error,
                    true,
                    vec![NotificationAction {
                        label: lang.btn_retry().to_owned(),
                        kind: NotificationActionKind::RetryVpnEnable,
                        primary: true,
                    }],
                );
            }
        }));
    }

    /// Evaluates `domain_input` (plain domain or `http(s)://...` URL) against the live Rust
    /// filter engine and records domain lookups in the query log.
    pub fn inspect_domain_text(&self, domain_input: &str) {
        let trimmed = domain_input.trim();
        let lang = self.lang_untracked();
        if trimmed.is_empty() {
            self.domain_input_error
                .set(Some(lang.notice_enter_domain().to_owned()));
            return;
        }

        // Support inspecting full HTTP/HTTPS video ad URLs (e.g. `https://reading.snssdk.com/api/ad/v1/splash`)
        // and bare `host/path` or `host?query` inputs in addition to standard RFC 1035 domain names.
        if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('?') {
            #[cfg(not(target_arch = "wasm32"))]
            let started = std::time::Instant::now();
            let engine = self.resolver.engine();
            if let Some(raw_decision) = engine.try_evaluate_url(trimmed) {
                let decision = if self.protection_enabled.get_untracked() {
                    raw_decision
                } else {
                    Decision::Allowed { matched_rule: None }
                };
                let (outcome, matched_rule, list_id) = match decision {
                    Decision::Blocked { matched_rule } => (
                        QueryOutcome::Blocked,
                        Some(matched_rule.raw),
                        Some(matched_rule.list_id),
                    ),
                    Decision::Allowed { matched_rule } => (
                        QueryOutcome::Allowed,
                        matched_rule.as_ref().map(|r| r.raw.clone()),
                        matched_rule.map(|r| r.list_id),
                    ),
                };
                #[cfg(not(target_arch = "wasm32"))]
                let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                #[cfg(target_arch = "wasm32")]
                let latency_us = 0;

                if outcome.is_blocked() {
                    haptic(Haptic::Notification(HapticNotification::Warning));
                } else {
                    haptic(Haptic::Notification(HapticNotification::Success));
                }
                self.last_inspection.set(Some(DomainInspection {
                    domain: trimmed.to_owned(),
                    record_type: DnsRecordType::A,
                    outcome,
                    matched_rule,
                    list_id,
                    latency_us,
                }));
                self.domain_input_error.set(None);
                return;
            }
        }

        match self.resolver.inspect_domain(trimmed, DnsRecordType::A) {
            Ok(result) => {
                if result.outcome.is_blocked() {
                    haptic(Haptic::Notification(HapticNotification::Warning));
                } else {
                    haptic(Haptic::Notification(HapticNotification::Success));
                }
                self.last_inspection.set(Some(result));
                self.refresh_telemetry();
                self.domain_input_error.set(None);
            }
            Err(_) => {
                self.domain_input_error
                    .set(Some(lang.notice_invalid_domain(trimmed)));
            }
        }
    }

    /// Evaluates whatever domain is currently in `test_domain_input`.
    pub fn inspect_current_input(&self) {
        let input = self.test_domain_input.get_untracked();
        self.inspect_domain_text(&input);
    }

    /// Runs the built-in multi-platform video ad-blocking & playback-safety audit
    /// (Hongguo Short Drama, Douyin, Kuaishou, Bilibili, Tencent Video, iQIYI,
    /// Youku, MangoTV, YouTube, TikTok, Twitch) against the live active filter engine.
    pub fn run_video_shield_test(&self) {
        let cname_enabled = self.cname_uncloaking.get_untracked();
        let report = if self.protection_enabled.get_untracked() {
            let engine = self.resolver.engine();
            run_video_shield_audit_with_options(&engine, cname_enabled)
        } else {
            run_video_shield_audit_with_options(&FilterEngine::empty(), false)
        };

        // Record representative Hongguo Short Drama ad & playback probes into live telemetry
        // so the Dashboard counters and Activity log reflect real test traffic immediately.
        for sample in [
            "api-access.pangolin-sdk-toutiao.com",
            "p3-ad-sign.byteimg.com",
            "ads3-normal-lq.zijieapi.com",
            "v3-novelapp.fqnovelvod.com",
            "reading.snssdk.com",
        ] {
            let _ = self.resolver.inspect_domain(sample, DnsRecordType::A);
        }

        let all_ok = report.all_passed();
        self.video_audit_report.set(Some(report));
        self.refresh_telemetry();
        haptic(Haptic::Notification(if all_ok {
            HapticNotification::Success
        } else {
            HapticNotification::Warning
        }));
    }

    /// Toggles a filter list subscription on or off and recompiles the engine atomically.
    pub fn toggle_subscription(&self, list_id: &str) {
        let mut rows = self.subscriptions.get_untracked();
        let mut found = false;
        for row in &mut rows {
            if row.id == list_id {
                row.enabled = !row.enabled;
                found = true;
                break;
            }
        }
        if found {
            self.subscriptions.set(rows);
            self.recompile_and_persist();
            haptic(Haptic::Selection);
        }
    }

    /// Adds a user-provided remote filter list URL subscription.
    pub fn add_custom_subscription(&self) {
        let name = self.new_sub_name.get_untracked().trim().to_owned();
        let url = self.new_sub_url.get_untracked().trim().to_owned();
        let lang = self.lang_untracked();

        if name.is_empty() || !(url.starts_with("https://") || url.starts_with("http://")) {
            self.sub_input_error
                .set(Some(lang.notice_invalid_sub_input().to_owned()));
            return;
        }

        let slug: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let mut rows = self.subscriptions.get_untracked();
        if rows.iter().any(|r| r.name == name || r.url == url) {
            self.sub_input_error
                .set(Some(lang.notice_duplicate_sub().to_owned()));
            return;
        }

        let candidate_id = if slug.is_empty() {
            format!("custom-{:08x}", fnv1a_64(&format!("{name}\0{url}")) as u32)
        } else {
            format!("custom-{slug}")
        };
        let id = if rows.iter().any(|r| r.id == candidate_id) {
            format!("{candidate_id}-{:04x}", (fnv1a_64(&url) & 0xffff) as u16)
        } else {
            candidate_id
        };

        rows.push(SubscriptionRow {
            id,
            name: name.clone(),
            description: "Custom remote filter subscription".to_owned(),
            url,
            category_label: "Custom".to_owned(),
            enabled: true,
            is_custom: true,
            rule_count: 0,
            synced_live: false,
            synced_via: None,
        });
        self.subscriptions.set(rows);
        self.new_sub_name.set(String::new());
        self.new_sub_url.set(String::new());
        self.sub_input_error.set(None);
        self.recompile_and_persist();
        self.show_action_toast(
            lang.toast_sub_added(&name),
            lang.btn_refresh_action(),
            ToastActionKind::RefreshSubscriptions,
        );
    }

    /// Removes a user-added custom filter list subscription and offers Undo.
    pub fn remove_custom_subscription(&self, list_id: &str) {
        let mut rows = self.subscriptions.get_untracked();
        let Some(index) = rows.iter().position(|r| r.is_custom && r.id == list_id) else {
            return;
        };
        let removed_row = rows.remove(index);
        let rules_text = self.fetched_rules.borrow_mut().remove(list_id);
        let channel = self.synced_channels.borrow_mut().remove(list_id);
        self.subscriptions.set(rows);
        self.recompile_and_persist();

        let lang = self.lang_untracked();
        let name = removed_row.name.clone();
        self.show_action_toast(
            lang.toast_sub_removed(&name),
            lang.btn_undo(),
            ToastActionKind::UndoRemoveCustomSub {
                row: removed_row,
                rules_text,
                channel,
                index,
            },
        );
    }

    /// Selects the GitHub subscription acceleration strategy (`Auto` / `JsDelivr` / `GhProxy` / `Direct`).
    pub fn select_github_mirror_mode(&self, mode: GithubMirrorMode) {
        self.github_mirror_mode.set(mode);
        self.github_channel_ranker.borrow_mut().reset();
        if mode == GithubMirrorMode::Direct {
            self.active_github_channel.set(None);
        }
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Saves or clears the user-defined custom GitHub mirror prefix from `custom_mirror_input`.
    pub fn apply_custom_github_mirror(&self) {
        let raw = self.custom_mirror_input.get_untracked();
        let trimmed = raw.trim();
        let lang = self.lang_untracked();
        if trimmed.is_empty() {
            self.custom_github_mirror.set(String::new());
            self.custom_mirror_input.set(String::new());
            self.mirror_input_error.set(None);
            self.github_channel_ranker.borrow_mut().reset();
            self.persist();
            haptic(Haptic::Selection);
            self.show_status_toast(lang.notice_custom_mirror_cleared());
            return;
        }
        let Some(normalized) = normalize_custom_mirror_prefix(trimmed) else {
            self.mirror_input_error
                .set(Some(lang.notice_invalid_custom_mirror().to_owned()));
            return;
        };
        self.custom_github_mirror.set(normalized.clone());
        self.custom_mirror_input.set(normalized.clone());
        self.mirror_input_error.set(None);
        self.github_channel_ranker.borrow_mut().reset();
        if self.github_mirror_mode.get_untracked() == GithubMirrorMode::Direct {
            self.github_mirror_mode.set(GithubMirrorMode::Auto);
        }
        self.persist();
        haptic(Haptic::Selection);
        self.show_status_toast(lang.notice_custom_mirror_saved(&normalized));
    }

    /// Fetches updated rules from all enabled subscription URLs via NSH's async `fetch`,
    /// automatically routing GitHub subscriptions through smart acceleration channels
    /// with adaptive health ranking, staggered failover, and direct fallback.
    pub fn refresh_subscriptions(&self) {
        if self.refreshing_lists.get_untracked() {
            return;
        }
        self.refreshing_lists.set(true);
        self.subscriptions_error.set(None);
        let lang = self.lang_untracked();
        let progress_toast_id = self.show_progress_toast(lang.toast_syncing_lists());

        let ctrl = self.clone();
        let mirror_mode = self.github_mirror_mode.get_untracked();
        let custom_mirror_raw = self.custom_github_mirror.get_untracked();
        let custom_mirror = (!custom_mirror_raw.trim().is_empty()).then_some(custom_mirror_raw);
        let targets: Vec<(String, String)> = self
            .subscriptions
            .get_untracked()
            .into_iter()
            .filter(|r| r.enabled)
            .map(|r| (r.id, r.url))
            .collect();
        tracing::info!(
            target_count = targets.len(),
            ?mirror_mode,
            has_custom_mirror = custom_mirror.is_some(),
            "Starting filter subscription refresh"
        );

        drop(spawn(async move {
            let mut updated_count = 0usize;
            let mut fallback_count = 0usize;
            let mut accelerated_count = 0usize;

            for (id, url) in targets {
                let is_github = is_github_subscription_url(&url);
                let mut candidates =
                    resolve_subscription_fetch_urls(&url, mirror_mode, custom_mirror.as_deref());
                if is_github {
                    ctrl.github_channel_ranker
                        .borrow()
                        .rank_candidates(&mut candidates);
                }

                let allow_staggered_hedge =
                    is_github && mirror_mode == GithubMirrorMode::Auto && custom_mirror.is_none();

                match fetch_subscription_smart(
                    &id,
                    &candidates,
                    allow_staggered_hedge,
                    is_github,
                    &ctrl.github_channel_ranker,
                )
                .await
                {
                    Some(synced) => {
                        ctrl.fetched_rules
                            .borrow_mut()
                            .insert(id.clone(), synced.text);
                        if synced.is_accelerated {
                            ctrl.synced_channels.borrow_mut().insert(id, synced.channel);
                            accelerated_count += 1;
                        } else {
                            ctrl.synced_channels.borrow_mut().remove(&id);
                        }
                        updated_count += 1;
                    }
                    None => {
                        fallback_count += 1;
                    }
                }
            }

            let best_channel = ctrl
                .github_channel_ranker
                .borrow()
                .best_healthy_channel()
                .map(str::to_owned);
            ctrl.active_github_channel.set(best_channel);

            ctrl.recompile_and_persist();
            ctrl.refreshing_lists.set(false);
            tracing::info!(
                updated_count,
                fallback_count,
                accelerated_count,
                "Filter subscription refresh completed"
            );
            haptic(Haptic::Notification(HapticNotification::Success));

            let lang = ctrl.lang_untracked();
            let summary = lang.notice_sync_result_with_accel(
                updated_count,
                fallback_count,
                accelerated_count,
            );
            let status_duration = status_toast_duration_ms(&summary);

            if fallback_count == 0 && updated_count > 0 {
                ctrl.subscriptions_error.set(None);
                ctrl.resolve_notification_by_key("sync.failed");
                ctrl.morph_toast(
                    progress_toast_id,
                    summary.clone(),
                    ToastKind::Status,
                    status_duration,
                    true,
                );
                ctrl.send_os_notification_if_backgrounded(
                    "sync.done",
                    lang.notif_sync_done_title(),
                    &summary,
                );
            } else {
                ctrl.subscriptions_error.set(Some(summary.clone()));
                if updated_count > 0 {
                    ctrl.morph_toast(
                        progress_toast_id,
                        summary.clone(),
                        ToastKind::Action {
                            action_label: lang.btn_view().to_owned(),
                            action: ToastActionKind::OpenFilters,
                        },
                        5500,
                        true,
                    );
                } else {
                    ctrl.dismiss_toast_by_id(progress_toast_id);
                }
                ctrl.push_notification(
                    Some("sync.failed"),
                    lang.notif_sync_issue_title(),
                    summary,
                    NotificationSeverity::Warning,
                    true,
                    vec![
                        NotificationAction {
                            label: lang.btn_open_filters().to_owned(),
                            kind: NotificationActionKind::OpenFilters,
                            primary: false,
                        },
                        NotificationAction {
                            label: lang.btn_retry().to_owned(),
                            kind: NotificationActionKind::RetrySyncLists,
                            primary: true,
                        },
                    ],
                );
            }
        }));
    }

    /// Adds a custom user rule (auto-formatting bare domains according to `custom_rule_mode`).
    pub fn add_custom_rule_from_input(&self) {
        let raw = self.custom_rule_input.get_untracked();
        let mode = self.custom_rule_mode.get_untracked();
        let lang = self.lang_untracked();
        let Some(formatted) = format_user_rule_input(&raw, mode) else {
            self.custom_rule_input_error
                .set(Some(lang.notice_invalid_rule_input().to_owned()));
            return;
        };

        let mut rules = self.user_rules.get_untracked();
        if rules.contains(&formatted) {
            self.custom_rule_input_error
                .set(Some(lang.notice_rule_exists(&formatted)));
            return;
        }
        rules.insert(0, formatted.clone());

        // Validate compilation before committing (catches invalid user regexes cleanly!).
        let subs = self.subscriptions.get_untracked();
        let fetched = self.fetched_rules.borrow();
        if let Err(err) = compile_engine(&subs, &rules, &fetched) {
            self.custom_rule_input_error
                .set(Some(lang.notice_rule_rejected(&err.to_string())));
            return;
        }
        drop(fetched);

        self.user_rules.set(rules);
        self.custom_rule_input.set(String::new());
        self.custom_rule_input_error.set(None);
        self.recompile_and_persist();
        haptic(Haptic::Selection);
        self.show_status_toast(lang.notice_rule_added(&formatted));
    }

    /// One-tap allowlist action from the Query Log (immediate apply + Undo toast).
    pub fn quick_allow_domain(&self, domain: &str) {
        self.quick_override_domain(domain, true);
    }

    /// One-tap blocklist action from the Query Log (immediate apply + Undo toast).
    pub fn quick_block_domain(&self, domain: &str) {
        self.quick_override_domain(domain, false);
    }

    fn quick_override_domain(&self, domain: &str, allow: bool) {
        let Some(norm) = normalize_domain(domain) else {
            return;
        };
        let needs_important = domain_matches_important_rule(&self.resolver.engine(), &norm);
        let prefix = if allow { "@@" } else { "" };
        let rule = if needs_important {
            format!("{prefix}||{norm}^$important")
        } else {
            format!("{prefix}||{norm}^")
        };

        let mut rules = self.user_rules.get_untracked();
        let removed_rules = take_conflicting_user_rules(&mut rules, &norm);
        rules.insert(0, rule.clone());
        self.user_rules.set(rules);
        self.recompile_and_persist();
        haptic(Haptic::Notification(if allow {
            HapticNotification::Success
        } else {
            HapticNotification::Warning
        }));

        let lang = self.lang_untracked();
        let msg = if allow {
            lang.toast_allowlisted(&norm)
        } else {
            lang.toast_blocklisted(&norm)
        };
        self.show_action_toast(
            msg,
            lang.btn_undo(),
            ToastActionKind::UndoQuickRule {
                domain: norm,
                added_rule: rule,
                removed_rules,
            },
        );
    }

    /// Deletes a single user custom rule by exact text and offers Undo.
    pub fn remove_user_rule(&self, rule_text: &str) {
        let mut rules = self.user_rules.get_untracked();
        let Some(index) = rules.iter().position(|r| r == rule_text) else {
            return;
        };
        let removed = rules.remove(index);
        self.user_rules.set(rules);
        self.recompile_and_persist();
        let lang = self.lang_untracked();
        self.show_action_toast(
            lang.notice_rule_removed(&removed),
            lang.btn_undo(),
            ToastActionKind::UndoRemoveUserRule {
                rule: removed,
                index,
            },
        );
    }

    /// Switches the active upstream encrypted DNS preset (selection highlights in place).
    pub fn select_upstream(&self, preset_id: &str) {
        let Some(preset) = upstream_preset_by_id(preset_id) else {
            return;
        };
        tracing::info!(upstream_id = preset.id, upstream_name = preset.name, "Upstream DNS changed");
        self.upstream_id.set(preset.id.to_owned());
        self.resolver.replace_upstream(
            preset.name.to_owned(),
            Arc::new(NetworkUpstream::new(preset.to_protocol())),
        );
        self.mark_export_dirty();
        self.refresh_telemetry();
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
    }

    /// Switches the blocked DNS response synthesis policy (in-page control updates in place).
    pub fn select_block_mode(&self, mode: BlockMode) {
        self.select_block_mode_inner(mode, false);
    }

    /// Switches block mode from external menu/tray and confirms with a Status toast.
    pub fn select_block_mode_from_shell(&self, mode: BlockMode) {
        self.select_block_mode_inner(mode, true);
    }

    fn select_block_mode_inner(&self, mode: BlockMode, show_toast: bool) {
        tracing::info!(?mode, from_shell = show_toast, "Block mode changed");
        self.block_mode.set(mode);
        self.resolver.update_config(|cfg| {
            cfg.block_mode = mode;
        });
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
        if show_toast {
            self.show_status_toast(self.lang_untracked().notice_block_mode(mode));
        }
    }

    /// Toggles CNAME cloaking inspection.
    pub fn toggle_cname_uncloaking(&self) {
        let next = !self.cname_uncloaking.get_untracked();
        self.cname_uncloaking.set(next);
        self.resolver.update_config(|cfg| {
            cfg.cname_uncloaking = next;
        });
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
    }

    /// Toggles the TTL-aware DNS cache.
    pub fn toggle_cache_enabled(&self) {
        let next = !self.cache_enabled.get_untracked();
        self.cache_enabled.set(next);
        self.resolver.update_config(|cfg| {
            cfg.cache_enabled = next;
        });
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
    }

    /// Flushes cached DNS entries.
    pub fn clear_dns_cache(&self) {
        self.resolver.clear_cache();
        self.refresh_telemetry();
        self.show_status_toast(self.lang_untracked().notice_cache_cleared());
    }

    /// Prompts for confirmation before clearing the session query log and traffic counters.
    pub fn request_clear_query_log(&self) {
        let lang = self.lang_untracked();
        let ctrl = self.clone();
        drop(spawn(async move {
            let options = AlertDialogOptions {
                title: Some(SharedString::from(lang.dialog_clear_log_title())),
                description: Some(SharedString::from(lang.dialog_clear_log_desc())),
                actions: vec![
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_cancel()),
                        role: AlertDialogRole::Cancel,
                        id: SharedString::from("cancel"),
                    },
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_clear_confirm()),
                        role: AlertDialogRole::Destructive,
                        id: SharedString::from("clear"),
                    },
                ],
                presentation: AlertDialogPresentation::Alert,
                close_on_escape: Some(true),
                close_on_backdrop_press: Some(true),
                input: None,
            };
            if let Ok(res) = AlertDialog::show(options).await
                && res.action.as_deref() == Some("clear")
            {
                ctrl.clear_query_log();
            }
        }));
    }

    /// Clears the session query log and traffic counters immediately.
    pub fn clear_query_log(&self) {
        self.resolver.clear_logs();
        self.last_inspection.set(None);
        self.last_dns_error_notified.set(0);
        self.resolve_notification_by_key("upstream.error");
        self.refresh_telemetry();
        self.show_status_toast(self.lang_untracked().notice_log_cleared());
    }

    /// Ensures `export_content` reflects the latest filter engine & selected export format.
    pub fn ensure_export_ready(&self) {
        if self.export_dirty.get() || self.export_content.get_untracked().is_empty() {
            self.refresh_export();
        }
    }

    /// Selects an export format and regenerates the export preview immediately.
    pub fn select_export_format(&self, format: ExportFormat) {
        self.export_format.set(format);
        self.export_error.set(None);
        self.refresh_export();
    }

    /// Copies the active export artifact (Safari JSON / `.mobileconfig` / Shadowrocket) to clipboard.
    pub fn copy_export_to_clipboard(&self) {
        self.ensure_export_ready();
        let content = self.export_content.get_untracked();
        let fmt = self.export_format.get_untracked();
        drop(set_clipboard(content));
        self.export_error.set(None);
        haptic(Haptic::Notification(HapticNotification::Success));
        self.show_status_toast(self.lang_untracked().notice_copied_export(fmt));
    }

    /// Shares the active export artifact via the platform's native Share Sheet
    /// (iOS `UIActivityViewController`, Android share chooser, macOS share picker, Web `navigator.share`).
    pub fn share_export(&self) {
        self.ensure_export_ready();
        let content = self.export_content.get_untracked();
        let fmt = self.export_format.get_untracked();
        let ctrl = self.clone();
        drop(spawn(async move {
            let req = ShareRequest::new()
                .title(format!("AdShield {}", fmt.label()))
                .text(content);
            match share(req).await {
                Ok(_) => {
                    ctrl.export_error.set(None);
                    haptic(Haptic::Notification(HapticNotification::Success));
                    ctrl.show_status_toast(ctrl.lang_untracked().notice_shared_export(fmt));
                }
                Err(_) => {
                    ctrl.copy_export_to_clipboard();
                }
            }
        }));
    }

    /// Saves the active export artifact using the platform's native Save File dialog
    /// (macOS `NSSavePanel`, Windows `IFileSaveDialog`, Linux `GtkFileDialog`).
    pub fn save_export_to_file(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            self.copy_export_to_clipboard();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.ensure_export_ready();
            let content = self.export_content.get_untracked();
            let fmt = self.export_format.get_untracked();
            let dialog_title = self.lang_untracked().dialog_save_title(fmt.label());
            let ctrl = self.clone();
            drop(spawn(async move {
                let dialog = SaveDialog::new()
                    .title(dialog_title)
                    .file_name(fmt.filename())
                    .filter(FileFilter::new(fmt.label(), [fmt.extension()]));
                match pick_save_path(dialog).await {
                    Ok(Some(path)) => match std::fs::write(&path, content.as_bytes()) {
                        Ok(()) => {
                            tracing::info!(?fmt, path = %path.display(), bytes = content.len(), "Exported rules saved to file");
                            ctrl.export_error.set(None);
                            haptic(Haptic::Notification(HapticNotification::Success));
                            let display_name = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(fmt.filename());
                            ctrl.show_status_toast(ctrl.lang_untracked().notice_saved_file(display_name));
                        }
                        Err(err) => {
                            tracing::warn!(?fmt, path = %path.display(), error = %err, "Failed saving exported rules");
                            ctrl.export_error.set(Some(
                                ctrl.lang_untracked()
                                    .notice_file_write_failed(&err.to_string()),
                            ));
                        }
                    },
                    Ok(None) => {}
                    Err(_) => {
                        ctrl.copy_export_to_clipboard();
                    }
                }
            }));
        }
    }

    /// Imports a local `.txt`, `.hosts`, or `.conf` rule file via the OS native Open File dialog
    /// (macOS, Windows, Linux, iOS Files, Android Storage Access Framework).
    pub fn import_local_rule_file(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            self.subscriptions_error
                .set(Some(self.lang_untracked().notice_local_import_native_only().to_owned()));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dialog_title = self.lang_untracked().dialog_import_title();
            let ctrl = self.clone();
            drop(spawn(async move {
                let dialog = OpenDialog::files()
                    .title(dialog_title)
                    .filter(FileFilter::new(
                        "Filter Lists",
                        ["txt", "hosts", "conf", "list"],
                    ));
                match pick_paths(dialog).await {
                    Ok(Some(paths)) => {
                        let Some(path) = paths.into_iter().next() else {
                            return;
                        };
                        let bytes = match std::fs::read(&path) {
                            Ok(b) => b,
                            Err(err) => {
                                ctrl.subscriptions_error.set(Some(
                                    ctrl.lang_untracked()
                                        .notice_file_read_failed(&err.to_string()),
                                ));
                                return;
                            }
                        };
                        let validated = match validate_subscription_payload(None, &bytes) {
                            Ok(text) => text,
                            Err(reason) => {
                                ctrl.subscriptions_error.set(Some(
                                    ctrl.lang_untracked().notice_invalid_filter_file(reason),
                                ));
                                return;
                            }
                        };
                        let file_name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Local Filter List")
                            .to_owned();
                        ctrl.subscriptions_error.set(None);
                        ctrl.add_local_imported_list(
                            file_name,
                            path.display().to_string(),
                            validated,
                        );
                    }
                    Ok(None) => {}
                    Err(err) => {
                        ctrl.subscriptions_error.set(Some(
                            ctrl.lang_untracked()
                                .notice_file_picker_unavailable(&err.to_string()),
                        ));
                    }
                }
            }));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn add_local_imported_list(&self, name: String, source_label: String, rules_text: String) {
        let mut rows = self.subscriptions.get_untracked();
        let id = format!(
            "local-{:08x}",
            fnv1a_64(&format!("{name}\0{source_label}")) as u32
        );
        self.fetched_rules
            .borrow_mut()
            .insert(id.clone(), rules_text);
        if let Some(existing) = rows.iter_mut().find(|r| r.id == id) {
            existing.enabled = true;
            existing.synced_live = true;
        } else {
            rows.push(SubscriptionRow {
                id,
                name: name.clone(),
                description: format!("Imported local file ({source_label})"),
                url: source_label,
                category_label: "Local".to_owned(),
                enabled: true,
                is_custom: true,
                rule_count: 0,
                synced_live: true,
                synced_via: None,
            });
        }
        self.subscriptions.set(rows);
        self.recompile_and_persist();
        haptic(Haptic::Notification(HapticNotification::Success));
        self.show_status_toast(self.lang_untracked().notice_imported_file(&name));
    }

    /// Toggles OS Launch-at-Login on desktop platforms (`SMAppService`, Windows `Run`, Linux XDG).
    pub fn toggle_launch_at_login(&self) {
        let prev = self.launch_at_login.get_untracked();
        let next = !prev;
        self.launch_at_login.set(next);
        self.launch_login_error.set(None);
        let ctrl = self.clone();
        drop(spawn(async move {
            match set_launch_at_login(next).await {
                Ok(()) => {}
                Err(err) => {
                    ctrl.launch_at_login.set(prev);
                    ctrl.launch_login_error.set(Some(
                        ctrl.lang_untracked()
                            .notice_launch_at_login_failed(&err.to_string()),
                    ));
                }
            }
        }));
    }

    /// Handles `adshield://` URL scheme deep links across mobile & desktop:
    /// - `adshield://toggle`
    /// - `adshield://check?domain=ads.google.com`
    /// - `adshield://add-list?name=MyList&url=https://...`
    pub fn handle_deep_link(&self, url: &str) {
        let trimmed = url.trim();
        let Some(rest) = trimmed.strip_prefix("adshield://") else {
            return;
        };
        let (action, query) = rest.split_once('?').unwrap_or((rest, ""));
        let params: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.to_ascii_lowercase(), percent_decode_simple(v)))
            .collect();

        match action.trim_end_matches('/') {
            "toggle" => self.toggle_protection_from_shell(),
            "pause" => {
                if self.protection_enabled.get_untracked() {
                    self.toggle_protection_from_shell();
                }
            }
            "resume" => {
                if !self.protection_enabled.get_untracked() {
                    self.toggle_protection_from_shell();
                }
            }
            "filters" => {
                self.active_tab.set(AppTab::Filters);
                self.show_main_window();
            }
            "activity" => {
                self.active_tab.set(AppTab::Activity);
                self.show_main_window();
                self.refresh_telemetry();
            }
            "settings" => {
                self.active_tab.set(AppTab::Settings);
                self.show_main_window();
            }
            "check" => {
                if let Some(domain) = params.get("domain") {
                    self.active_tab.set(AppTab::Protection);
                    self.show_main_window();
                    self.show_diagnostics.set(true);
                    self.test_domain_input.set(domain.clone());
                    self.inspect_domain_text(domain);
                }
            }
            "add-list" => {
                if let Some(list_url) = params.get("url") {
                    let list_name = params
                        .get("name")
                        .filter(|n| !n.trim().is_empty())
                        .cloned()
                        .unwrap_or_else(|| "Imported List".to_owned());
                    self.active_tab.set(AppTab::Filters);
                    self.show_main_window();
                    self.filter_subtab.set(FilterSubTab::Subscriptions);
                    self.show_add_subscription.set(true);
                    self.new_sub_name.set(list_name);
                    self.new_sub_url.set(list_url.clone());
                    self.add_custom_subscription();
                }
            }
            _ => {}
        }
    }

    /// Returns an OS-specific command to point desktop system DNS at the running local proxy.
    #[must_use]
    pub fn system_dns_command(&self) -> Option<(&'static str, String)> {
        let addr = self
            .local_proxy_addr
            .get()
            .unwrap_or_else(|| "127.0.0.1:5353".to_owned());
        let port = addr.rsplit_once(':').map_or("5353", |(_, p)| p);
        match self.platform.os {
            Os::MacOs => Some((
                "macOS (dig / scutil)",
                format!("dig @127.0.0.1 -p {port} ads.google.com  # or set Wi-Fi DNS to 127.0.0.1"),
            )),
            Os::Windows => Some((
                "Windows (PowerShell)",
                format!(
                    "Resolve-DnsName ads.google.com -Server 127.0.0.1  # local proxy on :{port}"
                ),
            )),
            Os::Linux => Some((
                "Linux (dig / resolvectl)",
                format!("dig @127.0.0.1 -p {port} ads.google.com  # resolvectl dns eth0 127.0.0.1"),
            )),
            _ => None,
        }
    }

    /// Copies the desktop system DNS verification command to the clipboard.
    pub fn copy_system_dns_command(&self) {
        if let Some((label, cmd)) = self.system_dns_command() {
            drop(set_clipboard(cmd));
            haptic(Haptic::Notification(HapticNotification::Success));
            self.show_status_toast(self.lang_untracked().notice_copied_dns_cmd(label));
        }
    }

    /// Starts or stops the real in-process local UDP DNS proxy from Settings.
    pub fn toggle_local_dns_proxy(&self) {
        self.toggle_local_dns_proxy_inner(false);
    }

    /// Starts or stops the local UDP DNS proxy from external menu/tray triggers.
    pub fn toggle_local_dns_proxy_from_shell(&self) {
        self.toggle_local_dns_proxy_inner(true);
    }

    fn toggle_local_dns_proxy_inner(&self, from_shell: bool) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = from_shell;
            self.proxy_error
                .set(Some(self.lang_untracked().notice_local_proxy_native_only().to_owned()));
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.local_server.borrow().is_some() {
                let server = self.local_server.borrow_mut().take();
                self.local_proxy_addr.set(None);
                self.proxy_error.set(None);
                if let Some(srv) = server {
                    drop(spawn(async move {
                        srv.stop().await;
                    }));
                }
                if from_shell {
                    self.show_status_toast(self.lang_untracked().notice_proxy_stopped());
                }
                return;
            }

            if self.starting_proxy.get() {
                return;
            }
            self.starting_proxy.set(true);
            self.proxy_error.set(None);
            let lang = self.lang_untracked();
            let progress_id = self.show_progress_toast(lang.toast_starting_proxy());

            let ctrl = self.clone();
            let resolver = Arc::clone(&self.resolver);
            drop(spawn(async move {
                let result = LocalDnsServer::start(
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    Arc::clone(&resolver),
                )
                .await;
                ctrl.starting_proxy.set(false);
                match result {
                    Ok(server) => {
                        let addr = server.local_addr().to_string();
                        *ctrl.local_server.borrow_mut() = Some(server);
                        ctrl.local_proxy_addr.set(Some(addr.clone()));
                        ctrl.proxy_error.set(None);
                        let msg = ctrl.lang_untracked().notice_proxy_listening(&addr);
                        let dur = status_toast_duration_ms(&msg);
                        ctrl.morph_toast(progress_id, msg, ToastKind::Status, dur, true);
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "Failed to start local UDP DNS proxy");
                        ctrl.dismiss_toast_by_id(progress_id);
                        ctrl.proxy_error.set(Some(
                            ctrl.lang_untracked()
                                .notice_proxy_start_failed(&err.to_string()),
                        ));
                    }
                }
            }));
        }
    }

    /// Retries automatic desktop system proxy takeover from the Home inline error banner.
    pub fn retry_desktop_system_proxy(&self) {
        if self.platform.is_desktop && self.protection_enabled.get_untracked() {
            self.system_proxy_error.set(None);
            self.sync_desktop_system_proxy(true);
        }
    }

    /// Starts or stops AdShield's built-in mixed HTTP/HTTPS/SOCKS5 filter proxy and applies
    /// (or cleanly restores) OS system proxy settings on desktop platforms.
    pub fn sync_desktop_system_proxy(&self, enable: bool) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = enable;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if !self.platform.is_desktop {
                return;
            }
            let seq = self.system_proxy_seq.get().wrapping_add(1);
            self.system_proxy_seq.set(seq);

            if !enable {
                let server = self.http_proxy_server.borrow_mut().take();
                self.system_proxy_addr.set(None);
                self.system_proxy_active.set(false);
                self.chained_upstream_proxy.set(None);
                self.system_proxy_error.set(None);
                if let Some(srv) = server {
                    drop(spawn(async move {
                        srv.stop().await;
                    }));
                }
                if crate::system_proxy::is_headless_fake() {
                    crate::system_proxy::restore_system_proxy();
                } else {
                    drop(spawn(async move {
                        let _ = tokio::task::spawn_blocking(
                            crate::system_proxy::restore_system_proxy,
                        )
                        .await;
                    }));
                }
                return;
            }

            let ctrl = self.clone();
            let resolver = Arc::clone(&self.resolver);
            drop(spawn(async move {
                let (port, addr_str, newly_started) =
                    if let Some(existing) = ctrl.http_proxy_server.borrow().as_ref() {
                        let a = existing.local_addr();
                        (a.port(), a.to_string(), None)
                    } else {
                        let start_res = if crate::system_proxy::is_headless_fake() {
                            HttpFilterProxy::start(
                                SocketAddr::from(([127, 0, 0, 1], 0)),
                                Arc::clone(&resolver),
                                None,
                            )
                            .await
                        } else {
                            match HttpFilterProxy::start(
                                SocketAddr::from(([127, 0, 0, 1], DEFAULT_SYSTEM_PROXY_PORT)),
                                Arc::clone(&resolver),
                                None,
                            )
                            .await
                            {
                                Ok(srv) => Ok(srv),
                                Err(_) => {
                                    HttpFilterProxy::start(
                                        SocketAddr::from(([127, 0, 0, 1], 0)),
                                        Arc::clone(&resolver),
                                        None,
                                    )
                                    .await
                                }
                            }
                        };

                        match start_res {
                            Ok(srv) => {
                                let a = srv.local_addr();
                                (a.port(), a.to_string(), Some(srv))
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "Failed to bind desktop HTTP/SOCKS filter proxy");
                                if ctrl.system_proxy_seq.get() == seq {
                                    let lang = ctrl.lang_untracked();
                                    ctrl.system_proxy_active.set(false);
                                    ctrl.system_proxy_error.set(Some(
                                        lang.notice_system_proxy_failed(
                                            "127.0.0.1",
                                            &err.to_string(),
                                        ),
                                    ));
                                }
                                return;
                            }
                        }
                    };

                if ctrl.system_proxy_seq.get() != seq {
                    if let Some(srv) = newly_started {
                        srv.stop().await;
                    }
                    return;
                }
                if let Some(srv) = newly_started {
                    *ctrl.http_proxy_server.borrow_mut() = Some(srv);
                }
                ctrl.system_proxy_addr.set(Some(addr_str.clone()));

                let setter = ctrl
                    .http_proxy_server
                    .borrow()
                    .as_ref()
                    .map(HttpFilterProxy::upstream_setter);

                let activation_res = if crate::system_proxy::is_headless_fake() {
                    crate::system_proxy::enable_system_proxy(port, |up| {
                        if let Some(set_up) = setter {
                            set_up(up);
                        }
                    })
                } else {
                    tokio::task::spawn_blocking(move || {
                        crate::system_proxy::enable_system_proxy(port, |up| {
                            if let Some(set_up) = setter {
                                set_up(up);
                            }
                        })
                    })
                    .await
                    .unwrap_or_else(|_| Err("system proxy worker aborted".to_owned()))
                };

                if ctrl.system_proxy_seq.get() != seq {
                    if activation_res.is_ok() {
                        if crate::system_proxy::is_headless_fake() {
                            crate::system_proxy::restore_system_proxy();
                        } else {
                            let _ = tokio::task::spawn_blocking(
                                crate::system_proxy::restore_system_proxy,
                            )
                            .await;
                        }
                    }
                    return;
                }

                match activation_res {
                    Ok(activation) => {
                        tracing::info!(
                            proxy_addr = %addr_str,
                            os_configured = activation.os_configured,
                            chained_upstream = ?activation.chained_upstream.as_ref().map(adshield_dns::UpstreamProxy::display_addr),
                            "Desktop system proxy synchronized"
                        );
                        ctrl.system_proxy_active.set(activation.os_configured);
                        ctrl.chained_upstream_proxy.set(
                            activation
                                .chained_upstream
                                .as_ref()
                                .map(adshield_dns::UpstreamProxy::display_addr),
                        );
                        ctrl.system_proxy_error.set(None);
                    }
                    Err(err) => {
                        tracing::warn!(proxy_addr = %addr_str, error = %err, "Failed to activate desktop OS system proxy");
                        ctrl.system_proxy_active.set(false);
                        ctrl.chained_upstream_proxy.set(None);
                        let lang = ctrl.lang_untracked();
                        ctrl.system_proxy_error
                            .set(Some(lang.notice_system_proxy_failed(&addr_str, &err)));
                    }
                }
            }));
        }
    }

    /// Adds an Android package name to the VPN split-tunnel bypass list.
    pub fn add_bypassed_app_name(&self, package_name: &str) {
        let pkg = package_name.trim().to_owned();
        let lang = self.lang_untracked();
        if pkg.is_empty() || !pkg.contains('.') {
            self.bypass_input_error
                .set(Some(lang.notice_invalid_pkg().to_owned()));
            return;
        }
        let mut apps = self.bypassed_apps.get_untracked();
        if apps.contains(&pkg) {
            self.bypass_input_error
                .set(Some(lang.notice_bypass_already_exists(&pkg)));
            return;
        }
        apps.push(pkg.clone());
        self.bypassed_apps.set(apps);
        self.new_bypass_app.set(String::new());
        self.bypass_input_error.set(None);
        self.persist();
        self.push_bypass_apps_sync();
        self.show_status_toast(lang.notice_bypass_added(&pkg));
    }

    /// Adds whatever Android package is typed into `new_bypass_app`.
    pub fn add_bypassed_app_from_input(&self) {
        let pkg = self.new_bypass_app.get_untracked();
        self.add_bypassed_app_name(&pkg);
    }

    /// Removes an Android package name from the VPN bypass list and offers Undo.
    pub fn remove_bypassed_app(&self, package_name: &str) {
        let mut apps = self.bypassed_apps.get_untracked();
        let Some(index) = apps.iter().position(|p| p == package_name) else {
            return;
        };
        let removed = apps.remove(index);
        self.bypassed_apps.set(apps);
        self.persist();
        self.push_bypass_apps_sync();
        let lang = self.lang_untracked();
        self.show_action_toast(
            lang.notice_bypass_removed(&removed),
            lang.btn_undo(),
            ToastActionKind::UndoRemoveBypassApp {
                pkg: removed,
                index,
            },
        );
    }

    /// Switches app appearance (`System` / `Light` / `Dark`).
    pub fn select_appearance(&self, next: AppAppearance) {
        self.appearance.set(next);
        set_color_scheme(next.to_nsh());
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Switches the Material You accent palette (`Auto` / `Blue` / `Amber` / `Emerald` / `Violet`).
    pub fn select_accent(&self, next: ThemeAccent) {
        self.accent.set(next);
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Prompts for confirmation before resetting all settings, rules, and subscriptions.
    pub fn request_reset_defaults(&self) {
        let lang = self.lang_untracked();
        let ctrl = self.clone();
        drop(spawn(async move {
            let options = AlertDialogOptions {
                title: Some(SharedString::from(lang.dialog_reset_title())),
                description: Some(SharedString::from(lang.dialog_reset_desc())),
                actions: vec![
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_cancel()),
                        role: AlertDialogRole::Cancel,
                        id: SharedString::from("cancel"),
                    },
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_reset_confirm()),
                        role: AlertDialogRole::Destructive,
                        id: SharedString::from("reset"),
                    },
                ],
                presentation: AlertDialogPresentation::Alert,
                close_on_escape: Some(true),
                close_on_backdrop_press: Some(true),
                input: None,
            };
            if let Ok(res) = AlertDialog::show(options).await
                && res.action.as_deref() == Some("reset")
            {
                ctrl.reset_defaults();
            }
        }));
    }

    /// Resets settings, custom rules, and subscriptions back to clean defaults.
    pub fn reset_defaults(&self) {
        let defaults = PersistedState::default();
        self.toggle_seq.set(self.toggle_seq.get().wrapping_add(1));
        self.fetched_rules.borrow_mut().clear();
        self.synced_channels.borrow_mut().clear();
        self.github_channel_ranker.borrow_mut().reset();
        self.active_github_channel.set(None);
        self.video_audit_report.set(None);
        self.domain_input_error.set(None);
        self.sub_input_error.set(None);
        self.mirror_input_error.set(None);
        self.custom_rule_input_error.set(None);
        self.bypass_input_error.set(None);
        self.vpn_error.set(None);
        self.subscriptions_error.set(None);
        self.export_error.set(None);
        self.launch_login_error.set(None);
        self.proxy_error.set(None);
        self.system_proxy_error.set(None);
        self.protection_enabled.set(defaults.protection_enabled);
        self.block_mode.set(defaults.block_mode);
        self.upstream_id.set(defaults.upstream_id.clone());
        self.cname_uncloaking.set(defaults.cname_uncloaking);
        self.cache_enabled.set(defaults.cache_enabled);
        self.appearance.set(defaults.appearance);
        self.accent.set(defaults.accent);
        self.language.set(defaults.language);
        self.github_mirror_mode.set(defaults.github_mirror_mode);
        self.custom_github_mirror
            .set(defaults.custom_github_mirror.clone());
        self.custom_mirror_input.set(defaults.custom_github_mirror);
        set_color_scheme(defaults.appearance.to_nsh());
        self.user_rules.set(defaults.user_rules);
        self.bypassed_apps.set(defaults.bypassed_apps);

        let enabled_set: HashSet<String> = defaults.enabled_presets.into_iter().collect();
        let rows = build_subscription_rows(
            &enabled_set,
            &defaults.custom_subscriptions,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        self.subscriptions.set(rows);
        self.resolver.update_config(|cfg| {
            cfg.protection_enabled = defaults.protection_enabled;
            cfg.block_mode = defaults.block_mode;
            cfg.cname_uncloaking = defaults.cname_uncloaking;
            cfg.cache_enabled = defaults.cache_enabled;
        });
        self.resolver.replace_upstream(
            UPSTREAM_PRESETS[0].name.to_owned(),
            Arc::new(NetworkUpstream::new(UPSTREAM_PRESETS[0].to_protocol())),
        );
        self.recompile_and_persist();
        self.push_bypass_apps_sync();
        if self.platform.is_desktop {
            self.sync_desktop_system_proxy(defaults.protection_enabled);
        }
        self.show_status_toast(self.lang_untracked().notice_defaults_restored());
    }

    /// Registers the live desktop [`WindowRef`] when the main window content mounts.
    pub fn bind_main_window(&self, win: WindowRef) {
        *self.main_window_ref.borrow_mut() = Some(win);
    }

    /// Clears the cached [`WindowRef`] when the main window unmounts into quiet background mode.
    pub fn unbind_main_window(&self) {
        *self.main_window_ref.borrow_mut() = None;
    }

    /// Reopens (if closed to tray) and focuses the main desktop window, restoring foreground telemetry.
    pub fn show_main_window(&self) {
        if !self.window_open.get_untracked() {
            self.window_open.set(true);
        }
        if let Some(win) = self.main_window_ref.borrow().clone() {
            win.show();
            win.focus();
        }
        self.set_ui_visible(true);
    }

    /// Called when the user closes the desktop window: keeps the Rust blocking core & tray alive
    /// while unmounting the UI tree and releasing transient UI buffers.
    pub fn enter_window_closed_background(&self) {
        self.window_open.set(false);
        self.unbind_main_window();
        self.set_ui_visible(false);
    }

    /// Transitions between foreground UI mode and quiet background core mode.
    ///
    /// When backgrounded (window closed, minimized, hidden, or mobile `Lifecycle::Background`):
    /// - Cancels UI toast/notification timers (0 Hz idle wakeups)
    /// - Drops UI-cloned query logs, top-blocked lists, and export text caches
    /// - Prunes expired DNS cache entries while keeping the blocking proxy/resolver at full speed
    pub fn set_ui_visible(&self, visible: bool) {
        if self.ui_visible.get_untracked() == visible {
            return;
        }
        self.ui_visible.set(visible);

        if !visible {
            self.stop_toast_timer();
            self.stop_notif_timer();
            if !self.logs.get_untracked().is_empty() {
                self.logs.set(Vec::new());
            }
            if !self.top_blocked.get_untracked().is_empty() {
                self.top_blocked.set(Vec::new());
            }
            if !self.export_content.get_untracked().is_empty() {
                self.export_content.set(String::new());
                self.export_dirty.set(true);
            }
            let pruned = self.resolver.prune_expired_cache();
            let blocked = self.resolver.traffic_stats().blocked_queries;
            if self.tray_blocked_queries.get_untracked() != blocked {
                self.tray_blocked_queries.set(blocked);
            }
            tracing::info!(
                window_open = self.window_open.get_untracked(),
                pruned_cache_entries = pruned,
                "Entered quiet background mode; keeping core filter engine active"
            );
        } else {
            tracing::info!("Returned to foreground mode; synchronizing UI telemetry");
            self.refresh_telemetry();
            self.ensure_toast_timer();
            self.ensure_notif_timer();
        }
    }

    /// Lightweight background telemetry tick: zero query-log cloning, zero UI redraws.
    /// Only syncs the coalesced tray blocked counter and checks for upstream DNS error bursts.
    pub fn refresh_background_tick(&self) {
        let blocked = self.resolver.traffic_stats().blocked_queries;
        if self.tray_blocked_queries.get_untracked() != blocked {
            self.tray_blocked_queries.set(blocked);
        }
        self.check_upstream_error_burst();
    }

    /// Pulls fresh query logs and stats from [`DnsResolver`] into UI signals, tailored to the
    /// currently visible tab to avoid redundant cloning and list diffs.
    pub fn refresh_telemetry(&self) {
        let traffic = self.resolver.traffic_stats();
        if self.tray_blocked_queries.get_untracked() != traffic.blocked_queries {
            self.tray_blocked_queries.set(traffic.blocked_queries);
        }
        self.check_upstream_error_burst();

        if !self.ui_visible.get_untracked() {
            return;
        }

        if self.traffic_stats.get_untracked() != traffic {
            self.traffic_stats.set(traffic);
        }
        let cache = self.resolver.cache_stats();
        if self.cache_stats.get_untracked() != cache {
            self.cache_stats.set(cache);
        }

        match self.active_tab.get_untracked() {
            AppTab::Activity => {
                self.logs.set(self.resolver.recent_logs(120));
                self.top_blocked.set(self.resolver.top_blocked_domains(5));
            }
            AppTab::Protection => {
                // Wide Bento Home card only displays up to 8 recent rows; avoid cloning 120.
                self.logs.set(self.resolver.recent_logs(8));
            }
            AppTab::Filters | AppTab::Settings => {}
        }
    }

    fn check_upstream_error_burst(&self) {
        let last_seen = self.last_dns_error_notified.get();
        if let Some((err_id, domain)) = self.resolver.check_error_burst_since(last_seen, 12, 3) {
            self.last_dns_error_notified.set(err_id);
            tracing::warn!(error_id = err_id, domain = %domain, "Upstream DNS error burst detected");
            let lang = self.lang_untracked();
            self.push_notification(
                Some("upstream.error"),
                lang.notif_upstream_error_title(),
                lang.notif_upstream_error_body(&domain),
                NotificationSeverity::Error,
                true,
                vec![
                    NotificationAction {
                        label: lang.btn_view().to_owned(),
                        kind: NotificationActionKind::OpenActivity,
                        primary: false,
                    },
                    NotificationAction {
                        label: lang.btn_open_settings().to_owned(),
                        kind: NotificationActionKind::OpenSettings,
                        primary: true,
                    },
                ],
            );
        }
    }

    /// Returns filtered query log entries honoring `log_filter` and `log_search`.
    #[must_use]
    pub fn filtered_logs(&self) -> Vec<QueryLogEntry> {
        let filter = self.log_filter.get();
        let search = self.log_search.get().trim().to_ascii_lowercase();
        self.logs
            .get()
            .into_iter()
            .filter(|entry| match filter {
                LogFilter::All => true,
                LogFilter::Blocked => entry.outcome.is_blocked(),
                LogFilter::Allowed => !entry.outcome.is_blocked(),
            })
            .filter(|entry| {
                search.is_empty()
                    || entry.domain.contains(&search)
                    || entry
                        .matched_rule
                        .as_deref()
                        .is_some_and(|r| r.to_ascii_lowercase().contains(&search))
            })
            .collect()
    }

    // -------------------------------------------------------------------------
    // Toast Lifecycle & Undo
    // -------------------------------------------------------------------------

    /// Shows a short Status toast (3–5s depending on length, sheen on enter).
    pub fn show_status_toast(&self, message: impl Into<String>) {
        let msg = message.into();
        let dur = status_toast_duration_ms(&msg);
        self.set_toast(msg, ToastKind::Status, dur, true);
    }

    /// Shows an Action toast (stays >= 5s with countdown ring, no sheen on enter).
    pub fn show_action_toast(
        &self,
        message: impl Into<String>,
        action_label: impl Into<String>,
        action: ToastActionKind,
    ) {
        self.set_toast(
            message.into(),
            ToastKind::Action {
                action_label: action_label.into(),
                action,
            },
            5500,
            false,
        );
    }

    /// Shows an in-progress toast and returns its ID for later `morph_toast`.
    pub fn show_progress_toast(&self, message: impl Into<String>) -> u64 {
        self.set_toast(message.into(), ToastKind::Progress, 0, false)
    }

    fn set_toast(
        &self,
        message: String,
        kind: ToastKind,
        duration_ms: u64,
        play_sheen: bool,
    ) -> u64 {
        let id = self.toast_seq.get().wrapping_add(1);
        self.toast_seq.set(id);
        self.toast_hovered.set(false);
        self.toast_focused.set(false);
        self.active_toast.set(Some(ToastItem {
            id,
            content_rev: 0,
            message,
            kind,
            duration_ms,
            remaining_ms: duration_ms,
            exiting: false,
            play_sheen,
        }));
        self.ensure_toast_timer();
        id
    }

    /// Morphs an existing toast in place (e.g., Progress -> Result, Action -> Restored).
    pub fn morph_toast(
        &self,
        id: u64,
        message: String,
        kind: ToastKind,
        duration_ms: u64,
        play_sheen: bool,
    ) {
        let Some(mut current) = self.active_toast.get_untracked() else {
            self.set_toast(message, kind, duration_ms, play_sheen);
            return;
        };
        if current.id != id || current.exiting {
            self.set_toast(message, kind, duration_ms, play_sheen);
            return;
        }
        current.content_rev = current.content_rev.wrapping_add(1);
        current.message = message;
        current.kind = kind;
        current.duration_ms = duration_ms;
        current.remaining_ms = duration_ms;
        current.play_sheen = play_sheen;
        self.active_toast.set(Some(current));
        self.ensure_toast_timer();
    }

    /// Triggers the action button inside the currently visible Action toast.
    pub fn trigger_toast_action(&self) {
        let Some(current) = self.active_toast.get_untracked() else {
            return;
        };
        let ToastKind::Action { action, .. } = current.kind else {
            return;
        };
        let id = current.id;
        let lang = self.lang_untracked();
        match action {
            ToastActionKind::UndoRemoveUserRule { rule, index } => {
                let mut rules = self.user_rules.get_untracked();
                if !rules.contains(&rule) {
                    let pos = index.min(rules.len());
                    rules.insert(pos, rule);
                    self.user_rules.set(rules);
                    self.recompile_and_persist();
                }
                self.morph_toast(
                    id,
                    lang.toast_rule_restored().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::UndoRemoveCustomSub {
                row,
                rules_text,
                channel,
                index,
            } => {
                let mut rows = self.subscriptions.get_untracked();
                if !rows.iter().any(|r| r.id == row.id) {
                    let row_id = row.id.clone();
                    let pos = index.min(rows.len());
                    rows.insert(pos, row);
                    if let Some(txt) = rules_text {
                        self.fetched_rules.borrow_mut().insert(row_id.clone(), txt);
                    }
                    if let Some(ch) = channel {
                        self.synced_channels.borrow_mut().insert(row_id, ch);
                    }
                    self.subscriptions.set(rows);
                    self.recompile_and_persist();
                }
                self.morph_toast(
                    id,
                    lang.toast_sub_restored().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::UndoRemoveBypassApp { pkg, index } => {
                let mut apps = self.bypassed_apps.get_untracked();
                if !apps.contains(&pkg) {
                    let pos = index.min(apps.len());
                    apps.insert(pos, pkg);
                    self.bypassed_apps.set(apps);
                    self.persist();
                    self.push_bypass_apps_sync();
                }
                self.morph_toast(
                    id,
                    lang.toast_bypass_restored().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::UndoQuickRule {
                added_rule,
                removed_rules,
                ..
            } => {
                let mut rules = self.user_rules.get_untracked();
                rules.retain(|r| r != &added_rule);
                for (pos, prev_rule) in removed_rules {
                    if !rules.contains(&prev_rule) {
                        let insert_at = pos.min(rules.len());
                        rules.insert(insert_at, prev_rule);
                    }
                }
                self.user_rules.set(rules);
                self.recompile_and_persist();
                self.morph_toast(
                    id,
                    lang.toast_changes_reverted().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::RefreshSubscriptions => {
                self.dismiss_toast_by_id(id);
                self.refresh_subscriptions();
            }
            ToastActionKind::OpenFilters => {
                self.dismiss_toast_by_id(id);
                self.active_tab.set(AppTab::Filters);
                self.filter_subtab.set(FilterSubTab::Subscriptions);
            }
            ToastActionKind::OpenActivity => {
                self.dismiss_toast_by_id(id);
                self.active_tab.set(AppTab::Activity);
                self.refresh_telemetry();
            }
            ToastActionKind::OpenUrl(url) => {
                self.dismiss_toast_by_id(id);
                drop(spawn(async move {
                    let _ = open_url(url).await;
                }));
            }
        }
    }

    /// Opens AdShield's latest GitHub Releases page in the system browser.
    pub fn open_github_releases(&self) {
        drop(spawn(async {
            let _ = open_url(GITHUB_RELEASES_URL).await;
        }));
    }

    /// Checks GitHub Releases (`xxww0098/adshield`) for a newer AdShield version.
    ///
    /// - In packaged native apps (`nsh package`), delegates directly to NSH's built-in
    ///   Sparkle-style updater (`prompt_for_update`), which reads `releases/latest/download/latest.json`,
    ///   verifies SHA-256, and installs & relaunches natively.
    /// - In unbundled development runs or Web builds, quiet startup checks are a no-op, while
    ///   explicit user checks query `latest.json` (with GitHub mirror fallback) and the GitHub
    ///   Releases API to report available versions with a one-click download link.
    pub fn check_for_updates(&self, quiet: bool) {
        let lang = self.lang_untracked();

        #[cfg(not(target_arch = "wasm32"))]
        if has_packaged_updater() {
            let options = nsh_core::runtime::UpdatePromptOptions::default()
                .locale(lang.bcp47_tag())
                .quiet(quiet);
            drop(spawn(nsh_core::runtime::prompt_for_update(options)));
            return;
        }

        if quiet || self.checking_updates.get_untracked() {
            return;
        }

        self.checking_updates.set(true);
        let toast_id = self.show_progress_toast(lang.toast_checking_updates());
        let mirror_mode = self.github_mirror_mode.get_untracked();
        let custom_mirror = self.custom_github_mirror.get_untracked();
        let ctrl = self.clone();

        drop(spawn(async move {
            let result = fetch_latest_github_release(mirror_mode, &custom_mirror).await;
            ctrl.checking_updates.set(false);
            let active_lang = ctrl.lang_untracked();
            match result {
                Ok((latest_ver, release_url)) if is_newer_semver(APP_VERSION, &latest_ver) => {
                    ctrl.available_update_version.set(Some(latest_ver.clone()));
                    ctrl.morph_toast(
                        toast_id,
                        active_lang.fmt_toast_update_available(&latest_ver),
                        ToastKind::Action {
                            action_label: active_lang.btn_download_update().to_owned(),
                            action: ToastActionKind::OpenUrl(release_url),
                        },
                        6500,
                        true,
                    );
                }
                Ok(_) => {
                    ctrl.available_update_version.set(None);
                    ctrl.morph_toast(
                        toast_id,
                        active_lang.fmt_toast_up_to_date(APP_VERSION),
                        ToastKind::Status,
                        3500,
                        true,
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "GitHub release check failed");
                    ctrl.morph_toast(
                        toast_id,
                        active_lang.toast_update_check_failed().to_owned(),
                        ToastKind::Action {
                            action_label: active_lang.btn_github_releases().to_owned(),
                            action: ToastActionKind::OpenUrl(GITHUB_RELEASES_URL.to_owned()),
                        },
                        5500,
                        false,
                    );
                }
            }
        }));
    }

    /// Dismisses the active toast with exit motion.
    pub fn dismiss_toast(&self) {
        if let Some(current) = self.active_toast.get_untracked() {
            self.dismiss_toast_by_id(current.id);
        }
    }

    /// Updates pointer-hover pause state on the active toast.
    pub fn set_toast_hovered(&self, hovered: bool) {
        self.toast_hovered.set(hovered);
    }

    /// Updates keyboard-focus pause state inside the active toast.
    pub fn set_toast_focused(&self, focused: bool) {
        self.toast_focused.set(focused);
    }

    fn stop_toast_timer(&self) {
        if let Some(timer) = self.toast_timer.borrow_mut().take() {
            timer.cancel();
        }
    }

    fn ensure_toast_timer(&self) {
        let needs_tick = self.ui_visible.get_untracked()
            && self
                .active_toast
                .get_untracked()
                .is_some_and(|t| !t.exiting && t.duration_ms > 0);
        if !needs_tick {
            self.stop_toast_timer();
            return;
        }
        if self.toast_timer.borrow().is_some() {
            return;
        }
        let ctrl = self.clone();
        let timer = set_interval(Duration::from_millis(100), move || {
            ctrl.tick_toast(100);
        });
        *self.toast_timer.borrow_mut() = Some(timer);
    }

    fn dismiss_toast_by_id(&self, id: u64) {
        let Some(mut current) = self.active_toast.get_untracked() else {
            self.stop_toast_timer();
            return;
        };
        if current.id != id || current.exiting {
            return;
        }
        self.stop_toast_timer();
        current.exiting = true;
        self.active_toast.set(Some(current));
        let ctrl = self.clone();
        let exit_ms = if reduce_motion() { 150 } else { 220 };
        drop(set_timeout(Duration::from_millis(exit_ms), move || {
            if ctrl
                .active_toast
                .get_untracked()
                .is_some_and(|t| t.id == id && t.exiting)
            {
                ctrl.active_toast.set(None);
                ctrl.toast_hovered.set(false);
                ctrl.toast_focused.set(false);
            }
        }));
    }

    fn tick_toast(&self, dt_ms: u64) {
        if !self.ui_visible.get_untracked() {
            self.stop_toast_timer();
            return;
        }
        if self.toast_hovered.get_untracked() || self.toast_focused.get_untracked() {
            return;
        }
        let Some(mut current) = self.active_toast.get_untracked() else {
            self.stop_toast_timer();
            return;
        };
        if current.exiting || current.duration_ms == 0 {
            self.stop_toast_timer();
            return;
        }
        if current.remaining_ms <= dt_ms {
            self.dismiss_toast_by_id(current.id);
        } else {
            current.remaining_ms -= dt_ms;
            self.active_toast.set(Some(current));
        }
    }

    // -------------------------------------------------------------------------
    // Notification Center & Stack
    // -------------------------------------------------------------------------

    /// Pushes a persistent notification onto the top-right stack and bell inbox.
    pub fn push_notification(
        &self,
        dedupe_key: Option<&str>,
        title: impl Into<String>,
        body: impl Into<String>,
        severity: NotificationSeverity,
        needs_decision: bool,
        actions: Vec<NotificationAction>,
    ) {
        let id = self.notif_seq.get().wrapping_add(1);
        self.notif_seq.set(id);
        let lang = self.lang_untracked();
        let title = title.into();
        let body = body.into();
        let key_owned = dedupe_key.map(str::to_owned);
        let item = NotificationItem {
            id,
            key: key_owned.clone(),
            title: title.clone(),
            body: body.clone(),
            time_label: lang.notif_time_now().to_owned(),
            severity,
            needs_decision,
            handled: false,
            actions: actions.into_iter().take(2).collect(),
        };

        let mut inbox = self.inbox_notifications.get_untracked();
        let mut replaced_id = None;
        if let Some(ref k) = key_owned
            && let Some(pos) = inbox.iter().position(|n| n.key.as_deref() == Some(k.as_str()))
        {
            replaced_id = Some(inbox.remove(pos).id);
        }
        inbox.insert(0, item.clone());
        inbox.truncate(40);
        self.inbox_notifications.set(inbox);

        {
            let mut mgr = self.notif_manager.borrow_mut();
            let t_now = now();
            if let Some(old_id) = replaced_id {
                mgr.dismiss(&old_id, t_now);
            }
            mgr.push(id, item, ToastOptions::timeout(None), t_now);
        }
        self.sync_visible_notifications();
        self.sync_unread_badge();

        if let Some(k) = dedupe_key {
            self.send_os_notification_if_backgrounded(k, &title, &body);
        }
    }

    /// Dismisses a single floating notification card from the top-right stack.
    pub fn dismiss_floating_notification(&self, id: u64) {
        let changed = self.notif_manager.borrow_mut().dismiss(&id, now());
        if changed {
            self.sync_visible_notifications();
        }
        // Non-decision notifications are marked handled when cleared from screen;
        // decision-requiring notifications stay waiting in the bell inbox until handled.
        let mut inbox = self.inbox_notifications.get_untracked();
        let mut updated = false;
        for item in &mut inbox {
            if item.id == id && !item.needs_decision && !item.handled {
                item.handled = true;
                updated = true;
            }
        }
        if updated {
            self.inbox_notifications.set(inbox);
            self.sync_unread_badge();
        }
    }

    /// Dismisses all floating notification cards from the top-right stack.
    pub fn clear_floating_notifications(&self) {
        let dismissed_ids = self.notif_manager.borrow_mut().dismiss_all(now());
        if !dismissed_ids.is_empty() {
            self.notif_expanded.set(false);
            self.sync_visible_notifications();
        }
        let mut inbox = self.inbox_notifications.get_untracked();
        let mut updated = false;
        for item in &mut inbox {
            if dismissed_ids.contains(&item.id) && !item.needs_decision && !item.handled {
                item.handled = true;
                updated = true;
            }
        }
        if updated {
            self.inbox_notifications.set(inbox);
            self.sync_unread_badge();
        }
    }

    /// Clears a single notification explicitly from the bell inbox.
    pub fn dismiss_inbox_notification(&self, id: u64) {
        let mut inbox = self.inbox_notifications.get_untracked();
        let before = inbox.len();
        inbox.retain(|n| n.id != id);
        if inbox.len() != before {
            self.inbox_notifications.set(inbox);
            self.sync_unread_badge();
        }
        if self.notif_manager.borrow_mut().dismiss(&id, now()) {
            self.sync_visible_notifications();
        }
    }

    /// Clears all notifications from the bell inbox and floating stack.
    pub fn clear_inbox_notifications(&self) {
        self.inbox_notifications.set(Vec::new());
        self.notif_manager.borrow_mut().dismiss_all(now());
        self.notif_expanded.set(false);
        self.sync_visible_notifications();
        self.sync_unread_badge();
    }

    /// Marks matching notifications resolved/handled when the underlying issue clears.
    pub fn resolve_notification_by_key(&self, key: &str) {
        let mut inbox = self.inbox_notifications.get_untracked();
        let mut resolved_ids = Vec::new();
        let mut updated = false;
        for item in &mut inbox {
            if item.key.as_deref() == Some(key) && !item.handled {
                item.handled = true;
                resolved_ids.push(item.id);
                updated = true;
            }
        }
        if updated {
            self.inbox_notifications.set(inbox);
            self.sync_unread_badge();
            let mut mgr = self.notif_manager.borrow_mut();
            let t_now = now();
            for id in resolved_ids {
                mgr.dismiss(&id, t_now);
            }
            drop(mgr);
            self.sync_visible_notifications();
        }
    }

    /// Executes a notification action button and removes/resolves that notification.
    pub fn trigger_notification_action(&self, id: u64, kind: NotificationActionKind) {
        let mut inbox = self.inbox_notifications.get_untracked();
        for item in &mut inbox {
            if item.id == id {
                item.handled = true;
            }
        }
        self.inbox_notifications.set(inbox);
        self.sync_unread_badge();
        if self.notif_manager.borrow_mut().dismiss(&id, now()) {
            self.sync_visible_notifications();
        }
        self.notif_inbox_open.set(false);

        match kind {
            NotificationActionKind::RetryVpnEnable => {
                if !self.protection_enabled.get_untracked() {
                    self.toggle_protection();
                } else {
                    self.push_vpn_config_sync();
                }
            }
            NotificationActionKind::RetrySyncLists => {
                self.active_tab.set(AppTab::Filters);
                self.filter_subtab.set(FilterSubTab::Subscriptions);
                self.refresh_subscriptions();
            }
            NotificationActionKind::OpenFilters => {
                self.active_tab.set(AppTab::Filters);
                self.filter_subtab.set(FilterSubTab::Subscriptions);
            }
            NotificationActionKind::OpenSettings => {
                self.active_tab.set(AppTab::Settings);
            }
            NotificationActionKind::OpenActivity => {
                self.active_tab.set(AppTab::Activity);
                self.refresh_telemetry();
            }
        }
    }

    /// Dismisses whichever overlay currently has focus or is topmost on Escape.
    pub fn dismiss_newest_overlay(&self) {
        if self.notif_inbox_open.get_untracked() {
            self.notif_inbox_open.set(false);
            return;
        }
        if self.toast_focused.get_untracked() {
            self.dismiss_toast();
            return;
        }
        let newest_id = self
            .visible_notifications
            .get_untracked()
            .into_iter()
            .rfind(|(_, _, status)| *status != ToastTransitionStatus::Ending)
            .map(|(id, _, _)| id);
        if let Some(id) = newest_id {
            self.dismiss_floating_notification(id);
            return;
        }
        self.dismiss_toast();
    }

    pub fn toggle_notif_inbox(&self) {
        let next = !self.notif_inbox_open.get_untracked();
        self.notif_inbox_open.set(next);
    }

    pub fn close_notif_inbox(&self) {
        self.notif_inbox_open.set(false);
    }

    fn stop_notif_timer(&self) {
        if let Some(timer) = self.notif_timer.borrow_mut().take() {
            timer.cancel();
        }
    }

    fn notif_manager_needs_tick(&self) -> bool {
        self.notif_manager
            .borrow()
            .iter()
            .any(|(_, _, status)| status != ToastTransitionStatus::Present)
    }

    fn ensure_notif_timer(&self) {
        if !self.ui_visible.get_untracked() || !self.notif_manager_needs_tick() {
            self.stop_notif_timer();
            return;
        }
        if self.notif_timer.borrow().is_some() {
            return;
        }
        let ctrl = self.clone();
        let timer = set_interval(Duration::from_millis(50), move || {
            ctrl.tick_notifications();
        });
        *self.notif_timer.borrow_mut() = Some(timer);
    }

    fn tick_notifications(&self) {
        if !self.ui_visible.get_untracked() || self.notif_manager.borrow().is_empty() {
            self.stop_notif_timer();
            return;
        }
        let paused = self.notif_expanded.get_untracked();
        let adv = self.notif_manager.borrow_mut().advance(now(), paused);
        if adv.changed {
            self.sync_visible_notifications();
        }
        if !self.notif_manager_needs_tick() {
            self.stop_notif_timer();
        }
    }

    fn sync_visible_notifications(&self) {
        let list: Vec<(u64, NotificationItem, ToastTransitionStatus)> = self
            .notif_manager
            .borrow()
            .visible(3)
            .map(|(id, item, status)| (*id, item.clone(), status))
            .collect();
        self.visible_notifications.set(list);
        self.ensure_notif_timer();
    }

    fn sync_unread_badge(&self) {
        let count = self
            .inbox_notifications
            .get_untracked()
            .iter()
            .filter(|n| !n.handled)
            .count();
        self.unread_notifications.set(count);
        set_badge(u32::try_from(count).unwrap_or(u32::MAX));
    }

    fn send_os_notification_if_backgrounded(&self, id: &str, title: &str, body: &str) {
        if self.ui_visible.get_untracked() && lifecycle() == Lifecycle::Active {
            return;
        }
        let id = format!("adshield.{id}");
        let title = title.to_owned();
        let body = body.to_owned();
        drop(spawn(async move {
            let perm = notification_permission().await;
            let allowed = match perm {
                NotificationPermission::Granted => true,
                NotificationPermission::Default => {
                    request_notification_permission().await == NotificationPermission::Granted
                }
                NotificationPermission::Denied | NotificationPermission::Unavailable => false,
            };
            if allowed {
                let _ = show_notification(Notification::new(id, title, body)).await;
            }
        }));
    }

    fn is_export_visible(&self) -> bool {
        self.active_tab.get_untracked() == AppTab::Filters
            && self.filter_subtab.get_untracked() == FilterSubTab::Export
    }

    fn mark_export_dirty(&self) {
        if self.is_export_visible() {
            self.refresh_export();
        } else {
            self.export_dirty.set(true);
            // Release any previously materialized export payload while the user is away from Export.
            if !self.export_content.get_untracked().is_empty() {
                self.export_content.set(String::new());
            }
        }
    }

    fn refresh_export(&self) {
        let format = self.export_format.get_untracked();
        let upstream_id = self.upstream_id.get_untracked();
        let text = build_export_text(format, &self.resolver.engine(), &upstream_id);
        tracing::debug!(?format, bytes = text.len(), "Generated export artifact");
        self.export_content.set(text);
        self.export_dirty.set(false);
    }

    fn recompile_and_persist(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        let started = std::time::Instant::now();
        let mut rows = self.subscriptions.get_untracked();
        let user_rules = self.user_rules.get_untracked();
        let fetched = self.fetched_rules.borrow();
        let synced_channels = self.synced_channels.borrow();

        match compile_engine(&rows, &user_rules, &fetched) {
            Ok((engine, counts)) => {
                for row in &mut rows {
                    row.rule_count = counts.get(&row.id).copied().unwrap_or(0);
                    row.synced_live = fetched.contains_key(&row.id);
                    row.synced_via = synced_channels.get(&row.id).cloned();
                }
                let stats = engine.stats();
                #[cfg(not(target_arch = "wasm32"))]
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                #[cfg(target_arch = "wasm32")]
                let elapsed_ms = 0u64;
                tracing::info!(
                    dns_rules = stats.total_dns_rules(),
                    http_path_rules = stats.http_path_rules,
                    cosmetic_rules = stats.cosmetic_rules,
                    engine_mem_kb = stats.estimated_memory_bytes / 1024,
                    elapsed_ms,
                    "Filter engine recompiled"
                );
                let engine_arc = Arc::new(engine);
                self.resolver.replace_engine(Arc::clone(&engine_arc));
                self.subscriptions.set(rows);
                self.engine_stats.set(stats);
                self.mark_export_dirty();
                self.refresh_telemetry();

                // Push compiled Safari Content Blocker JSON to iOS host container first if embedded.
                self.push_safari_rules_sync(&engine_arc);
            }
            Err(err) => {
                tracing::error!(error = %err, "Failed to recompile filter engine");
            }
        }
        drop(synced_channels);
        drop(fetched);
        self.push_vpn_config_sync();
        self.persist();
    }

    fn push_safari_rules_sync(&self, engine: &FilterEngine) {
        if self.platform.is_ios
            && let Ok(safari_json) = export_safari_content_blocker_json(engine, SAFARI_MAX_RULES)
        {
            host_post(
                "safari.syncRules",
                serde_json::json!({ "rulesJson": safari_json }),
            );
        }
    }

    fn push_bypass_apps_sync(&self) {
        if !self.platform.is_ios && !self.platform.is_android {
            return;
        }
        let apps = self.bypassed_apps.get_untracked();
        host_post("vpn.setBypassApps", serde_json::json!({ "packages": apps }));
    }

    /// Pushes updated resolver configuration, user rules, and active subscription payloads
    /// over NSH's host channel so iOS `PacketTunnelProvider` and Android `AdShieldVpnService`
    /// hot-reload rules without tearing down the VPN tunnel.
    fn push_vpn_config_sync(&self) {
        // Only mobile shells host a PacketTunnel/VpnService bridge; desktop uses the in-process
        // proxy directly, so skip cloning & serializing multi-MB rule payloads on desktop/web.
        if !self.platform.is_ios && !self.platform.is_android {
            return;
        }
        let rows = self.subscriptions.get_untracked();
        let active_list_ids: Vec<String> = rows
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.id.clone())
            .collect();
        let fetched = self.fetched_rules.borrow();
        let mut subscriptions = BTreeMap::new();
        for row in rows.iter().filter(|r| r.enabled) {
            let sources = effective_subscription_sources(&row.id, &fetched);
            if !sources.is_empty() {
                subscriptions.insert(row.id.clone(), sources.join("\n"));
            }
        }
        drop(fetched);

        let config = serde_json::json!({
            "protection_enabled": self.protection_enabled.get_untracked(),
            "block_mode": self.block_mode.get_untracked(),
            "cname_uncloaking": self.cname_uncloaking.get_untracked(),
            "cache_enabled": self.cache_enabled.get_untracked(),
            "upstream_id": self.upstream_id.get_untracked(),
        });
        let user_rules = self.user_rules.get_untracked().join("\n");

        host_post(
            "vpn.syncConfig",
            serde_json::json!({
                "config": config,
                "userRules": user_rules,
                "activeListIds": active_list_ids,
                "subscriptions": subscriptions,
            }),
        );
    }

    fn persist(&self) {
        let subs = self.subscriptions.get_untracked();
        let enabled_presets = subs
            .iter()
            .filter(|r| !r.is_custom && r.enabled)
            .map(|r| r.id.clone())
            .collect();
        let custom_subscriptions = subs
            .iter()
            .filter(|r| r.is_custom)
            .map(|r| CustomSubscription {
                id: r.id.clone(),
                name: r.name.clone(),
                url: r.url.clone(),
                enabled: r.enabled,
            })
            .collect();

        let snapshot = PersistedState {
            protection_enabled: self.protection_enabled.get_untracked(),
            block_mode: self.block_mode.get_untracked(),
            upstream_id: self.upstream_id.get_untracked(),
            cname_uncloaking: self.cname_uncloaking.get_untracked(),
            cache_enabled: self.cache_enabled.get_untracked(),
            appearance: self.appearance.get_untracked(),
            accent: self.accent.get_untracked(),
            language: self.language.get_untracked(),
            github_mirror_mode: self.github_mirror_mode.get_untracked(),
            custom_github_mirror: self.custom_github_mirror.get_untracked(),
            enabled_presets,
            known_presets: BUILTIN_PRESETS.iter().map(|p| p.id.to_owned()).collect(),
            custom_subscriptions,
            user_rules: self.user_rules.get_untracked(),
            bypassed_apps: self.bypassed_apps.get_untracked(),
        };

        if let Ok(json) = serde_json::to_string(&snapshot) {
            let _ = Storage::set_item(STORAGE_KEY, json);
        }
    }
}

/// Parses a persisted JSON snapshot and migrates newly introduced default-enabled built-in
/// shields (such as `video-ads-shield`) without overriding explicit user opt-outs.
#[must_use]
pub fn parse_persisted_state(raw: &str) -> PersistedState {
    let Ok(mut state) = serde_json::from_str::<PersistedState>(raw) else {
        return PersistedState::default();
    };

    if state.known_presets.is_empty() {
        // Legacy v1 snapshot before `known_presets` existed: auto-enable the newly added
        // built-in `video-ads-shield` without disturbing any other user-toggled v1 presets.
        if !state
            .enabled_presets
            .iter()
            .any(|id| id == "video-ads-shield")
        {
            state.enabled_presets.push("video-ads-shield".to_owned());
        }
    } else {
        for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
            if !state.known_presets.iter().any(|id| id == preset.id)
                && !state.enabled_presets.iter().any(|id| id == preset.id)
            {
                state.enabled_presets.push(preset.id.to_owned());
            }
        }
    }

    state.known_presets = BUILTIN_PRESETS.iter().map(|p| p.id.to_owned()).collect();
    state
}

fn load_persisted_state() -> PersistedState {
    Storage::get_item(STORAGE_KEY)
        .map(|raw| parse_persisted_state(&raw))
        .unwrap_or_default()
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
            detail: "In-browser Rust/WASM filter compiler, rule inspector, live remote subscription sync, and Safari/iOS/Shadowrocket exporter.",
            is_ios: false,
            is_android: false,
            is_desktop: false,
            is_web: true,
        },
    }
}

/// Decodes simple URL percent-escapes (`%XX`) and `+` spaces in deep-link query parameters.
#[must_use]
pub fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_subscription_rows(
    enabled_presets: &HashSet<String>,
    custom_subs: &[CustomSubscription],
    counts: &BTreeMap<String, usize>,
    fetched: &BTreeMap<String, String>,
    synced_channels: &BTreeMap<String, String>,
) -> Vec<SubscriptionRow> {
    let mut rows: Vec<SubscriptionRow> = BUILTIN_PRESETS
        .iter()
        .map(|preset| SubscriptionRow {
            id: preset.id.to_owned(),
            name: preset.name.to_owned(),
            description: preset.description.to_owned(),
            url: preset.url.to_owned(),
            category_label: preset.category.label().to_owned(),
            enabled: enabled_presets.contains(preset.id),
            is_custom: false,
            rule_count: counts.get(preset.id).copied().unwrap_or(0),
            synced_live: fetched.contains_key(preset.id),
            synced_via: synced_channels.get(preset.id).cloned(),
        })
        .collect();

    for custom in custom_subs {
        rows.push(SubscriptionRow {
            id: custom.id.clone(),
            name: custom.name.clone(),
            description: "Custom remote filter subscription".to_owned(),
            url: custom.url.clone(),
            category_label: "Custom".to_owned(),
            enabled: custom.enabled,
            is_custom: true,
            rule_count: counts.get(&custom.id).copied().unwrap_or(0),
            synced_live: fetched.contains_key(&custom.id),
            synced_via: synced_channels.get(&custom.id).cloned(),
        });
    }

    rows
}

struct SyncedSubscription {
    text: String,
    channel: String,
    is_accelerated: bool,
}

async fn fetch_validated_candidate(candidate: &FetchCandidate) -> Result<(String, u64), String> {
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();

    #[cfg(not(target_arch = "wasm32"))]
    let resp = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch(candidate.url.as_str()),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return Err(format!("request error: {err}")),
        Err(_) => return Err("request timed out".to_owned()),
    };

    #[cfg(target_arch = "wasm32")]
    let resp = fetch(candidate.url.as_str())
        .await
        .map_err(|err| format!("request error: {err}"))?;

    if !resp.ok() {
        return Err("non-2xx HTTP response".to_owned());
    }

    let validated = validate_subscription_payload(resp.header("content-type"), &resp.body)
        .map_err(str::to_owned)?;

    #[cfg(not(target_arch = "wasm32"))]
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    #[cfg(target_arch = "wasm32")]
    let latency_ms = 0;

    Ok((validated, latency_ms))
}

async fn fetch_subscription_smart(
    list_id: &str,
    candidates: &[FetchCandidate],
    allow_staggered_hedge: bool,
    track_in_ranker: bool,
    ranker: &RefCell<SmartChannelRanker>,
) -> Option<SyncedSubscription> {
    if candidates.is_empty() {
        return None;
    }

    #[cfg(not(target_arch = "wasm32"))]
    let mut next_idx = 0usize;
    #[cfg(target_arch = "wasm32")]
    let next_idx = 0usize;

    // On native cold-start in Smart Auto mode (before any accelerated channel is proven healthy),
    // use a Happy Eyeballs 1.5s staggered hedge between the top two independent acceleration
    // channels (`ghfast.top` vs `fastly.jsdelivr.net`) so a blackholed mirror fails over in ~1.5s
    // instead of blocking for the full 10s socket timeout.
    #[cfg(not(target_arch = "wasm32"))]
    if allow_staggered_hedge
        && candidates.len() >= 2
        && candidates[0].is_accelerated
        && candidates[1].is_accelerated
        && !ranker.borrow().has_healthy_accelerated()
    {
        let c0 = &candidates[0];
        let c1 = &candidates[1];
        let mut fut0 = std::pin::pin!(fetch_validated_candidate(c0));
        let mut hedge = std::pin::pin!(tokio::time::sleep(std::time::Duration::from_millis(1500)));

        let first_stage = tokio::select! {
            res0 = &mut fut0 => Some(res0),
            () = &mut hedge => None,
        };

        match first_stage {
            Some(Ok((text, latency_ms))) => {
                if track_in_ranker {
                    ranker.borrow_mut().record_success(&c0.channel, latency_ms);
                }
                return Some(SyncedSubscription {
                    text,
                    channel: c0.channel.clone(),
                    is_accelerated: c0.is_accelerated,
                });
            }
            Some(Err(reason)) => {
                tracing::warn!(
                    list_id,
                    channel = %c0.channel,
                    url = %c0.url,
                    reason = %reason,
                    "Rejected remote subscription candidate"
                );
                if track_in_ranker {
                    ranker.borrow_mut().record_failure(&c0.channel);
                }
                next_idx = 1;
            }
            None => {
                let mut fut1 = std::pin::pin!(fetch_validated_candidate(c1));
                let race_outcome = tokio::select! {
                    res0 = &mut fut0 => (true, res0),
                    res1 = &mut fut1 => (false, res1),
                };
                match race_outcome {
                    (true, Ok((text, latency_ms))) => {
                        if track_in_ranker {
                            ranker.borrow_mut().record_success(&c0.channel, latency_ms);
                        }
                        return Some(SyncedSubscription {
                            text,
                            channel: c0.channel.clone(),
                            is_accelerated: c0.is_accelerated,
                        });
                    }
                    (false, Ok((text, latency_ms))) => {
                        if track_in_ranker {
                            ranker.borrow_mut().record_success(&c1.channel, latency_ms);
                        }
                        return Some(SyncedSubscription {
                            text,
                            channel: c1.channel.clone(),
                            is_accelerated: c1.is_accelerated,
                        });
                    }
                    (true, Err(reason0)) => {
                        tracing::warn!(
                            list_id,
                            channel = %c0.channel,
                            url = %c0.url,
                            reason = %reason0,
                            "Rejected remote subscription candidate"
                        );
                        if track_in_ranker {
                            ranker.borrow_mut().record_failure(&c0.channel);
                        }
                        match fut1.await {
                            Ok((text, latency_ms)) => {
                                if track_in_ranker {
                                    ranker.borrow_mut().record_success(&c1.channel, latency_ms);
                                }
                                return Some(SyncedSubscription {
                                    text,
                                    channel: c1.channel.clone(),
                                    is_accelerated: c1.is_accelerated,
                                });
                            }
                            Err(reason1) => {
                                tracing::warn!(
                                    list_id,
                                    channel = %c1.channel,
                                    url = %c1.url,
                                    reason = %reason1,
                                    "Rejected remote subscription candidate"
                                );
                                if track_in_ranker {
                                    ranker.borrow_mut().record_failure(&c1.channel);
                                }
                                next_idx = 2;
                            }
                        }
                    }
                    (false, Err(reason1)) => {
                        tracing::warn!(
                            list_id,
                            channel = %c1.channel,
                            url = %c1.url,
                            reason = %reason1,
                            "Rejected remote subscription candidate"
                        );
                        if track_in_ranker {
                            ranker.borrow_mut().record_failure(&c1.channel);
                        }
                        match fut0.await {
                            Ok((text, latency_ms)) => {
                                if track_in_ranker {
                                    ranker.borrow_mut().record_success(&c0.channel, latency_ms);
                                }
                                return Some(SyncedSubscription {
                                    text,
                                    channel: c0.channel.clone(),
                                    is_accelerated: c0.is_accelerated,
                                });
                            }
                            Err(reason0) => {
                                tracing::warn!(
                                    list_id,
                                    channel = %c0.channel,
                                    url = %c0.url,
                                    reason = %reason0,
                                    "Rejected remote subscription candidate"
                                );
                                if track_in_ranker {
                                    ranker.borrow_mut().record_failure(&c0.channel);
                                }
                                next_idx = 2;
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = allow_staggered_hedge;

    for candidate in &candidates[next_idx..] {
        match fetch_validated_candidate(candidate).await {
            Ok((text, latency_ms)) => {
                if track_in_ranker {
                    ranker
                        .borrow_mut()
                        .record_success(&candidate.channel, latency_ms);
                }
                return Some(SyncedSubscription {
                    text,
                    channel: candidate.channel.clone(),
                    is_accelerated: candidate.is_accelerated,
                });
            }
            Err(reason) => {
                tracing::warn!(
                    list_id,
                    channel = %candidate.channel,
                    url = %candidate.url,
                    reason = %reason,
                    "Rejected remote subscription candidate"
                );
                if track_in_ranker {
                    ranker.borrow_mut().record_failure(&candidate.channel);
                }
            }
        }
    }

    None
}

/// Returns the rule source chunks for subscription `list_id`.
///
/// Presets marked [`adshield_filter::FilterPreset::retains_bundled_core`] (such as the
/// built-in `video-ads-shield` and `cname-trackers`) ALWAYS retain their offline core rules
/// and augment them with any live synced remote rules, ensuring refreshing remote lists
/// never wipes out foundational Hongguo/video ad blocking, HTTP path rules, Safari cosmetics,
/// or playback-safety allowlists.
fn effective_subscription_sources<'a>(
    list_id: &str,
    fetched: &'a BTreeMap<String, String>,
) -> Vec<&'a str> {
    let mut chunks = Vec::with_capacity(2);
    let preset = preset_by_id(list_id);
    if let Some(p) = preset
        && p.retains_bundled_core()
    {
        chunks.push(p.bundled_rules);
        if let Some(live) = fetched.get(list_id) {
            chunks.push(live.as_str());
        }
        return chunks;
    }

    if let Some(live) = fetched.get(list_id) {
        chunks.push(live.as_str());
    } else if let Some(p) = preset {
        chunks.push(p.bundled_rules);
    }
    chunks
}

fn compile_engine(
    subscriptions: &[SubscriptionRow],
    user_rules: &[String],
    fetched: &BTreeMap<String, String>,
) -> Result<(FilterEngine, BTreeMap<String, usize>), adshield_filter::FilterError> {
    let mut builder = FilterEngineBuilder::new();
    let mut per_list_counts = BTreeMap::new();

    for sub in subscriptions {
        let sources = effective_subscription_sources(&sub.id, fetched);
        let mut dns_rules = 0usize;

        if sub.enabled {
            for source in sources {
                dns_rules += builder.add_subscription_list(&sub.id, source).dns_rules;
            }
        } else {
            // Still compute count for display without activating rules.
            let mut probe = FilterEngineBuilder::new();
            for source in sources {
                dns_rules += probe.add_subscription_list(&sub.id, source).dns_rules;
            }
        }
        per_list_counts.insert(sub.id.clone(), dns_rules);
    }

    if !user_rules.is_empty() {
        let joined = user_rules.join("\n");
        builder.add_user_rules(&joined);
    }

    let engine = builder.build()?;
    Ok((engine, per_list_counts))
}

fn build_export_text(format: ExportFormat, engine: &FilterEngine, upstream_id: &str) -> String {
    match format {
        ExportFormat::SafariJson => export_safari_content_blocker_json(engine, SAFARI_MAX_RULES)
            .unwrap_or_else(|err| format!("Export error: {err}")),
        ExportFormat::IosMobileConfig => {
            let preset = upstream_preset_by_id(upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
            let (effective_preset, protocol) = match preset.kind {
                adshield_dns::UpstreamPresetKind::Dot { host } => (
                    preset,
                    IosDnsProtocol::Dot {
                        server_name: host.to_owned(),
                        bootstrap_ips: collect_bootstrap_ips(preset),
                    },
                ),
                adshield_dns::UpstreamPresetKind::Doh { .. } => (
                    preset,
                    IosDnsProtocol::Doh {
                        server_url: preset.endpoint.to_owned(),
                        bootstrap_ips: collect_bootstrap_ips(preset),
                    },
                ),
                adshield_dns::UpstreamPresetKind::Udp => {
                    // Apple `com.apple.dnsSettings.managed` requires encrypted DoH or DoT.
                    let fallback = &UPSTREAM_PRESETS[0];
                    (
                        fallback,
                        IosDnsProtocol::Doh {
                            server_url: fallback.endpoint.to_owned(),
                            bootstrap_ips: collect_bootstrap_ips(fallback),
                        },
                    )
                }
            };
            export_ios_mobileconfig(&IosDnsProfileConfig {
                display_name: format!("AdShield ({})", effective_preset.name),
                identifier: format!("com.adshield.app.dns.{}", effective_preset.id),
                protocol,
            })
        }
        ExportFormat::Shadowrocket => export_shadowrocket_rules(engine),
    }
}

fn collect_bootstrap_ips(preset: &adshield_dns::UpstreamPreset) -> Vec<String> {
    let mut ips = vec![preset.bootstrap_ipv4.to_string()];
    if let Some(v6) = preset.bootstrap_ipv6 {
        ips.push(v6.to_string());
    }
    ips
}

fn take_conflicting_user_rules(
    rules: &mut Vec<String>,
    normalized_domain: &str,
) -> Vec<(usize, String)> {
    let candidates = [
        format!("||{normalized_domain}^"),
        format!("||{normalized_domain}^$important"),
        format!("@@||{normalized_domain}^"),
        format!("@@||{normalized_domain}^$important"),
    ];
    let mut removed = Vec::new();
    let mut idx = 0usize;
    rules.retain(|existing| {
        let hit = candidates.contains(existing);
        if hit {
            removed.push((idx, existing.clone()));
        }
        idx += 1;
        !hit
    });
    removed
}

fn notification_stack_motion() -> ToastMotion {
    let mut motion = ToastMotion::sonner();
    motion.duration = Duration::from_millis(560);
    motion.exit_duration = Duration::from_millis(260);
    motion.collapsed_peek = px(12.0);
    motion.expanded_gap = px(8.0);
    motion.collapsed_scale_step = 0.05;
    motion.collapsed_visible = 3;
    motion
}

fn status_toast_duration_ms(message: &str) -> u64 {
    let chars = message.chars().count() as u64;
    (3000 + chars.saturating_sub(24) * 45).clamp(3000, 5000)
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

fn fnv1a_64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Returns `true` if `normalized_domain` matches any `$important` rule in `engine`
/// across `A`, `AAAA`, `HTTPS`, `SVCB`, or `CNAME` DNS record types.
#[must_use]
pub fn domain_matches_important_rule(engine: &FilterEngine, normalized_domain: &str) -> bool {
    const CHECKED_TYPES: [DnsRecordType; 5] = [
        DnsRecordType::A,
        DnsRecordType::Aaaa,
        DnsRecordType::Https,
        DnsRecordType::Svcb,
        DnsRecordType::Cname,
    ];
    CHECKED_TYPES.into_iter().any(|record_type| {
        engine
            .evaluate(normalized_domain, record_type)
            .matched_rule()
            .is_some_and(|rule| rule.is_important)
    })
}

/// Normalizes and validates user input from the Custom Rules text field into a valid rule string.
#[must_use]
pub fn format_user_rule_input(raw: &str, mode: CustomRuleMode) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Bare domain without explicit rule syntax -> wrap cleanly as `||domain^` or `@@||domain^`.
    // Reject bare IPv4 literals (such as truncated hosts lines like `0.0.0.0 `) so they fall
    // through to the rule parser and are rejected instead of becoming `||0.0.0.0^`.
    if let Some(domain) = normalize_domain(trimmed)
        && domain.contains('.')
        && domain.parse::<std::net::Ipv4Addr>().is_err()
    {
        return match mode {
            CustomRuleMode::Block => Some(format!("||{domain}^")),
            CustomRuleMode::Allow => Some(format!("@@||{domain}^")),
        };
    }

    // Explicit AdGuard, Hosts, OISD wildcard, cosmetic, HTTP path, regex, or Shadowrocket rule:
    // validate with the real rule parser so malformed lines are never saved as dead rules.
    match parse_rule_line(trimmed) {
        ParseLineResult::DnsRules(rules) if !rules.is_empty() => Some(trimmed.to_owned()),
        ParseLineResult::Cosmetic(_) | ParseLineResult::HttpPath(_) => Some(trimmed.to_owned()),
        ParseLineResult::DnsRules(_) | ParseLineResult::Comment | ParseLineResult::Skipped => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn has_packaged_updater() -> bool {
    if cfg!(any(target_os = "ios", target_os = "android")) {
        return true;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    [
        dir.join("nsh/assets/nsh-updater.json"),
        dir.join("assets/nsh-updater.json"),
        dir.join("../Resources/nsh/assets/nsh-updater.json"),
        dir.join("../Resources/assets/nsh-updater.json"),
        dir.join("../Resources/nsh-updater.json"),
    ]
    .into_iter()
    .any(|p| p.is_file())
}

async fn fetch_text_url(url: &str) -> Result<String, String> {
    #[cfg(not(target_arch = "wasm32"))]
    let resp = match tokio::time::timeout(Duration::from_secs(10), fetch(url)).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return Err(format!("request error: {err}")),
        Err(_) => return Err("request timed out".to_owned()),
    };
    #[cfg(target_arch = "wasm32")]
    let resp = fetch(url)
        .await
        .map_err(|err| format!("request error: {err}"))?;

    if !resp.ok() {
        return Err("non-2xx HTTP response".to_owned());
    }
    String::from_utf8(resp.body).map_err(|_| "invalid UTF-8 response".to_owned())
}

async fn fetch_latest_github_release(
    mirror_mode: GithubMirrorMode,
    custom_mirror: &str,
) -> Result<(String, String), String> {
    let custom = normalize_custom_mirror_prefix(custom_mirror);
    let mut urls: Vec<String> =
        resolve_subscription_fetch_urls(GITHUB_LATEST_MANIFEST_URL, mirror_mode, custom.as_deref())
            .into_iter()
            .map(|c| c.url)
            .collect();
    if !urls.iter().any(|u| u == GITHUB_LATEST_API_URL) {
        urls.push(GITHUB_LATEST_API_URL.to_owned());
    }

    let mut last_err = String::from("no reachable update endpoint");
    for url in urls {
        match fetch_text_url(&url).await {
            Ok(body) => {
                if let Some(parsed) = parse_github_release_version(&body) {
                    return Ok(parsed);
                }
                last_err = "invalid release metadata".to_owned();
            }
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Parses either an NSH `latest.json` manifest (`{"version":"0.0.2"}`) or a GitHub Releases API
/// response (`{"tag_name":"v0.0.2","html_url":"https://..."}`) into `(version, release_url)`.
#[must_use]
pub fn parse_github_release_version(body: &str) -> Option<(String, String)> {
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    let raw_ver = val
        .get("version")
        .or_else(|| val.get("tag_name"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .trim_start_matches(['v', 'V']);
    parse_semver_key(raw_ver)?;
    let url = val
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .filter(|u| u.starts_with("https://"))
        .map_or_else(
            || format!("https://github.com/{GITHUB_REPO}/releases/tag/v{raw_ver}"),
            str::to_owned,
        );
    Some((raw_ver.to_owned(), url))
}

fn parse_semver_key(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = clean.split('+').next()?;
    let (core, is_stable) = match without_build.split_once('-') {
        Some((c, _)) => (c, false),
        None => (without_build, true),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_stable))
}

/// Returns `true` when `candidate` is strictly newer than `current` under semantic versioning.
#[must_use]
pub fn is_newer_semver(current: &str, candidate: &str) -> bool {
    let Some(cur) = parse_semver_key(current) else {
        return false;
    };
    let Some(cand) = parse_semver_key(candidate) else {
        return false;
    };
    cand > cur
}
