//! Compile-time-checked reactive multi-language i18n engine for AdShield.
//!
//! Supports:
//! - Automatic OS locale detection via NSH's reactive [`locale_settings`] and [`locale`] signals
//! - Manual user override persisted in NSH `Storage`:
//!   - **System** (Auto)
//!   - **English** (`en`)
//!   - **简体中文** (`zh-Hans`)
//!   - **繁體中文** (`zh-Hant`)
//!   - **日本語** (`ja`)
//!   - **한국어** (`ko`)
//!
//! All UI strings are strongly typed methods on [`Lang`], guaranteeing at compile time
//! that every supported locale provides every label, tooltip, menu item, and notice.

use adshield_dns::{BlockMode, QueryOutcome};
use adshield_filter::GithubMirrorMode;
use nsh_core::{platform::Os, prelude::*};
use serde::{Deserialize, Serialize};

use crate::state::{AppAppearance, AppTab, ExportFormat, FilterSubTab, LogFilter, ThemeAccent};

/// User-selected UI language preference persisted in NSH storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppLanguage {
    /// Follow the device / OS preferred language list via NSH `locale_settings()`.
    #[default]
    System,
    /// English (`en`).
    En,
    /// Simplified Chinese (`zh-Hans`).
    ZhHans,
    /// Traditional Chinese (`zh-Hant`).
    ZhHant,
    /// Japanese (`ja`).
    Ja,
    /// Korean (`ko`).
    Ko,
}

impl AppLanguage {
    /// All selectable language choices in Settings display order.
    pub const ALL: [Self; 6] = [
        Self::System,
        Self::En,
        Self::ZhHans,
        Self::ZhHant,
        Self::Ja,
        Self::Ko,
    ];

    /// Stable English accessibility key for automated tests and screen readers.
    #[must_use]
    pub const fn a11y_key(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::En => "En",
            Self::ZhHans => "ZhHans",
            Self::ZhHant => "ZhHant",
            Self::Ja => "Ja",
            Self::Ko => "Ko",
        }
    }

    /// Native-script display label shown on the language picker chip so users can always
    /// recognize their own language regardless of the currently active UI locale.
    #[must_use]
    pub const fn chip_label(self, active: Lang) -> &'static str {
        match self {
            Self::System => active.lang_system(),
            Self::En => "English",
            Self::ZhHans => "简体中文",
            Self::ZhHant => "繁體中文",
            Self::Ja => "日本語",
            Self::Ko => "한국어",
        }
    }

    /// Resolves this preference into a concrete [`Lang`], subscribing reactively to
    /// NSH's OS [`locale_settings`] / [`locale`] when set to [`Self::System`].
    #[must_use]
    pub fn resolve(self) -> Lang {
        match self {
            Self::System => detect_system_lang(),
            Self::En => Lang::En,
            Self::ZhHans => Lang::ZhHans,
            Self::ZhHant => Lang::ZhHant,
            Self::Ja => Lang::Ja,
            Self::Ko => Lang::Ko,
        }
    }
}

/// Concrete resolved UI language driving all rendered copy, desktop menus, and notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    /// English.
    En,
    /// Simplified Chinese.
    ZhHans,
    /// Traditional Chinese.
    ZhHant,
    /// Japanese.
    Ja,
    /// Korean.
    Ko,
}

/// Detects the active OS language from NSH's reactive locale settings (ordered by user preference).
#[must_use]
pub fn detect_system_lang() -> Lang {
    let settings = locale_settings();
    for tag in settings.languages.iter() {
        if let Some(found) = resolve_locale_tag(tag.as_str()) {
            return found;
        }
    }
    resolve_locale_tag(locale().as_str()).unwrap_or(Lang::En)
}

/// Maps a BCP-47 locale tag (such as `"zh-Hans-CN"`, `"zh-TW"`, `"ja-JP"`, `"ko"`, `"en-US"`)
/// into a supported [`Lang`], returning `None` for unsupported locales so fallback scanning continues.
#[must_use]
pub fn resolve_locale_tag(raw: &str) -> Option<Lang> {
    let normalized = raw.trim().replace('_', "-").to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    let parts: Vec<&str> = normalized.split('-').collect();
    match parts.first().copied()? {
        "zh" => {
            if parts
                .iter()
                .any(|p| matches!(*p, "hant" | "tw" | "hk" | "mo"))
            {
                Some(Lang::ZhHant)
            } else {
                Some(Lang::ZhHans)
            }
        }
        "ja" => Some(Lang::Ja),
        "ko" => Some(Lang::Ko),
        "en" => Some(Lang::En),
        _ => None,
    }
}

impl Lang {
    /// Short BCP-47 display badge shown in Settings (e.g. `EN`, `简中`, `繁中`, `日本語`, `한국어`).
    #[must_use]
    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::ZhHans => "简体中文",
            Self::ZhHant => "繁體中文",
            Self::Ja => "日本語",
            Self::Ko => "한국어",
        }
    }

    /// Standard BCP-47 locale tag passed to NSH's native GitHub Releases updater.
    #[must_use]
    pub const fn bcp47_tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhHans => "zh-CN",
            Self::ZhHant => "zh-TW",
            Self::Ja => "ja",
            Self::Ko => "ko",
        }
    }

    // -------------------------------------------------------------------------
    // Navigation & Header
    // -------------------------------------------------------------------------

    /// Localized primary tab name.
    #[must_use]
    pub const fn tab_label(self, tab: AppTab) -> &'static str {
        match (self, tab) {
            (Self::En, AppTab::Protection) => "Protection",
            (Self::En, AppTab::Filters) => "Filters",
            (Self::En, AppTab::Activity) => "Activity",
            (Self::En, AppTab::Settings) => "Settings",

            (Self::ZhHans, AppTab::Protection) => "防护",
            (Self::ZhHans, AppTab::Filters) => "规则",
            (Self::ZhHans, AppTab::Activity) => "日志",
            (Self::ZhHans, AppTab::Settings) => "设置",

            (Self::ZhHant, AppTab::Protection) => "防護",
            (Self::ZhHant, AppTab::Filters) => "規則",
            (Self::ZhHant, AppTab::Activity) => "日誌",
            (Self::ZhHant, AppTab::Settings) => "設定",

            (Self::Ja, AppTab::Protection) => "保護",
            (Self::Ja, AppTab::Filters) => "フィルタ",
            (Self::Ja, AppTab::Activity) => "ログ",
            (Self::Ja, AppTab::Settings) => "設定",

            (Self::Ko, AppTab::Protection) => "보호",
            (Self::Ko, AppTab::Filters) => "필터",
            (Self::Ko, AppTab::Activity) => "기록",
            (Self::Ko, AppTab::Settings) => "설정",
        }
    }

    /// Top page title shown in header (wide desktop uses Dashboard on Protection tab).
    #[must_use]
    pub const fn page_title(self, tab: AppTab, wide: bool) -> &'static str {
        match tab {
            AppTab::Protection if wide => match self {
                Self::En => "Dashboard",
                Self::ZhHans => "仪表盘",
                Self::ZhHant => "儀表板",
                Self::Ja => "ダッシュボード",
                Self::Ko => "대시보드",
            },
            AppTab::Protection => "AdShield",
            _ => self.tab_label(tab),
        }
    }

    /// Sidebar footer live status headline.
    #[must_use]
    pub const fn sidebar_status(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Shield Running",
            (Self::En, false) => "Shield Paused",
            (Self::ZhHans, true) => "防护运行中",
            (Self::ZhHans, false) => "防护已暂停",
            (Self::ZhHant, true) => "防護執行中",
            (Self::ZhHant, false) => "防護已暫停",
            (Self::Ja, true) => "保護が有効",
            (Self::Ja, false) => "保護を一時停止",
            (Self::Ko, true) => "보호 실행 중",
            (Self::Ko, false) => "보호 일시정지",
        }
    }

    /// Sidebar footer rule & blocked count summary.
    #[must_use]
    pub fn fmt_sidebar_metrics(self, rules: &str, blocked: u64) -> String {
        match self {
            Self::En => format!("{rules} rules · {blocked} blocked"),
            Self::ZhHans => format!("{rules} 条规则 · 已拦截 {blocked}"),
            Self::ZhHant => format!("{rules} 條規則 · 已封鎖 {blocked}"),
            Self::Ja => format!("{rules} ルール · {blocked} 件ブロック"),
            Self::Ko => format!("규칙 {rules}개 · {blocked}건 차단"),
        }
    }

    /// Sidebar footer hotkey caption.
    #[must_use]
    pub const fn sidebar_hotkey(self, is_macos: bool) -> &'static str {
        match (self, is_macos) {
            (Self::En, true) => "Hotkey: ⌘⇧A",
            (Self::En, false) => "Hotkey: Ctrl+Shift+A",
            (Self::ZhHans, true) => "快捷键: ⌘⇧A",
            (Self::ZhHans, false) => "快捷键: Ctrl+Shift+A",
            (Self::ZhHant, true) => "快捷鍵: ⌘⇧A",
            (Self::ZhHant, false) => "快捷鍵: Ctrl+Shift+A",
            (Self::Ja, true) => "ショートカット: ⌘⇧A",
            (Self::Ja, false) => "ショートカット: Ctrl+Shift+A",
            (Self::Ko, true) => "단축키: ⌘⇧A",
            (Self::Ko, false) => "단축키: Ctrl+Shift+A",
        }
    }

    // -------------------------------------------------------------------------
    // Protection / Dashboard Screen
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn status_card_title(self) -> &'static str {
        match self {
            Self::En => "Status",
            Self::ZhHans => "防护状态",
            Self::ZhHant => "防護狀態",
            Self::Ja => "ステータス",
            Self::Ko => "상태",
        }
    }

    #[must_use]
    pub const fn status_pill(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Running",
            (Self::En, false) => "Paused",
            (Self::ZhHans, true) => "运行中",
            (Self::ZhHans, false) => "已暂停",
            (Self::ZhHant, true) => "執行中",
            (Self::ZhHant, false) => "已暫停",
            (Self::Ja, true) => "実行中",
            (Self::Ja, false) => "停止中",
            (Self::Ko, true) => "실행 중",
            (Self::Ko, false) => "일시정지",
        }
    }

    #[must_use]
    pub const fn protection_headline(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Protection Active",
            (Self::En, false) => "Protection Paused",
            (Self::ZhHans, true) => "广告拦截已开启",
            (Self::ZhHans, false) => "广告拦截已暂停",
            (Self::ZhHant, true) => "廣告封鎖已開啟",
            (Self::ZhHant, false) => "廣告封鎖已暫停",
            (Self::Ja, true) => "広告ブロック有効",
            (Self::Ja, false) => "広告ブロック停止中",
            (Self::Ko, true) => "광고 차단 활성화",
            (Self::Ko, false) => "광고 차단 일시정지",
        }
    }

    #[must_use]
    pub const fn hero_toggle_action(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Pause",
            (Self::En, false) => "Turn On",
            (Self::ZhHans, true) => "点击暂停",
            (Self::ZhHans, false) => "一键开启",
            (Self::ZhHant, true) => "點擊暫停",
            (Self::ZhHant, false) => "一鍵開啟",
            (Self::Ja, true) => "一時停止",
            (Self::Ja, false) => "オンにする",
            (Self::Ko, true) => "일시정지",
            (Self::Ko, false) => "켜기",
        }
    }

    #[must_use]
    pub const fn hero_subtitle(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Blocking app, web & video ads.",
            (Self::En, false) => "Tap to enable ad blocking.",
            (Self::ZhHans, true) => "自动拦截应用、网页与视频广告",
            (Self::ZhHans, false) => "点击右侧按钮开启广告拦截",
            (Self::ZhHant, true) => "自動封鎖應用、網頁與影音廣告",
            (Self::ZhHant, false) => "點擊右側按鈕開啟廣告封鎖",
            (Self::Ja, true) => "アプリ・Web・動画広告を自動ブロック",
            (Self::Ja, false) => "右のボタンで広告ブロックを開始",
            (Self::Ko, true) => "앱·웹·동영상 광고 자동 차단 중",
            (Self::Ko, false) => "오른쪽 버튼으로 광고 차단 켜기",
        }
    }

    #[must_use]
    pub const fn hero_ready_tag(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Auto-configured",
            (Self::En, false) => "Ready to start",
            (Self::ZhHans, true) => "开箱即用",
            (Self::ZhHans, false) => "等待开启",
            (Self::ZhHant, true) => "開箱即用",
            (Self::ZhHant, false) => "等待開啟",
            (Self::Ja, true) => "自動設定済み",
            (Self::Ja, false) => "待機中",
            (Self::Ko, true) => "자동 설정됨",
            (Self::Ko, false) => "대기 중",
        }
    }

    #[must_use]
    pub const fn data_saved_hint(self, blocked: u64) -> &'static str {
        match (self, blocked > 0) {
            (Self::En, false) => "Ad traffic avoided automatically",
            (Self::En, true) => "Blocked ad & tracker payloads",
            (Self::ZhHans, false) => "开启后自动减少广告流量消耗",
            (Self::ZhHans, true) => "已为您省去多余广告加载",
            (Self::ZhHant, false) => "開啟後自動減少廣告流量消耗",
            (Self::ZhHant, true) => "已為您省去多餘廣告載入",
            (Self::Ja, false) => "広告読み込みを自動で削減",
            (Self::Ja, true) => "広告とトラッカー通信を削減",
            (Self::Ko, false) => "광고 데이터 소모를 자동으로 절감",
            (Self::Ko, true) => "광고 및 추적 요청 차단 완료",
        }
    }

    #[must_use]
    pub const fn protection_overview_title(self) -> &'static str {
        match self {
            Self::En => "Auto protection",
            Self::ZhHans => "智能防护已就绪",
            Self::ZhHant => "智慧防護已就緒",
            Self::Ja => "自動保護",
            Self::Ko => "자동 보호",
        }
    }

    #[must_use]
    pub const fn btn_manage_rules(self) -> &'static str {
        match self {
            Self::En => "Manage Rules",
            Self::ZhHans => "管理规则",
            Self::ZhHant => "管理規則",
            Self::Ja => "ルール管理",
            Self::Ko => "규칙 관리",
        }
    }

    #[must_use]
    pub fn fmt_desktop_proxy_active(self, addr: &str, chained_upstream: Option<&str>) -> String {
        match (self, chained_upstream) {
            (Self::En, Some(up)) => format!(
                "System proxy active ({addr}), automatically chained to your existing proxy ({up}) so FlClash / Clash keeps working."
            ),
            (Self::En, None) => {
                format!("System proxy active ({addr}) — blocking ads across browsers and apps.")
            }
            (Self::ZhHans, Some(up)) => format!(
                "已自动接管系统代理（{addr}），并串联原代理（{up}），FlClash 等代理软件可正常共存。"
            ),
            (Self::ZhHans, None) => {
                format!("已自动接管系统代理（{addr}），浏览器与应用广告正在实时拦截。")
            }
            (Self::ZhHant, Some(up)) => format!(
                "已自動接管系統代理（{addr}），並串聯原代理（{up}），FlClash 等代理軟體可正常共存。"
            ),
            (Self::ZhHant, None) => {
                format!("已自動接管系統代理（{addr}），瀏覽器與應用廣告正在即時封鎖。")
            }
            (Self::Ja, Some(up)) => format!(
                "システムプロキシ有効（{addr}）。既存プロキシ（{up}）へ自動連携し FlClash 等と共存します。"
            ),
            (Self::Ja, None) => {
                format!("システムプロキシ有効（{addr}）— ブラウザとアプリの広告をリアルタイム遮断中。")
            }
            (Self::Ko, Some(up)) => format!(
                "시스템 프록시 활성({addr}). 기존 프록시({up})와 자동 연동되어 FlClash 등과 함께 동작합니다."
            ),
            (Self::Ko, None) => {
                format!("시스템 프록시 활성({addr}) — 브라우저와 앱 광고를 실시간 차단 중입니다.")
            }
        }
    }

    #[must_use]
    pub fn fmt_desktop_proxy_manual(self, addr: &str) -> String {
        match self {
            Self::En => format!(
                "Local filter proxy running on {addr} — point system or browser proxy here to filter traffic."
            ),
            Self::ZhHans => {
                format!("本地过滤代理已运行（{addr}），将系统或浏览器代理指向该地址即可开始拦截。")
            }
            Self::ZhHant => {
                format!("本機過濾代理已執行（{addr}），將系統或瀏覽器代理指向此位址即可開始封鎖。")
            }
            Self::Ja => format!(
                "ローカルフィルタプロキシ稼働中（{addr}）。システムまたはブラウザのプロキシに設定してください。"
            ),
            Self::Ko => format!(
                "로컬 필터 프록시 실행 중({addr}) — 시스템 또는 브라우저 프록시로 설정해 차단하세요."
            ),
        }
    }

    #[must_use]
    pub const fn desktop_proxy_paused_note(self) -> &'static str {
        match self {
            Self::En => "Protection paused — original system proxy settings restored.",
            Self::ZhHans => "防护已暂停，已自动还原原有系统代理设置。",
            Self::ZhHant => "防護已暫停，已自動還原原有系統代理設定。",
            Self::Ja => "保護を一時停止中 — 元のシステムプロキシ設定に復元しました。",
            Self::Ko => "보호 일시정지 — 기존 시스템 프록시 설정으로 복원되었습니다.",
        }
    }

    #[must_use]
    pub const fn desktop_proxy_starting_note(self) -> &'static str {
        match self {
            Self::En => "Starting local system proxy filtering engine…",
            Self::ZhHans => "正在启动系统代理拦截引擎…",
            Self::ZhHant => "正在啟動系統代理封鎖引擎…",
            Self::Ja => "システムプロキシ保護を起動中…",
            Self::Ko => "시스템 프록시 차단 엔진 시작 중…",
        }
    }

    #[must_use]
    pub fn notice_system_proxy_failed(self, addr: &str, err: &str) -> String {
        match self {
            Self::En => format!(
                "Could not configure OS system proxy automatically ({err}). Local proxy is ready on {addr}."
            ),
            Self::ZhHans => format!(
                "未能自动接管系统代理（{err}）。本地过滤代理已就绪于 {addr}，可重试或手动配置。"
            ),
            Self::ZhHant => format!(
                "未能自動接管系統代理（{err}）。本機過濾代理已就緒於 {addr}，可重試或手動設定。"
            ),
            Self::Ja => format!(
                "システムプロキシの自動設定に失敗しました（{err}）。ローカルプロキシは {addr} で待機中です。"
            ),
            Self::Ko => format!(
                "시스템 프록시 자동 설정 실패({err}). 로컬 프록시는 {addr}에서 대기 중입니다."
            ),
        }
    }

    #[must_use]
    pub const fn simple_platform_note(self, os: Os) -> &'static str {
        match (self, os) {
            (Self::En, Os::Ios) => {
                "Filters ads across apps and Safari on-device with zero manual setup."
            }
            (Self::En, Os::Android) => {
                "Filters ads across apps and browsers on-device with no root required."
            }
            (Self::En, Os::MacOs | Os::Linux | Os::Windows) => {
                "Ad-blocking engine ready with quiet background tray controls."
            }
            (Self::En, Os::Web) => {
                "In-browser filter engine ready to inspect domains and export rules."
            }

            (Self::ZhHans, Os::Ios) => "已通过本机安全通道与 Safari 自动拦截广告，无需手动配置。",
            (Self::ZhHans, Os::Android) => "已在本机自动拦截应用与网页广告，免 Root 即开即用。",
            (Self::ZhHans, Os::MacOs | Os::Linux | Os::Windows) => {
                "本机过滤引擎已就绪，支持菜单栏 / 系统托盘一键开关。"
            }
            (Self::ZhHans, Os::Web) => "内置过滤引擎已就绪，可随时测试网址或导出规则。",

            (Self::ZhHant, Os::Ios) => "已透過本機安全通道與 Safari 自動封鎖廣告，無需手動設定。",
            (Self::ZhHant, Os::Android) => "已在本機自動封鎖應用與網頁廣告，免 Root 即開即用。",
            (Self::ZhHant, Os::MacOs | Os::Linux | Os::Windows) => {
                "本機過濾引擎已就緒，支援選單列 / 系統匣一鍵開關。"
            }
            (Self::ZhHant, Os::Web) => "內建過濾引擎已就緒，可隨時測試網址或匯出規則。",

            (Self::Ja, Os::Ios) => "端末内の安全な通信と Safari 拡張で広告を自動ブロックします。",
            (Self::Ja, Os::Android) => "Root 不要でアプリとブラウザの広告を端末内で自動ブロックします。",
            (Self::Ja, Os::MacOs | Os::Linux | Os::Windows) => {
                "ローカル保護エンジン準備完了。トレイからワンクリックで切替可能。"
            }
            (Self::Ja, Os::Web) => "ブラウザ上でルール検査とエクスポートをすぐに利用できます。",

            (Self::Ko, Os::Ios) => "기기 내 로컬 필터링과 Safari 확장으로 광고를 자동 차단합니다.",
            (Self::Ko, Os::Android) => "루팅 없이 앱과 브라우저의 광고를 기기에서 바로 차단합니다.",
            (Self::Ko, Os::MacOs | Os::Linux | Os::Windows) => {
                "로컬 광고 차단 엔진이 준비되었으며 시스템 트레이에서 간편하게 제어할 수 있습니다."
            }
            (Self::Ko, Os::Web) => "브라우저 내 필터 엔진으로 도메인 검사 및 규칙 내보내기가 가능합니다.",
        }
    }

    #[must_use]
    pub const fn shield_pillar_ads(self) -> &'static str {
        match self {
            Self::En => "Web & App Ads",
            Self::ZhHans => "网页与应用广告",
            Self::ZhHant => "網頁與應用廣告",
            Self::Ja => "Web・アプリ広告",
            Self::Ko => "웹·앱 광고",
        }
    }

    #[must_use]
    pub const fn shield_pillar_video(self) -> &'static str {
        match self {
            Self::En => "Video & Short-Drama",
            Self::ZhHans => "视频与短剧去广告",
            Self::ZhHant => "影音與短劇去廣告",
            Self::Ja => "動画・ショート動画広告",
            Self::Ko => "동영상·숏드라마 광고",
        }
    }

    #[must_use]
    pub const fn shield_pillar_privacy(self) -> &'static str {
        match self {
            Self::En => "Privacy & Trackers",
            Self::ZhHans => "隐私防追踪",
            Self::ZhHant => "隱私防追蹤",
            Self::Ja => "プライバシー保護",
            Self::Ko => "개인정보 추적 차단",
        }
    }

    #[must_use]
    pub const fn diagnostics_toggle_title(self) -> &'static str {
        match self {
            Self::En => "Rule test & diagnostics",
            Self::ZhHans => "网址检测与拦截实测",
            Self::ZhHant => "網址檢測與封鎖實測",
            Self::Ja => "ドメイン検査とテスト",
            Self::Ko => "웹사이트 검사 및 테스트",
        }
    }

    #[must_use]
    pub const fn diagnostics_toggle_subtitle(self) -> &'static str {
        match self {
            Self::En => "Check whether a website is blocked or run the video ad test",
            Self::ZhHans => "测试某个网站是否会被拦截，或运行视频平台拦截实测",
            Self::ZhHant => "測試某個網站是否會被封鎖，或執行影音平台封鎖實測",
            Self::Ja => "サイトのブロック確認や動画広告テストを実行",
            Self::Ko => "특정 사이트 차단 여부 확인 및 동영상 광고 테스트 실행",
        }
    }

    #[must_use]
    pub const fn encrypted_dns_fallback(self) -> &'static str {
        match self {
            Self::En => "Encrypted DNS",
            Self::ZhHans => "加密 DNS",
            Self::ZhHant => "加密 DNS",
            Self::Ja => "暗号化 DNS",
            Self::Ko => "암호화 DNS",
        }
    }

    #[must_use]
    pub const fn active_rules_label(self) -> &'static str {
        match self {
            Self::En => "Active rules",
            Self::ZhHans => "生效规则",
            Self::ZhHant => "生效規則",
            Self::Ja => "有効ルール",
            Self::Ko => "활성 규칙",
        }
    }

    #[must_use]
    pub const fn trie_memory_label(self) -> &'static str {
        match self {
            Self::En => "Filter memory",
            Self::ZhHans => "规则内存",
            Self::ZhHant => "規則記憶體",
            Self::Ja => "ルールメモリ",
            Self::Ko => "규칙 메모리",
        }
    }

    #[must_use]
    pub const fn shield_activity_title(self) -> &'static str {
        match self {
            Self::En => "Shield activity",
            Self::ZhHans => "拦截统计",
            Self::ZhHant => "封鎖統計",
            Self::Ja => "ブロック統計",
            Self::Ko => "차단 활동",
        }
    }

    #[must_use]
    pub const fn metric_blocked(self) -> &'static str {
        match self {
            Self::En => "Blocked",
            Self::ZhHans => "已拦截",
            Self::ZhHant => "已封鎖",
            Self::Ja => "ブロック数",
            Self::Ko => "차단됨",
        }
    }

    #[must_use]
    pub const fn metric_reqs_unit(self) -> &'static str {
        match self {
            Self::En => "queries",
            Self::ZhHans => "次",
            Self::ZhHant => "次",
            Self::Ja => "件",
            Self::Ko => "건",
        }
    }

    #[must_use]
    pub fn fmt_block_rate(self, pct: f64, total: u64) -> String {
        match self {
            Self::En => format!("{pct:.1}% · {total} total"),
            Self::ZhHans => format!("{pct:.1}% · 共 {total} 次查询"),
            Self::ZhHant => format!("{pct:.1}% · 共 {total} 次查詢"),
            Self::Ja => format!("{pct:.1}% · 合計 {total} 件"),
            Self::Ko => format!("{pct:.1}% · 총 {total}건"),
        }
    }

    #[must_use]
    pub const fn metric_data_saved(self) -> &'static str {
        match self {
            Self::En => "Data saved",
            Self::ZhHans => "节省流量",
            Self::ZhHant => "節省流量",
            Self::Ja => "節約データ",
            Self::Ko => "절약 데이터",
        }
    }

    #[must_use]
    pub fn fmt_cname_cache(self, cname: u64, cache: u64) -> String {
        match self {
            Self::En => format!("{cname} CNAME blocks · {cache} cache hits"),
            Self::ZhHans => format!("{cname} 次 CNAME 拦截 · {cache} 次缓存命中"),
            Self::ZhHant => format!("{cname} 次 CNAME 封鎖 · {cache} 次快取命中"),
            Self::Ja => format!("CNAME遮断 {cname} · キャッシュヒット {cache}"),
            Self::Ko => format!("CNAME 차단 {cname} · 캐시 적중 {cache}"),
        }
    }

    #[must_use]
    pub const fn block_mode_title(self) -> &'static str {
        match self {
            Self::En => "Block mode",
            Self::ZhHans => "拦截响应模式",
            Self::ZhHant => "封鎖回應模式",
            Self::Ja => "ブロック応答モード",
            Self::Ko => "차단 응답 모드",
        }
    }

    #[must_use]
    pub const fn block_mode_short(self, mode: BlockMode) -> &'static str {
        match (self, mode) {
            (Self::En, BlockMode::NullIp) => "Null IP",
            (Self::ZhHans, BlockMode::NullIp) => "空 IP",
            (Self::ZhHant, BlockMode::NullIp) => "空 IP",
            (Self::Ja, BlockMode::NullIp) => "Null IP",
            (Self::Ko, BlockMode::NullIp) => "Null IP",
            (_, BlockMode::NxDomain) => "NXDOMAIN",
            (_, BlockMode::Refused) => "REFUSED",
            (Self::En, BlockMode::CustomIp { .. }) => "Custom IP",
            (Self::ZhHans, BlockMode::CustomIp { .. }) => "自定义 IP",
            (Self::ZhHant, BlockMode::CustomIp { .. }) => "自訂 IP",
            (Self::Ja, BlockMode::CustomIp { .. }) => "カスタム IP",
            (Self::Ko, BlockMode::CustomIp { .. }) => "사용자 지정 IP",
        }
    }

    #[must_use]
    pub const fn block_mode_full(self, mode: BlockMode) -> &'static str {
        match (self, mode) {
            (Self::En, BlockMode::NullIp) => "Null IP (0.0.0.0)",
            (Self::ZhHans, BlockMode::NullIp) => "空 IP (0.0.0.0)",
            (Self::ZhHant, BlockMode::NullIp) => "空 IP (0.0.0.0)",
            (Self::Ja, BlockMode::NullIp) => "Null IP (0.0.0.0)",
            (Self::Ko, BlockMode::NullIp) => "Null IP (0.0.0.0)",
            (_, BlockMode::NxDomain) => "NXDOMAIN",
            (_, BlockMode::Refused) => "REFUSED",
            (Self::En, BlockMode::CustomIp { .. }) => "Custom IP",
            (Self::ZhHans, BlockMode::CustomIp { .. }) => "自定义 IP",
            (Self::ZhHant, BlockMode::CustomIp { .. }) => "自訂 IP",
            (Self::Ja, BlockMode::CustomIp { .. }) => "カスタム IP",
            (Self::Ko, BlockMode::CustomIp { .. }) => "사용자 지정 IP",
        }
    }

    #[must_use]
    pub const fn platform_tunnel_mode(self, os: Os) -> &'static str {
        match (self, os) {
            (Self::En, Os::Ios) => "NEPacketTunnelProvider + Safari Blocker",
            (Self::En, Os::Android) => "VpnService Local TUN (Non-Root)",
            (Self::En, Os::MacOs) => "Native macOS Shield + System Tray",
            (Self::En, Os::Linux) => "Native Linux Shield + System Tray",
            (Self::En, Os::Windows) => "Native Windows Shield + System Tray",
            (Self::En, Os::Web) => "WebAssembly Rule Lab & Exporter",

            (Self::ZhHans, Os::Ios) => "NEPacketTunnelProvider + Safari 拦截器",
            (Self::ZhHans, Os::Android) => "VpnService 本地 TUN（免 Root）",
            (Self::ZhHans, Os::MacOs) => "macOS 原生防护 + 菜单栏托盘",
            (Self::ZhHans, Os::Linux) => "Linux 原生防护 + 系统托盘",
            (Self::ZhHans, Os::Windows) => "Windows 原生防护 + 系统托盘",
            (Self::ZhHans, Os::Web) => "WebAssembly 规则实验室与导出器",

            (Self::ZhHant, Os::Ios) => "NEPacketTunnelProvider + Safari 封鎖器",
            (Self::ZhHant, Os::Android) => "VpnService 本機 TUN（免 Root）",
            (Self::ZhHant, Os::MacOs) => "macOS 原生防護 + 選單列系統匣",
            (Self::ZhHant, Os::Linux) => "Linux 原生防護 + 系統匣",
            (Self::ZhHant, Os::Windows) => "Windows 原生防護 + 系統匣",
            (Self::ZhHant, Os::Web) => "WebAssembly 規則實驗室與匯出器",

            (Self::Ja, Os::Ios) => "NEPacketTunnelProvider + Safari ブロッカー",
            (Self::Ja, Os::Android) => "VpnService ローカル TUN（Root不要）",
            (Self::Ja, Os::MacOs) => "macOS ネイティブ保護 + メニューバー常駐",
            (Self::Ja, Os::Linux) => "Linux ネイティブ保護 + システムトレイ",
            (Self::Ja, Os::Windows) => "Windows ネイティブ保護 + システムトレイ",
            (Self::Ja, Os::Web) => "WebAssembly ルール検証・エクスポート",

            (Self::Ko, Os::Ios) => "NEPacketTunnelProvider + Safari 차단기",
            (Self::Ko, Os::Android) => "VpnService 로컬 TUN (비루팅)",
            (Self::Ko, Os::MacOs) => "macOS 네이티브 보호 + 메뉴 막대 트레이",
            (Self::Ko, Os::Linux) => "Linux 네이티브 보호 + 시스템 트레이",
            (Self::Ko, Os::Windows) => "Windows 네이티브 보호 + 시스템 트레이",
            (Self::Ko, Os::Web) => "WebAssembly 규칙 테스트 및 내보내기",
        }
    }

    #[must_use]
    pub const fn platform_detail(self, os: Os) -> &'static str {
        match (self, os) {
            (Self::En, Os::Ios) => {
                "Local VPN DNS firewall (<15 MiB budget) + Safari Content Blocker JSON + encrypted .mobileconfig DNS profile."
            }
            (Self::En, Os::Android) => {
                "System-wide IPv4/IPv6 TUN DNS interception across all apps with per-app split-tunnel bypass."
            }
            (Self::En, Os::MacOs) => {
                "Menu bar tray, global shortcut (Cmd+Shift+A), and rule exporters. Start the local UDP DNS proxy in Settings to filter system DNS."
            }
            (Self::En, Os::Linux) => {
                "System tray, global shortcut (Ctrl+Shift+A), and XDG autostart. Start the local UDP DNS proxy in Settings to filter system DNS."
            }
            (Self::En, Os::Windows) => {
                "System tray, global shortcut (Ctrl+Shift+A), and native file dialogs. Start the local UDP DNS proxy in Settings to filter system DNS."
            }
            (Self::En, Os::Web) => {
                "In-browser filter compiler, live domain inspector, and Safari / iOS DNS / Shadowrocket rule exporter."
            }

            (Self::ZhHans, Os::Ios) => {
                "本地 VPN DNS 防火墙（<15 MiB 内存限制）+ Safari 内容拦截 JSON + 加密 .mobileconfig 描述文件。"
            }
            (Self::ZhHans, Os::Android) => {
                "系统级 IPv4/IPv6 本地 TUN DNS 拦截，覆盖全部应用并支持按应用分流绕过。"
            }
            (Self::ZhHans, Os::MacOs) => {
                "菜单栏托盘、全局快捷键（Cmd+Shift+A）与规则导出；在设置中启动本地 UDP DNS 代理即可过滤系统流量。"
            }
            (Self::ZhHans, Os::Linux) => {
                "系统托盘、全局快捷键（Ctrl+Shift+A）与开机自启；在设置中启动本地 UDP DNS 代理即可过滤系统流量。"
            }
            (Self::ZhHans, Os::Windows) => {
                "系统托盘、全局快捷键（Ctrl+Shift+A）与文件对话框；在设置中启动本地 UDP DNS 代理即可过滤系统流量。"
            }
            (Self::ZhHans, Os::Web) => {
                "浏览器内完整运行过滤引擎、实时域名检测与 Safari / iOS / Shadowrocket 规则导出。"
            }

            (Self::ZhHant, Os::Ios) => {
                "本機 VPN DNS 防火牆（<15 MiB 記憶體限制）+ Safari 內容封鎖 JSON + 加密 .mobileconfig 描述檔。"
            }
            (Self::ZhHant, Os::Android) => {
                "系統級 IPv4/IPv6 本機 TUN DNS 攔截，涵蓋所有應用程式並支援逐應用分流繞過。"
            }
            (Self::ZhHant, Os::MacOs) => {
                "選單列系統匣、全域快捷鍵（Cmd+Shift+A）與規則匯出；在設定中啟動本機 UDP DNS 代理即可過濾系統流量。"
            }
            (Self::ZhHant, Os::Linux) => {
                "系統匣、全域快捷鍵（Ctrl+Shift+A）與開機啟動；在設定中啟動本機 UDP DNS 代理即可過濾系統流量。"
            }
            (Self::ZhHant, Os::Windows) => {
                "系統匣、全域快捷鍵（Ctrl+Shift+A）與檔案對話方塊；在設定中啟動本機 UDP DNS 代理即可過濾系統流量。"
            }
            (Self::ZhHant, Os::Web) => {
                "瀏覽器內完整執行過濾引擎、即時網域檢測與 Safari / iOS / Shadowrocket 規則匯出。"
            }

            (Self::Ja, Os::Ios) => {
                "ローカル VPN DNS ファイアウォール（15 MiB 未満）＋ Safari コンテンツブロッカー JSON ＋ 暗号化 .mobileconfig。"
            }
            (Self::Ja, Os::Android) => {
                "全アプリ対応の IPv4/IPv6 ローカル TUN DNS フィルタリングとアプリ別スプリットトンネル。"
            }
            (Self::Ja, Os::MacOs) => {
                "メニューバー常駐とショートカット (Cmd+Shift+A)。設定でローカル UDP DNS プロキシを起動するとシステム DNS を保護できます。"
            }
            (Self::Ja, Os::Linux) => {
                "トレイ常駐とショートカット (Ctrl+Shift+A)。設定でローカル UDP DNS プロキシを起動するとシステム DNS を保護できます。"
            }
            (Self::Ja, Os::Windows) => {
                "システムトレイとショートカット (Ctrl+Shift+A)。設定でローカル UDP DNS プロキシを起動するとシステム DNS を保護できます。"
            }
            (Self::Ja, Os::Web) => {
                "ブラウザ上で動作するフィルタエンジン、ドメイン検査、Safari / iOS / Shadowrocket 出力。"
            }

            (Self::Ko, Os::Ios) => {
                "로컬 VPN DNS 방화벽 (15 MiB 미만) + Safari 콘텐츠 차단기 JSON + 암호화 .mobileconfig 프로필."
            }
            (Self::Ko, Os::Android) => {
                "모든 앱을 보호하는 IPv4/IPv6 로컬 TUN DNS 차단 및 앱별 분할 터널링 예외 지원."
            }
            (Self::Ko, Os::MacOs) => {
                "메뉴 막대 트레이 및 전역 단축키(Cmd+Shift+A). 설정에서 로컬 UDP DNS 프록시를 시작하면 시스템 DNS를 필터링합니다."
            }
            (Self::Ko, Os::Linux) => {
                "시스템 트레이 및 전역 단축키(Ctrl+Shift+A). 설정에서 로컬 UDP DNS 프록시를 시작하면 시스템 DNS를 필터링합니다."
            }
            (Self::Ko, Os::Windows) => {
                "시스템 트레이 및 전역 단축키(Ctrl+Shift+A). 설정에서 로컬 UDP DNS 프록시를 시작하면 시스템 DNS를 필터링합니다."
            }
            (Self::Ko, Os::Web) => {
                "브라우저 내 필터 엔진, 실시간 도메인 검사 및 Safari / iOS / Shadowrocket 규칙 내보내기."
            }
        }
    }

    #[must_use]
    pub fn fmt_cosmetic_and_proxy(self, cosmetic_rules: usize, proxy_addr: Option<&str>) -> String {
        match (self, proxy_addr) {
            (Self::En, None) => format!("{cosmetic_rules} Safari cosmetic rules · Local proxy off"),
            (Self::En, Some(a)) => format!("{cosmetic_rules} Safari cosmetic rules · UDP {a}"),
            (Self::ZhHans, None) => format!("{cosmetic_rules} 条 Safari 样式规则 · 本地代理已关闭"),
            (Self::ZhHans, Some(a)) => format!("{cosmetic_rules} 条 Safari 样式规则 · UDP {a}"),
            (Self::ZhHant, None) => format!("{cosmetic_rules} 條 Safari 樣式規則 · 本機代理已關閉"),
            (Self::ZhHant, Some(a)) => format!("{cosmetic_rules} 條 Safari 樣式規則 · UDP {a}"),
            (Self::Ja, None) => {
                format!("Safari 装飾ルール {cosmetic_rules} 件 · ローカルプロキシ停止")
            }
            (Self::Ja, Some(a)) => format!("Safari 装飾ルール {cosmetic_rules} 件 · UDP {a}"),
            (Self::Ko, None) => format!("Safari 요소 차단 {cosmetic_rules}개 · 로컬 프록시 꺼짐"),
            (Self::Ko, Some(a)) => format!("Safari 요소 차단 {cosmetic_rules}개 · UDP {a}"),
        }
    }

    #[must_use]
    pub const fn cname_title(self) -> &'static str {
        match self {
            Self::En => "CNAME Cloaking Uncloaker",
            Self::ZhHans => "CNAME 伪装追踪识别",
            Self::ZhHant => "CNAME 偽裝追蹤辨識",
            Self::Ja => "CNAME クローキング解除",
            Self::Ko => "CNAME 클로킹 해제",
        }
    }

    #[must_use]
    pub const fn cname_desc(self) -> &'static str {
        match self {
            Self::En => "Inspect CNAME chains to block disguised first-party trackers",
            Self::ZhHans => "递归解析 CNAME 链路，拦截伪装成第一方域名的追踪器",
            Self::ZhHant => "遞迴解析 CNAME 鏈路，封鎖偽裝成第一方網域的追蹤器",
            Self::Ja => "CNAME チェーンを検査し、ファーストパーティ偽装トラッカーを遮断",
            Self::Ko => "CNAME 체인을 검사해 자사 도메인으로 위장한 추적기를 차단",
        }
    }

    #[must_use]
    pub const fn dns_cache_title(self) -> &'static str {
        match self {
            Self::En => "TTL-Aware DNS Cache",
            Self::ZhHans => "TTL 智能 DNS 缓存",
            Self::ZhHant => "TTL 智慧 DNS 快取",
            Self::Ja => "TTL 対応 DNS キャッシュ",
            Self::Ko => "TTL 기반 DNS 캐시",
        }
    }

    #[must_use]
    pub const fn dns_cache_desc(self) -> &'static str {
        match self {
            Self::En => "Speed up repeat lookups within mobile memory limits",
            Self::ZhHans => "在低内存预算内加速重复域名解析，降低耗电与延迟",
            Self::ZhHant => "在低記憶體預算內加速重複網域解析，降低耗電與延遲",
            Self::Ja => "省メモリ設計で繰り返し名前解決を高速化",
            Self::Ko => "저메모리 한도 내에서 반복 DNS 조회를 가속화",
        }
    }

    #[must_use]
    pub const fn rule_inspector_title(self) -> &'static str {
        match self {
            Self::En => "Rule inspector",
            Self::ZhHans => "规则检测器",
            Self::ZhHant => "規則檢測器",
            Self::Ja => "ルールチェッカー",
            Self::Ko => "규칙 검사기",
        }
    }

    #[must_use]
    pub const fn rule_inspector_placeholder(self) -> &'static str {
        match self {
            Self::En => "Test domain (e.g. ads.google.com)",
            Self::ZhHans => "输入测试域名（如 ads.google.com）",
            Self::ZhHant => "輸入測試網域（如 ads.google.com）",
            Self::Ja => "ドメインを入力（例: ads.google.com）",
            Self::Ko => "도메인 입력 (예: ads.google.com)",
        }
    }

    #[must_use]
    pub const fn btn_check(self) -> &'static str {
        match self {
            Self::En => "Check",
            Self::ZhHans => "检测",
            Self::ZhHant => "檢測",
            Self::Ja => "検査",
            Self::Ko => "검사",
        }
    }

    #[must_use]
    pub const fn outcome_badge(self, outcome: QueryOutcome) -> &'static str {
        match (self, outcome) {
            (Self::En, QueryOutcome::Allowed) => "ALLOWED",
            (Self::En, QueryOutcome::Blocked) => "BLOCKED",
            (Self::En, QueryOutcome::CnameBlocked) => "CNAME",
            (Self::En, QueryOutcome::Error) => "ERROR",

            (Self::ZhHans, QueryOutcome::Allowed) => "已放行",
            (Self::ZhHans, QueryOutcome::Blocked) => "已拦截",
            (Self::ZhHans, QueryOutcome::CnameBlocked) => "CNAME 拦截",
            (Self::ZhHans, QueryOutcome::Error) => "错误",

            (Self::ZhHant, QueryOutcome::Allowed) => "已放行",
            (Self::ZhHant, QueryOutcome::Blocked) => "已封鎖",
            (Self::ZhHant, QueryOutcome::CnameBlocked) => "CNAME 封鎖",
            (Self::ZhHant, QueryOutcome::Error) => "錯誤",

            (Self::Ja, QueryOutcome::Allowed) => "許可",
            (Self::Ja, QueryOutcome::Blocked) => "ブロック",
            (Self::Ja, QueryOutcome::CnameBlocked) => "CNAME遮断",
            (Self::Ja, QueryOutcome::Error) => "エラー",

            (Self::Ko, QueryOutcome::Allowed) => "허용됨",
            (Self::Ko, QueryOutcome::Blocked) => "차단됨",
            (Self::Ko, QueryOutcome::CnameBlocked) => "CNAME 차단",
            (Self::Ko, QueryOutcome::Error) => "오류",
        }
    }

    #[must_use]
    pub fn fmt_inspection_detail(
        self,
        protection_active: bool,
        matched_rule: Option<&str>,
        list_id: Option<&str>,
        latency_us: u64,
    ) -> String {
        let Some(rule) = matched_rule else {
            return match (self, protection_active) {
                (Self::En, false) => {
                    format!("Protection paused — traffic passes unfiltered · {latency_us} µs")
                }
                (Self::En, true) => format!("No matching filter rule · {latency_us} µs"),
                (Self::ZhHans, false) => {
                    format!("防护已暂停 — 流量将直接放行 · {latency_us} µs")
                }
                (Self::ZhHans, true) => format!("未命中任何拦截或放行规则 · {latency_us} µs"),
                (Self::ZhHant, false) => {
                    format!("防護已暫停 — 流量將直接放行 · {latency_us} µs")
                }
                (Self::ZhHant, true) => format!("未命中任何封鎖或放行規則 · {latency_us} µs"),
                (Self::Ja, false) => {
                    format!("保護停止中 — フィルタリングなしで通過 · {latency_us} µs")
                }
                (Self::Ja, true) => format!("一致するルールなし · {latency_us} µs"),
                (Self::Ko, false) => {
                    format!("보호 일시정지 — 필터링 없이 통과 · {latency_us} µs")
                }
                (Self::Ko, true) => format!("일치하는 필터 규칙 없음 · {latency_us} µs"),
            };
        };

        let source = match list_id {
            Some("user") => match self {
                Self::En => "Custom rules",
                Self::ZhHans => "自定义规则",
                Self::ZhHant => "自訂規則",
                Self::Ja => "カスタムルール",
                Self::Ko => "사용자 규칙",
            },
            Some(id) => adshield_filter::preset_by_id(id).map_or(id, |p| p.name),
            None => match self {
                Self::En => "Filter engine",
                Self::ZhHans => "过滤引擎",
                Self::ZhHant => "過濾引擎",
                Self::Ja => "フィルタエンジン",
                Self::Ko => "필터 엔진",
            },
        };
        match self {
            Self::En => format!("Rule: {rule} · Source: {source} · {latency_us} µs"),
            Self::ZhHans => format!("命中规则: {rule} · 来源: {source} · {latency_us} µs"),
            Self::ZhHant => format!("命中規則: {rule} · 來源: {source} · {latency_us} µs"),
            Self::Ja => format!("一致ルール: {rule} · 取得元: {source} · {latency_us} µs"),
            Self::Ko => format!("일치 규칙: {rule} · 출처: {source} · {latency_us} µs"),
        }
    }

    #[must_use]
    pub const fn recent_queries_title(self) -> &'static str {
        match self {
            Self::En => "Recent DNS queries",
            Self::ZhHans => "最近 DNS 查询",
            Self::ZhHant => "最近 DNS 查詢",
            Self::Ja => "最近の DNS クエリ",
            Self::Ko => "최근 DNS 쿼리",
        }
    }

    #[must_use]
    pub const fn btn_view_all(self) -> &'static str {
        match self {
            Self::En => "View All",
            Self::ZhHans => "查看全部",
            Self::ZhHant => "檢視全部",
            Self::Ja => "すべて表示",
            Self::Ko => "모두 보기",
        }
    }

    #[must_use]
    pub const fn recent_queries_empty(self) -> &'static str {
        match self {
            Self::En => {
                "No queries yet — test a domain in Rule Inspector or start the local DNS proxy in Settings."
            }
            Self::ZhHans => {
                "暂无查询记录 — 可在规则检测器中测试域名，或在设置中启动本地 DNS 代理。"
            }
            Self::ZhHant => {
                "尚無查詢記錄 — 可在規則檢測器中測試網域，或在設定中啟動本機 DNS 代理。"
            }
            Self::Ja => {
                "クエリはまだありません — ルールチェッカーで検査するか、設定でローカル DNS プロキシを起動してください。"
            }
            Self::Ko => {
                "아직 쿼리가 없습니다 — 규칙 검사기에서 도메인을 테스트하거나 설정에서 로컬 DNS 프록시를 시작하세요."
            }
        }
    }

    // -------------------------------------------------------------------------
    // Filters Screen
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn filter_subtab(self, tab: FilterSubTab) -> &'static str {
        match (self, tab) {
            (Self::En, FilterSubTab::Subscriptions) => "Lists",
            (Self::En, FilterSubTab::CustomRules) => "Custom Rules",
            (Self::En, FilterSubTab::Export) => "Export",

            (Self::ZhHans, FilterSubTab::Subscriptions) => "订阅列表",
            (Self::ZhHans, FilterSubTab::CustomRules) => "自定义规则",
            (Self::ZhHans, FilterSubTab::Export) => "规则导出",

            (Self::ZhHant, FilterSubTab::Subscriptions) => "訂閱清單",
            (Self::ZhHant, FilterSubTab::CustomRules) => "自訂規則",
            (Self::ZhHant, FilterSubTab::Export) => "規則匯出",

            (Self::Ja, FilterSubTab::Subscriptions) => "リスト",
            (Self::Ja, FilterSubTab::CustomRules) => "カスタムルール",
            (Self::Ja, FilterSubTab::Export) => "エクスポート",

            (Self::Ko, FilterSubTab::Subscriptions) => "구독 목록",
            (Self::Ko, FilterSubTab::CustomRules) => "사용자 규칙",
            (Self::Ko, FilterSubTab::Export) => "내보내기",
        }
    }

    #[must_use]
    pub fn fmt_lists_active(self, enabled: usize, total: usize) -> String {
        match self {
            Self::En => format!("{enabled} / {total} Lists Active"),
            Self::ZhHans => format!("已启用 {enabled} / {total} 个规则列表"),
            Self::ZhHant => format!("已啟用 {enabled} / {total} 個規則清單"),
            Self::Ja => format!("{enabled} / {total} リスト有効"),
            Self::Ko => format!("{enabled} / {total}개 목록 활성"),
        }
    }

    #[must_use]
    pub fn fmt_rule_breakdown(self, block: &str, allow: &str, safari: &str) -> String {
        match self {
            Self::En => format!("{block} block · {allow} allow · {safari} Safari"),
            Self::ZhHans => format!("{block} 条拦截 · {allow} 条放行 · {safari} 条 Safari"),
            Self::ZhHant => format!("{block} 條封鎖 · {allow} 條放行 · {safari} 條 Safari"),
            Self::Ja => format!("ブロック {block} · 許可 {allow} · Safari {safari}"),
            Self::Ko => format!("차단 {block} · 허용 {allow} · Safari {safari}"),
        }
    }

    #[must_use]
    pub const fn btn_import_file(self) -> &'static str {
        match self {
            Self::En => "Import File",
            Self::ZhHans => "导入文件",
            Self::ZhHant => "匯入檔案",
            Self::Ja => "ファイル読込",
            Self::Ko => "파일 가져오기",
        }
    }

    #[must_use]
    pub const fn btn_refresh_lists(self, syncing: bool) -> &'static str {
        match (self, syncing) {
            (Self::En, false) => "Refresh Lists",
            (Self::En, true) => "Syncing…",
            (Self::ZhHans, false) => "更新规则",
            (Self::ZhHans, true) => "同步中…",
            (Self::ZhHant, false) => "更新規則",
            (Self::ZhHant, true) => "同步中…",
            (Self::Ja, false) => "リスト更新",
            (Self::Ja, true) => "同期中…",
            (Self::Ko, false) => "목록 새로고침",
            (Self::Ko, true) => "동기화 중…",
        }
    }

    #[must_use]
    pub fn fmt_sub_rule_count(
        self,
        count: &str,
        synced_live: bool,
        synced_via: Option<&str>,
    ) -> String {
        if synced_live && let Some(channel) = synced_via {
            return match self {
                Self::En => format!("{count} rules (via {channel})"),
                Self::ZhHans => format!("{count} 条规则（{channel} 加速）"),
                Self::ZhHant => format!("{count} 條規則（{channel} 加速）"),
                Self::Ja => format!("{count} ルール（{channel} 経由）"),
                Self::Ko => format!("규칙 {count}개 ({channel} 가속)"),
            };
        }
        match (self, synced_live) {
            (Self::En, true) => format!("{count} rules (live)"),
            (Self::En, false) => format!("{count} rules (built-in)"),
            (Self::ZhHans, true) => format!("{count} 条规则（在线同步）"),
            (Self::ZhHans, false) => format!("{count} 条规则（内置离线）"),
            (Self::ZhHant, true) => format!("{count} 條規則（線上同步）"),
            (Self::ZhHant, false) => format!("{count} 條規則（內建離線）"),
            (Self::Ja, true) => format!("{count} ルール（オンライン同期）"),
            (Self::Ja, false) => format!("{count} ルール（内蔵）"),
            (Self::Ko, true) => format!("규칙 {count}개 (온라인 동기화)"),
            (Self::Ko, false) => format!("규칙 {count}개 (내장)"),
        }
    }

    #[must_use]
    pub const fn github_accel_title(self) -> &'static str {
        match self {
            Self::En => "GitHub Acceleration",
            Self::ZhHans => "GitHub 订阅加速通道",
            Self::ZhHant => "GitHub 訂閱加速通道",
            Self::Ja => "GitHub 購読アクセラレータ",
            Self::Ko => "GitHub 구독 가속 채널",
        }
    }

    #[must_use]
    pub const fn github_mirror_mode_label(self, mode: GithubMirrorMode) -> &'static str {
        match (self, mode) {
            (Self::En, GithubMirrorMode::Auto) => "Smart",
            (Self::ZhHans, GithubMirrorMode::Auto) => "智能加速",
            (Self::ZhHant, GithubMirrorMode::Auto) => "智慧加速",
            (Self::Ja, GithubMirrorMode::Auto) => "スマート",
            (Self::Ko, GithubMirrorMode::Auto) => "스마트",

            (_, GithubMirrorMode::JsDelivr) => "jsDelivr",
            (_, GithubMirrorMode::GhProxy) => "GHProxy",

            (Self::En, GithubMirrorMode::Direct) => "Direct",
            (Self::ZhHans, GithubMirrorMode::Direct) => "直连",
            (Self::ZhHant, GithubMirrorMode::Direct) => "直連",
            (Self::Ja, GithubMirrorMode::Direct) => "直接",
            (Self::Ko, GithubMirrorMode::Direct) => "직접",
        }
    }

    #[must_use]
    pub fn github_accel_badge(
        self,
        mode: GithubMirrorMode,
        active_channel: Option<&str>,
    ) -> String {
        if mode == GithubMirrorMode::Direct {
            return self.github_mirror_mode_label(mode).to_owned();
        }
        if let Some(ch) = active_channel {
            return match self {
                Self::En => format!("Active · {ch}"),
                Self::ZhHans => format!("优选 · {ch}"),
                Self::ZhHant => format!("優選 · {ch}"),
                Self::Ja => format!("最適 · {ch}"),
                Self::Ko => format!("최적 · {ch}"),
            };
        }
        self.github_mirror_mode_label(mode).to_owned()
    }

    #[must_use]
    pub const fn github_accel_hint(self, mode: GithubMirrorMode) -> &'static str {
        match (self, mode) {
            (Self::En, GithubMirrorMode::Direct) => {
                "Downloads directly from GitHub without mirrors. Switch to Smart if syncing fails."
            }
            (Self::En, _) => {
                "Routes GitHub filter downloads through fast CDN mirrors with automatic failover when GitHub is slow or blocked."
            }
            (Self::ZhHans, GithubMirrorMode::Direct) => {
                "当前为 GitHub 直连模式（不使用镜像）。若同步失败，请切换为「智能加速」。"
            }
            (Self::ZhHans, _) => {
                "当 GitHub 访问较慢或受限时，自动通过 CDN 与加速镜像下载规则并在故障时切换节点。"
            }
            (Self::ZhHant, GithubMirrorMode::Direct) => {
                "目前為 GitHub 直連模式（不使用鏡像）。若同步失敗，請切換為「智慧加速」。"
            }
            (Self::ZhHant, _) => {
                "當 GitHub 連線較慢或受限時，自動透過 CDN 與加速鏡像下載規則並在異常時切換節點。"
            }
            (Self::Ja, GithubMirrorMode::Direct) => {
                "ミラーを使わず GitHub へ直接接続します。同期に失敗する場合はスマートへ切り替えてください。"
            }
            (Self::Ja, _) => {
                "GitHub の購読取得を CDN やミラー経由で高速化し、障害時は自動で別経路へ切り替えます。"
            }
            (Self::Ko, GithubMirrorMode::Direct) => {
                "미러 없이 GitHub에 직접 연결합니다. 동기화에 실패하면 스마트 모드로 전환하세요."
            }
            (Self::Ko, _) => {
                "GitHub 접속이 느리거나 제한될 때 CDN 및 가속 미러로 자동 라우팅하며 장애 시 자동 전환합니다."
            }
        }
    }

    #[must_use]
    pub const fn custom_mirror_label(self) -> &'static str {
        match self {
            Self::En => "Custom mirror URL (optional)",
            Self::ZhHans => "自定义镜像地址（可选）",
            Self::ZhHant => "自訂鏡像網址（選填）",
            Self::Ja => "カスタムミラー URL（任意）",
            Self::Ko => "사용자 지정 미러 URL (선택)",
        }
    }

    #[must_use]
    pub const fn custom_mirror_placeholder(self) -> &'static str {
        match self {
            Self::En => "https://ghfast.top/",
            Self::ZhHans => "https://ghfast.top/",
            Self::ZhHant => "https://ghfast.top/",
            Self::Ja => "https://ghfast.top/",
            Self::Ko => "https://ghfast.top/",
        }
    }

    #[must_use]
    pub const fn btn_save(self) -> &'static str {
        match self {
            Self::En => "Apply",
            Self::ZhHans => "应用",
            Self::ZhHant => "套用",
            Self::Ja => "適用",
            Self::Ko => "적용",
        }
    }

    /// Localizes built-in subscription category badges while keeping custom tags intact.
    #[must_use]
    pub fn category_label(self, raw: &str) -> &str {
        match (self, raw) {
            (Self::En, _) => raw,
            (Self::ZhHans, "Ads") => "广告",
            (Self::ZhHans, "Video") => "视频",
            (Self::ZhHans, "CN Mobile") => "中文移动",
            (Self::ZhHans, "Trackers") => "追踪器",
            (Self::ZhHans, "Security" | "Malware") => "安全防护",
            (Self::ZhHans, "Social") => "社交追踪",
            (Self::ZhHans, "Custom") => "自定义",
            (Self::ZhHans, "Local") => "本地文件",

            (Self::ZhHant, "Ads") => "廣告",
            (Self::ZhHant, "Video") => "影音",
            (Self::ZhHant, "CN Mobile") => "中文行動",
            (Self::ZhHant, "Trackers") => "追蹤器",
            (Self::ZhHant, "Security" | "Malware") => "安全防護",
            (Self::ZhHant, "Social") => "社群追蹤",
            (Self::ZhHant, "Custom") => "自訂",
            (Self::ZhHant, "Local") => "本機檔案",

            (Self::Ja, "Ads") => "広告",
            (Self::Ja, "Video") => "動画",
            (Self::Ja, "CN Mobile") => "中国モバイル",
            (Self::Ja, "Trackers") => "トラッカー",
            (Self::Ja, "Security" | "Malware") => "脅威対策",
            (Self::Ja, "Social") => "SNS",
            (Self::Ja, "Custom") => "カスタム",
            (Self::Ja, "Local") => "ローカル",

            (Self::Ko, "Ads") => "광고",
            (Self::Ko, "Video") => "동영상",
            (Self::Ko, "CN Mobile") => "중국 모바일",
            (Self::Ko, "Trackers") => "추적기",
            (Self::Ko, "Security" | "Malware") => "보안",
            (Self::Ko, "Social") => "소셜",
            (Self::Ko, "Custom") => "사용자 지정",
            (Self::Ko, "Local") => "로컬 파일",

            _ => raw,
        }
    }

    /// Localizes built-in preset display titles so non-English users immediately recognize each switch.
    #[must_use]
    pub fn preset_title<'a>(self, id: &str, fallback: &'a str) -> &'a str {
        match (self, id) {
            (Self::En, _) => fallback,
            (Self::ZhHans, "adguard-dns") => "综合广告拦截 (AdGuard)",
            (Self::ZhHans, "video-ads-shield") => "视频与短剧去广告",
            (Self::ZhHans, "anti-ad-cn") => "中文应用开屏去广告 (Anti-AD)",
            (Self::ZhHans, "oisd-small") => "轻量防误杀规则 (OISD)",
            (Self::ZhHans, "stevenblack-hosts") => "常用网页广告 Hosts",
            (Self::ZhHans, "cname-trackers") => "隐蔽追踪器拦截 (CNAME)",
            (Self::ZhHans, "malware-shield") => "恶意网站与钓鱼防护",
            (Self::ZhHans, "social-trackers") => "社交平台跨站追踪拦截",

            (Self::ZhHant, "adguard-dns") => "綜合廣告封鎖 (AdGuard)",
            (Self::ZhHant, "video-ads-shield") => "影音與短劇去廣告",
            (Self::ZhHant, "anti-ad-cn") => "中文應用開屏去廣告 (Anti-AD)",
            (Self::ZhHant, "oisd-small") => "輕量防誤殺規則 (OISD)",
            (Self::ZhHant, "stevenblack-hosts") => "常用網頁廣告 Hosts",
            (Self::ZhHant, "cname-trackers") => "隱蔽追蹤器封鎖 (CNAME)",
            (Self::ZhHant, "malware-shield") => "惡意網站與釣魚防護",
            (Self::ZhHant, "social-trackers") => "社群平台跨站追蹤封鎖",

            (Self::Ja, "adguard-dns") => "総合広告ブロック (AdGuard)",
            (Self::Ja, "video-ads-shield") => "動画・ショート動画広告ブロック",
            (Self::Ja, "anti-ad-cn") => "中国モバイル広告ブロック (Anti-AD)",
            (Self::Ja, "oisd-small") => "軽量・誤検知防止リスト (OISD)",
            (Self::Ja, "stevenblack-hosts") => "定番 Web 広告 Hosts",
            (Self::Ja, "cname-trackers") => "隠蔽トラッカー対策 (CNAME)",
            (Self::Ja, "malware-shield") => "悪質サイト・フィッシング対策",
            (Self::Ja, "social-trackers") => "SNS クロスサイト追跡ブロック",

            (Self::Ko, "adguard-dns") => "통합 광고 차단 (AdGuard)",
            (Self::Ko, "video-ads-shield") => "동영상·숏드라마 광고 차단",
            (Self::Ko, "anti-ad-cn") => "중국 모바일 앱 광고 차단 (Anti-AD)",
            (Self::Ko, "oisd-small") => "경량 오탐 방지 목록 (OISD)",
            (Self::Ko, "stevenblack-hosts") => "표준 웹 광고 Hosts",
            (Self::Ko, "cname-trackers") => "위장 추적기 차단 (CNAME)",
            (Self::Ko, "malware-shield") => "피싱·악성 사이트 차단",
            (Self::Ko, "social-trackers") => "소셜 추적 픽셀 차단",

            _ => fallback,
        }
    }

    #[must_use]
    pub fn fmt_lists_ready_subtitle(self, total_rules: &str) -> String {
        match self {
            Self::En => format!("{total_rules} active rules · defaults work out of the box"),
            Self::ZhHans => format!("共 {total_rules} 条生效规则 · 已预置推荐规则，开箱即用"),
            Self::ZhHant => format!("共 {total_rules} 條生效規則 · 已預置推薦規則，開箱即用"),
            Self::Ja => format!("有効ルール {total_rules} 件 · おすすめ設定済み"),
            Self::Ko => format!("활성 규칙 {total_rules}개 · 추천 규칙 기본 적용"),
        }
    }

    #[must_use]
    pub const fn add_custom_list_toggle_title(self) -> &'static str {
        match self {
            Self::En => "Add custom list or import file",
            Self::ZhHans => "添加自定义订阅 / 导入本地文件",
            Self::ZhHant => "新增自訂訂閱 / 匯入本機檔案",
            Self::Ja => "カスタムリスト追加・ファイル読込",
            Self::Ko => "사용자 목록 추가 / 파일 가져오기",
        }
    }

    #[must_use]
    pub const fn add_custom_list_toggle_subtitle(self) -> &'static str {
        match self {
            Self::En => "Optional — add your own rule URL or import a local file",
            Self::ZhHans => "可选 — 添加第三方规则链接或导入本地规则文件",
            Self::ZhHant => "選填 — 新增第三方規則連結或匯入本機規則檔案",
            Self::Ja => "任意 — 外部購読 URL の追加やローカルファイルの読み込み",
            Self::Ko => "선택 — 외부 규칙 URL 추가 또는 로컬 규칙 파일 가져오기",
        }
    }

    #[must_use]
    pub const fn export_preview_toggle_title(self) -> &'static str {
        match self {
            Self::En => "Preview generated rules",
            Self::ZhHans => "查看生成的规则内容",
            Self::ZhHant => "檢視產生的規則內容",
            Self::Ja => "生成されたルールを表示",
            Self::Ko => "생성된 규칙 미리보기",
        }
    }

    #[must_use]
    pub const fn export_preview_toggle_subtitle(self) -> &'static str {
        match self {
            Self::En => "Optional — inspect the raw file before copying or sharing",
            Self::ZhHans => "可选 — 展开查看原始规则文本，日常直接复制或分享即可",
            Self::ZhHant => "選填 — 展開檢視原始規則文字，日常直接複製或分享即可",
            Self::Ja => "任意 — コピーや共有前に出力テキストを確認",
            Self::Ko => "선택 — 복사 또는 공유 전에 원본 규칙 텍스트 확인",
        }
    }

    /// Localizes curated subscription descriptions by stable preset ID, plus custom/local rows.
    #[must_use]
    pub fn preset_description<'a>(self, id: &str, fallback: &'a str) -> &'a str {
        if id.starts_with("custom-") {
            return match self {
                Self::En => "Custom remote filter list",
                Self::ZhHans => "自定义远程规则订阅",
                Self::ZhHant => "自訂遠端規則訂閱",
                Self::Ja => "カスタムリモート購読リスト",
                Self::Ko => "사용자 지정 원격 필터 목록",
            };
        }
        if id.starts_with("local-") {
            return match self {
                Self::En => "Imported local rule file",
                Self::ZhHans => "导入的本地规则文件",
                Self::ZhHant => "匯入的本機規則檔案",
                Self::Ja => "読み込んだローカルルールファイル",
                Self::Ko => "가져온 로컬 규칙 파일",
            };
        }
        match (self, id) {
            (Self::En, _) => fallback,
            (Self::ZhHans, "adguard-dns") => {
                "AdGuard 官方开源 DNS 过滤列表，整合 EasyList、EasyPrivacy 与移动端广告规则。"
            }
            (Self::ZhHans, "video-ads-shield") => {
                "内置视频与短剧广告核心防护，覆盖红果短视频、抖音、快手、B站、腾讯视频、爱奇艺、优酷、芒果TV、YouTube 与 TikTok。"
            }
            (Self::ZhHans, "anti-ad-cn") => {
                "拦截中文移动 App 开屏广告、穿山甲、腾讯优量汇、百度移动联盟及行为追踪。"
            }
            (Self::ZhHans, "oisd-small") => {
                "低误杀轻量域名列表，专为 iOS 15 MiB 隧道内存与日常移动使用优化。"
            }
            (Self::ZhHans, "stevenblack-hosts") => {
                "经典 AdAway / Pi-hole Hosts 广告与追踪器拦截合集。"
            }
            (Self::ZhHans, "cname-trackers") => {
                "识别并拦截伪装为第一方域名的 CNAME 追踪别名（Eulerian、Adobe、Criteo 等）。"
            }
            (Self::ZhHans, "malware-shield") => "拦截钓鱼网站、恶意软件分发及挖矿脚本域名。",
            (Self::ZhHans, "social-trackers") => "拦截跨站社交追踪像素与遥测信标。",

            (Self::ZhHant, "adguard-dns") => {
                "AdGuard 官方開源 DNS 過濾清單，整合 EasyList、EasyPrivacy 與行動廣告規則。"
            }
            (Self::ZhHant, "video-ads-shield") => {
                "內建影音與短劇廣告核心防護，涵蓋紅果短影音、抖音、快手、B站、騰訊視頻、愛奇藝、優酷、芒果TV、YouTube 與 TikTok。"
            }
            (Self::ZhHant, "anti-ad-cn") => {
                "封鎖中文行動 App 開屏廣告、穿山甲、騰訊廣告聯盟、百度行動聯盟與追蹤。"
            }
            (Self::ZhHant, "oisd-small") => {
                "低誤殺輕量網域清單，專為 iOS 15 MiB 隧道記憶體與日常使用最佳化。"
            }
            (Self::ZhHant, "stevenblack-hosts") => {
                "經典 AdAway / Pi-hole Hosts 廣告與追蹤器封鎖合集。"
            }
            (Self::ZhHant, "cname-trackers") => {
                "辨識並封鎖偽裝為第一方網域的 CNAME 追蹤別名（Eulerian、Adobe、Criteo 等）。"
            }
            (Self::ZhHant, "malware-shield") => "封鎖釣魚網站、惡意軟體散佈與挖礦網域。",
            (Self::ZhHant, "social-trackers") => "封鎖跨站社群追蹤像素與遙測信標。",

            (Self::Ja, "adguard-dns") => {
                "EasyList・EasyPrivacy・モバイル広告を統合した AdGuard 公式オープンソース DNS フィルタ。"
            }
            (Self::Ja, "video-ads-shield") => {
                "紅果ショート動画・Douyin・Kuaishou・Bilibili・Tencent Video・iQIYI・Youku・MangoTV・YouTube・TikTok 向け内蔵動画広告シールド。"
            }
            (Self::Ja, "anti-ad-cn") => {
                "中国モバイルアプリの起動画面広告・Pangle・Tencent GDT・Baidu 広告を遮断。"
            }
            (Self::Ja, "oisd-small") => {
                "誤検知を抑えた軽量リスト。iOS の 15 MiB メモリ制限に最適化。"
            }
            (Self::Ja, "stevenblack-hosts") => {
                "AdAway / Pi-hole 定番の広告・トラッカー遮断 Hosts リスト。"
            }
            (Self::Ja, "cname-trackers") => {
                "ファーストパーティ偽装 CNAME トラッカー（Eulerian、Adobe、Criteo 等）を遮断。"
            }
            (Self::Ja, "malware-shield") => {
                "フィッシング・マルウェア配布・クリプトマイニングのドメインを遮断。"
            }
            (Self::Ja, "social-trackers") => {
                "クロスサイト SNS トラッキングピクセルやテレメトリを遮断。"
            }

            (Self::Ko, "adguard-dns") => {
                "EasyList, EasyPrivacy 및 모바일 광고를 통합한 공식 오픈소스 AdGuard DNS 필터."
            }
            (Self::Ko, "video-ads-shield") => {
                "홍궈 숏드라마, Douyin, Kuaishou, Bilibili, Tencent Video, iQIYI, Youku, MangoTV, YouTube, TikTok용 내장 동영상 광고 차단 보호."
            }
            (Self::Ko, "anti-ad-cn") => {
                "중국 모바일 앱 스플래시 광고, Pangle, Tencent GDT, Baidu 광고 및 추적 차단."
            }
            (Self::Ko, "oisd-small") => {
                "오탐을 줄이고 iOS 15 MiB 메모리 한도에 최적화한 경량 도메인 목록."
            }
            (Self::Ko, "stevenblack-hosts") => {
                "AdAway / Pi-hole 표준 Hosts 광고 및 추적기 차단 목록."
            }
            (Self::Ko, "cname-trackers") => {
                "자사 도메인으로 위장한 CNAME 추적 별칭(Eulerian, Adobe, Criteo 등) 해제 및 차단."
            }
            (Self::Ko, "malware-shield") => "피싱, 악성코드 배포 및 암호화폐 채굴 도메인 차단.",
            (Self::Ko, "social-trackers") => "교차 사이트 소셜 추적 픽셀 및 텔레메트리 비콘 차단.",

            _ => fallback,
        }
    }

    #[must_use]
    pub const fn btn_remove(self) -> &'static str {
        match self {
            Self::En => "Remove",
            Self::ZhHans => "移除",
            Self::ZhHant => "移除",
            Self::Ja => "削除",
            Self::Ko => "삭제",
        }
    }

    #[must_use]
    pub const fn add_remote_sub_title(self) -> &'static str {
        match self {
            Self::En => "Add remote filter list",
            Self::ZhHans => "添加远程规则列表",
            Self::ZhHant => "新增遠端規則清單",
            Self::Ja => "リモート購読リストを追加",
            Self::Ko => "원격 필터 목록 추가",
        }
    }

    #[must_use]
    pub const fn sub_name_label(self) -> &'static str {
        match self {
            Self::En => "List name",
            Self::ZhHans => "列表名称",
            Self::ZhHant => "清單名稱",
            Self::Ja => "リスト名",
            Self::Ko => "목록 이름",
        }
    }

    #[must_use]
    pub const fn sub_name_placeholder(self) -> &'static str {
        match self {
            Self::En => "e.g. EasyPrivacy",
            Self::ZhHans => "例如 EasyPrivacy",
            Self::ZhHant => "例如 EasyPrivacy",
            Self::Ja => "例: EasyPrivacy",
            Self::Ko => "예: EasyPrivacy",
        }
    }

    #[must_use]
    pub const fn sub_url_label(self) -> &'static str {
        match self {
            Self::En => "Filter list URL",
            Self::ZhHans => "规则订阅链接",
            Self::ZhHant => "規則訂閱網址",
            Self::Ja => "フィルタリスト URL",
            Self::Ko => "필터 목록 URL",
        }
    }

    #[must_use]
    pub const fn btn_add_list(self) -> &'static str {
        match self {
            Self::En => "Add List",
            Self::ZhHans => "添加列表",
            Self::ZhHant => "新增清單",
            Self::Ja => "リストを追加",
            Self::Ko => "목록 추가",
        }
    }

    #[must_use]
    pub const fn add_custom_rule_title(self) -> &'static str {
        match self {
            Self::En => "Add custom rule",
            Self::ZhHans => "添加自定义规则",
            Self::ZhHant => "新增自訂規則",
            Self::Ja => "カスタムルールを追加",
            Self::Ko => "사용자 규칙 추가",
        }
    }

    #[must_use]
    pub const fn custom_mode_block(self) -> &'static str {
        match self {
            Self::En => "Block",
            Self::ZhHans => "拦截",
            Self::ZhHant => "封鎖",
            Self::Ja => "ブロック",
            Self::Ko => "차단",
        }
    }

    #[must_use]
    pub const fn custom_mode_allow(self) -> &'static str {
        match self {
            Self::En => "Allow",
            Self::ZhHans => "放行",
            Self::ZhHant => "放行",
            Self::Ja => "許可",
            Self::Ko => "허용",
        }
    }

    #[must_use]
    pub const fn custom_rule_placeholder(self) -> &'static str {
        match self {
            Self::En => "Website or domain (e.g. example.com)",
            Self::ZhHans => "输入网站域名，例如 example.com",
            Self::ZhHant => "輸入網站網域，例如 example.com",
            Self::Ja => "サイトまたはドメイン（例: example.com）",
            Self::Ko => "웹사이트 또는 도메인 (예: example.com)",
        }
    }

    #[must_use]
    pub const fn btn_add_rule(self) -> &'static str {
        match self {
            Self::En => "Add Rule",
            Self::ZhHans => "添加规则",
            Self::ZhHant => "新增規則",
            Self::Ja => "ルール追加",
            Self::Ko => "규칙 추가",
        }
    }

    #[must_use]
    pub const fn custom_rule_syntax_hint(self) -> &'static str {
        match self {
            Self::En => {
                "Enter any domain name to block or allow. Advanced AdGuard, Hosts, Shadowrocket, cosmetic, and /regex/ syntax is also supported."
            }
            Self::ZhHans => {
                "直接输入网站域名即可快速生效；同时兼容 AdGuard、Hosts、Shadowrocket、页面隐藏与正则语法。"
            }
            Self::ZhHant => {
                "直接輸入網站網域即可快速生效；同時相容 AdGuard、Hosts、Shadowrocket、元素隱藏與正規式語法。"
            }
            Self::Ja => {
                "ドメイン名を入力するだけで適用されます。AdGuard・Hosts・Shadowrocket・装飾・正規表現構文にも対応。"
            }
            Self::Ko => {
                "도메인 이름만 입력해도 바로 적용됩니다. AdGuard, Hosts, Shadowrocket, 요소 차단 및 정규식 문법도 지원합니다."
            }
        }
    }

    #[must_use]
    pub const fn custom_rules_empty(self) -> &'static str {
        match self {
            Self::En => "No custom rules yet. Add a domain above or use Allow/Block in Activity.",
            Self::ZhHans => "暂无自定义规则。可在上方输入域名，或在日志页点击放行或拦截。",
            Self::ZhHant => "尚無自訂規則。可在上方輸入網域，或在日誌頁點擊放行或封鎖。",
            Self::Ja => {
                "カスタムルールはまだありません。上で追加するか、ログ画面から許可・ブロックできます。"
            }
            Self::Ko => {
                "사용자 규칙이 없습니다. 위에서 도메인을 추가하거나 기록 탭에서 허용/차단을 선택하세요."
            }
        }
    }

    #[must_use]
    pub const fn rule_badge_cosmetic(self) -> &'static str {
        match self {
            Self::En => "COSMETIC",
            Self::ZhHans => "样式",
            Self::ZhHant => "樣式",
            Self::Ja => "装飾",
            Self::Ko => "요소",
        }
    }

    #[must_use]
    pub const fn rule_badge_allow(self) -> &'static str {
        match self {
            Self::En => "ALLOW",
            Self::ZhHans => "放行",
            Self::ZhHant => "放行",
            Self::Ja => "許可",
            Self::Ko => "허용",
        }
    }

    #[must_use]
    pub const fn rule_badge_block(self) -> &'static str {
        match self {
            Self::En => "BLOCK",
            Self::ZhHans => "拦截",
            Self::ZhHant => "封鎖",
            Self::Ja => "遮断",
            Self::Ko => "차단",
        }
    }

    #[must_use]
    pub const fn export_header(self) -> &'static str {
        match self {
            Self::En => "iOS Safari, DNS Profile & Shadowrocket",
            Self::ZhHans => "iOS Safari、加密 DNS 描述文件与 Shadowrocket",
            Self::ZhHant => "iOS Safari、加密 DNS 描述檔與 Shadowrocket",
            Self::Ja => "iOS Safari・DNS プロファイル・Shadowrocket 出力",
            Self::Ko => "iOS Safari, DNS 프로필 및 Shadowrocket 내보내기",
        }
    }

    #[must_use]
    pub const fn export_desc(self) -> &'static str {
        match self {
            Self::En => "Generate rules from your active filter lists and custom rules.",
            Self::ZhHans => "根据当前已启用的规则列表与自定义规则生成导出内容。",
            Self::ZhHant => "根據目前已啟用的規則清單與自訂規則產生匯出內容。",
            Self::Ja => "有効なフィルタリストとカスタムルールから設定ファイルを生成します。",
            Self::Ko => "활성화된 필터 목록과 사용자 규칙을 기반으로 내보내기 파일을 생성합니다.",
        }
    }

    #[must_use]
    pub const fn export_udp_fallback_note(self) -> &'static str {
        match self {
            Self::En => {
                "Note: Apple DNS profiles require encrypted DNS, so this profile uses Cloudflare DoH instead of plain UDP."
            }
            Self::ZhHans => {
                "提示：Apple 描述文件要求使用加密 DNS，因此本配置文件将使用 Cloudflare DoH 替代明文 UDP。"
            }
            Self::ZhHant => {
                "提示：Apple 描述檔要求使用加密 DNS，因此本設定檔將使用 Cloudflare DoH 取代明文 UDP。"
            }
            Self::Ja => {
                "注: Apple DNS プロファイルは暗号化 DNS が必須のため、UDP の代わりに Cloudflare DoH を使用します。"
            }
            Self::Ko => {
                "참고: Apple DNS 프로필은 암호화된 DNS가 필요하므로 일반 UDP 대신 Cloudflare DoH를 사용합니다."
            }
        }
    }

    #[must_use]
    pub const fn export_format_label(self, fmt: ExportFormat) -> &'static str {
        match (self, fmt) {
            (_, ExportFormat::SafariJson) => "Safari JSON",
            (Self::En, ExportFormat::IosMobileConfig) => "iOS Profile",
            (Self::ZhHans, ExportFormat::IosMobileConfig) => "iOS 描述文件",
            (Self::ZhHant, ExportFormat::IosMobileConfig) => "iOS 描述檔",
            (Self::Ja, ExportFormat::IosMobileConfig) => "iOS プロファイル",
            (Self::Ko, ExportFormat::IosMobileConfig) => "iOS 프로필",
            (_, ExportFormat::Shadowrocket) => "Shadowrocket",
        }
    }

    #[must_use]
    pub fn fmt_export_size(self, lines: usize, bytes: usize) -> String {
        match self {
            Self::En => format!("{lines} lines · {bytes} bytes"),
            Self::ZhHans => format!("{lines} 行 · {bytes} 字节"),
            Self::ZhHant => format!("{lines} 行 · {bytes} 位元組"),
            Self::Ja => format!("{lines} 行 · {bytes} バイト"),
            Self::Ko => format!("{lines}줄 · {bytes}바이트"),
        }
    }

    #[must_use]
    pub const fn btn_share(self) -> &'static str {
        match self {
            Self::En => "Share",
            Self::ZhHans => "分享",
            Self::ZhHant => "分享",
            Self::Ja => "共有",
            Self::Ko => "공유",
        }
    }

    #[must_use]
    pub const fn btn_save_file(self) -> &'static str {
        match self {
            Self::En => "Save File",
            Self::ZhHans => "保存文件",
            Self::ZhHant => "儲存檔案",
            Self::Ja => "ファイル保存",
            Self::Ko => "파일 저장",
        }
    }

    #[must_use]
    pub const fn btn_copy_export(self) -> &'static str {
        match self {
            Self::En => "Copy Rules",
            Self::ZhHans => "复制规则",
            Self::ZhHant => "複製規則",
            Self::Ja => "ルールをコピー",
            Self::Ko => "규칙 복사",
        }
    }

    #[must_use]
    pub const fn generated_preview_title(self) -> &'static str {
        match self {
            Self::En => "Generated preview",
            Self::ZhHans => "生成预览",
            Self::ZhHant => "產生預覽",
            Self::Ja => "出力プレビュー",
            Self::Ko => "생성 미리보기",
        }
    }

    #[must_use]
    pub fn fmt_total_bytes_more(self, total: usize) -> String {
        match self {
            Self::En => {
                format!("Preview truncated — copy, share, or save to get all {total} bytes")
            }
            Self::ZhHans => format!("预览已截断 — 请复制、分享或保存文件以获取全部 {total} 字节"),
            Self::ZhHant => format!("預覽已截斷 — 請複製、分享或儲存檔案以取得全部 {total} 位元組"),
            Self::Ja => {
                format!(
                    "プレビューは省略されています — 全 {total} バイトはコピー・共有・保存で確認できます"
                )
            }
            Self::Ko => {
                format!(
                    "미리보기가 잘렸습니다 — 전체 {total}바이트를 보려면 복사, 공유 또는 저장하세요"
                )
            }
        }
    }

    // -------------------------------------------------------------------------
    // Activity Screen
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn dns_query_log_title(self) -> &'static str {
        match self {
            Self::En => "Activity Log",
            Self::ZhHans => "拦截记录",
            Self::ZhHant => "封鎖記錄",
            Self::Ja => "アクティビティ",
            Self::Ko => "차단 기록",
        }
    }

    #[must_use]
    pub const fn btn_clear_log(self) -> &'static str {
        match self {
            Self::En => "Clear Log & Stats",
            Self::ZhHans => "清空日志与统计",
            Self::ZhHant => "清除日誌與統計",
            Self::Ja => "ログと統計を消去",
            Self::Ko => "기록 및 통계 지우기",
        }
    }

    #[must_use]
    pub const fn log_search_placeholder(self) -> &'static str {
        match self {
            Self::En => "Search website or domain…",
            Self::ZhHans => "搜索网站或域名…",
            Self::ZhHant => "搜尋網站或網域…",
            Self::Ja => "サイトやドメインを検索…",
            Self::Ko => "웹사이트 또는 도메인 검색…",
        }
    }

    #[must_use]
    pub const fn log_filter_label(self, filter: LogFilter) -> &'static str {
        match (self, filter) {
            (Self::En, LogFilter::All) => "All",
            (Self::En, LogFilter::Blocked) => "Blocked",
            (Self::En, LogFilter::Allowed) => "Allowed",

            (Self::ZhHans, LogFilter::All) => "全部",
            (Self::ZhHans, LogFilter::Blocked) => "已拦截",
            (Self::ZhHans, LogFilter::Allowed) => "已放行",

            (Self::ZhHant, LogFilter::All) => "全部",
            (Self::ZhHant, LogFilter::Blocked) => "已封鎖",
            (Self::ZhHant, LogFilter::Allowed) => "已放行",

            (Self::Ja, LogFilter::All) => "すべて",
            (Self::Ja, LogFilter::Blocked) => "ブロック",
            (Self::Ja, LogFilter::Allowed) => "許可",

            (Self::Ko, LogFilter::All) => "전체",
            (Self::Ko, LogFilter::Blocked) => "차단됨",
            (Self::Ko, LogFilter::Allowed) => "허용됨",
        }
    }

    #[must_use]
    pub const fn top_blocked_title(self) -> &'static str {
        match self {
            Self::En => "Top blocked domains",
            Self::ZhHans => "高频拦截域名",
            Self::ZhHant => "高頻封鎖網域",
            Self::Ja => "よくブロックされたドメイン",
            Self::Ko => "상위 차단 도메인",
        }
    }

    #[must_use]
    pub const fn activity_empty(self) -> &'static str {
        match self {
            Self::En => {
                "No activity recorded yet. Blocked and allowed requests appear here once protection is running."
            }
            Self::ZhHans => "暂无拦截记录。开启防护后，拦截与放行的网络请求会实时显示在这里。",
            Self::ZhHant => "尚無封鎖記錄。開啟防護後，封鎖與放行的網路請求會即時顯示在這裡。",
            Self::Ja => {
                "まだ履歴はありません。保護が有効になるとブロック・許可された通信がここに表示されます。"
            }
            Self::Ko => {
                "아직 기록이 없습니다. 보호가 활성화되면 차단 및 허용된 요청이 여기에 표시됩니다."
            }
        }
    }

    #[must_use]
    pub const fn activity_empty_filtered(self) -> &'static str {
        match self {
            Self::En => "No queries match the current filter or search.",
            Self::ZhHans => "没有符合当前筛选条件或搜索词的查询记录。",
            Self::ZhHant => "沒有符合目前篩選條件或搜尋字詞的查詢記錄。",
            Self::Ja => "現在のフィルタや検索条件に一致するクエリはありません。",
            Self::Ko => "현재 필터 또는 검색어와 일치하는 쿼리가 없습니다.",
        }
    }

    #[must_use]
    pub const fn btn_clear_filters(self) -> &'static str {
        match self {
            Self::En => "Reset Filters",
            Self::ZhHans => "重置筛选",
            Self::ZhHant => "重設篩選",
            Self::Ja => "フィルタをリセット",
            Self::Ko => "필터 초기화",
        }
    }

    #[must_use]
    pub const fn cached_suffix(self) -> &'static str {
        match self {
            Self::En => " · cached",
            Self::ZhHans => " · 缓存命中",
            Self::ZhHant => " · 快取命中",
            Self::Ja => " · キャッシュ",
            Self::Ko => " · 캐시됨",
        }
    }

    #[must_use]
    pub const fn btn_allow(self) -> &'static str {
        match self {
            Self::En => "Allow",
            Self::ZhHans => "放行",
            Self::ZhHant => "放行",
            Self::Ja => "許可",
            Self::Ko => "허용",
        }
    }

    #[must_use]
    pub const fn btn_block(self) -> &'static str {
        match self {
            Self::En => "Block",
            Self::ZhHans => "拦截",
            Self::ZhHant => "封鎖",
            Self::Ja => "遮断",
            Self::Ko => "차단",
        }
    }

    // -------------------------------------------------------------------------
    // Settings Screen
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn settings_section_appearance(self) -> &'static str {
        match self {
            Self::En => "Appearance & Language",
            Self::ZhHans => "外观与语言",
            Self::ZhHant => "外觀與語言",
            Self::Ja => "外観と言語",
            Self::Ko => "외관 및 언어",
        }
    }

    #[must_use]
    pub const fn settings_section_dns(self) -> &'static str {
        match self {
            Self::En => "DNS Engine & Network",
            Self::ZhHans => "DNS 引擎与网络",
            Self::ZhHant => "DNS 引擎與網路",
            Self::Ja => "DNS エンジンとネットワーク",
            Self::Ko => "DNS 엔진 및 네트워크",
        }
    }

    #[must_use]
    pub const fn settings_section_platform(self) -> &'static str {
        match self {
            Self::En => "This Device",
            Self::ZhHans => "本机设置",
            Self::ZhHant => "本機設定",
            Self::Ja => "このデバイス",
            Self::Ko => "이 기기",
        }
    }

    #[must_use]
    pub const fn advanced_settings_title(self) -> &'static str {
        match self {
            Self::En => "Advanced settings",
            Self::ZhHans => "高级设置",
            Self::ZhHant => "進階設定",
            Self::Ja => "詳細設定",
            Self::Ko => "고급 설정",
        }
    }

    #[must_use]
    pub const fn advanced_settings_subtitle(self) -> &'static str {
        match self {
            Self::En => {
                "Upstream DNS, engine options, GitHub acceleration & local proxy (defaults work out of the box)"
            }
            Self::ZhHans => "上游 DNS、拦截引擎选项、GitHub 加速与本地代理（默认已优化，一般无需修改）",
            Self::ZhHant => "上游 DNS、封鎖引擎選項、GitHub 加速與本機代理（預設已最佳化，一般無需修改）",
            Self::Ja => {
                "アップストリーム DNS・エンジン・GitHub 加速・ローカルプロキシ（通常は変更不要）"
            }
            Self::Ko => {
                "업스트림 DNS, 엔진 옵션, GitHub 가속 및 로컬 프록시 (기본값으로 바로 사용 가능)"
            }
        }
    }

    #[must_use]
    pub const fn engine_options_title(self) -> &'static str {
        match self {
            Self::En => "Filtering engine",
            Self::ZhHans => "拦截引擎选项",
            Self::ZhHant => "封鎖引擎選項",
            Self::Ja => "フィルタリングエンジン",
            Self::Ko => "필터링 엔진",
        }
    }

    #[must_use]
    pub const fn ios_quick_setup_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Export rules to Safari Content Blocker or install an encrypted iOS DNS profile in one tap."
            }
            Self::ZhHans => "一键导出 Safari 内容拦截规则，或安装无需 VPN 占用的 iOS 加密 DNS 描述文件。",
            Self::ZhHant => "一鍵匯出 Safari 內容封鎖規則，或安裝無需 VPN 佔用的 iOS 加密 DNS 描述檔。",
            Self::Ja => {
                "Safari コンテンツブロッカー用ルール出力や、暗号化 iOS DNS プロファイルをすぐ作成できます。"
            }
            Self::Ko => {
                "Safari 콘텐츠 차단기 규칙 내보내기 또는 암호화 iOS DNS 프로필을 간편하게 설치할 수 있습니다."
            }
        }
    }

    #[must_use]
    pub const fn appearance_theme_title(self) -> &'static str {
        match self {
            Self::En => "Appearance & theme",
            Self::ZhHans => "外观与主题",
            Self::ZhHant => "外觀與主題",
            Self::Ja => "外観とテーマ",
            Self::Ko => "외관 및 테마",
        }
    }

    #[must_use]
    pub const fn appearance_choice(self, choice: AppAppearance) -> &'static str {
        match (self, choice) {
            (Self::En, AppAppearance::System) => "System",
            (Self::En, AppAppearance::Light) => "Light",
            (Self::En, AppAppearance::Dark) => "Dark",

            (Self::ZhHans, AppAppearance::System) => "跟随系统",
            (Self::ZhHans, AppAppearance::Light) => "浅色",
            (Self::ZhHans, AppAppearance::Dark) => "深色",

            (Self::ZhHant, AppAppearance::System) => "跟隨系統",
            (Self::ZhHant, AppAppearance::Light) => "淺色",
            (Self::ZhHant, AppAppearance::Dark) => "深色",

            (Self::Ja, AppAppearance::System) => "システム",
            (Self::Ja, AppAppearance::Light) => "ライト",
            (Self::Ja, AppAppearance::Dark) => "ダーク",

            (Self::Ko, AppAppearance::System) => "시스템",
            (Self::Ko, AppAppearance::Light) => "라이트",
            (Self::Ko, AppAppearance::Dark) => "다크",
        }
    }

    #[must_use]
    pub const fn accent_palette_label(self) -> &'static str {
        match self {
            Self::En => "Accent palette",
            Self::ZhHans => "主题强调色",
            Self::ZhHant => "主題強調色",
            Self::Ja => "アクセントカラー",
            Self::Ko => "강조 색상",
        }
    }

    #[must_use]
    pub const fn accent_label(self, accent: ThemeAccent) -> &'static str {
        match (self, accent) {
            (Self::En, ThemeAccent::Adaptive) => "Adaptive",
            (Self::En, ThemeAccent::Blue) => "Blue",
            (Self::En, ThemeAccent::Amber) => "Amber",
            (Self::En, ThemeAccent::Emerald) => "Emerald",
            (Self::En, ThemeAccent::Violet) => "Violet",

            (Self::ZhHans, ThemeAccent::Adaptive) => "智能适配",
            (Self::ZhHans, ThemeAccent::Blue) => "钴蓝",
            (Self::ZhHans, ThemeAccent::Amber) => "暖琥珀",
            (Self::ZhHans, ThemeAccent::Emerald) => "翡翠绿",
            (Self::ZhHans, ThemeAccent::Violet) => "星辰紫",

            (Self::ZhHant, ThemeAccent::Adaptive) => "智慧適配",
            (Self::ZhHant, ThemeAccent::Blue) => "鈷藍",
            (Self::ZhHant, ThemeAccent::Amber) => "暖琥珀",
            (Self::ZhHant, ThemeAccent::Emerald) => "翡翠綠",
            (Self::ZhHant, ThemeAccent::Violet) => "星辰紫",

            (Self::Ja, ThemeAccent::Adaptive) => "自動",
            (Self::Ja, ThemeAccent::Blue) => "ブルー",
            (Self::Ja, ThemeAccent::Amber) => "アンバー",
            (Self::Ja, ThemeAccent::Emerald) => "エメラルド",
            (Self::Ja, ThemeAccent::Violet) => "バイオレット",

            (Self::Ko, ThemeAccent::Adaptive) => "자동",
            (Self::Ko, ThemeAccent::Blue) => "블루",
            (Self::Ko, ThemeAccent::Amber) => "앰버",
            (Self::Ko, ThemeAccent::Emerald) => "에메랄드",
            (Self::Ko, ThemeAccent::Violet) => "바이올렛",
        }
    }

    #[must_use]
    pub const fn language_card_title(self) -> &'static str {
        match self {
            Self::En => "Language",
            Self::ZhHans => "界面语言",
            Self::ZhHant => "介面語言",
            Self::Ja => "表示言語",
            Self::Ko => "언어 설정",
        }
    }

    #[must_use]
    pub const fn lang_system(self) -> &'static str {
        match self {
            Self::En => "System",
            Self::ZhHans => "跟随系统",
            Self::ZhHant => "跟隨系統",
            Self::Ja => "システム設定",
            Self::Ko => "시스템 기본값",
        }
    }

    #[must_use]
    pub const fn language_hint(self) -> &'static str {
        match self {
            Self::En => "Applies immediately across all screens, desktop menus, and system tray.",
            Self::ZhHans => "立即生效于全部页面、桌面菜单栏与系统托盘，自动记忆您的选择。",
            Self::ZhHant => "立即套用於全部頁面、桌面選單列與系統匣，自動記憶您的選擇。",
            Self::Ja => "全画面・デスクトップメニュー・システムトレイへ即時に反映されます。",
            Self::Ko => "모든 화면, 데스크톱 메뉴 및 시스템 트레이에 즉시 적용됩니다.",
        }
    }

    #[must_use]
    pub const fn desktop_tray_title(self) -> &'static str {
        match self {
            Self::En => "Desktop & system tray",
            Self::ZhHans => "桌面与系统托盘",
            Self::ZhHant => "桌面與系統匣",
            Self::Ja => "デスクトップとトレイ",
            Self::Ko => "데스크톱 및 시스템 트레이",
        }
    }

    #[must_use]
    pub const fn launch_at_login_title(self) -> &'static str {
        match self {
            Self::En => "Launch at login",
            Self::ZhHans => "开机自动启动",
            Self::ZhHant => "開機自動啟動",
            Self::Ja => "ログイン時に起動",
            Self::Ko => "로그인 시 자동 실행",
        }
    }

    #[must_use]
    pub const fn launch_at_login_desc(self) -> &'static str {
        match self {
            Self::En => "Start AdShield automatically with macOS / Windows / Linux session",
            Self::ZhHans => "随 macOS / Windows / Linux 桌面会话自动启动 AdShield",
            Self::ZhHant => "隨 macOS / Windows / Linux 桌面工作階段自動啟動 AdShield",
            Self::Ja => "macOS / Windows / Linux ログイン時に AdShield を自動起動",
            Self::Ko => "macOS / Windows / Linux 로그인 시 AdShield 자동 시작",
        }
    }

    #[must_use]
    pub const fn desktop_hotkey_desc(self) -> &'static str {
        match self {
            Self::En => "Global shortcut to toggle protection (runs in system tray)",
            Self::ZhHans => "全局快捷键随时切换防护（支持后台系统托盘常驻）",
            Self::ZhHant => "全域快捷鍵隨時切換防護（支援背景系統匣常駐）",
            Self::Ja => "どこからでも保護を切り替えられるショートカット（トレイ常駐対応）",
            Self::Ko => "어디서나 보호를 켜고 끄는 전역 단축키(시스템 트레이 지원)",
        }
    }

    #[must_use]
    pub const fn system_dns_cmd_label(self) -> &'static str {
        match self {
            Self::En => "DNS test & setup command",
            Self::ZhHans => "DNS 测试与配置命令",
            Self::ZhHant => "DNS 測試與設定指令",
            Self::Ja => "DNS テスト・設定コマンド",
            Self::Ko => "DNS 테스트 및 설정 명령",
        }
    }

    #[must_use]
    pub const fn btn_copy(self) -> &'static str {
        match self {
            Self::En => "Copy",
            Self::ZhHans => "复制",
            Self::ZhHant => "複製",
            Self::Ja => "コピー",
            Self::Ko => "복사",
        }
    }

    #[must_use]
    pub const fn upstream_dns_title(self) -> &'static str {
        match self {
            Self::En => "Encrypted upstream DNS",
            Self::ZhHans => "加密上游 DNS",
            Self::ZhHant => "加密上游 DNS",
            Self::Ja => "暗号化アップストリーム DNS",
            Self::Ko => "암호화 업스트림 DNS",
        }
    }

    #[must_use]
    pub fn upstream_subtitle<'a>(self, id: &str, fallback: &'a str) -> &'a str {
        match (self, id) {
            (Self::En, "cloudflare-udp") => "Unencrypted UDP/53 fallback (1.1.1.1)",
            (Self::En, _) => fallback,
            (Self::ZhHans, "cloudflare-doh") => "全球低延迟任播 · DNS-over-HTTPS (1.1.1.1)",
            (Self::ZhHans, "adguard-doh") => "上游自带广告与追踪过滤 · DNS-over-HTTPS",
            (Self::ZhHans, "alidns-doh") => "中国大陆低延迟加密 DNS-over-HTTPS (223.5.5.5 · 推荐)",
            (Self::ZhHans, "dnspod-doh") => "腾讯 DNSPod 中国大陆低延迟 DoH (1.12.12.12)",
            (Self::ZhHans, "quad9-doh") => "瑞士隐私保护与恶意威胁拦截 · DNS-over-HTTPS",
            (Self::ZhHans, "cloudflare-dot") => "TLS 853 加密端口直连 (RFC 7858)",
            (Self::ZhHans, "cloudflare-udp") => "未加密标准 UDP/53 回退解析 (1.1.1.1)",

            (Self::ZhHant, "cloudflare-doh") => "全球低延遲任播 · DNS-over-HTTPS (1.1.1.1)",
            (Self::ZhHant, "adguard-doh") => "上游內建廣告與追蹤過濾 · DNS-over-HTTPS",
            (Self::ZhHant, "alidns-doh") => "低延遲加密 DNS-over-HTTPS 解析 (223.5.5.5)",
            (Self::ZhHant, "dnspod-doh") => "騰訊 DNSPod 低延遲加密 DoH 解析 (1.12.12.12)",
            (Self::ZhHant, "quad9-doh") => "瑞士隱私保護與惡意威脅封鎖 · DNS-over-HTTPS",
            (Self::ZhHant, "cloudflare-dot") => "TLS 853 加密連接埠直連 (RFC 7858)",
            (Self::ZhHant, "cloudflare-udp") => "未加密標準 UDP/53 備援解析 (1.1.1.1)",

            (Self::Ja, "cloudflare-doh") => "高速グローバル Anycast · DNS-over-HTTPS (1.1.1.1)",
            (Self::Ja, "adguard-doh") => "アップストリーム広告・トラッカー遮断 · DoH",
            (Self::Ja, "alidns-doh") => "中国本土向け低遅延暗号化 DoH リゾルバ (223.5.5.5)",
            (Self::Ja, "dnspod-doh") => "Tencent DNSPod 低遅延暗号化 DoH (1.12.12.12)",
            (Self::Ja, "quad9-doh") => "スイスのプライバシー保護＆脅威遮断 DoH",
            (Self::Ja, "cloudflare-dot") => "TLS ポート 853 暗号化通信 (RFC 7858)",
            (Self::Ja, "cloudflare-udp") => "非暗号化 UDP/53 フォールバック (1.1.1.1)",

            (Self::Ko, "cloudflare-doh") => "빠른 글로벌 Anycast · DNS-over-HTTPS (1.1.1.1)",
            (Self::Ko, "adguard-doh") => "업스트림 광고 및 추적 차단 · DNS-over-HTTPS",
            (Self::Ko, "alidns-doh") => "중국 본토 저지연 암호화 DoH 리졸버 (223.5.5.5)",
            (Self::Ko, "dnspod-doh") => "Tencent DNSPod 저지연 암호화 DoH (1.12.12.12)",
            (Self::Ko, "quad9-doh") => "스위스 프라이버시 및 위협 차단 DoH",
            (Self::Ko, "cloudflare-dot") => "암호화 TLS 포트 853 (RFC 7858)",
            (Self::Ko, "cloudflare-udp") => "비암호화 UDP/53 폴백 (1.1.1.1)",

            _ => fallback,
        }
    }

    #[must_use]
    pub const fn blocked_dns_response_title(self) -> &'static str {
        match self {
            Self::En => "Blocked DNS response",
            Self::ZhHans => "拦截 DNS 响应策略",
            Self::ZhHant => "封鎖 DNS 回應策略",
            Self::Ja => "ブロック時の DNS 応答",
            Self::Ko => "차단 DNS 응답 방식",
        }
    }

    #[must_use]
    pub const fn blocked_dns_response_hint(self) -> &'static str {
        match self {
            Self::En => {
                "Null IP (0.0.0.0 / ::) blocks ads instantly without app timeouts (recommended). NXDOMAIN reports the domain as nonexistent; REFUSED declines the query."
            }
            Self::ZhHans => {
                "空 IP（0.0.0.0 / ::）可瞬间拒绝广告连接且避免应用超时卡顿（推荐）；NXDOMAIN 返回域名不存在；REFUSED 直接拒绝查询。"
            }
            Self::ZhHant => {
                "空 IP（0.0.0.0 / ::）可瞬間拒絕廣告連線並避免應用程式逾時（建議）；NXDOMAIN 回傳網域不存在；REFUSED 直接拒絕查詢。"
            }
            Self::Ja => {
                "Null IP (0.0.0.0 / ::) はアプリのタイムアウトを防ぎ即座に遮断します（推奨）。NXDOMAIN はドメイン不存在、REFUSED は応答拒否を返します。"
            }
            Self::Ko => {
                "Null IP (0.0.0.0 / ::)는 앱 시간 초과 없이 광고를 즉시 차단합니다(권장). NXDOMAIN은 도메인 없음, REFUSED는 쿼리 거부를 반환합니다."
            }
        }
    }

    #[must_use]
    pub const fn memory_proxy_cache_title(self) -> &'static str {
        match self {
            Self::En => "Memory, proxy & cache",
            Self::ZhHans => "内存、本地代理与缓存",
            Self::ZhHant => "記憶體、本機代理與快取",
            Self::Ja => "メモリ・プロキシ・キャッシュ",
            Self::Ko => "메모리, 프록시 및 캐시",
        }
    }

    #[must_use]
    pub const fn ios_memory_ceiling_suffix(self) -> &'static str {
        match self {
            Self::En => "KiB / 15,360 KiB iOS VPN limit",
            Self::ZhHans => "KiB / 15,360 KiB iOS 扩展上限",
            Self::ZhHant => "KiB / 15,360 KiB iOS 擴充上限",
            Self::Ja => "KiB / 15,360 KiB iOS 上限",
            Self::Ko => "KiB / 15,360 KiB iOS 한도",
        }
    }

    #[must_use]
    pub const fn local_udp_proxy_title(self) -> &'static str {
        match self {
            Self::En => "Local UDP DNS Proxy",
            Self::ZhHans => "本地 UDP DNS 代理",
            Self::ZhHant => "本機 UDP DNS 代理",
            Self::Ja => "ローカル UDP DNS プロキシ",
            Self::Ko => "로컬 UDP DNS 프록시",
        }
    }

    #[must_use]
    pub fn fmt_proxy_status(self, addr: Option<&str>) -> String {
        match (self, addr) {
            (Self::En, None) => {
                "Stopped — start to listen locally for DNS queries (e.g. dig @127.0.0.1)".to_owned()
            }
            (Self::En, Some(a)) => format!("Listening live on {a}"),
            (Self::ZhHans, None) => {
                "已停止 — 启动后可在本地监听 DNS 查询（如 dig @127.0.0.1）".to_owned()
            }
            (Self::ZhHans, Some(a)) => format!("正在监听 {a}"),
            (Self::ZhHant, None) => {
                "已停止 — 啟動後可在本機監聽 DNS 查詢（如 dig @127.0.0.1）".to_owned()
            }
            (Self::ZhHant, Some(a)) => format!("正在監聽 {a}"),
            (Self::Ja, None) => {
                "停止中 — 起動してローカル DNS クエリを受信（例: dig @127.0.0.1）".to_owned()
            }
            (Self::Ja, Some(a)) => format!("{a} で稼働中"),
            (Self::Ko, None) => {
                "중지됨 — 시작하면 로컬 DNS 쿼리를 수신합니다(예: dig @127.0.0.1)".to_owned()
            }
            (Self::Ko, Some(a)) => format!("{a}에서 수신 대기 중"),
        }
    }

    #[must_use]
    pub const fn btn_toggle_proxy(self, running: bool) -> &'static str {
        match (self, running) {
            (Self::En, true) => "Stop Proxy",
            (Self::En, false) => "Start Proxy",
            (Self::ZhHans, true) => "停止代理",
            (Self::ZhHans, false) => "启动代理",
            (Self::ZhHant, true) => "停止代理",
            (Self::ZhHant, false) => "啟動代理",
            (Self::Ja, true) => "プロキシ停止",
            (Self::Ja, false) => "プロキシ起動",
            (Self::Ko, true) => "프록시 중지",
            (Self::Ko, false) => "프록시 시작",
        }
    }

    #[must_use]
    pub fn fmt_cache_stats(self, entries: usize, hits: u64, misses: u64) -> String {
        match self {
            Self::En => format!("Cache: {entries} entries · {hits} hits · {misses} misses"),
            Self::ZhHans => format!("缓存: {entries} 条记录 · {hits} 次命中 · {misses} 次未命中"),
            Self::ZhHant => format!("快取: {entries} 筆記錄 · {hits} 次命中 · {misses} 次未命中"),
            Self::Ja => format!("キャッシュ: {entries} 件 · ヒット {hits} · ミス {misses}"),
            Self::Ko => format!("캐시: {entries}개 항목 · 적중 {hits} · 미스 {misses}"),
        }
    }

    #[must_use]
    pub const fn btn_clear_cache(self) -> &'static str {
        match self {
            Self::En => "Clear Cache",
            Self::ZhHans => "清空缓存",
            Self::ZhHant => "清除快取",
            Self::Ja => "キャッシュ消去",
            Self::Ko => "캐시 지우기",
        }
    }

    #[must_use]
    pub const fn android_bypass_title(self) -> &'static str {
        match self {
            Self::En => "Excluded apps",
            Self::ZhHans => "应用白名单（跳过拦截）",
            Self::ZhHant => "應用程式白名單（略過封鎖）",
            Self::Ja => "除外アプリ",
            Self::Ko => "제외 앱",
        }
    }

    #[must_use]
    pub const fn android_bypass_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Apps added here bypass ad filtering (helpful for banking or special apps)."
            }
            Self::ZhHans => "加入这里的应用将不经过广告拦截（适用于银行或其它特殊应用）。",
            Self::ZhHant => "加入這裡的應用程式將不經過廣告封鎖（適用於銀行或其他特殊應用）。",
            Self::Ja => "登録したアプリは広告フィルタリングを経由しません（銀行アプリなど向け）。",
            Self::Ko => "여기에 추가된 앱은 광고 차단을 거치지 않습니다(금융 또는 특수 앱용).",
        }
    }

    #[must_use]
    pub const fn android_bypass_empty(self) -> &'static str {
        match self {
            Self::En => "No excluded apps. All Android apps route through AdShield.",
            Self::ZhHans => "暂无绕过应用，所有 Android 应用流量均经过 AdShield 过滤。",
            Self::ZhHant => "尚無繞過應用，所有 Android 應用流量皆經由 AdShield 過濾。",
            Self::Ja => "除外アプリはありません。すべての Android アプリが AdShield を経由します。",
            Self::Ko => "예외 앱이 없습니다. 모든 Android 앱이 AdShield를 통해 필터링됩니다.",
        }
    }

    #[must_use]
    pub const fn bypass_pkg_placeholder(self) -> &'static str {
        match self {
            Self::En => "Package ID (e.g. com.example.bank)",
            Self::ZhHans => "输入应用包名（如 com.example.bank）",
            Self::ZhHant => "輸入套件名稱（如 com.example.bank）",
            Self::Ja => "パッケージ名（例: com.example.bank）",
            Self::Ko => "패키지 ID (예: com.example.bank)",
        }
    }

    #[must_use]
    pub const fn btn_add_app(self) -> &'static str {
        match self {
            Self::En => "Add App",
            Self::ZhHans => "添加应用",
            Self::ZhHant => "新增應用",
            Self::Ja => "アプリ追加",
            Self::Ko => "앱 추가",
        }
    }

    #[must_use]
    pub const fn ios_integration_title(self) -> &'static str {
        match self {
            Self::En => "iOS extension & profiles",
            Self::ZhHans => "iOS 扩展与描述文件",
            Self::ZhHant => "iOS 擴充與描述檔",
            Self::Ja => "iOS 拡張機能とプロファイル",
            Self::Ko => "iOS 확장 및 프로필",
        }
    }

    #[must_use]
    pub fn fmt_ios_memory_note(self, kb: usize) -> String {
        match self {
            Self::En => {
                format!("Shared local VPN filter budget: {kb} KiB / 15,360 KiB (iOS 15 MiB limit).")
            }
            Self::ZhHans => {
                format!("本地 VPN 扩展规则内存：{kb} KiB / 15,360 KiB（iOS 系统上限 15 MiB）。")
            }
            Self::ZhHant => {
                format!("本機 VPN 擴充規則記憶體：{kb} KiB / 15,360 KiB（iOS 系統上限 15 MiB）。")
            }
            Self::Ja => {
                format!("ローカル VPN フィルタ使用量: {kb} KiB / 15,360 KiB（iOS 上限 15 MiB）。")
            }
            Self::Ko => {
                format!("로컬 VPN 필터 메모리: {kb} KiB / 15,360 KiB (iOS 15 MiB 한도).")
            }
        }
    }

    #[must_use]
    pub const fn restore_defaults_title(self) -> &'static str {
        match self {
            Self::En => "Restore defaults",
            Self::ZhHans => "恢复默认设置",
            Self::ZhHant => "還原預設設定",
            Self::Ja => "初期設定に戻す",
            Self::Ko => "기본값 복원",
        }
    }

    #[must_use]
    pub const fn restore_defaults_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Resets filter lists, custom rules, excluded apps, upstream DNS, language, and theme immediately."
            }
            Self::ZhHans => "立即重置规则订阅、自定义规则、绕过应用、上游 DNS、语言及外观主题。",
            Self::ZhHant => "立即重設規則訂閱、自訂規則、繞過應用、上游 DNS、語言及外觀主題。",
            Self::Ja => {
                "フィルタリスト・カスタムルール・除外アプリ・アップストリーム DNS・言語・テーマを即座に初期化します。"
            }
            Self::Ko => {
                "필터 목록, 사용자 규칙, 예외 앱, 업스트림 DNS, 언어 및 테마를 즉시 초기화합니다."
            }
        }
    }

    #[must_use]
    pub const fn btn_reset_defaults(self) -> &'static str {
        match self {
            Self::En => "Reset Defaults",
            Self::ZhHans => "重置全部",
            Self::ZhHant => "重設全部",
            Self::Ja => "リセット",
            Self::Ko => "초기화",
        }
    }

    // -------------------------------------------------------------------------
    // Native Desktop Application Menu & System Tray
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn menu_shield(self) -> &'static str {
        match self {
            Self::En => "Shield",
            Self::ZhHans => "防护",
            Self::ZhHant => "防護",
            Self::Ja => "シールド",
            Self::Ko => "보호",
        }
    }

    #[must_use]
    pub const fn menu_toggle_protection(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Pause Protection",
            (Self::En, false) => "Resume Protection",
            (Self::ZhHans, true) => "暂停广告防护",
            (Self::ZhHans, false) => "恢复广告防护",
            (Self::ZhHant, true) => "暫停廣告防護",
            (Self::ZhHant, false) => "恢復廣告防護",
            (Self::Ja, true) => "保護を一時停止",
            (Self::Ja, false) => "保護を再開",
            (Self::Ko, true) => "보호 일시정지",
            (Self::Ko, false) => "보호 다시 시작",
        }
    }

    #[must_use]
    pub const fn menu_refresh_lists(self) -> &'static str {
        match self {
            Self::En => "Refresh Filter Lists",
            Self::ZhHans => "更新过滤规则列表",
            Self::ZhHant => "更新過濾規則清單",
            Self::Ja => "フィルタリストを更新",
            Self::Ko => "필터 목록 새로고침",
        }
    }

    #[must_use]
    pub const fn menu_toggle_proxy(self, running: bool) -> &'static str {
        match (self, running) {
            (Self::En, true) => "Stop Local UDP DNS Proxy",
            (Self::En, false) => "Start Local UDP DNS Proxy",
            (Self::ZhHans, true) => "停止本地 UDP DNS 代理",
            (Self::ZhHans, false) => "启动本地 UDP DNS 代理",
            (Self::ZhHant, true) => "停止本機 UDP DNS 代理",
            (Self::ZhHant, false) => "啟動本機 UDP DNS 代理",
            (Self::Ja, true) => "ローカル UDP DNS プロキシを停止",
            (Self::Ja, false) => "ローカル UDP DNS プロキシを起動",
            (Self::Ko, true) => "로컬 UDP DNS 프록시 중지",
            (Self::Ko, false) => "로컬 UDP DNS 프록시 시작",
        }
    }

    #[must_use]
    pub const fn menu_navigate(self) -> &'static str {
        match self {
            Self::En => "Navigate",
            Self::ZhHans => "导航",
            Self::ZhHant => "導覽",
            Self::Ja => "移動",
            Self::Ko => "이동",
        }
    }

    #[must_use]
    pub const fn menu_edit(self) -> &'static str {
        match self {
            Self::En => "Edit",
            Self::ZhHans => "编辑",
            Self::ZhHant => "編輯",
            Self::Ja => "編集",
            Self::Ko => "편집",
        }
    }

    #[must_use]
    pub const fn menu_window(self) -> &'static str {
        match self {
            Self::En => "Window",
            Self::ZhHans => "窗口",
            Self::ZhHant => "視窗",
            Self::Ja => "ウインドウ",
            Self::Ko => "창",
        }
    }

    #[must_use]
    pub fn fmt_tray_tooltip(self, active: bool, blocked: u64) -> String {
        match (self, active) {
            (Self::En, true) => format!("AdShield · Protection Active ({blocked} blocked)"),
            (Self::En, false) => "AdShield · Protection Paused".to_owned(),
            (Self::ZhHans, true) => format!("AdShield · 防护运行中（已拦截 {blocked} 次）"),
            (Self::ZhHans, false) => "AdShield · 防护已暂停".to_owned(),
            (Self::ZhHant, true) => format!("AdShield · 防護執行中（已封鎖 {blocked} 次）"),
            (Self::ZhHant, false) => "AdShield · 防護已暫停".to_owned(),
            (Self::Ja, true) => format!("AdShield · 保護が有効（{blocked} 件ブロック）"),
            (Self::Ja, false) => "AdShield · 保護を一時停止".to_owned(),
            (Self::Ko, true) => format!("AdShield · 보호 실행 중 ({blocked}건 차단)"),
            (Self::Ko, false) => "AdShield · 보호 일시정지".to_owned(),
        }
    }

    #[must_use]
    pub const fn tray_status_item(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Status: Running (Click to Pause)",
            (Self::En, false) => "Status: Paused (Click to Resume)",
            (Self::ZhHans, true) => "状态：运行中（点击暂停）",
            (Self::ZhHans, false) => "状态：已暂停（点击恢复）",
            (Self::ZhHant, true) => "狀態：執行中（點擊暫停）",
            (Self::ZhHant, false) => "狀態：已暫停（點擊恢復）",
            (Self::Ja, true) => "状態: 実行中（クリックで一時停止）",
            (Self::Ja, false) => "状態: 停止中（クリックで再開）",
            (Self::Ko, true) => "상태: 실행 중 (클릭하여 일시정지)",
            (Self::Ko, false) => "상태: 일시정지 (클릭하여 재개)",
        }
    }

    #[must_use]
    pub const fn tray_open_dashboard(self) -> &'static str {
        match self {
            Self::En => "Open Dashboard",
            Self::ZhHans => "打开仪表盘",
            Self::ZhHant => "開啟儀表板",
            Self::Ja => "ダッシュボードを開く",
            Self::Ko => "대시보드 열기",
        }
    }

    #[must_use]
    pub const fn tray_open_activity(self) -> &'static str {
        match self {
            Self::En => "Open Activity Log",
            Self::ZhHans => "打开查询日志",
            Self::ZhHant => "開啟查詢日誌",
            Self::Ja => "クエリログを開く",
            Self::Ko => "쿼리 기록 열기",
        }
    }

    // -------------------------------------------------------------------------
    // Status Toast Notices
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn notice_shield_toggled(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Shield enabled — blocking ads & trackers",
            (Self::En, false) => "Shield paused — traffic passes unfiltered",
            (Self::ZhHans, true) => "防护已开启 — 正在拦截广告与追踪器",
            (Self::ZhHans, false) => "防护已暂停 — 流量将直接放行",
            (Self::ZhHant, true) => "防護已開啟 — 正在封鎖廣告與追蹤器",
            (Self::ZhHant, false) => "防護已暫停 — 流量將直接放行",
            (Self::Ja, true) => "保護を有効にしました — 広告とトラッカーを遮断中",
            (Self::Ja, false) => "保護を一時停止しました — 通信はそのまま通過します",
            (Self::Ko, true) => "보호가 활성화되었습니다 — 광고 및 추적기 차단 중",
            (Self::Ko, false) => "보호가 일시정지되었습니다 — 필터링 없이 통과합니다",
        }
    }

    #[must_use]
    pub const fn default_vpn_rejected_reason(self) -> &'static str {
        match self {
            Self::En => "VPN permission was denied or cancelled",
            Self::ZhHans => "VPN 权限被拒绝或已取消",
            Self::ZhHant => "VPN 權限遭拒絕或已取消",
            Self::Ja => "VPN 権限が拒否されたかキャンセルされました",
            Self::Ko => "VPN 권한이 거부되었거나 취소되었습니다",
        }
    }

    #[must_use]
    pub fn notice_vpn_rejected(self, reason: &str) -> String {
        match self {
            Self::En => {
                format!("Could not update VPN state ({reason}). Protection state reverted.")
            }
            Self::ZhHans => format!("无法切换 VPN 状态（{reason}），已恢复原防护状态。"),
            Self::ZhHant => format!("無法切換 VPN 狀態（{reason}），已還原防護狀態。"),
            Self::Ja => {
                format!("VPN 状態を変更できませんでした（{reason}）。元の状態に戻しました。")
            }
            Self::Ko => {
                format!("VPN 상태를 변경할 수 없습니다({reason}). 이전 보호 상태로 복원했습니다.")
            }
        }
    }

    #[must_use]
    pub const fn notice_enter_domain(self) -> &'static str {
        match self {
            Self::En => "Enter a domain name to inspect (e.g. ads.google.com)",
            Self::ZhHans => "请输入要检测的域名（如 ads.google.com）",
            Self::ZhHant => "請輸入要檢測的網域（如 ads.google.com）",
            Self::Ja => "検査するドメイン名を入力してください（例: ads.google.com）",
            Self::Ko => "검사할 도메인 이름을 입력하세요 (예: ads.google.com)",
        }
    }

    #[must_use]
    pub fn notice_invalid_domain(self, domain: &str) -> String {
        match self {
            Self::En => {
                format!(
                    "Invalid domain name: {domain}. Try a domain like ads.google.com or an http(s):// URL."
                )
            }
            Self::ZhHans => {
                format!("无效的域名: {domain}。请输入如 ads.google.com 的域名或 http(s):// 链接。")
            }
            Self::ZhHant => {
                format!("無效的網域: {domain}。請輸入如 ads.google.com 的網域或 http(s):// 連結。")
            }
            Self::Ja => format!(
                "無効なドメイン名: {domain}。ads.google.com や http(s):// URL を入力してください。"
            ),
            Self::Ko => format!(
                "잘못된 도메인 이름: {domain}. ads.google.com 또는 http(s):// URL을 입력하세요."
            ),
        }
    }

    #[must_use]
    pub fn notice_sub_toggled(self, enabled: bool, name: &str) -> String {
        match (self, enabled) {
            (Self::En, true) => format!("Enabled {name}"),
            (Self::En, false) => format!("Disabled {name}"),
            (Self::ZhHans, true) => format!("已启用 {name}"),
            (Self::ZhHans, false) => format!("已停用 {name}"),
            (Self::ZhHant, true) => format!("已啟用 {name}"),
            (Self::ZhHant, false) => format!("已停用 {name}"),
            (Self::Ja, true) => format!("{name} を有効にしました"),
            (Self::Ja, false) => format!("{name} を無効にしました"),
            (Self::Ko, true) => format!("{name} 활성화됨"),
            (Self::Ko, false) => format!("{name} 비활성화됨"),
        }
    }

    #[must_use]
    pub const fn notice_invalid_sub_input(self) -> &'static str {
        match self {
            Self::En => "Enter a list name and a valid http(s):// filter list URL",
            Self::ZhHans => "请输入列表名称与有效的 http(s):// 订阅链接",
            Self::ZhHant => "請輸入清單名稱與有效的 http(s):// 訂閱連結",
            Self::Ja => "リスト名と有効な http(s):// URL を入力してください",
            Self::Ko => "목록 이름과 유효한 http(s):// URL을 입력하세요",
        }
    }

    #[must_use]
    pub const fn notice_duplicate_sub(self) -> &'static str {
        match self {
            Self::En => "A list with that name or URL already exists",
            Self::ZhHans => "相同名称或链接的规则列表已存在",
            Self::ZhHant => "相同名稱或連結的規則清單已存在",
            Self::Ja => "同じ名前または URL のリストが既に存在します",
            Self::Ko => "동일한 이름 또는 URL의 목록이 이미 존재합니다",
        }
    }

    #[must_use]
    pub fn notice_sub_added(self, name: &str) -> String {
        match self {
            Self::En => format!("Added {name} — select Refresh Lists to download its rules"),
            Self::ZhHans => format!("已添加 {name} — 选择「更新规则」即可下载同步"),
            Self::ZhHant => format!("已新增 {name} — 選擇「更新規則」即可下載同步"),
            Self::Ja => format!("{name} を追加しました —「リスト更新」でルールを取得できます"),
            Self::Ko => format!("{name} 추가됨 — '목록 새로고침'으로 규칙을 다운로드하세요"),
        }
    }

    #[must_use]
    pub const fn notice_sub_removed(self) -> &'static str {
        match self {
            Self::En => "Removed custom filter list",
            Self::ZhHans => "已移除自定义规则列表",
            Self::ZhHant => "已移除自訂規則清單",
            Self::Ja => "カスタムリストを削除しました",
            Self::Ko => "사용자 목록을 삭제했습니다",
        }
    }

    #[must_use]
    pub fn notice_sync_result_with_accel(
        self,
        updated: usize,
        fallback: usize,
        accelerated: usize,
    ) -> String {
        if accelerated == 0 {
            return self.notice_sync_result(updated, fallback);
        }
        if updated > 0 && fallback == 0 {
            match self {
                Self::En => format!(
                    "Synced {updated} filter list(s) ({accelerated} via GitHub accelerator)"
                ),
                Self::ZhHans => {
                    format!("已同步 {updated} 个规则列表（{accelerated} 个经 GitHub 加速通道）")
                }
                Self::ZhHant => {
                    format!("已同步 {updated} 個規則清單（{accelerated} 個經 GitHub 加速通道）")
                }
                Self::Ja => {
                    format!("{updated} 件を同期（うち {accelerated} 件は GitHub 加速経由）")
                }
                Self::Ko => {
                    format!("필터 {updated}개 동기화 완료 ({accelerated}개 GitHub 가속)")
                }
            }
        } else if updated > 0 {
            match self {
                Self::En => format!(
                    "Synced {updated} list(s) ({accelerated} accelerated); {fallback} kept bundled rules"
                ),
                Self::ZhHans => format!(
                    "已同步 {updated} 个列表（{accelerated} 个加速通道），{fallback} 个保持内置规则"
                ),
                Self::ZhHant => format!(
                    "已同步 {updated} 個清單（{accelerated} 個加速通道），{fallback} 個維持內建規則"
                ),
                Self::Ja => format!(
                    "{updated} 件同期（{accelerated} 件加速）・{fallback} 件は同梱ルール維持"
                ),
                Self::Ko => format!(
                    "{updated}개 동기화 ({accelerated}개 가속), {fallback}개는 내장 규칙 유지"
                ),
            }
        } else {
            self.notice_sync_result(updated, fallback)
        }
    }

    #[must_use]
    pub fn notice_github_mirror_mode(self, mode: GithubMirrorMode) -> String {
        let label = self.github_mirror_mode_label(mode);
        match self {
            Self::En => format!("GitHub subscription channel: {label}"),
            Self::ZhHans => format!("GitHub 订阅通道已切换为：{label}"),
            Self::ZhHant => format!("GitHub 訂閱通道已切換為：{label}"),
            Self::Ja => format!("GitHub 購読チャネルを「{label}」に変更しました"),
            Self::Ko => format!("GitHub 구독 채널: {label}"),
        }
    }

    #[must_use]
    pub fn notice_custom_mirror_saved(self, prefix: &str) -> String {
        match self {
            Self::En => format!("Saved custom GitHub mirror: {prefix}"),
            Self::ZhHans => format!("已保存自定义 GitHub 加速镜像：{prefix}"),
            Self::ZhHant => format!("已儲存自訂 GitHub 加速鏡像：{prefix}"),
            Self::Ja => format!("カスタム GitHub ミラーを保存しました: {prefix}"),
            Self::Ko => format!("사용자 GitHub 미러 저장됨: {prefix}"),
        }
    }

    #[must_use]
    pub const fn notice_custom_mirror_cleared(self) -> &'static str {
        match self {
            Self::En => "Cleared custom GitHub mirror — using built-in smart channels",
            Self::ZhHans => "已清除自定义镜像，恢复内置智能加速通道",
            Self::ZhHant => "已清除自訂鏡像，恢復內建智慧加速通道",
            Self::Ja => "カスタムミラーを解除し、内蔵スマートチャネルに戻しました",
            Self::Ko => "사용자 미러가 해제되어 기본 스마트 채널을 사용합니다",
        }
    }

    #[must_use]
    pub const fn notice_invalid_custom_mirror(self) -> &'static str {
        match self {
            Self::En => "Enter a valid http(s):// mirror URL (e.g. https://ghfast.top/)",
            Self::ZhHans => "请输入有效的 http(s):// 加速镜像地址（如 https://ghfast.top/）",
            Self::ZhHant => "請輸入有效的 http(s):// 加速鏡像網址（如 https://ghfast.top/）",
            Self::Ja => {
                "有効な http(s):// ミラー URL を入力してください（例: https://ghfast.top/）"
            }
            Self::Ko => "유효한 http(s):// 미러 URL을 입력하세요 (예: https://ghfast.top/)",
        }
    }

    #[must_use]
    pub fn notice_sync_result(self, updated: usize, fallback: usize) -> String {
        if updated > 0 && fallback == 0 {
            match self {
                Self::En => format!("Synced {updated} filter list(s) from upstream"),
                Self::ZhHans => format!("已从上游同步 {updated} 个规则列表"),
                Self::ZhHant => format!("已從上游同步 {updated} 個規則清單"),
                Self::Ja => format!("{updated} 件のフィルタリストを同期しました"),
                Self::Ko => format!("필터 목록 {updated}개를 동기화했습니다"),
            }
        } else if updated > 0 {
            match self {
                Self::En => format!("Synced {updated} list(s); {fallback} kept bundled rules"),
                Self::ZhHans => format!("已同步 {updated} 个列表，{fallback} 个保持内置规则"),
                Self::ZhHant => format!("已同步 {updated} 個清單，{fallback} 個維持內建規則"),
                Self::Ja => format!("{updated} 件を同期（{fallback} 件は同梱ルールを維持）"),
                Self::Ko => format!("{updated}개 동기화 완료 ({fallback}개는 내장 규칙 유지)"),
            }
        } else {
            match self {
                Self::En => {
                    "Offline or upstream unreachable — using bundled open-source lists".to_owned()
                }
                Self::ZhHans => "离线或上游不可达 — 继续使用内置开源规则列表".to_owned(),
                Self::ZhHant => "離線或上游無法連線 — 繼續使用內建開源規則清單".to_owned(),
                Self::Ja => {
                    "オフラインまたは取得不可 — 同梱オープンソースリストを使用中".to_owned()
                }
                Self::Ko => "오프라인 또는 연결 불가 — 내장 오픈소스 목록을 유지합니다".to_owned(),
            }
        }
    }

    #[must_use]
    pub const fn notice_invalid_rule_input(self) -> &'static str {
        match self {
            Self::En => "Enter a valid domain or AdGuard/Hosts/Shadowrocket rule",
            Self::ZhHans => "请输入有效域名或 AdGuard / Hosts / Shadowrocket 规则",
            Self::ZhHant => "請輸入有效網域或 AdGuard / Hosts / Shadowrocket 規則",
            Self::Ja => {
                "有効なドメインまたは AdGuard / Hosts / Shadowrocket ルールを入力してください"
            }
            Self::Ko => "유효한 도메인 또는 AdGuard / Hosts / Shadowrocket 규칙을 입력하세요",
        }
    }

    #[must_use]
    pub fn notice_rule_exists(self, rule: &str) -> String {
        match self {
            Self::En => format!("Rule already exists: {rule}"),
            Self::ZhHans => format!("规则已存在: {rule}"),
            Self::ZhHant => format!("規則已存在: {rule}"),
            Self::Ja => format!("ルールは既に存在します: {rule}"),
            Self::Ko => format!("이미 존재하는 규칙입니다: {rule}"),
        }
    }

    #[must_use]
    pub fn notice_rule_rejected(self, err: &str) -> String {
        match self {
            Self::En => format!("Rule rejected: {err}"),
            Self::ZhHans => format!("规则无效已拒绝: {err}"),
            Self::ZhHant => format!("規則無效已拒絕: {err}"),
            Self::Ja => format!("ルールが拒否されました: {err}"),
            Self::Ko => format!("규칙이 거부되었습니다: {err}"),
        }
    }

    #[must_use]
    pub fn notice_rule_added(self, rule: &str) -> String {
        match self {
            Self::En => format!("Added custom rule: {rule}"),
            Self::ZhHans => format!("已添加自定义规则: {rule}"),
            Self::ZhHant => format!("已新增自訂規則: {rule}"),
            Self::Ja => format!("カスタムルールを追加しました: {rule}"),
            Self::Ko => format!("사용자 규칙 추가됨: {rule}"),
        }
    }

    #[must_use]
    pub fn notice_allowlisted(self, domain: &str, rule: &str) -> String {
        match self {
            Self::En => format!("Allowlisted {domain} ({rule})"),
            Self::ZhHans => format!("已将 {domain} 加入白名单（{rule}）"),
            Self::ZhHant => format!("已將 {domain} 加入白名單（{rule}）"),
            Self::Ja => format!("{domain} を許可リストに追加しました（{rule}）"),
            Self::Ko => format!("{domain} 허용 목록에 추가됨 ({rule})"),
        }
    }

    #[must_use]
    pub fn notice_blocklisted(self, domain: &str, rule: &str) -> String {
        match self {
            Self::En => format!("Blocked {domain} ({rule})"),
            Self::ZhHans => format!("已将 {domain} 加入拦截规则（{rule}）"),
            Self::ZhHant => format!("已將 {domain} 加入封鎖規則（{rule}）"),
            Self::Ja => format!("{domain} をブロックリストに追加しました（{rule}）"),
            Self::Ko => format!("{domain} 차단 목록에 추가됨 ({rule})"),
        }
    }

    #[must_use]
    pub fn notice_rule_removed(self, rule: &str) -> String {
        match self {
            Self::En => format!("Removed rule: {rule}"),
            Self::ZhHans => format!("已移除规则: {rule}"),
            Self::ZhHant => format!("已移除規則: {rule}"),
            Self::Ja => format!("ルールを削除しました: {rule}"),
            Self::Ko => format!("규칙 삭제됨: {rule}"),
        }
    }

    #[must_use]
    pub fn notice_upstream_switched(self, name: &str) -> String {
        match self {
            Self::En => format!("Upstream DNS switched to {name}"),
            Self::ZhHans => format!("上游 DNS 已切换为 {name}"),
            Self::ZhHant => format!("上游 DNS 已切換為 {name}"),
            Self::Ja => format!("アップストリーム DNS を {name} に切り替えました"),
            Self::Ko => format!("업스트림 DNS가 {name}(으)로 변경되었습니다"),
        }
    }

    #[must_use]
    pub fn notice_block_mode(self, mode: BlockMode) -> String {
        let label = self.block_mode_full(mode);
        match self {
            Self::En => format!("Block response mode: {label}"),
            Self::ZhHans => format!("拦截响应模式：{label}"),
            Self::ZhHant => format!("封鎖回應模式：{label}"),
            Self::Ja => format!("ブロック応答モード: {label}"),
            Self::Ko => format!("차단 응답 모드: {label}"),
        }
    }

    #[must_use]
    pub const fn notice_cache_cleared(self) -> &'static str {
        match self {
            Self::En => "Cleared DNS response cache",
            Self::ZhHans => "已清空 DNS 响应缓存",
            Self::ZhHant => "已清除 DNS 回應快取",
            Self::Ja => "DNS 応答キャッシュを消去しました",
            Self::Ko => "DNS 응답 캐시를 지웠습니다",
        }
    }

    #[must_use]
    pub const fn notice_log_cleared(self) -> &'static str {
        match self {
            Self::En => "Cleared query log and counters",
            Self::ZhHans => "已清空查询日志与统计计数",
            Self::ZhHant => "已清除查詢日誌與統計計數",
            Self::Ja => "クエリログとカウンターを消去しました",
            Self::Ko => "쿼리 기록 및 통계를 지웠습니다",
        }
    }

    #[must_use]
    pub fn notice_copied_export(self, fmt: ExportFormat) -> String {
        let label = self.export_format_label(fmt);
        match self {
            Self::En => format!("Copied {label} to clipboard"),
            Self::ZhHans => format!("已复制 {label} 到剪贴板"),
            Self::ZhHant => format!("已複製 {label} 至剪貼簿"),
            Self::Ja => format!("{label} をクリップボードにコピーしました"),
            Self::Ko => format!("{label}을(를) 클립보드에 복사했습니다"),
        }
    }

    #[must_use]
    pub fn notice_shared_export(self, fmt: ExportFormat) -> String {
        let label = self.export_format_label(fmt);
        match self {
            Self::En => format!("Shared {label}"),
            Self::ZhHans => format!("已分享 {label}"),
            Self::ZhHant => format!("已分享 {label}"),
            Self::Ja => format!("{label} を共有しました"),
            Self::Ko => format!("{label} 공유 완료"),
        }
    }

    #[must_use]
    pub fn notice_saved_file(self, name: &str) -> String {
        match self {
            Self::En => format!("Saved {name}"),
            Self::ZhHans => format!("已保存 {name}"),
            Self::ZhHant => format!("已儲存 {name}"),
            Self::Ja => format!("{name} を保存しました"),
            Self::Ko => format!("{name} 저장됨"),
        }
    }

    #[must_use]
    pub fn notice_imported_file(self, name: &str) -> String {
        match self {
            Self::En => format!("Imported filter list: {name}"),
            Self::ZhHans => format!("已导入本地规则列表：{name}"),
            Self::ZhHant => format!("已匯入本機規則清單：{name}"),
            Self::Ja => format!("ローカルフィルタを読み込みました: {name}"),
            Self::Ko => format!("로컬 필터 목록 가져오기 완료: {name}"),
        }
    }

    #[must_use]
    pub fn notice_file_write_failed(self, err: &str) -> String {
        match self {
            Self::En => format!("Could not save file ({err}). Try Copy Rules or Share instead."),
            Self::ZhHans => format!("无法保存文件（{err}）。请尝试「复制规则」或「分享」。"),
            Self::ZhHant => format!("無法儲存檔案（{err}）。請改用「複製規則」或「分享」。"),
            Self::Ja => format!(
                "ファイルを保存できませんでした（{err}）。コピーまたは共有をお試しください。"
            ),
            Self::Ko => {
                format!("파일을 저장할 수 없습니다({err}). 규칙 복사 또는 공유를 사용하세요.")
            }
        }
    }

    #[must_use]
    pub const fn notice_local_import_native_only(self) -> &'static str {
        match self {
            Self::En => {
                "Local file import requires the native app. Add a remote URL below or paste rules in Custom Rules."
            }
            Self::ZhHans => {
                "浏览器版暂不支持读取本地文件，请在下方添加远程规则链接或在「自定义规则」中粘贴规则。"
            }
            Self::ZhHant => {
                "瀏覽器版暫不支援讀取本機檔案，請在下方新增遠端規則連結或在「自訂規則」中貼上規則。"
            }
            Self::Ja => {
                "ローカルファイルの読み込みはネイティブ版でのみ利用できます。下のリモート URL かカスタムルールをご利用ください。"
            }
            Self::Ko => {
                "로컬 파일 가져오기는 네이티브 앱에서만 지원됩니다. 아래에서 원격 URL을 추가하거나 사용자 규칙에 붙여넣으세요."
            }
        }
    }

    #[must_use]
    pub fn notice_file_read_failed(self, err: &str) -> String {
        match self {
            Self::En => format!(
                "Could not read the selected file ({err}). Check file permissions and try again."
            ),
            Self::ZhHans => format!("无法读取所选文件（{err}），请检查文件权限后重试。"),
            Self::ZhHant => format!("無法讀取所選檔案（{err}），請檢查檔案權限後重試。"),
            Self::Ja => {
                format!("選択したファイルを読み込めませんでした（{err}）。権限を確認してください。")
            }
            Self::Ko => format!("선택한 파일을 읽을 수 없습니다({err}). 파일 권한을 확인하세요."),
        }
    }

    #[must_use]
    pub fn notice_invalid_filter_file(self, reason: &str) -> String {
        match self {
            Self::En => format!(
                "Could not import file ({reason}). Select a plain-text AdGuard, Hosts, or Shadowrocket rule file."
            ),
            Self::ZhHans => {
                format!(
                    "无法导入文件（{reason}）。请选择纯文本格式的 AdGuard、Hosts 或 Shadowrocket 规则文件。"
                )
            }
            Self::ZhHant => {
                format!(
                    "無法匯入檔案（{reason}）。請選擇純文字格式的 AdGuard、Hosts 或 Shadowrocket 規則檔案。"
                )
            }
            Self::Ja => {
                format!(
                    "ファイルを読み込めませんでした（{reason}）。AdGuard / Hosts / Shadowrocket 形式のテキストファイルを選択してください。"
                )
            }
            Self::Ko => {
                format!(
                    "파일을 가져올 수 없습니다({reason}). AdGuard, Hosts 또는 Shadowrocket 텍스트 파일을 선택하세요."
                )
            }
        }
    }

    #[must_use]
    pub fn notice_file_picker_unavailable(self, err: &str) -> String {
        match self {
            Self::En => format!("Could not open file picker ({err})."),
            Self::ZhHans => format!("无法打开文件选择器（{err}）。"),
            Self::ZhHant => format!("無法開啟檔案選擇器（{err}）。"),
            Self::Ja => format!("ファイル選択を開けませんでした（{err}）。"),
            Self::Ko => format!("파일 선택기를 열 수 없습니다({err})."),
        }
    }

    #[must_use]
    pub fn dialog_save_title(self, label: &str) -> String {
        match self {
            Self::En => format!("Save AdShield {label}"),
            Self::ZhHans => format!("保存 AdShield {label}"),
            Self::ZhHant => format!("儲存 AdShield {label}"),
            Self::Ja => format!("AdShield {label} を保存"),
            Self::Ko => format!("AdShield {label} 저장"),
        }
    }

    #[must_use]
    pub const fn dialog_import_title(self) -> &'static str {
        match self {
            Self::En => "Import Filter Rule List",
            Self::ZhHans => "导入过滤规则列表",
            Self::ZhHant => "匯入過濾規則清單",
            Self::Ja => "フィルタリストを読み込む",
            Self::Ko => "필터 규칙 목록 가져오기",
        }
    }

    #[must_use]
    pub fn notice_launch_at_login_failed(self, err: &str) -> String {
        match self {
            Self::En => format!("Could not update Launch at Login ({err})."),
            Self::ZhHans => format!("无法更改开机自启设置（{err}）。"),
            Self::ZhHant => format!("無法變更開機啟動設定（{err}）。"),
            Self::Ja => format!("ログイン時の起動設定を変更できませんでした（{err}）。"),
            Self::Ko => format!("로그인 시 자동 실행 설정을 변경할 수 없습니다({err})."),
        }
    }

    #[must_use]
    pub const fn notice_local_proxy_native_only(self) -> &'static str {
        match self {
            Self::En => {
                "Local UDP DNS proxy requires the native desktop or mobile app; Rule Inspector and Export still work here."
            }
            Self::ZhHans => {
                "本地 UDP DNS 代理仅支持原生桌面端与移动端；您仍可在此使用规则检测器与规则导出。"
            }
            Self::ZhHant => {
                "本機 UDP DNS 代理僅支援原生桌面版與行動版；您仍可在此使用規則檢測器與規則匯出。"
            }
            Self::Ja => {
                "ローカル UDP DNS プロキシはネイティブ版専用です。ブラウザ上ではルール検査とエクスポートをご利用いただけます。"
            }
            Self::Ko => {
                "로컬 UDP DNS 프록시는 네이티브 앱 전용입니다. 여기서는 규칙 검사기와 내보내기를 사용할 수 있습니다."
            }
        }
    }

    #[must_use]
    pub fn notice_proxy_start_failed(self, err: &str) -> String {
        match self {
            Self::En => format!("Could not start local DNS proxy ({err})."),
            Self::ZhHans => format!("无法启动本地 DNS 代理（{err}）。"),
            Self::ZhHant => format!("無法啟動本機 DNS 代理（{err}）。"),
            Self::Ja => format!("ローカル DNS プロキシを起動できませんでした（{err}）。"),
            Self::Ko => format!("로컬 DNS 프록시를 시작할 수 없습니다({err})."),
        }
    }

    #[must_use]
    pub fn notice_bypass_already_exists(self, pkg: &str) -> String {
        match self {
            Self::En => format!("{pkg} is already in the bypass list"),
            Self::ZhHans => format!("{pkg} 已在绕过列表中"),
            Self::ZhHant => format!("{pkg} 已在繞過清單中"),
            Self::Ja => format!("{pkg} は既に除外リストに登録されています"),
            Self::Ko => format!("{pkg}은(는) 이미 예외 목록에 있습니다"),
        }
    }

    #[must_use]
    pub const fn notice_launch_at_login(self, enabled: bool) -> &'static str {
        match (self, enabled) {
            (Self::En, true) => "AdShield will launch automatically at login",
            (Self::En, false) => "Disabled launch at login",
            (Self::ZhHans, true) => "已开启登录时自动启动 AdShield",
            (Self::ZhHans, false) => "已关闭开机自动启动",
            (Self::ZhHant, true) => "已開啟登入時自動啟動 AdShield",
            (Self::ZhHant, false) => "已關閉開機自動啟動",
            (Self::Ja, true) => "ログイン時の自動起動を有効にしました",
            (Self::Ja, false) => "ログイン時の自動起動を無効にしました",
            (Self::Ko, true) => "로그인 시 자동 실행이 활성화되었습니다",
            (Self::Ko, false) => "로그인 시 자동 실행이 비활성화되었습니다",
        }
    }

    #[must_use]
    pub fn notice_copied_dns_cmd(self, os_label: &str) -> String {
        match self {
            Self::En => format!("Copied {os_label} DNS command"),
            Self::ZhHans => format!("已复制 {os_label} DNS 测试命令"),
            Self::ZhHant => format!("已複製 {os_label} DNS 測試指令"),
            Self::Ja => format!("{os_label} の DNS コマンドをコピーしました"),
            Self::Ko => format!("{os_label} DNS 명령을 복사했습니다"),
        }
    }

    #[must_use]
    pub const fn notice_proxy_stopped(self) -> &'static str {
        match self {
            Self::En => "Stopped local UDP DNS proxy",
            Self::ZhHans => "已停止本地 UDP DNS 代理",
            Self::ZhHant => "已停止本機 UDP DNS 代理",
            Self::Ja => "ローカル UDP DNS プロキシを停止しました",
            Self::Ko => "로컬 UDP DNS 프록시를 중지했습니다",
        }
    }

    #[must_use]
    pub fn notice_proxy_listening(self, addr: &str) -> String {
        match self {
            Self::En => format!("Local UDP DNS proxy listening on {addr}"),
            Self::ZhHans => format!("本地 UDP DNS 代理已启动：{addr}"),
            Self::ZhHant => format!("本機 UDP DNS 代理已啟動：{addr}"),
            Self::Ja => format!("ローカル UDP DNS プロキシが {addr} で起動しました"),
            Self::Ko => format!("로컬 UDP DNS 프록시가 {addr}에서 실행 중입니다"),
        }
    }

    #[must_use]
    pub const fn notice_invalid_pkg(self) -> &'static str {
        match self {
            Self::En => "Enter a valid Android package name (e.g. com.android.vending)",
            Self::ZhHans => "请输入有效的 Android 应用包名（如 com.android.vending）",
            Self::ZhHant => "請輸入有效的 Android 套件名稱（如 com.android.vending）",
            Self::Ja => "有効な Android パッケージ名を入力してください（例: com.android.vending）",
            Self::Ko => "유효한 Android 패키지 이름을 입력하세요 (예: com.android.vending)",
        }
    }

    #[must_use]
    pub fn notice_bypass_added(self, pkg: &str) -> String {
        match self {
            Self::En => format!("Bypassed {pkg} from Android VPN tunnel"),
            Self::ZhHans => format!("已将 {pkg} 设为绕过 Android VPN 隧道"),
            Self::ZhHant => format!("已將 {pkg} 設為繞過 Android VPN 隧道"),
            Self::Ja => format!("{pkg} を Android VPN バイパスに追加しました"),
            Self::Ko => format!("{pkg}을(를) Android VPN 예외에 추가했습니다"),
        }
    }

    #[must_use]
    pub fn notice_bypass_removed(self, pkg: &str) -> String {
        match self {
            Self::En => format!("Removed {pkg} from bypass list"),
            Self::ZhHans => format!("已从绕过列表中移除 {pkg}"),
            Self::ZhHant => format!("已從繞過清單中移除 {pkg}"),
            Self::Ja => format!("{pkg} をバイパスリストから削除しました"),
            Self::Ko => format!("예외 목록에서 {pkg} 삭제됨"),
        }
    }

    #[must_use]
    pub const fn notice_defaults_restored(self) -> &'static str {
        match self {
            Self::En => "Restored default AdShield settings",
            Self::ZhHans => "已恢复 AdShield 默认设置",
            Self::ZhHant => "已還原 AdShield 預設設定",
            Self::Ja => "AdShield を初期設定に戻しました",
            Self::Ko => "AdShield 기본 설정으로 복원되었습니다",
        }
    }

    #[must_use]
    pub fn notice_language_changed(self, chosen: AppLanguage) -> String {
        let label = chosen.chip_label(self);
        match self {
            Self::En => format!("Language switched to {label}"),
            Self::ZhHans => format!("界面语言已切换为 {label}"),
            Self::ZhHant => format!("介面語言已切換為 {label}"),
            Self::Ja => format!("表示言語を {label} に変更しました"),
            Self::Ko => format!("언어가 {label}(으)로 변경되었습니다"),
        }
    }

    #[must_use]
    pub const fn btn_video_shield_test(self) -> &'static str {
        match self {
            Self::En => "Video Ad Test",
            Self::ZhHans => "视频拦截实测",
            Self::ZhHant => "影音封鎖實測",
            Self::Ja => "動画広告テスト",
            Self::Ko => "동영상 차단 테스트",
        }
    }

    #[must_use]
    pub const fn video_audit_title(self) -> &'static str {
        match self {
            Self::En => "Video Platform Shield Audit",
            Self::ZhHans => "视频平台真实拦截实测",
            Self::ZhHant => "影音平台真實封鎖實測",
            Self::Ja => "動画プラットフォーム遮断テスト",
            Self::Ko => "동영상 플랫폼 차단 실측",
        }
    }

    #[must_use]
    pub fn fmt_video_audit_summary(
        self,
        platforms_passed: usize,
        platforms_total: usize,
        ads_blocked: usize,
        ads_total: usize,
        playback_allowed: usize,
        playback_total: usize,
    ) -> String {
        match self {
            Self::En => format!(
                "{platforms_passed}/{platforms_total} platforms · {ads_blocked}/{ads_total} ads blocked · {playback_allowed}/{playback_total} playback safe"
            ),
            Self::ZhHans => format!(
                "{platforms_passed}/{platforms_total} 平台通过 · 已拦 {ads_blocked}/{ads_total} 广告 · {playback_allowed}/{playback_total} 播放正常"
            ),
            Self::ZhHant => format!(
                "{platforms_passed}/{platforms_total} 平台通過 · 已封鎖 {ads_blocked}/{ads_total} 廣告 · {playback_allowed}/{playback_total} 播放正常"
            ),
            Self::Ja => format!(
                "{platforms_passed}/{platforms_total} 合格 · 広告 {ads_blocked}/{ads_total} 遮断 · 再生 {playback_allowed}/{playback_total} 正常"
            ),
            Self::Ko => format!(
                "{platforms_passed}/{platforms_total} 통과 · 광고 {ads_blocked}/{ads_total} 차단 · 재생 {playback_allowed}/{playback_total} 정상"
            ),
        }
    }

    #[must_use]
    pub fn video_platform_name<'a>(self, id: &str, fallback: &'a str) -> &'a str {
        match (self, id) {
            (Self::ZhHans, "hongguo") => "红果短视频",
            (Self::ZhHans, "douyin") => "抖音/西瓜",
            (Self::ZhHans, "kuaishou") => "快手",
            (Self::ZhHans, "bilibili") => "哔哩哔哩",
            (Self::ZhHans, "tencent-video") => "腾讯视频",
            (Self::ZhHans, "iqiyi") => "爱奇艺",
            (Self::ZhHans, "youku") => "优酷",
            (Self::ZhHans, "mgtv") => "芒果TV",

            (Self::ZhHant, "hongguo") => "紅果短影音",
            (Self::ZhHant, "douyin") => "抖音/西瓜",
            (Self::ZhHant, "kuaishou") => "快手",
            (Self::ZhHant, "bilibili") => "嗶哩嗶哩",
            (Self::ZhHant, "tencent-video") => "騰訊視頻",
            (Self::ZhHant, "iqiyi") => "愛奇藝",
            (Self::ZhHant, "youku") => "優酷",
            (Self::ZhHant, "mgtv") => "芒果TV",

            (Self::Ja, "hongguo") => "紅果ショート動画",
            (Self::Ja, "tencent-video") => "Tencent Video",

            (Self::Ko, "hongguo") => "홍궈 숏드라마",
            _ => fallback,
        }
    }

    #[must_use]
    pub fn fmt_video_audit_badge(
        self,
        name: &str,
        ads_blocked: usize,
        ads_total: usize,
        playback_allowed: usize,
        playback_total: usize,
    ) -> String {
        if playback_allowed < playback_total {
            match self {
                Self::En => format!(
                    "{name} {ads_blocked}/{ads_total} · playback {playback_allowed}/{playback_total}"
                ),
                Self::ZhHans => format!(
                    "{name} {ads_blocked}/{ads_total} · 播放 {playback_allowed}/{playback_total}"
                ),
                Self::ZhHant => format!(
                    "{name} {ads_blocked}/{ads_total} · 播放 {playback_allowed}/{playback_total}"
                ),
                Self::Ja => format!(
                    "{name} {ads_blocked}/{ads_total} · 再生 {playback_allowed}/{playback_total}"
                ),
                Self::Ko => format!(
                    "{name} {ads_blocked}/{ads_total} · 재생 {playback_allowed}/{playback_total}"
                ),
            }
        } else {
            format!("{name} {ads_blocked}/{ads_total}")
        }
    }

    #[must_use]
    pub fn notice_video_audit_result(
        self,
        platforms_passed: usize,
        platforms_total: usize,
        ads_blocked: usize,
        ads_total: usize,
    ) -> String {
        match self {
            Self::En => format!(
                "Video shield test: {platforms_passed}/{platforms_total} platforms passed ({ads_blocked}/{ads_total} ads blocked)"
            ),
            Self::ZhHans => format!(
                "视频拦截实测完成：{platforms_passed}/{platforms_total} 平台通过（已拦截 {ads_blocked}/{ads_total} 个广告请求）"
            ),
            Self::ZhHant => format!(
                "影音封鎖實測完成：{platforms_passed}/{platforms_total} 平台通過（已封鎖 {ads_blocked}/{ads_total} 個廣告請求）"
            ),
            Self::Ja => format!(
                "動画広告テスト完了：{platforms_passed}/{platforms_total} 合格（広告 {ads_blocked}/{ads_total} 件遮断）"
            ),
            Self::Ko => format!(
                "동영상 차단 테스트 완료: {platforms_passed}/{platforms_total} 플랫폼 통과 (광고 {ads_blocked}/{ads_total}건 차단)"
            ),
        }
    }

    // -------------------------------------------------------------------------
    // Toast Actions, Background Alerts & Confirmation Dialogs
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn btn_undo(self) -> &'static str {
        match self {
            Self::En => "Undo",
            Self::ZhHans => "撤销",
            Self::ZhHant => "復原",
            Self::Ja => "元に戻す",
            Self::Ko => "실행 취소",
        }
    }

    #[must_use]
    pub const fn btn_refresh_action(self) -> &'static str {
        match self {
            Self::En => "Refresh",
            Self::ZhHans => "立即更新",
            Self::ZhHant => "立即更新",
            Self::Ja => "今すぐ更新",
            Self::Ko => "새로고침",
        }
    }

    #[must_use]
    pub const fn btn_retry(self) -> &'static str {
        match self {
            Self::En => "Retry",
            Self::ZhHans => "重试",
            Self::ZhHant => "重試",
            Self::Ja => "再試行",
            Self::Ko => "다시 시도",
        }
    }

    #[must_use]
    pub const fn btn_view(self) -> &'static str {
        match self {
            Self::En => "View",
            Self::ZhHans => "查看",
            Self::ZhHant => "檢視",
            Self::Ja => "表示",
            Self::Ko => "보기",
        }
    }

    #[must_use]
    pub const fn btn_reconnect(self) -> &'static str {
        match self {
            Self::En => "Reconnect",
            Self::ZhHans => "重新连接",
            Self::ZhHant => "重新連線",
            Self::Ja => "再接続",
            Self::Ko => "다시 연결",
        }
    }

    #[must_use]
    pub const fn btn_dismiss(self) -> &'static str {
        match self {
            Self::En => "Dismiss",
            Self::ZhHans => "关闭",
            Self::ZhHant => "關閉",
            Self::Ja => "閉じる",
            Self::Ko => "닫기",
        }
    }

    #[must_use]
    pub const fn btn_dismiss_toast(self) -> &'static str {
        match self {
            Self::En => "Dismiss notice",
            Self::ZhHans => "关闭提示",
            Self::ZhHant => "關閉提示",
            Self::Ja => "メッセージを閉じる",
            Self::Ko => "안내 닫기",
        }
    }

    #[must_use]
    pub const fn btn_copy_rules_fallback(self) -> &'static str {
        match self {
            Self::En => "Copy Rules",
            Self::ZhHans => "复制规则",
            Self::ZhHant => "複製規則",
            Self::Ja => "ルールをコピー",
            Self::Ko => "규칙 복사",
        }
    }

    #[must_use]
    pub const fn btn_cancel(self) -> &'static str {
        match self {
            Self::En => "Cancel",
            Self::ZhHans => "取消",
            Self::ZhHant => "取消",
            Self::Ja => "キャンセル",
            Self::Ko => "취소",
        }
    }

    #[must_use]
    pub const fn btn_reset_confirm(self) -> &'static str {
        match self {
            Self::En => "Reset",
            Self::ZhHans => "重置",
            Self::ZhHant => "重設",
            Self::Ja => "リセット",
            Self::Ko => "초기화",
        }
    }

    #[must_use]
    pub const fn btn_clear_confirm(self) -> &'static str {
        match self {
            Self::En => "Clear",
            Self::ZhHans => "清空",
            Self::ZhHant => "清除",
            Self::Ja => "消去",
            Self::Ko => "지우기",
        }
    }

    #[must_use]
    pub const fn toast_syncing_lists(self) -> &'static str {
        match self {
            Self::En => "Syncing filter lists…",
            Self::ZhHans => "正在同步过滤规则列表…",
            Self::ZhHant => "正在同步過濾規則清單…",
            Self::Ja => "フィルタリストを同期中…",
            Self::Ko => "필터 목록 동기화 중…",
        }
    }

    #[must_use]
    pub const fn toast_starting_proxy(self) -> &'static str {
        match self {
            Self::En => "Starting local DNS proxy…",
            Self::ZhHans => "正在启动本地 DNS 代理…",
            Self::ZhHant => "正在啟動本機 DNS 代理…",
            Self::Ja => "ローカル DNS プロキシを起動中…",
            Self::Ko => "로컬 DNS 프록시 시작 중…",
        }
    }

    #[must_use]
    pub fn toast_sub_added(self, name: &str) -> String {
        match self {
            Self::En => format!("Added {name}"),
            Self::ZhHans => format!("已添加 {name}"),
            Self::ZhHant => format!("已新增 {name}"),
            Self::Ja => format!("{name} を追加しました"),
            Self::Ko => format!("{name} 추가됨"),
        }
    }

    #[must_use]
    pub fn toast_sub_removed(self, name: &str) -> String {
        match self {
            Self::En => format!("Removed {name}"),
            Self::ZhHans => format!("已移除 {name}"),
            Self::ZhHant => format!("已移除 {name}"),
            Self::Ja => format!("{name} を削除しました"),
            Self::Ko => format!("{name} 삭제됨"),
        }
    }

    #[must_use]
    pub const fn toast_rule_restored(self) -> &'static str {
        match self {
            Self::En => "Rule restored",
            Self::ZhHans => "规则已恢复",
            Self::ZhHant => "規則已還原",
            Self::Ja => "ルールを復元しました",
            Self::Ko => "규칙이 복원되었습니다",
        }
    }

    #[must_use]
    pub const fn toast_sub_restored(self) -> &'static str {
        match self {
            Self::En => "Filter list restored",
            Self::ZhHans => "规则列表已恢复",
            Self::ZhHant => "規則清單已還原",
            Self::Ja => "リストを復元しました",
            Self::Ko => "목록이 복원되었습니다",
        }
    }

    #[must_use]
    pub const fn toast_bypass_restored(self) -> &'static str {
        match self {
            Self::En => "App restored to bypass list",
            Self::ZhHans => "应用已恢复到绕过列表",
            Self::ZhHant => "應用程式已還原至繞過清單",
            Self::Ja => "アプリを除外リストに戻しました",
            Self::Ko => "앱이 예외 목록으로 복원되었습니다",
        }
    }

    #[must_use]
    pub fn toast_allowlisted(self, domain: &str) -> String {
        match self {
            Self::En => format!("Allowlisted {domain}"),
            Self::ZhHans => format!("已将 {domain} 加入白名单"),
            Self::ZhHant => format!("已將 {domain} 加入白名單"),
            Self::Ja => format!("{domain} を許可しました"),
            Self::Ko => format!("{domain} 허용됨"),
        }
    }

    #[must_use]
    pub fn toast_blocklisted(self, domain: &str) -> String {
        match self {
            Self::En => format!("Blocked {domain}"),
            Self::ZhHans => format!("已拦截 {domain}"),
            Self::ZhHant => format!("已封鎖 {domain}"),
            Self::Ja => format!("{domain} をブロックしました"),
            Self::Ko => format!("{domain} 차단됨"),
        }
    }

    #[must_use]
    pub const fn toast_changes_reverted(self) -> &'static str {
        match self {
            Self::En => "Rule change undone",
            Self::ZhHans => "已撤销规则更改",
            Self::ZhHant => "已復原規則變更",
            Self::Ja => "変更を取り消しました",
            Self::Ko => "규칙 변경을 취소했습니다",
        }
    }

    #[must_use]
    pub const fn notif_vpn_rejected_title(self) -> &'static str {
        match self {
            Self::En => "VPN permission needed",
            Self::ZhHans => "需要 VPN 权限",
            Self::ZhHant => "需要 VPN 權限",
            Self::Ja => "VPN 権限が必要です",
            Self::Ko => "VPN 권한 필요",
        }
    }

    #[must_use]
    pub const fn notif_vpn_disconnected_title(self) -> &'static str {
        match self {
            Self::En => "Protection disconnected",
            Self::ZhHans => "广告防护已断开",
            Self::ZhHant => "廣告防護已中斷",
            Self::Ja => "保護が切断されました",
            Self::Ko => "보호 연결 끊김",
        }
    }

    #[must_use]
    pub const fn notif_vpn_disconnected_body(self) -> &'static str {
        match self {
            Self::En => "The local VPN tunnel stopped unexpectedly. Reconnect to resume filtering.",
            Self::ZhHans => "本地 VPN 隧道意外停止，请重新连接以恢复过滤。",
            Self::ZhHant => "本機 VPN 通道意外停止，請重新連線以恢復過濾。",
            Self::Ja => "ローカル VPN トンネルが予期せず停止しました。再接続してください。",
            Self::Ko => "로컬 VPN 터널이 예기치 않게 중지되었습니다. 다시 연결하세요.",
        }
    }

    #[must_use]
    pub const fn notif_sync_issue_title(self) -> &'static str {
        match self {
            Self::En => "Filter list sync issue",
            Self::ZhHans => "规则列表同步异常",
            Self::ZhHant => "規則清單同步異常",
            Self::Ja => "フィルタ同期の問題",
            Self::Ko => "필터 목록 동기화 문제",
        }
    }

    #[must_use]
    pub const fn notif_sync_done_title(self) -> &'static str {
        match self {
            Self::En => "Filter lists updated",
            Self::ZhHans => "规则列表已更新",
            Self::ZhHant => "規則清單已更新",
            Self::Ja => "フィルタリストを更新しました",
            Self::Ko => "필터 목록 업데이트됨",
        }
    }

    #[must_use]
    pub const fn notif_upstream_error_title(self) -> &'static str {
        match self {
            Self::En => "Upstream DNS failing",
            Self::ZhHans => "上游 DNS 解析失败",
            Self::ZhHant => "上游 DNS 解析失敗",
            Self::Ja => "アップストリーム DNS エラー",
            Self::Ko => "업스트림 DNS 오류",
        }
    }

    #[must_use]
    pub fn notif_upstream_error_body(self, domain: &str) -> String {
        match self {
            Self::En => format!("Recent lookups (including {domain}) failed. Check your network or DNS preset."),
            Self::ZhHans => format!("近期多次解析失败（含 {domain}），请检查网络或切换上游 DNS。"),
            Self::ZhHant => format!("近期多次解析失敗（含 {domain}），請檢查網路或切換上游 DNS。"),
            Self::Ja => format!("{domain} などの DNS 解決に失敗しています。接続や設定を確認してください。"),
            Self::Ko => format!("{domain} 등 최근 DNS 조회가 실패했습니다. 네트워크 또는 DNS 설정을 확인하세요."),
        }
    }

    #[must_use]
    pub const fn dialog_reset_title(self) -> &'static str {
        match self {
            Self::En => "Reset all settings?",
            Self::ZhHans => "恢复默认设置？",
            Self::ZhHant => "還原預設設定？",
            Self::Ja => "初期設定に戻しますか？",
            Self::Ko => "모든 설정을 초기화할까요?",
        }
    }

    #[must_use]
    pub const fn dialog_reset_desc(self) -> &'static str {
        match self {
            Self::En => "This clears custom rules, added filter lists, bypass apps, and theme preferences.",
            Self::ZhHans => "将清除自定义规则、添加的规则列表、绕过应用及外观设置，且无法撤销。",
            Self::ZhHant => "將清除自訂規則、新增的規則清單、繞過應用程式與外觀設定，且無法復原。",
            Self::Ja => "カスタムルール、追加リスト、除外アプリ、外観設定がすべて初期化されます。",
            Self::Ko => "사용자 규칙, 추가된 필터 목록, 예외 앱 및 테마 설정이 모두 지워집니다.",
        }
    }

    #[must_use]
    pub const fn dialog_clear_log_title(self) -> &'static str {
        match self {
            Self::En => "Clear query log?",
            Self::ZhHans => "清空查询日志？",
            Self::ZhHant => "清除查詢日誌？",
            Self::Ja => "クエリログを消去しますか？",
            Self::Ko => "쿼리 기록을 지울까요?",
        }
    }

    #[must_use]
    pub const fn dialog_clear_log_desc(self) -> &'static str {
        match self {
            Self::En => "This removes all recorded DNS queries and session traffic counters.",
            Self::ZhHans => "将清除本次会话的所有 DNS 查询记录和拦截统计计数。",
            Self::ZhHant => "將清除本次工作階段的所有 DNS 查詢紀錄與攔截統計計數。",
            Self::Ja => "記録された DNS クエリ履歴とセッション統計がすべて消去されます。",
            Self::Ko => "기록된 모든 DNS 쿼리 내역과 세션 통계가 삭제됩니다.",
        }
    }

    // -------------------------------------------------------------------------
    // Software Updates (GitHub Releases)
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn menu_check_updates(self) -> &'static str {
        match self {
            Self::En => "Check for Updates…",
            Self::ZhHans => "检查版本更新…",
            Self::ZhHant => "檢查版本更新…",
            Self::Ja => "アップデートを確認…",
            Self::Ko => "업데이트 확인…",
        }
    }

    #[must_use]
    pub const fn updates_card_title(self) -> &'static str {
        match self {
            Self::En => "Software updates",
            Self::ZhHans => "软件版本更新",
            Self::ZhHant => "軟體版本更新",
            Self::Ja => "ソフトウェアアップデート",
            Self::Ko => "소프트웨어 업데이트",
        }
    }

    #[must_use]
    pub fn fmt_updates_card_desc(self, version: &str, repo: &str) -> String {
        match self {
            Self::En => format!("Version v{version} · Auto-updates via GitHub Releases ({repo})"),
            Self::ZhHans => format!("当前版本 v{version} · 支持通过 GitHub Releases ({repo}) 检查与更新"),
            Self::ZhHant => format!("目前版本 v{version} · 支援透過 GitHub Releases ({repo}) 檢查與更新"),
            Self::Ja => format!("バージョン v{version} · GitHub Releases ({repo}) から自動更新"),
            Self::Ko => format!("버전 v{version} · GitHub Releases ({repo}) 자동 업데이트 지원"),
        }
    }

    #[must_use]
    pub const fn btn_check_updates(self) -> &'static str {
        match self {
            Self::En => "Check for Updates",
            Self::ZhHans => "检查更新",
            Self::ZhHant => "檢查更新",
            Self::Ja => "更新を確認",
            Self::Ko => "업데이트 확인",
        }
    }

    #[must_use]
    pub const fn btn_checking_updates(self) -> &'static str {
        match self {
            Self::En => "Checking…",
            Self::ZhHans => "检查中…",
            Self::ZhHant => "檢查中…",
            Self::Ja => "確認中…",
            Self::Ko => "확인 중…",
        }
    }

    #[must_use]
    pub const fn btn_github_releases(self) -> &'static str {
        match self {
            Self::En => "GitHub Releases",
            Self::ZhHans => "GitHub 发布页",
            Self::ZhHant => "GitHub 發佈頁",
            Self::Ja => "GitHub リリース",
            Self::Ko => "GitHub 릴리스",
        }
    }

    #[must_use]
    pub const fn btn_download_update(self) -> &'static str {
        match self {
            Self::En => "Download",
            Self::ZhHans => "前往下载",
            Self::ZhHant => "前往下載",
            Self::Ja => "ダウンロード",
            Self::Ko => "다운로드",
        }
    }

    #[must_use]
    pub const fn toast_checking_updates(self) -> &'static str {
        match self {
            Self::En => "Checking GitHub Releases for updates…",
            Self::ZhHans => "正在从 GitHub Releases 检查更新…",
            Self::ZhHant => "正在從 GitHub Releases 檢查更新…",
            Self::Ja => "GitHub Releases の更新を確認しています…",
            Self::Ko => "GitHub Releases에서 업데이트를 확인하는 중…",
        }
    }

    #[must_use]
    pub fn fmt_toast_update_available(self, version: &str) -> String {
        match self {
            Self::En => format!("AdShield v{version} is available on GitHub"),
            Self::ZhHans => format!("发现新版本 AdShield v{version}"),
            Self::ZhHant => format!("發現新版本 AdShield v{version}"),
            Self::Ja => format!("新バージョン AdShield v{version} が利用可能です"),
            Self::Ko => format!("새 버전 AdShield v{version}을(를) 사용할 수 있습니다"),
        }
    }

    #[must_use]
    pub fn fmt_toast_up_to_date(self, version: &str) -> String {
        match self {
            Self::En => format!("AdShield v{version} is up to date"),
            Self::ZhHans => format!("当前已是最新版本 (v{version})"),
            Self::ZhHant => format!("目前已是最新版本 (v{version})"),
            Self::Ja => format!("AdShield v{version} は最新です"),
            Self::Ko => format!("AdShield v{version}이(가) 최신 버전입니다"),
        }
    }

    #[must_use]
    pub const fn toast_update_check_failed(self) -> &'static str {
        match self {
            Self::En => "Could not reach GitHub Releases",
            Self::ZhHans => "检查 GitHub 更新失败，请稍后重试",
            Self::ZhHant => "檢查 GitHub 更新失敗，請稍後再試",
            Self::Ja => "GitHub Releases に接続できませんでした",
            Self::Ko => "GitHub Releases에 연결할 수 없습니다",
        }
    }

    // -------------------------------------------------------------------------
    // Mobile Lock-Screen / Notification-Shade Status ("负屏显示") & Silent Background Guide
    // -------------------------------------------------------------------------

    #[must_use]
    pub fn mobile_status_notif_title(self, active: bool, upstream_name: &str) -> String {
        match (self, active) {
            (Self::En, true) => format!("AdShield · Active ({upstream_name})"),
            (Self::En, false) => "AdShield · Paused".to_owned(),
            (Self::ZhHans, true) => format!("AdShield · 防护运行中 ({upstream_name})"),
            (Self::ZhHans, false) => "AdShield · 防护已暂停".to_owned(),
            (Self::ZhHant, true) => format!("AdShield · 防護執行中 ({upstream_name})"),
            (Self::ZhHant, false) => "AdShield · 防護已暫停".to_owned(),
            (Self::Ja, true) => format!("AdShield · 保護中 ({upstream_name})"),
            (Self::Ja, false) => "AdShield · 一時停止中".to_owned(),
            (Self::Ko, true) => format!("AdShield · 보호 실행 중 ({upstream_name})"),
            (Self::Ko, false) => "AdShield · 보호 일시정지".to_owned(),
        }
    }

    #[must_use]
    pub fn fmt_mobile_status_notif_body(
        self,
        blocked: u64,
        saved_bytes: &str,
        rules_count: &str,
    ) -> String {
        match self {
            Self::En => format!("{blocked} blocked · {saved_bytes} saved · {rules_count} rules"),
            Self::ZhHans => {
                format!("已拦截 {blocked} 次 · 节省 {saved_bytes} · {rules_count} 条规则生效")
            }
            Self::ZhHant => {
                format!("已封鎖 {blocked} 次 · 節省 {saved_bytes} · {rules_count} 條規則生效")
            }
            Self::Ja => format!("{blocked} 件ブロック · {saved_bytes} 節約 · {rules_count} ルール"),
            Self::Ko => format!("{blocked}건 차단 · {saved_bytes} 절약 · 규칙 {rules_count}개"),
        }
    }

    #[must_use]
    pub const fn android_status_channel_name(self) -> &'static str {
        match self {
            Self::En => "Live Protection Status",
            Self::ZhHans => "常驻防护状态显示",
            Self::ZhHant => "常駐防護狀態顯示",
            Self::Ja => "保護ステータス常駐表示",
            Self::Ko => "실시간 보호 상태 표시",
        }
    }

    #[must_use]
    pub const fn android_status_channel_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Silent ongoing notification showing blocked ads and saved data on the lock screen."
            }
            Self::ZhHans => "在通知栏与锁屏负屏静默展示拦截状态与省流统计，降低系统清理后台风险。",
            Self::ZhHant => "在通知列與鎖定畫面靜默顯示封鎖狀態與省流統計，降低系統清理背景風險。",
            Self::Ja => "ロック画面と通知シェードにブロック統計をサイレント表示します。",
            Self::Ko => "잠금 화면 및 알림창에 차단 통계를 무음으로 상시 표시합니다.",
        }
    }

    #[must_use]
    pub const fn mobile_bg_guide_title(self) -> &'static str {
        match self {
            Self::En => "Background & lock-screen setup",
            Self::ZhHans => "后台静默运行与负屏显示引导",
            Self::ZhHant => "背景靜默執行與鎖屏顯示引導",
            Self::Ja => "バックグラウンド保護とロック画面表示",
            Self::Ko => "백그라운드 실행 및 잠금 화면 표시 안내",
        }
    }

    #[must_use]
    pub const fn mobile_bg_guide_intro(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Keep AdShield running silently in the background with a live lock-screen status card and unrestricted battery policy."
            }
            (Self::En, true) => {
                "Keep AdShield protecting silently when locked or switched away using Lock-Screen status, On-Demand DNS, and Background Refresh."
            }
            (Self::ZhHans, false) => {
                "开启常驻状态栏与电池无限制策略，切后台或锁屏后持续静默拦截广告，防止系统误杀。"
            }
            (Self::ZhHans, true) => {
                "开启锁屏状态通知并搭配系统级加密 DNS / Safari 拦截，锁屏或切换应用后持续静默防护。"
            }
            (Self::ZhHant, false) => {
                "開啟常駐狀態列與電池無限制策略，切至背景或鎖屏後持續靜默封鎖廣告，避免系統清理。"
            }
            (Self::ZhHant, true) => {
                "開啟鎖屏狀態通知並搭配系統級加密 DNS / Safari 封鎖，鎖屏或切換應用後持續靜默防護。"
            }
            (Self::Ja, false) => {
                "常駐ステータス通知とバッテリー制限解除を設定すると、バックグラウンドやロック中も静かに広告をブロックし続けます。"
            }
            (Self::Ja, true) => {
                "ロック画面ステータス通知と暗号化 DNS プロファイル・Safari 拡張で、バックグラウンドでも静かに保護を維持します。"
            }
            (Self::Ko, false) => {
                "상시 상태 표시 알림과 배터리 제한 해제를 설정하면 백그라운드와 잠금 상태에서도 조용히 광고를 차단합니다."
            }
            (Self::Ko, true) => {
                "잠금 화면 상태 표시와 암호화 DNS 프로필·Safari 확장을 함께 사용하면 백그라운드에서도 조용히 보호가 유지됩니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_bg_badge_ready(self) -> &'static str {
        match self {
            Self::En => "Ready",
            Self::ZhHans => "已就绪",
            Self::ZhHant => "已就緒",
            Self::Ja => "準備完了",
            Self::Ko => "준비 완료",
        }
    }

    #[must_use]
    pub const fn mobile_bg_badge_setup(self) -> &'static str {
        match self {
            Self::En => "Recommended",
            Self::ZhHans => "建议配置",
            Self::ZhHant => "建議設定",
            Self::Ja => "設定推奨",
            Self::Ko => "설정 권장",
        }
    }

    #[must_use]
    pub const fn mobile_bg_badge_granted(self) -> &'static str {
        match self {
            Self::En => "Enabled",
            Self::ZhHans => "已开启",
            Self::ZhHant => "已開啟",
            Self::Ja => "有効",
            Self::Ko => "활성",
        }
    }

    #[must_use]
    pub const fn mobile_bg_badge_denied(self) -> &'static str {
        match self {
            Self::En => "Blocked",
            Self::ZhHans => "未授权",
            Self::ZhHant => "未授權",
            Self::Ja => "未許可",
            Self::Ko => "거부됨",
        }
    }

    #[must_use]
    pub const fn mobile_bg_badge_pending(self) -> &'static str {
        match self {
            Self::En => "Action needed",
            Self::ZhHans => "待授权",
            Self::ZhHant => "待授權",
            Self::Ja => "要設定",
            Self::Ko => "설정 필요",
        }
    }

    #[must_use]
    pub const fn mobile_step_notif_title(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => "Lock-screen & shade status",
            (Self::En, true) => "Lock-screen & Notification Center status",
            (Self::ZhHans, false) => "通知栏与锁屏负屏显示",
            (Self::ZhHans, true) => "锁屏与通知中心负屏显示",
            (Self::ZhHant, false) => "通知列與鎖屏顯示",
            (Self::ZhHant, true) => "鎖定畫面與通知中心顯示",
            (Self::Ja, false) => "通知バー・ロック画面の常駐表示",
            (Self::Ja, true) => "ロック画面・通知センター表示",
            (Self::Ko, false) => "알림창·잠금 화면 상시 표시",
            (Self::Ko, true) => "잠금 화면·알림 센터 상태 표시",
        }
    }

    #[must_use]
    pub const fn mobile_step_notif_desc(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Shows silent live blocked counts & saved traffic in the shade and keeps Android from killing the background shield."
            }
            (Self::En, true) => {
                "Silently displays live shield status & blocked stats on the Lock Screen and Notification Center with zero sound."
            }
            (Self::ZhHans, false) => {
                "在下拉通知栏与锁屏静默显示拦截统计与省流数据，同时显著降低后台被清理概率。"
            }
            (Self::ZhHans, true) => {
                "在锁屏与通知中心静默展示防护状态与拦截统计，不发声、不弹窗打扰。"
            }
            (Self::ZhHant, false) => {
                "在下拉通知列與鎖屏靜默顯示封鎖統計與省流數據，同時顯著降低背景被清理機率。"
            }
            (Self::ZhHant, true) => {
                "在鎖定畫面與通知中心靜默顯示防護狀態與封鎖統計，不發聲、不彈窗打擾。"
            }
            (Self::Ja, false) => {
                "通知シェードとロック画面にブロック件数を静かに常駐表示し、バックグラウンド終了を防ぎます。"
            }
            (Self::Ja, true) => {
                "ロック画面と通知センターに保護状態とブロック統計を無音で表示します。"
            }
            (Self::Ko, false) => {
                "알림창과 잠금 화면에 차단 통계를 무음 상시 표시하여 백그라운드 종료를 방지합니다."
            }
            (Self::Ko, true) => {
                "잠금 화면과 알림 센터에 보호 상태와 차단 통계를 소리 없이 표시합니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_step_battery_title(self) -> &'static str {
        match self {
            Self::En => "Unrestricted battery (silent keep-alive)",
            Self::ZhHans => "忽略电池优化（后台静默保活）",
            Self::ZhHant => "忽略電池最佳化（背景靜默保活）",
            Self::Ja => "バッテリー最適化を除外（常駐保護）",
            Self::Ko => "배터리 최적화 제외 (백그라운드 유지)",
        }
    }

    #[must_use]
    pub const fn mobile_step_battery_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Set battery usage to Unrestricted and lock AdShield in Recents (Xiaomi, Huawei, OPPO, vivo) so filtering never drops."
            }
            Self::ZhHans => {
                "允许后台无限制运行；小米/华为/OPPO/vivo 建议同时开启自启动并在多任务卡片下拉加锁。"
            }
            Self::ZhHant => {
                "允許背景無限制執行；小米/華為/OPPO/vivo 建議同時開啟自啟動並在多工卡片下拉鎖定。"
            }
            Self::Ja => {
                "バッテリー設定を「制限なし」にし、最近使ったアプリ画面で AdShield をロックしてください。"
            }
            Self::Ko => {
                "배터리 사용을 '제한 없음'으로 설정하고 최근 앱 화면에서 AdShield를 잠금 고정하세요."
            }
        }
    }

    #[must_use]
    pub const fn mobile_step_ios_silent_title(self) -> &'static str {
        match self {
            Self::En => "System-level silent DNS & Safari shield",
            Self::ZhHans => "系统级静默防护（加密 DNS + Safari）",
            Self::ZhHant => "系統級靜默防護（加密 DNS + Safari）",
            Self::Ja => "システムレベルのサイレント保護（暗号化 DNS + Safari）",
            Self::Ko => "시스템 수준 무음 보호 (암호화 DNS + Safari)",
        }
    }

    #[must_use]
    pub const fn mobile_step_ios_silent_desc(self) -> &'static str {
        match self {
            Self::En => {
                "iOS suspends normal background apps. Install AdShield's .mobileconfig DNS profile or enable Safari blocker for 24/7 zero-battery silent filtering."
            }
            Self::ZhHans => {
                "iOS 会自动挂起普通后台应用。安装 .mobileconfig 加密 DNS 描述文件并启用 Safari 拦截器，锁屏后也能 24 小时零耗电静默去广告。"
            }
            Self::ZhHant => {
                "iOS 會自動暫停一般背景應用。安裝 .mobileconfig 加密 DNS 描述檔並啟用 Safari 封鎖器，鎖屏後也能 24 小時零耗電靜默去廣告。"
            }
            Self::Ja => {
                "iOS は通常のバックグラウンドアプリを一時停止します。.mobileconfig 暗号化 DNS や Safari 拡張で常時サイレント保護できます。"
            }
            Self::Ko => {
                "iOS는 일반 백그라운드 앱을 일시 중지합니다. .mobileconfig 암호화 DNS와 Safari 확장을 설정하면 24시간 무음 차단이 유지됩니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_step_settings_title(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => "App info & auto-start check",
            (Self::En, true) => "Background App Refresh & notifications",
            (Self::ZhHans, false) => "应用信息与自启动权限",
            (Self::ZhHans, true) => "后台 App 刷新与系统通知",
            (Self::ZhHant, false) => "應用程式資訊與自啟動權限",
            (Self::ZhHant, true) => "背景 App 重新整理與系統通知",
            (Self::Ja, false) => "アプリ情報・自動起動の確認",
            (Self::Ja, true) => "App のバックグラウンド更新と通知",
            (Self::Ko, false) => "앱 정보 및 자동 실행 확인",
            (Self::Ko, true) => "백그라운드 앱 새로 고침 및 알림",
        }
    }

    #[must_use]
    pub const fn mobile_step_settings_desc(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Jump directly to Android App Info to verify notification channels, auto-start, and background activity."
            }
            (Self::En, true) => {
                "Open iOS Settings → AdShield and ensure Notifications and Background App Refresh stay enabled."
            }
            (Self::ZhHans, false) => {
                "直达系统「应用信息」，快速确认通知权限、后台高耗电与开机自启动均已放行。"
            }
            (Self::ZhHans, true) => {
                "直达「系统设置 → AdShield」，确认开启「通知（含锁屏）」与「后台 App 刷新」。"
            }
            (Self::ZhHant, false) => {
                "直達系統「應用程式資訊」，快速確認通知權限、背景高耗電與開機自啟動均已放行。"
            }
            (Self::ZhHant, true) => {
                "直達「系統設定 → AdShield」，確認開啟「通知（含鎖屏）」與「背景 App 重新整理」。"
            }
            (Self::Ja, false) => {
                "Android のアプリ情報画面を開き、通知・自動起動・バックグラウンド許可を確認します。"
            }
            (Self::Ja, true) => {
                "iOS の「設定 → AdShield」を開き、通知とバックグラウンド更新がオンか確認します。"
            }
            (Self::Ko, false) => {
                "Android 앱 정보 화면으로 이동해 알림, 자동 실행 및 백그라운드 권한을 확인합니다."
            }
            (Self::Ko, true) => {
                "iOS 설정 → AdShield에서 알림(잠금 화면 포함)과 백그라운드 앱 새로 고침을 켜세요."
            }
        }
    }

    #[must_use]
    pub const fn mobile_bg_card_title(self) -> &'static str {
        match self {
            Self::En => "Background & lock-screen status",
            Self::ZhHans => "后台静默运行与负屏显示",
            Self::ZhHant => "背景靜默執行與鎖屏顯示",
            Self::Ja => "バックグラウンド保護と常駐表示",
            Self::Ko => "백그라운드 실행 및 상태 표시",
        }
    }

    #[must_use]
    pub const fn mobile_toggle_status_notif_title(self) -> &'static str {
        match self {
            Self::En => "Persistent lock-screen & shade status",
            Self::ZhHans => "通知栏与锁屏（负屏）常驻显示",
            Self::ZhHant => "通知列與鎖定畫面常駐顯示",
            Self::Ja => "通知バー・ロック画面のステータス表示",
            Self::Ko => "알림창·잠금 화면 상태 상시 표시",
        }
    }

    #[must_use]
    pub const fn mobile_toggle_status_notif_desc(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Pin a silent low-priority status card in the notification shade & lock screen showing live blocks."
            }
            (Self::En, true) => {
                "Display a silent shield summary in Notification Center & Lock Screen when AdShield runs in the background."
            }
            (Self::ZhHans, false) => {
                "在通知栏与锁屏静默常驻显示实时拦截次数与省流数据，不响铃、不震动。"
            }
            (Self::ZhHans, true) => {
                "退到后台或锁屏时在通知中心与锁屏静默展示实时拦截状态，不打扰使用。"
            }
            (Self::ZhHant, false) => {
                "在通知列與鎖屏靜默常駐顯示即時封鎖次數與省流數據，不響鈴、不震動。"
            }
            (Self::ZhHant, true) => {
                "退至背景或鎖屏時在通知中心與鎖定畫面靜默顯示即時封鎖狀態，不打擾使用。"
            }
            (Self::Ja, false) => {
                "通知シェードとロック画面にリアルタイム統計をサイレント常駐表示します。"
            }
            (Self::Ja, true) => {
                "バックグラウンド移行時にロック画面・通知センターへ保護状態を無音表示します。"
            }
            (Self::Ko, false) => {
                "알림창과 잠금 화면에 실시간 차단 통계를 소리·진동 없이 상시 고정합니다."
            }
            (Self::Ko, true) => {
                "백그라운드 전환 시 잠금 화면과 알림 센터에 보호 상태를 무음 표시합니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_toggle_silent_bg_title(self) -> &'static str {
        match self {
            Self::En => "Silent background protection",
            Self::ZhHans => "后台静默运行保活",
            Self::ZhHant => "背景靜默執行保活",
            Self::Ja => "サイレントバックグラウンド保護",
            Self::Ko => "백그라운드 무음 실행 유지",
        }
    }

    #[must_use]
    pub const fn mobile_toggle_silent_bg_desc(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Pause UI animations when backgrounded while keeping local DNS filtering and ongoing service alive."
            }
            (Self::En, true) => {
                "Enable VPN On-Demand auto-reconnect and zero-polling background mode so protection survives screen lock."
            }
            (Self::ZhHans, false) => {
                "退回后台后自动暂停界面渲染以省电，同时保持本地过滤通道与常驻状态稳定运行。"
            }
            (Self::ZhHans, true) => {
                "开启按需重连与低功耗后台静默模式，锁屏与切网时自动维持广告拦截不断线。"
            }
            (Self::ZhHant, false) => {
                "退回背景後自動暫停介面渲染以省電，同時維持本機過濾通道與常駐狀態穩定執行。"
            }
            (Self::ZhHant, true) => {
                "開啟按需重連與低功耗背景靜默模式，鎖屏與切網時自動維持廣告封鎖不斷線。"
            }
            (Self::Ja, false) => {
                "バックグラウンド時は UI 描画を停止して省電力化し、フィルタと常駐サービスを維持します。"
            }
            (Self::Ja, true) => {
                "オンデマンド自動再接続と省電力バックグラウンド動作を有効にし、ロック中も保護を維持します。"
            }
            (Self::Ko, false) => {
                "백그라운드 전환 시 UI 렌더링을 멈춰 배터리를 절약하면서 필터링과 상시 서비스를 유지합니다."
            }
            (Self::Ko, true) => {
                "온디맨드 자동 재연결 및 저전력 백그라운드 모드로 화면 잠금 중에도 차단을 유지합니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_oem_keepalive_tip(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Keep-alive & VPN tip: On Xiaomi/HyperOS, Huawei/HarmonyOS, OPPO/ColorOS, or vivo/OriginOS, set Battery to Unrestricted, allow Auto-start, lock AdShield in Recents, and turn off Android Private DNS if set to a custom provider."
            }
            (Self::En, true) => {
                "Background tip: For rock-solid 24/7 silent filtering on iPhone/iPad even if iOS suspends apps, install the .mobileconfig encrypted DNS profile in Filters → Export and enable Safari Content Blocker."
            }
            (Self::ZhHans, false) => {
                "保活与拦截提示：小米/HyperOS、华为/HarmonyOS、OPPO/ColorOS、vivo/OriginOS 请将「省电策略」设为「无限制」、开启「自启动」并在多任务下拉锁定卡片；如开启了自定义「私人 DNS」，请设为「关闭」以免绕过本机 VPN 广告拦截。"
            }
            (Self::ZhHans, true) => {
                "静默提示：iPhone/iPad 建议前往「规则 → 导出」安装 .mobileconfig 加密 DNS 描述文件并在系统设置启用 Safari 拦截器，即使划掉后台也能持续静默拦截。"
            }
            (Self::ZhHant, false) => {
                "保活與封鎖提示：小米/HyperOS、華為/HarmonyOS、OPPO/ColorOS、vivo/OriginOS 請將「省電策略」設為「無限制」、開啟「自啟動」並在多工介面鎖定卡片；若啟用了自訂「私人 DNS」，請設為「關閉」以免繞過本機 VPN 封鎖。"
            }
            (Self::ZhHant, true) => {
                "靜默提示：iPhone/iPad 建議前往「規則 → 匯出」安裝 .mobileconfig 加密 DNS 描述檔並在系統設定啟用 Safari 封鎖器，即使滑掉背景也能持續靜默封鎖。"
            }
            (Self::Ja, false) => {
                "ヒント：Xiaomi・Huawei・OPPO・vivo 端末ではバッテリーを「制限なし」、自動起動を許可し、タスク一覧でロックしてください。カスタム「プライベート DNS」が有効な場合はオフにすると確実に広告を遮断できます。"
            }
            (Self::Ja, true) => {
                "ヒント：iPhone/iPad では「フィルタ → エクスポート」から .mobileconfig 暗号化 DNS を導入し Safari 拡張を有効にすると、常時サイレント保護が安定します。"
            }
            (Self::Ko, false) => {
                "유지 및 차단 팁: 샤오미·화웨이·OPPO·vivo 기기에서는 배터리를 '제한 없음'으로 설정하고 자동 실행 허용 및 최근 앱 잠금을 켜세요. 사용자 지정 '프라이빗 DNS'가 켜져 있다면 꺼야 로컬 VPN 광고 차단이 우회되지 않습니다."
            }
            (Self::Ko, true) => {
                "팁: iPhone/iPad에서는 '필터 → 내보내기'에서 .mobileconfig 암호화 DNS 프로필을 설치하고 Safari 차단기를 켜면 백그라운드에서도 안정적으로 차단됩니다."
            }
        }
    }

    #[must_use]
    pub const fn btn_authorize_now(self) -> &'static str {
        match self {
            Self::En => "Enable",
            Self::ZhHans => "一键授权",
            Self::ZhHant => "一鍵授權",
            Self::Ja => "許可する",
            Self::Ko => "권한 허용",
        }
    }

    #[must_use]
    pub const fn btn_go_configure(self) -> &'static str {
        match self {
            Self::En => "Configure",
            Self::ZhHans => "去设置",
            Self::ZhHant => "去設定",
            Self::Ja => "設定へ",
            Self::Ko => "설정하기",
        }
    }

    #[must_use]
    pub const fn btn_app_settings(self) -> &'static str {
        match self {
            Self::En => "App Settings",
            Self::ZhHans => "系统设置",
            Self::ZhHant => "系統設定",
            Self::Ja => "システム設定",
            Self::Ko => "시스템 설정",
        }
    }

    #[must_use]
    pub const fn btn_battery_whitelist(self) -> &'static str {
        match self {
            Self::En => "Battery Whitelist",
            Self::ZhHans => "忽略电池优化",
            Self::ZhHant => "忽略電池最佳化",
            Self::Ja => "バッテリー除外",
            Self::Ko => "배터리 최적화 제외",
        }
    }

    #[must_use]
    pub const fn btn_hide_guide(self) -> &'static str {
        match self {
            Self::En => "Hide",
            Self::ZhHans => "收起",
            Self::ZhHant => "收起",
            Self::Ja => "閉じる",
            Self::Ko => "접기",
        }
    }

    #[must_use]
    pub const fn btn_reopen_guide(self) -> &'static str {
        match self {
            Self::En => "Show Setup Guide",
            Self::ZhHans => "查看后台引导",
            Self::ZhHant => "檢視背景引導",
            Self::Ja => "設定ガイドを表示",
            Self::Ko => "백그라운드 안내 보기",
        }
    }

    #[must_use]
    pub const fn btn_sync_status_now(self) -> &'static str {
        match self {
            Self::En => "Refresh",
            Self::ZhHans => "刷新显示",
            Self::ZhHant => "重新整理",
            Self::Ja => "表示更新",
            Self::Ko => "상태 갱신",
        }
    }

    #[must_use]
    pub const fn toast_status_notif_enabled(self) -> &'static str {
        match self {
            Self::En => "Lock-screen & notification-shade status enabled",
            Self::ZhHans => "已开启通知栏与锁屏（负屏）常驻状态显示",
            Self::ZhHant => "已開啟通知列與鎖定畫面常駐狀態顯示",
            Self::Ja => "通知バー・ロック画面の常駐ステータスを有効にしました",
            Self::Ko => "알림창·잠금 화면 상시 상태 표시가 활성화되었습니다",
        }
    }

    #[must_use]
    pub const fn toast_notif_permission_denied(self) -> &'static str {
        match self {
            Self::En => "Please allow Notifications in System Settings to show lock-screen status",
            Self::ZhHans => "请在系统设置中允许通知权限，以开启锁屏与通知栏显示",
            Self::ZhHant => "請在系統設定中允許通知權限，以開啟鎖屏與通知列顯示",
            Self::Ja => "システム設定で通知を許可するとロック画面に表示されます",
            Self::Ko => "잠금 화면 상태 표시를 위해 시스템 설정에서 알림을 허용해 주세요",
        }
    }

    #[must_use]
    pub const fn toast_notif_open_settings_hint(self) -> &'static str {
        match self {
            Self::En => "Open System Settings → Notifications to allow AdShield status cards",
            Self::ZhHans => "请前往系统设置 → 通知，允许 AdShield 显示常驻状态",
            Self::ZhHant => "請前往系統設定 → 通知，允許 AdShield 顯示常駐狀態",
            Self::Ja => "システム設定 → 通知から AdShield のステータス通知を許可してください",
            Self::Ko => "시스템 설정 → 알림에서 AdShield 상태 표시를 허용해 주세요",
        }
    }

    #[must_use]
    pub const fn toast_android_battery_guide(self) -> &'static str {
        match self {
            Self::En => "Set Battery to Unrestricted and lock AdShield in Recents",
            Self::ZhHans => "请在电池策略中选择「无限制」，并在多任务界面锁定 AdShield",
            Self::ZhHant => "請在電池策略中選擇「無限制」，並在多工介面鎖定 AdShield",
            Self::Ja => "バッテリー設定を「制限なし」にし、タスク一覧でロックしてください",
            Self::Ko => "배터리 설정을 '제한 없음'으로 바꾸고 최근 앱에서 잠금 고정하세요",
        }
    }

    #[must_use]
    pub const fn toast_mobile_settings_hint(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => "Open Android Settings → Apps → AdShield to adjust permissions",
            (Self::En, true) => "Open iOS Settings → AdShield to enable Notifications & Background Refresh",
            (Self::ZhHans, false) => "请前往手机「设置 → 应用 → AdShield」调整通知与电池策略",
            (Self::ZhHans, true) => "请前往 iPhone「设置 → AdShield」开启通知与后台 App 刷新",
            (Self::ZhHant, false) => "請前往手機「設定 → 應用程式 → AdShield」調整通知與電池策略",
            (Self::ZhHant, true) => "請前往 iPhone「設定 → AdShield」開啟通知與背景 App 重新整理",
            (Self::Ja, false) => "端末の「設定 → アプリ → AdShield」から権限を調整してください",
            (Self::Ja, true) => "iPhone の「設定 → AdShield」で通知とバックグラウンド更新を有効にしてください",
            (Self::Ko, false) => "휴대폰 설정 → 앱 → AdShield에서 알림 및 배터리 권한을 조정하세요",
            (Self::Ko, true) => "iPhone 설정 → AdShield에서 알림 및 백그라운드 앱 새로 고침을 켜세요",
        }
    }

    #[must_use]
    pub const fn android_private_dns_title(self) -> &'static str {
        match self {
            Self::En => "Android Private DNS detected",
            Self::ZhHans => "检测到系统「私人 DNS」",
            Self::ZhHant => "偵測到系統「私人 DNS」",
            Self::Ja => "Android プライベート DNS を検出",
            Self::Ko => "Android 프라이빗 DNS 감지됨",
        }
    }

    #[must_use]
    pub fn fmt_android_private_dns_desc(self, host: &str) -> String {
        match self {
            Self::En => format!(
                "System Private DNS ({host}) bypasses AdShield's local VPN filter. Set Private DNS to Off in Network settings so apps like Hongguo route through AdShield."
            ),
            Self::ZhHans => format!(
                "当前系统启用了自定义私人 DNS（{host}），会绕过本机 VPN 广告过滤导致红果等应用广告无法拦截。请前往网络设置将「私人 DNS」设为「关闭」。"
            ),
            Self::ZhHant => format!(
                "目前系統啟用了自訂私人 DNS（{host}），會繞過本機 VPN 廣告過濾導致應用內廣告無法封鎖。請前往網路設定將「私人 DNS」設為「關閉」。"
            ),
            Self::Ja => format!(
                "システムのプライベート DNS（{host}）が AdShield のローカル VPN フィルタを迂回します。ネットワーク設定でプライベート DNS を「オフ」にしてください。"
            ),
            Self::Ko => format!(
                "시스템 프라이빗 DNS({host})가 AdShield 로컬 VPN 필터를 우회합니다. 네트워크 설정에서 프라이빗 DNS를 '사용 안 함'으로 변경해 주세요."
            ),
        }
    }

    #[must_use]
    pub const fn btn_open_network_settings(self) -> &'static str {
        match self {
            Self::En => "Network Settings",
            Self::ZhHans => "网络设置",
            Self::ZhHant => "網路設定",
            Self::Ja => "ネットワーク設定",
            Self::Ko => "네트워크 설정",
        }
    }

    #[must_use]
    pub const fn android_vpn_permission_denied_reason(self) -> &'static str {
        match self {
            Self::En => "Android local VPN permission was not granted. Tap Start and choose OK in the system prompt.",
            Self::ZhHans => "未授予系统本地 VPN 连接权限，请点击开启并在系统弹窗中选择「确定」",
            Self::ZhHant => "未授予系統本機 VPN 連線權限，請點擊開啟並在系統視窗中選擇「確定」",
            Self::Ja => "Android のローカル VPN 接続許可がありません。開始を押してシステムダイアログで許可してください",
            Self::Ko => "Android 로컬 VPN 연결 권한이 허용되지 않았습니다. 시작을 누르고 시스템 대화상자에서 확인을 선택하세요",
        }
    }

    #[must_use]
    pub const fn toast_android_private_dns_hint(self) -> &'static str {
        match self {
            Self::En => "Open Settings → Network & internet → Private DNS and select Off",
            Self::ZhHans => "请在手机「设置 → 网络和互联网 / 更多连接 → 私人 DNS」选择「关闭」",
            Self::ZhHant => "請在手機「設定 → 網路與網際網路 → 私人 DNS」選擇「關閉」",
            Self::Ja => "端末の「設定 → ネットワークとインターネット → プライベート DNS」をオフにしてください",
            Self::Ko => "휴대폰 설정 → 네트워크 및 인터넷 → 프라이빗 DNS를 '사용 안 함'으로 설정하세요",
        }
    }
}
