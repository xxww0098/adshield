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
            (Self::ZhHans, true) => "隐私防护已开启",
            (Self::ZhHans, false) => "隐私防护已暂停",
            (Self::ZhHant, true) => "隱私防護已開啟",
            (Self::ZhHant, false) => "隱私防護已暫停",
            (Self::Ja, true) => "プライバシー保護が有効",
            (Self::Ja, false) => "プライバシー保護を一時停止",
            (Self::Ko, true) => "개인정보 보호 활성화",
            (Self::Ko, false) => "개인정보 보호 일시정지",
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
            (Self::En, true) => "Local encrypted DNS & tracker firewall active.",
            (Self::En, false) => "Tap to enable local encrypted DNS privacy protection.",
            (Self::ZhHans, true) => "本地加密 DNS 与追踪防火墙正在运行",
            (Self::ZhHans, false) => "点击右侧按钮开启本地加密 DNS 隐私防护",
            (Self::ZhHant, true) => "本機加密 DNS 與追蹤防火牆正在執行",
            (Self::ZhHant, false) => "點擊右側按鈕開啟本機加密 DNS 隱私防護",
            (Self::Ja, true) => "ローカル暗号化 DNS とトラッカー保護が動作中",
            (Self::Ja, false) => "右のボタンでローカル暗号化 DNS 保護を開始",
            (Self::Ko, true) => "로컬 암호화 DNS 및 추적 방화벽 동작 중",
            (Self::Ko, false) => "오른쪽 버튼으로 로컬 암호화 DNS 보호 켜기",
        }
    }

    #[must_use]
    pub const fn hero_ready_tag(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "On-device",
            (Self::En, false) => "Ready to start",
            (Self::ZhHans, true) => "本机过滤",
            (Self::ZhHans, false) => "等待开启",
            (Self::ZhHant, true) => "本機過濾",
            (Self::ZhHant, false) => "等待開啟",
            (Self::Ja, true) => "端末内処理",
            (Self::Ja, false) => "待機中",
            (Self::Ko, true) => "기기 내 처리",
            (Self::Ko, false) => "대기 중",
        }
    }

    #[must_use]
    pub const fn data_saved_hint(self, blocked: u64) -> &'static str {
        match (self, blocked > 0) {
            (Self::En, false) => "Tracker traffic avoided locally",
            (Self::En, true) => "Blocked tracker & telemetry payloads",
            (Self::ZhHans, false) => "开启后自动减少追踪器与遥测流量消耗",
            (Self::ZhHans, true) => "已为您减少冗余追踪与遥测连接",
            (Self::ZhHant, false) => "開啟後自動減少追蹤器與遙測流量消耗",
            (Self::ZhHant, true) => "已為您減少冗餘追蹤與遙測連線",
            (Self::Ja, false) => "トラッカー通信を端末内で自動削減",
            (Self::Ja, true) => "トラッカーとテレメトリ通信を削減",
            (Self::Ko, false) => "추적기 및 텔레메트리 트래픽 자동 절감",
            (Self::Ko, true) => "추적기 및 텔레메트리 요청 차단 완료",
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
                "System proxy active ({addr}), chained to your existing local proxy ({up})."
            ),
            (Self::En, None) => {
                format!("System proxy active ({addr}) — filtering trackers and telemetry locally.")
            }
            (Self::ZhHans, Some(up)) => format!(
                "已自动接管系统代理（{addr}），并串联现有本地代理（{up}），保持原有网络链路兼容。"
            ),
            (Self::ZhHans, None) => {
                format!("已自动接管系统代理（{addr}），本地隐私与追踪过滤正在实时运行。")
            }
            (Self::ZhHant, Some(up)) => format!(
                "已自動接管系統代理（{addr}），並串聯現有本機代理（{up}），維持原有網路鏈路相容。"
            ),
            (Self::ZhHant, None) => {
                format!("已自動接管系統代理（{addr}），本機隱私與追蹤過濾正在即時執行。")
            }
            (Self::Ja, Some(up)) => format!(
                "システムプロキシ有効（{addr}）。既存のローカルプロキシ（{up}）へ自動連携しています。"
            ),
            (Self::Ja, None) => {
                format!(
                    "システムプロキシ有効（{addr}）— トラッカーとテレメトリをローカルで保護中。"
                )
            }
            (Self::Ko, Some(up)) => format!(
                "시스템 프록시 활성({addr}). 기존 로컬 프록시({up})와 자동 연동되어 동작합니다."
            ),
            (Self::Ko, None) => {
                format!(
                    "시스템 프록시 활성({addr}) — 추적기 및 텔레메트리를 로컬에서 실시간 필터링 중입니다."
                )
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
                "Local encrypted DNS privacy firewall & Safari Content Blocker running 100% on-device."
            }
            (Self::En, Os::Android) => {
                "Local non-root encrypted DNS privacy firewall filtering trackers on-device."
            }
            (Self::En, Os::MacOs | Os::Linux | Os::Windows) => {
                "On-device encrypted DNS & tracker firewall ready with quiet system tray controls."
            }
            (Self::En, Os::Web) => {
                "In-browser filter engine ready to inspect domains and export Safari / DNS profiles."
            }

            (Self::ZhHans, Os::Ios) => {
                "本地加密 DNS 隐私防火墙与 Safari 内容拦截器完全在设备端运行。"
            }
            (Self::ZhHans, Os::Android) => {
                "免 Root 本机加密 DNS 隐私防火墙，在设备端本地过滤追踪器。"
            }
            (Self::ZhHans, Os::MacOs | Os::Linux | Os::Windows) => {
                "本机隐私过滤引擎已就绪，支持菜单栏 / 系统托盘一键开关。"
            }
            (Self::ZhHans, Os::Web) => {
                "本地过滤引擎已就绪，可随时检测域名或导出 Safari / DNS 配置文件。"
            }

            (Self::ZhHant, Os::Ios) => {
                "本機加密 DNS 隱私防火牆與 Safari 內容封鎖器完全於裝置端執行。"
            }
            (Self::ZhHant, Os::Android) => {
                "免 Root 本機加密 DNS 隱私防火牆，於裝置端本地過濾追蹤器。"
            }
            (Self::ZhHant, Os::MacOs | Os::Linux | Os::Windows) => {
                "本機隱私過濾引擎已就緒，支援選單列 / 系統匣一鍵開關。"
            }
            (Self::ZhHant, Os::Web) => {
                "本機過濾引擎已就緒，可隨時檢測網域或匯出 Safari / DNS 設定檔。"
            }

            (Self::Ja, Os::Ios) => {
                "ローカル暗号化 DNS プライバシー保護と Safari コンテンツブロッカーが端末内で動作します。"
            }
            (Self::Ja, Os::Android) => {
                "Root 不要のローカル暗号化 DNS プライバシーファイアウォールが端末内で保護します。"
            }
            (Self::Ja, Os::MacOs | Os::Linux | Os::Windows) => {
                "ローカルプライバシー保護エンジン準備完了。トレイからワンクリックで切替可能。"
            }
            (Self::Ja, Os::Web) => {
                "ブラウザ上でルール検査と Safari / DNS プロファイル出力を利用できます。"
            }

            (Self::Ko, Os::Ios) => {
                "로컬 암호화 DNS 개인정보 방화벽과 Safari 콘텐츠 차단기가 기기 내에서 100% 동작합니다."
            }
            (Self::Ko, Os::Android) => {
                "루팅 없는 로컬 암호화 DNS 개인정보 방화벽이 기기 내에서 추적기를 필터링합니다."
            }
            (Self::Ko, Os::MacOs | Os::Linux | Os::Windows) => {
                "로컬 개인정보 보호 엔진이 준비되었으며 시스템 트레이에서 간편하게 제어할 수 있습니다."
            }
            (Self::Ko, Os::Web) => {
                "브라우저 내 필터 엔진으로 도메인 검사 및 Safari / DNS 프로필 내보내기가 가능합니다."
            }
        }
    }

    #[must_use]
    pub const fn shield_pillar_encrypted_dns(self) -> &'static str {
        match self {
            Self::En => "Encrypted DNS & CNAME Engine",
            Self::ZhHans => "加密 DNS 与 CNAME 反伪装引擎",
            Self::ZhHant => "加密 DNS 與 CNAME 反偽裝引擎",
            Self::Ja => "暗号化 DNS・CNAME 検査エンジン",
            Self::Ko => "암호화 DNS 및 CNAME 검사 엔진",
        }
    }

    #[must_use]
    pub const fn shield_pillar_url_sources(self) -> &'static str {
        match self {
            Self::En => "HTTPS & Local Filter Sources",
            Self::ZhHans => "HTTPS 链接源与本地规则",
            Self::ZhHant => "HTTPS 連結來源與本機規則",
            Self::Ja => "HTTPS・ローカルフィルタソース",
            Self::Ko => "HTTPS 및 로컬 필터 소스",
        }
    }

    #[must_use]
    pub const fn shield_pillar_custom_rules(self) -> &'static str {
        match self {
            Self::En => "Custom Allow & Block Rules",
            Self::ZhHans => "自定义放行与拦截规则",
            Self::ZhHant => "自訂放行與封鎖規則",
            Self::Ja => "カスタム許可・ブロックルール",
            Self::Ko => "사용자 허용 및 차단 규칙",
        }
    }

    #[must_use]
    pub fn fmt_pillar_sources_badge(self, synced: usize, total: usize) -> String {
        if total == 0 {
            return match self {
                Self::En => "0 sources".to_owned(),
                Self::ZhHans => "0 个来源".to_owned(),
                Self::ZhHant => "0 個來源".to_owned(),
                Self::Ja => "0 ソース".to_owned(),
                Self::Ko => "소스 0개".to_owned(),
            };
        }
        match self {
            Self::En => format!("{synced}/{total} active"),
            Self::ZhHans => format!("{synced}/{total} 生效"),
            Self::ZhHant => format!("{synced}/{total} 生效"),
            Self::Ja => format!("{synced}/{total} 有効"),
            Self::Ko => format!("{synced}/{total} 활성"),
        }
    }

    #[must_use]
    pub fn fmt_pillar_custom_rules_badge(self, count: usize) -> String {
        if count == 0 {
            return match self {
                Self::En => "0 rules".to_owned(),
                Self::ZhHans => "0 条规则".to_owned(),
                Self::ZhHant => "0 條規則".to_owned(),
                Self::Ja => "0 件".to_owned(),
                Self::Ko => "규칙 0개".to_owned(),
            };
        }
        match self {
            Self::En => format!("{count} rules"),
            Self::ZhHans => format!("{count} 条规则"),
            Self::ZhHant => format!("{count} 條規則"),
            Self::Ja => format!("{count} 件"),
            Self::Ko => format!("규칙 {count}개"),
        }
    }

    #[must_use]
    pub const fn protection_no_rules_title(self) -> &'static str {
        match self {
            Self::En => "Encrypted DNS ready · 0 filter rules",
            Self::ZhHans => "加密 DNS 已就绪 · 当前 0 条过滤规则",
            Self::ZhHant => "加密 DNS 已就緒 · 目前 0 條過濾規則",
            Self::Ja => "暗号化 DNS 準備完了 · フィルタ 0 件",
            Self::Ko => "암호화 DNS 준비됨 · 필터 규칙 0개",
        }
    }

    #[must_use]
    pub const fn protection_no_rules_desc(self) -> &'static str {
        match self {
            Self::En => {
                "No blocklists are bundled. Add an HTTPS rule source URL, import a local rule file, or add custom rules to start filtering."
            }
            Self::ZhHans => {
                "应用不内置任何拦截规则。前往添加 HTTPS 规则链接源、导入本地文件或编写自定义规则即可开始过滤。"
            }
            Self::ZhHant => {
                "應用程式不內建任何封鎖規則。前往新增 HTTPS 規則連結來源、匯入本機檔案或撰寫自訂規則即可開始過濾。"
            }
            Self::Ja => {
                "ブロックリストは同梱されていません。HTTPS ルール URL の追加、ローカル読込、またはカスタムルールでフィルタを開始できます。"
            }
            Self::Ko => {
                "내장 차단 목록이 포함되어 있지 않습니다. HTTPS 규칙 소스 URL 추가, 로컬 파일 가져오기 또는 사용자 규칙으로 필터링을 시작하세요."
            }
        }
    }

    #[must_use]
    pub const fn btn_add_rule_source(self) -> &'static str {
        match self {
            Self::En => "Add Rule Source URL",
            Self::ZhHans => "添加规则链接源",
            Self::ZhHant => "新增規則連結來源",
            Self::Ja => "ルール URL を追加",
            Self::Ko => "규칙 URL 추가",
        }
    }

    #[must_use]
    pub const fn diagnostics_toggle_title(self) -> &'static str {
        match self {
            Self::En => "Rule test & diagnostics",
            Self::ZhHans => "域名检测与规则诊断",
            Self::ZhHant => "網域檢測與規則診斷",
            Self::Ja => "ドメイン検査と診断",
            Self::Ko => "도메인 검사 및 진단",
        }
    }

    #[must_use]
    pub const fn diagnostics_toggle_subtitle(self) -> &'static str {
        match self {
            Self::En => "Check whether a domain or URL matches your local filter rules",
            Self::ZhHans => "检测任意域名或链接是否命中本地隐私过滤规则",
            Self::ZhHant => "檢測任意網域或連結是否命中本機隱私過濾規則",
            Self::Ja => "ドメインや URL がローカルフィルタに一致するか確認",
            Self::Ko => "도메인 또는 URL이 로컬 필터 규칙과 일치하는지 확인",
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
                "In-browser filter compiler, live domain inspector, and Safari / iOS encrypted DNS profile exporter."
            }

            (Self::ZhHans, Os::Ios) => {
                "本地 VPN DNS 防火墙（<15 MiB 内存限制）+ Safari 内容拦截 JSON + 加密 .mobileconfig 描述文件。"
            }
            (Self::ZhHans, Os::Android) => {
                "系统级 IPv4/IPv6 本地 TUN DNS 过滤，支持按应用分流绕过。"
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
                "浏览器内完整运行过滤引擎、实时域名检测与 Safari / iOS 加密 DNS 配置导出。"
            }

            (Self::ZhHant, Os::Ios) => {
                "本機 VPN DNS 防火牆（<15 MiB 記憶體限制）+ Safari 內容封鎖 JSON + 加密 .mobileconfig 描述檔。"
            }
            (Self::ZhHant, Os::Android) => {
                "系統級 IPv4/IPv6 本機 TUN DNS 過濾，支援逐應用分流繞過。"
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
                "瀏覽器內完整執行過濾引擎、即時網域檢測與 Safari / iOS 加密 DNS 設定匯出。"
            }

            (Self::Ja, Os::Ios) => {
                "ローカル VPN DNS ファイアウォール（15 MiB 未満）＋ Safari コンテンツブロッカー JSON ＋ 暗号化 .mobileconfig。"
            }
            (Self::Ja, Os::Android) => {
                "IPv4/IPv6 ローカル TUN DNS フィルタリングとアプリ別スプリットトンネル。"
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
                "ブラウザ上で動作するフィルタエンジン、ドメイン検査、Safari / iOS 暗号化 DNS 出力。"
            }

            (Self::Ko, Os::Ios) => {
                "로컬 VPN DNS 방화벽 (15 MiB 미만) + Safari 콘텐츠 차단기 JSON + 암호화 .mobileconfig 프로필."
            }
            (Self::Ko, Os::Android) => {
                "IPv4/IPv6 로컬 TUN DNS 필터링 및 앱별 분할 터널링 예외 지원."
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
                "브라우저 내 필터 엔진, 실시간 도메인 검사 및 Safari / iOS 암호화 DNS 내보내기."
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
            Self::En => "Test domain (e.g. tracker-test.example.invalid)",
            Self::ZhHans => "输入测试域名（如 tracker-test.example.invalid）",
            Self::ZhHant => "輸入測試網域（如 tracker-test.example.invalid）",
            Self::Ja => "ドメインを入力（例: tracker-test.example.invalid）",
            Self::Ko => "도메인 입력 (예: tracker-test.example.invalid)",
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
            Some(id) => id,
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
        is_local: bool,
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
        if is_local {
            return match (self, synced_live) {
                (Self::En, true) => format!("{count} rules (local file)"),
                (Self::En, false) => "Local file — re-import to load rules".to_owned(),
                (Self::ZhHans, true) => format!("{count} 条规则（本地文件）"),
                (Self::ZhHans, false) => "本地文件 — 请重新导入以加载规则".to_owned(),
                (Self::ZhHant, true) => format!("{count} 條規則（本機檔案）"),
                (Self::ZhHant, false) => "本機檔案 — 請重新匯入以載入規則".to_owned(),
                (Self::Ja, true) => format!("{count} ルール（ローカル）"),
                (Self::Ja, false) => "ローカルファイル — 再読込が必要です".to_owned(),
                (Self::Ko, true) => format!("규칙 {count}개 (로컬 파일)"),
                (Self::Ko, false) => "로컬 파일 — 규칙을 불러오려면 다시 가져오세요".to_owned(),
            };
        }
        match (self, synced_live) {
            (Self::En, true) => format!("{count} rules (synced)"),
            (Self::En, false) => "Not synced yet — tap Refresh".to_owned(),
            (Self::ZhHans, true) => format!("{count} 条规则（已在线同步）"),
            (Self::ZhHans, false) => "尚未同步 — 点击更新规则拉取".to_owned(),
            (Self::ZhHant, true) => format!("{count} 條規則（已線上同步）"),
            (Self::ZhHant, false) => "尚未同步 — 點擊更新規則拉取".to_owned(),
            (Self::Ja, true) => format!("{count} ルール（同期済み）"),
            (Self::Ja, false) => "未同期 — リスト更新で取得".to_owned(),
            (Self::Ko, true) => format!("규칙 {count}개 (동기화됨)"),
            (Self::Ko, false) => "동기화되지 않음 — 새로고침을 누르세요".to_owned(),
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

            (Self::En, GithubMirrorMode::Custom) => "Custom",
            (Self::ZhHans, GithubMirrorMode::Custom) => "自定义",
            (Self::ZhHant, GithubMirrorMode::Custom) => "自訂",
            (Self::Ja, GithubMirrorMode::Custom) => "カスタム",
            (Self::Ko, GithubMirrorMode::Custom) => "사용자 지정",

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
                "Downloads public GitHub lists directly over HTTPS without mirrors. Switch to Smart if GitHub is slow or unreachable."
            }
            (Self::En, GithubMirrorMode::Custom) => {
                "Routes public GitHub lists exclusively through your custom HTTPS mirror prefix with direct HTTPS fallback. URLs with tokens or Gists always stay Direct."
            }
            (Self::En, _) => {
                "Routes public GitHub subscriptions through GHProxy mirrors & jsDelivr CDN edges with automatic failover and direct HTTPS fallback. Tokenized/query URLs and Gists always stay Direct."
            }
            (Self::ZhHans, GithubMirrorMode::Direct) => {
                "当前为 GitHub HTTPS 直连模式（不经加速镜像）。若同步较慢或失败，请切换为「智能加速」。"
            }
            (Self::ZhHans, GithubMirrorMode::Custom) => {
                "仅通过您配置的自定义 HTTPS 镜像前缀拉取公开 GitHub 规则并保留直连回退；含参数、凭据或 Gist 链接始终直连。"
            }
            (Self::ZhHans, _) => {
                "自动调度 GHProxy 镜像与 jsDelivr 多节点 CDN 加速下载公开 GitHub 规则并支持故障自动切换与直连回退；含参数、凭据或 Gist 链接始终保持 HTTPS 直连。"
            }
            (Self::ZhHant, GithubMirrorMode::Direct) => {
                "目前為 GitHub HTTPS 直連模式（不經加速鏡像）。若同步較慢或失敗，請切換為「智慧加速」。"
            }
            (Self::ZhHant, GithubMirrorMode::Custom) => {
                "僅透過您設定的自訂 HTTPS 鏡像前綴拉取公開 GitHub 規則並保留直連備援；含參數、憑證或 Gist 連結一律直連。"
            }
            (Self::ZhHant, _) => {
                "自動調度 GHProxy 鏡像與 jsDelivr 多節點 CDN 加速下載公開 GitHub 規則並支援故障切換與直連備援；含參數、憑證或 Gist 連結一律保持 HTTPS 直連。"
            }
            (Self::Ja, GithubMirrorMode::Direct) => {
                "ミラーを使わず HTTPS で GitHub へ直接接続します。同期が遅い場合は「スマート」へ切り替えてください。"
            }
            (Self::Ja, GithubMirrorMode::Custom) => {
                "カスタム HTTPS ミラー経由で公開 GitHub リポジトリを取得し、障害時は直接接続します。トークン付き URL や Gist は常に直接接続します。"
            }
            (Self::Ja, _) => {
                "GHProxy ミラーと jsDelivr CDN を使い公開 GitHub リストを高速取得し、障害時は直接接続へ自動切替します。トークン付き URL や Gist は常に直接接続します。"
            }
            (Self::Ko, GithubMirrorMode::Direct) => {
                "미러 없이 HTTPS로 GitHub에 직접 연결합니다. 동기화가 느리면 '스마트'로 전환하세요."
            }
            (Self::Ko, GithubMirrorMode::Custom) => {
                "사용자 HTTPS 미러 접두사를 통해 공개 GitHub 목록을 가져오며 실패 시 직접 연결합니다. 토큰/쿼리 URL 및 Gist는 항상 직접 연결합니다."
            }
            (Self::Ko, _) => {
                "GHProxy 미러와 jsDelivr CDN을 자동 조합해 공개 GitHub 규칙을 빠르게 동기화하고 장애 시 직접 연결로 폴백합니다. 토큰/쿼리 URL 및 Gist는 항상 직접 연결합니다."
            }
        }
    }

    #[must_use]
    pub const fn custom_mirror_label(self) -> &'static str {
        match self {
            Self::En => "Custom HTTPS mirror URL (optional)",
            Self::ZhHans => "自定义 HTTPS 镜像地址（可选）",
            Self::ZhHant => "自訂 HTTPS 鏡像網址（選填）",
            Self::Ja => "カスタム HTTPS ミラー URL（任意）",
            Self::Ko => "사용자 지정 HTTPS 미러 URL (선택)",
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

    /// Localizes filter source category badges while keeping unknown tags intact.
    #[must_use]
    pub fn category_label(self, raw: &str) -> &str {
        match (self, raw) {
            (Self::En, _) => raw,
            (Self::ZhHans, "General") => "通用",
            (Self::ZhHans, "Privacy") => "隐私防护",
            (Self::ZhHans, "Security") => "安全防护",
            (Self::ZhHans, "Social") => "社交追踪",
            (Self::ZhHans, "URL") => "链接源",
            (Self::ZhHans, "Custom") => "自定义",
            (Self::ZhHans, "Local") => "本地文件",

            (Self::ZhHant, "General") => "通用",
            (Self::ZhHant, "Privacy") => "隱私防護",
            (Self::ZhHant, "Security") => "安全防護",
            (Self::ZhHant, "Social") => "社群追蹤",
            (Self::ZhHant, "URL") => "連結來源",
            (Self::ZhHant, "Custom") => "自訂",
            (Self::ZhHant, "Local") => "本機檔案",

            (Self::Ja, "General") => "全般",
            (Self::Ja, "Privacy") => "プライバシー",
            (Self::Ja, "Security") => "脅威対策",
            (Self::Ja, "Social") => "SNS",
            (Self::Ja, "URL") => "URL",
            (Self::Ja, "Custom") => "カスタム",
            (Self::Ja, "Local") => "ローカル",

            (Self::Ko, "General") => "일반",
            (Self::Ko, "Privacy") => "개인정보",
            (Self::Ko, "Security") => "보안",
            (Self::Ko, "Social") => "소셜",
            (Self::Ko, "URL") => "URL",
            (Self::Ko, "Custom") => "사용자 지정",
            (Self::Ko, "Local") => "로컬 파일",

            _ => raw,
        }
    }

    /// Returns the display title for a user filter source.
    #[must_use]
    pub fn preset_title<'a>(self, _id: &str, fallback: &'a str) -> &'a str {
        fallback
    }

    #[must_use]
    pub fn fmt_lists_ready_subtitle(self, total_rules: &str, has_rules: bool) -> String {
        match (self, has_rules) {
            (Self::En, true) => {
                format!("{total_rules} active rules from your HTTPS sources & custom rules")
            }
            (Self::En, false) => {
                "0 active rules · Encrypted DNS active — add an HTTPS rule URL below".to_owned()
            }
            (Self::ZhHans, true) => {
                format!("共 {total_rules} 条生效规则 · 来自您的 HTTPS 链接源与自定义规则")
            }
            (Self::ZhHans, false) => {
                "当前 0 条规则 · 加密 DNS 已就绪，请在下方添加 HTTPS 规则链接".to_owned()
            }
            (Self::ZhHant, true) => {
                format!("共 {total_rules} 條生效規則 · 來自您的 HTTPS 連結來源與自訂規則")
            }
            (Self::ZhHant, false) => {
                "目前 0 條規則 · 加密 DNS 已就緒，請在下方新增 HTTPS 規則連結".to_owned()
            }
            (Self::Ja, true) => {
                format!("有効ルール {total_rules} 件 · 購読 URL とカスタムルールから適用中")
            }
            (Self::Ja, false) => {
                "有効ルール 0 件 · 暗号化 DNS 準備完了 — 下から HTTPS ルール URL を追加".to_owned()
            }
            (Self::Ko, true) => {
                format!("활성 규칙 {total_rules}개 · HTTPS 소스 및 사용자 규칙 적용 중")
            }
            (Self::Ko, false) => {
                "활성 규칙 0개 · 암호화 DNS 준비됨 — 아래에서 HTTPS 규칙 URL 추가".to_owned()
            }
        }
    }

    #[must_use]
    pub const fn filters_empty_title(self) -> &'static str {
        match self {
            Self::En => "No filter sources added yet",
            Self::ZhHans => "尚未添加规则链接源",
            Self::ZhHant => "尚未新增規則連結來源",
            Self::Ja => "フィルタソースがまだありません",
            Self::Ko => "추가된 필터 소스가 없습니다",
        }
    }

    #[must_use]
    pub const fn filters_empty_desc(self) -> &'static str {
        match self {
            Self::En => {
                "AdShield ships with zero built-in blocklists. Paste any trusted https:// filter list URL above to sync immediately, import a local file, or write custom rules."
            }
            Self::ZhHans => {
                "AdShield 不内置任何拦截规则列表。在上方粘贴受信任的 https:// 规则链接即可自动拉取生效，也可导入本地规则文件或编写自定义规则。"
            }
            Self::ZhHant => {
                "AdShield 不內建任何封鎖規則清單。在上方貼上受信任的 https:// 規則連結即可自動拉取生效，亦可匯入本機規則檔案或撰寫自訂規則。"
            }
            Self::Ja => {
                "AdShield にはブロックリストが同梱されていません。上に信頼できる https:// フィルタ URL を貼り付けて同期するか、ローカル読込・カスタムルールをご利用ください。"
            }
            Self::Ko => {
                "AdShield에는 내장 차단 목록이 포함되어 있지 않습니다. 위에 신뢰할 수 있는 https:// 필터 URL을 붙여넣어 바로 동기화하거나 로컬 파일 가져오기·사용자 규칙을 이용하세요."
            }
        }
    }

    #[must_use]
    pub const fn btn_write_custom_rules(self) -> &'static str {
        match self {
            Self::En => "Custom Rules",
            Self::ZhHans => "编写自定义规则",
            Self::ZhHant => "撰寫自訂規則",
            Self::Ja => "カスタムルール",
            Self::Ko => "사용자 규칙 작성",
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

    /// Returns the source description for a subscription row (sanitized URL or local file info).
    #[must_use]
    pub fn preset_description<'a>(self, _id: &str, fallback: &'a str) -> &'a str {
        fallback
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
            Self::En => "Add Filter Source URL",
            Self::ZhHans => "添加 HTTPS 规则链接源",
            Self::ZhHant => "新增 HTTPS 規則連結來源",
            Self::Ja => "フィルタソース URL を追加",
            Self::Ko => "필터 소스 URL 추가",
        }
    }

    #[must_use]
    pub const fn sub_name_label(self) -> &'static str {
        match self {
            Self::En => "Display name (optional)",
            Self::ZhHans => "显示名称（可选）",
            Self::ZhHant => "顯示名稱（選填）",
            Self::Ja => "表示名（任意）",
            Self::Ko => "표시 이름 (선택)",
        }
    }

    #[must_use]
    pub const fn sub_name_placeholder(self) -> &'static str {
        match self {
            Self::En => "Optional — auto-derived from URL",
            Self::ZhHans => "留空将自动从链接提取名称",
            Self::ZhHant => "留空將自動從連結擷取名稱",
            Self::Ja => "空欄時は URL から自動設定",
            Self::Ko => "비워 두면 URL에서 자동 생성",
        }
    }

    #[must_use]
    pub const fn sub_url_label(self) -> &'static str {
        match self {
            Self::En => "Filter source URL (https://)",
            Self::ZhHans => "规则订阅链接（https://）",
            Self::ZhHant => "規則訂閱連結（https://）",
            Self::Ja => "フィルタソース URL（https://）",
            Self::Ko => "필터 소스 URL (https://)",
        }
    }

    #[must_use]
    pub const fn btn_add_list(self) -> &'static str {
        match self {
            Self::En => "Add & Sync",
            Self::ZhHans => "添加并同步",
            Self::ZhHant => "新增並同步",
            Self::Ja => "追加して同期",
            Self::Ko => "추가 및 동기화",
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
                "Enter any domain name to block or allow. Standard domain-anchor (||example.com^), Hosts, domain ruleset, cosmetic, and /regex/ syntax is also supported."
            }
            Self::ZhHans => {
                "直接输入网站域名即可快速生效；同时兼容标准域名锚点（||example.com^）、Hosts、域名规则集、页面样式与正则语法。"
            }
            Self::ZhHant => {
                "直接輸入網站網域即可快速生效；同時相容標準網域錨點（||example.com^）、Hosts、網域規則集、元素樣式與正規式語法。"
            }
            Self::Ja => {
                "ドメイン名を入力するだけで適用されます。標準ドメインアンカー（||example.com^）・Hosts・ドメインルールセット・装飾・正規表現構文にも対応。"
            }
            Self::Ko => {
                "도메인 이름만 입력해도 바로 적용됩니다. 표준 도메인 앵커(||example.com^), Hosts, 도메인 규칙셋, 요소 숨김 및 정규식 문법도 지원합니다."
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
            Self::En => "Safari Content Blocker & Encrypted DNS Profile",
            Self::ZhHans => "Safari 内容拦截规则与加密 DNS 描述文件",
            Self::ZhHant => "Safari 內容封鎖規則與加密 DNS 描述檔",
            Self::Ja => "Safari コンテンツブロッカー・暗号化 DNS プロファイル",
            Self::Ko => "Safari 콘텐츠 차단기 및 암호화 DNS 프로필",
        }
    }

    #[must_use]
    pub const fn export_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Generate Safari rules or an encrypted DNS profile from your active configuration."
            }
            Self::ZhHans => "根据当前启用的规则列表、自定义规则与加密上游 DNS 生成导出文件。",
            Self::ZhHant => "根據目前啟用的規則清單、自訂規則與加密上游 DNS 產生匯出檔案。",
            Self::Ja => "有効なフィルタと暗号化 DNS 設定からプロファイルを生成します。",
            Self::Ko => "활성 필터 목록과 암호화 DNS 설정을 기반으로 내보내기 파일을 생성합니다.",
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
            Self::ZhHans => {
                "上游 DNS、拦截引擎选项、GitHub 加速与本地代理（默认已优化，一般无需修改）"
            }
            Self::ZhHant => {
                "上游 DNS、封鎖引擎選項、GitHub 加速與本機代理（預設已最佳化，一般無需修改）"
            }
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
            Self::ZhHans => {
                "一键导出 Safari 内容拦截规则，或安装无需 VPN 占用的 iOS 加密 DNS 描述文件。"
            }
            Self::ZhHant => {
                "一鍵匯出 Safari 內容封鎖規則，或安裝無需 VPN 佔用的 iOS 加密 DNS 描述檔。"
            }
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
            (Self::En, _) => fallback,
            (Self::ZhHans, "cloudflare-doh") => "全球低延迟任播 · DNS-over-HTTPS (1.1.1.1)",
            (Self::ZhHans, "quad9-doh") => "瑞士隐私保护与恶意威胁拦截 · DNS-over-HTTPS",
            (Self::ZhHans, "cloudflare-dot") => "TLS 853 加密端口直连 (RFC 7858)",
            (Self::ZhHans, "alidns-doh") => "可选加密 DNS-over-HTTPS 解析服务 (223.5.5.5)",

            (Self::ZhHant, "cloudflare-doh") => "全球低延遲任播 · DNS-over-HTTPS (1.1.1.1)",
            (Self::ZhHant, "quad9-doh") => "瑞士隱私保護與惡意威脅封鎖 · DNS-over-HTTPS",
            (Self::ZhHant, "cloudflare-dot") => "TLS 853 加密連接埠直連 (RFC 7858)",
            (Self::ZhHant, "alidns-doh") => "選用加密 DNS-over-HTTPS 解析服務 (223.5.5.5)",

            (Self::Ja, "cloudflare-doh") => "高速グローバル Anycast · DNS-over-HTTPS (1.1.1.1)",
            (Self::Ja, "quad9-doh") => "スイスのプライバシー保護＆脅威遮断 DoH",
            (Self::Ja, "cloudflare-dot") => "TLS ポート 853 暗号化通信 (RFC 7858)",
            (Self::Ja, "alidns-doh") => "オプションの暗号化 DoH リゾルバ (223.5.5.5)",

            (Self::Ko, "cloudflare-doh") => "빠른 글로벌 Anycast · DNS-over-HTTPS (1.1.1.1)",
            (Self::Ko, "quad9-doh") => "스위스 프라이버시 및 위협 차단 DoH",
            (Self::Ko, "cloudflare-dot") => "암호화 TLS 포트 853 (RFC 7858)",
            (Self::Ko, "alidns-doh") => "선택형 암호화 DoH 리졸버 (223.5.5.5)",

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
                "Null IP (0.0.0.0 / ::) blocks tracker lookups instantly without timeouts (recommended). NXDOMAIN reports the domain as nonexistent; REFUSED declines the query."
            }
            Self::ZhHans => {
                "空 IP（0.0.0.0 / ::）可瞬间拒绝追踪连接且避免超时卡顿（推荐）；NXDOMAIN 返回域名不存在；REFUSED 直接拒绝查询。"
            }
            Self::ZhHant => {
                "空 IP（0.0.0.0 / ::）可瞬間拒絕追蹤連線並避免逾時（建議）；NXDOMAIN 回傳網域不存在；REFUSED 直接拒絕查詢。"
            }
            Self::Ja => {
                "Null IP (0.0.0.0 / ::) はタイムアウトを防ぎ即座に遮断します（推奨）。NXDOMAIN はドメイン不存在、REFUSED は応答拒否を返します。"
            }
            Self::Ko => {
                "Null IP (0.0.0.0 / ::)는 시간 초과 없이 추적 요청을 즉시 차단합니다(권장). NXDOMAIN은 도메인 없음, REFUSED는 쿼리 거부를 반환합니다."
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
                "Apps added here bypass the local DNS privacy tunnel (helpful for banking or special apps)."
            }
            Self::ZhHans => "加入这里的应用将绕过本地 DNS 隐私隧道（适用于银行或其它特殊应用）。",
            Self::ZhHant => {
                "加入這裡的應用程式將繞過本機 DNS 隱私通道（適用於銀行或其他特殊應用）。"
            }
            Self::Ja => {
                "登録したアプリはローカル DNS プライバシートンネルを経由しません（銀行アプリなど向け）。"
            }
            Self::Ko => {
                "여기에 추가된 앱은 로컬 DNS 개인정보 터널을 거치지 않습니다(금융 또는 특수 앱용)."
            }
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
            (Self::ZhHans, true) => "暂停隐私防护",
            (Self::ZhHans, false) => "恢复隐私防护",
            (Self::ZhHant, true) => "暫停隱私防護",
            (Self::ZhHant, false) => "恢復隱私防護",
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
            (Self::En, true) => "Shield enabled — local encrypted DNS & tracker firewall active",
            (Self::En, false) => "Shield paused — DNS traffic passes unfiltered",
            (Self::ZhHans, true) => "防护已开启 — 本地加密 DNS 与追踪防护已生效",
            (Self::ZhHans, false) => "防护已暂停 — 流量将直接放行",
            (Self::ZhHant, true) => "防護已開啟 — 本機加密 DNS 與追蹤防護已生效",
            (Self::ZhHant, false) => "防護已暫停 — 流量將直接放行",
            (Self::Ja, true) => "保護を有効にしました — ローカル暗号化 DNS 保護が有効です",
            (Self::Ja, false) => "保護を一時停止しました — 通信はそのまま通過します",
            (Self::Ko, true) => "보호가 활성화되었습니다 — 로컬 암호화 DNS 방화벽 활성",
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
            Self::En => "Enter a domain name to inspect (e.g. tracker-test.example.invalid)",
            Self::ZhHans => "请输入要检测的域名（如 tracker-test.example.invalid）",
            Self::ZhHant => "請輸入要檢測的網域（如 tracker-test.example.invalid）",
            Self::Ja => "検査するドメイン名を入力してください（例: tracker-test.example.invalid）",
            Self::Ko => "검사할 도메인 이름을 입력하세요 (예: tracker-test.example.invalid)",
        }
    }

    #[must_use]
    pub fn notice_invalid_domain(self, domain: &str) -> String {
        match self {
            Self::En => {
                format!(
                    "Invalid domain name: {domain}. Try a domain like tracker-test.example.invalid or an https:// URL."
                )
            }
            Self::ZhHans => {
                format!(
                    "无效的域名: {domain}。请输入如 tracker-test.example.invalid 的域名或 https:// 链接。"
                )
            }
            Self::ZhHant => {
                format!(
                    "無效的網域: {domain}。請輸入如 tracker-test.example.invalid 的網域或 https:// 連結。"
                )
            }
            Self::Ja => format!(
                "無効なドメイン名: {domain}。tracker-test.example.invalid や https:// URL を入力してください。"
            ),
            Self::Ko => format!(
                "잘못된 도메인 이름: {domain}. tracker-test.example.invalid 또는 https:// URL을 입력하세요."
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
            Self::En => "Enter a valid https:// filter list URL (plaintext http:// is blocked)",
            Self::ZhHans => "请输入有效的 https:// 规则订阅链接（已禁止不安全的 http://）",
            Self::ZhHant => "請輸入有效的 https:// 規則訂閱連結（已禁止不安全的 http://）",
            Self::Ja => {
                "有効な https:// フィルタ URL を入力してください（非暗号化 http:// は不可）"
            }
            Self::Ko => "유효한 https:// 필터 URL을 입력하세요 (암호화되지 않은 http:// 불가)",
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
    pub fn toast_syncing_single(self, name: &str) -> String {
        match self {
            Self::En => format!("Syncing {name}…"),
            Self::ZhHans => format!("正在同步 {name}…"),
            Self::ZhHant => format!("正在同步 {name}…"),
            Self::Ja => format!("{name} を同期中…"),
            Self::Ko => format!("{name} 동기화 중…"),
        }
    }

    #[must_use]
    pub fn notice_sub_synced(self, name: &str, count: usize, channel: Option<&str>) -> String {
        if let Some(ch) = channel {
            return match self {
                Self::En => format!("Synced {name} ({count} rules via {ch})"),
                Self::ZhHans => format!("已同步 {name}（{count} 条规则，经 {ch}）"),
                Self::ZhHant => format!("已同步 {name}（{count} 條規則，經 {ch}）"),
                Self::Ja => format!("{name} を同期（{count} 件・{ch} 経由）"),
                Self::Ko => format!("{name} 동기화 완료 (규칙 {count}개, {ch} 경유)"),
            };
        }
        match self {
            Self::En => format!("Synced {name} ({count} rules)"),
            Self::ZhHans => format!("已同步 {name}（{count} 条规则）"),
            Self::ZhHant => format!("已同步 {name}（{count} 條規則）"),
            Self::Ja => format!("{name} を同期しました（{count} ルール）"),
            Self::Ko => format!("{name} 동기화 완료 (규칙 {count}개)"),
        }
    }

    #[must_use]
    pub fn notice_sub_sync_failed(self, name: &str) -> String {
        match self {
            Self::En => format!(
                "Added {name}, but sync failed (offline, invalid list, or unreachable). Tap Retry to try again."
            ),
            Self::ZhHans => format!(
                "已添加 {name}，但拉取失败（网络不可达、列表无效或拦截页）。可点击重试或移除。"
            ),
            Self::ZhHant => format!(
                "已新增 {name}，但拉取失敗（網路無法連線、清單無效或阻擋頁）。可點擊重試或移除。"
            ),
            Self::Ja => format!(
                "{name} を追加しましたが同期に失敗しました（オフラインまたは無効なリスト）。再試行または削除できます。"
            ),
            Self::Ko => format!(
                "{name}을(를) 추가했지만 동기화에 실패했습니다(오프라인 또는 잘못된 목록). 다시 시도하거나 삭제할 수 있습니다."
            ),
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
                    "Synced {updated} list(s) ({accelerated} accelerated); {fallback} failed to fetch"
                ),
                Self::ZhHans => format!(
                    "已同步 {updated} 个列表（{accelerated} 个加速通道），{fallback} 个拉取失败"
                ),
                Self::ZhHant => format!(
                    "已同步 {updated} 個清單（{accelerated} 個加速通道），{fallback} 個拉取失敗"
                ),
                Self::Ja => {
                    format!("{updated} 件同期（{accelerated} 件加速）・{fallback} 件は取得失敗")
                }
                Self::Ko => format!(
                    "{updated}개 동기화 ({accelerated}개 가속), {fallback}개는 가져오기 실패"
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
            Self::En => "Cleared custom GitHub mirror — using smart acceleration channels",
            Self::ZhHans => "已清除自定义镜像，恢复智能加速通道",
            Self::ZhHant => "已清除自訂鏡像，恢復智慧加速通道",
            Self::Ja => "カスタムミラーを解除し、スマート加速チャネルに戻しました",
            Self::Ko => "사용자 미러가 해제되어 스마트 가속 채널을 사용합니다",
        }
    }

    #[must_use]
    pub const fn notice_invalid_custom_mirror(self) -> &'static str {
        match self {
            Self::En => "Enter a valid https:// mirror URL (e.g. https://ghfast.top/)",
            Self::ZhHans => "请输入有效的 https:// 加速镜像地址（如 https://ghfast.top/）",
            Self::ZhHant => "請輸入有效的 https:// 加速鏡像網址（如 https://ghfast.top/）",
            Self::Ja => "有効な https:// ミラー URL を入力してください（例: https://ghfast.top/）",
            Self::Ko => "유효한 https:// 미러 URL을 입력하세요 (예: https://ghfast.top/)",
        }
    }

    #[must_use]
    pub const fn notice_no_remote_subs(self) -> &'static str {
        match self {
            Self::En => {
                "No HTTPS filter source URLs added yet. Paste an https:// list URL to sync."
            }
            Self::ZhHans => "尚未添加任何 HTTPS 规则链接源，请先粘贴 https:// 订阅链接再同步。",
            Self::ZhHant => "尚未新增任何 HTTPS 規則連結來源，請先貼上 https:// 訂閱連結再同步。",
            Self::Ja => {
                "HTTPS フィルタソース URL がまだありません。https:// リスト URL を追加してから同期してください。"
            }
            Self::Ko => {
                "추가된 HTTPS 필터 소스 URL이 없습니다. 먼저 https:// 목록 URL을 추가해 주세요."
            }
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
                Self::En => format!("Synced {updated} list(s); {fallback} failed to fetch"),
                Self::ZhHans => format!("已同步 {updated} 个列表，{fallback} 个拉取失败"),
                Self::ZhHant => format!("已同步 {updated} 個清單，{fallback} 個拉取失敗"),
                Self::Ja => format!("{updated} 件を同期（{fallback} 件は取得に失敗）"),
                Self::Ko => format!("{updated}개 동기화 완료 ({fallback}개 가져오기 실패)"),
            }
        } else {
            match self {
                Self::En => {
                    "Offline or upstream unreachable — check the HTTPS URL or GitHub mirror settings"
                        .to_owned()
                }
                Self::ZhHans => {
                    "离线或规则源不可达 — 请检查 HTTPS 链接或在设置中调整 GitHub 加速通道"
                        .to_owned()
                }
                Self::ZhHant => {
                    "離線或規則來源無法連線 — 請檢查 HTTPS 連結或在設定中調整 GitHub 加速通道"
                        .to_owned()
                }
                Self::Ja => {
                    "オフラインまたは取得不可 — HTTPS URL や GitHub ミラー設定をご確認ください"
                        .to_owned()
                }
                Self::Ko => {
                    "오프라인 또는 연결 불가 — HTTPS URL 또는 GitHub 미러 설정을 확인하세요"
                        .to_owned()
                }
            }
        }
    }

    #[must_use]
    pub const fn notice_invalid_rule_input(self) -> &'static str {
        match self {
            Self::En => "Enter a valid domain, Hosts line, or standard filter rule",
            Self::ZhHans => "请输入有效域名、Hosts 行或标准过滤规则",
            Self::ZhHant => "請輸入有效網域、Hosts 行或標準過濾規則",
            Self::Ja => "有効なドメイン・Hosts 行・標準フィルタールールを入力してください",
            Self::Ko => "유효한 도메인, Hosts 줄 또는 표준 필터 규칙을 입력하세요",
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
    pub const fn notice_share_failed(self) -> &'static str {
        match self {
            Self::En => {
                "Could not open native share sheet. Use Copy Rules if you want to copy manually."
            }
            Self::ZhHans => "无法打开系统分享面板，如需复制请手动点击「复制规则」。",
            Self::ZhHant => "無法開啟系統分享面板，如需複製請手動點擊「複製規則」。",
            Self::Ja => {
                "共有シートを開けませんでした。手動でコピーする場合は「ルールをコピー」を押してください。"
            }
            Self::Ko => {
                "시스템 공유 시트를 열 수 없습니다. 수동으로 복사하려면 '규칙 복사'를 선택하세요."
            }
        }
    }

    #[must_use]
    pub fn notice_invalid_filter_file(self, reason: &str) -> String {
        match self {
            Self::En => format!(
                "Could not import file ({reason}). Select a plain-text domain, Hosts, or standard filter rule file."
            ),
            Self::ZhHans => {
                format!(
                    "无法导入文件（{reason}）。请选择纯文本格式的域名、Hosts 或标准过滤规则文件。"
                )
            }
            Self::ZhHant => {
                format!(
                    "無法匯入檔案（{reason}）。請選擇純文字格式的網域、Hosts 或標準過濾規則檔案。"
                )
            }
            Self::Ja => {
                format!(
                    "ファイルを読み込めませんでした（{reason}）。プレーンテキストのドメイン・Hosts・標準フィルタファイルを選択してください。"
                )
            }
            Self::Ko => {
                format!(
                    "파일을 가져올 수 없습니다({reason}). 일반 텍스트 형식의 도메인, Hosts 또는 표준 필터 파일을 선택하세요."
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
            Self::ZhHans => "隐私防护已断开",
            Self::ZhHant => "隱私防護已中斷",
            Self::Ja => "保護が切断されました",
            Self::Ko => "보호 연결 끊김",
        }
    }

    #[must_use]
    pub const fn notif_vpn_disconnected_body(self) -> &'static str {
        match self {
            Self::En => {
                "The local VPN tunnel stopped unexpectedly. Reconnect to resume DNS protection."
            }
            Self::ZhHans => "本地 VPN 隧道意外停止，请重新连接以恢复加密 DNS 过滤。",
            Self::ZhHant => "本機 VPN 通道意外停止，請重新連線以恢復加密 DNS 過濾。",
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
    pub const fn notif_upstream_error_body(self) -> &'static str {
        match self {
            Self::En => {
                "Recent encrypted DNS lookups failed. Check your network connection or upstream DNS preset."
            }
            Self::ZhHans => "近期多次加密 DNS 解析失败，请检查网络连接或切换上游 DNS。",
            Self::ZhHant => "近期多次加密 DNS 解析失敗，請檢查網路連線或切換上游 DNS。",
            Self::Ja => {
                "最近の暗号化 DNS 名前解決に失敗しています。接続や DNS 設定を確認してください。"
            }
            Self::Ko => {
                "최근 암호화 DNS 조회에 실패했습니다. 네트워크 연결 또는 DNS 설정을 확인하세요."
            }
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
            Self::En => {
                "This clears custom rules, added filter lists, bypass apps, and theme preferences."
            }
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
            Self::ZhHans => {
                format!("当前版本 v{version} · 支持通过 GitHub Releases ({repo}) 检查与更新")
            }
            Self::ZhHant => {
                format!("目前版本 v{version} · 支援透過 GitHub Releases ({repo}) 檢查與更新")
            }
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
    // Mobile Lock-Screen / Notification-Shade Status & Silent Background Guide
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn mobile_status_notif_title(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "AdShield · Active",
            (Self::En, false) => "AdShield · Paused",
            (Self::ZhHans, true) => "AdShield · 隐私防护运行中",
            (Self::ZhHans, false) => "AdShield · 隐私防护已暂停",
            (Self::ZhHant, true) => "AdShield · 隱私防護執行中",
            (Self::ZhHant, false) => "AdShield · 隱私防護已暫停",
            (Self::Ja, true) => "AdShield · 保護中",
            (Self::Ja, false) => "AdShield · 一時停止中",
            (Self::Ko, true) => "AdShield · 보호 실행 중",
            (Self::Ko, false) => "AdShield · 보호 일시정지",
        }
    }

    #[must_use]
    pub const fn mobile_status_notif_body(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Local encrypted DNS privacy protection is active.",
            (Self::En, false) => "Local DNS privacy protection is paused.",
            (Self::ZhHans, true) => "本地加密 DNS 隐私防护正在设备端静默运行。",
            (Self::ZhHans, false) => "本地加密 DNS 隐私防护已暂停。",
            (Self::ZhHant, true) => "本機加密 DNS 隱私防護正在裝置端靜默執行。",
            (Self::ZhHant, false) => "本機加密 DNS 隱私防護已暫停。",
            (Self::Ja, true) => "ローカル暗号化 DNS プライバシー保護が端末内で動作中です。",
            (Self::Ja, false) => "ローカル DNS プライバシー保護は一時停止中です。",
            (Self::Ko, true) => "로컬 암호화 DNS 개인정보 보호가 기기 내에서 실행 중입니다.",
            (Self::Ko, false) => "로컬 DNS 개인정보 보호가 일시정지되었습니다.",
        }
    }

    #[must_use]
    pub const fn android_status_channel_name(self) -> &'static str {
        match self {
            Self::En => "Local Protection Status",
            Self::ZhHans => "常驻防护状态显示",
            Self::ZhHant => "常駐防護狀態顯示",
            Self::Ja => "保護ステータス常駐表示",
            Self::Ko => "보호 상태 상시 표시",
        }
    }

    #[must_use]
    pub const fn android_status_channel_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Optional silent status notification indicating whether local encrypted DNS protection is active."
            }
            Self::ZhHans => "可选静默状态通知，用于在通知栏显示本地加密 DNS 防护是否正在运行。",
            Self::ZhHant => "選用靜默狀態通知，用於在通知列顯示本機加密 DNS 防護是否正在執行。",
            Self::Ja => "ローカル暗号化 DNS 保護の稼働状態をサイレント表示する任意通知です。",
            Self::Ko => "로컬 암호화 DNS 보호 실행 여부를 무음으로 표시하는 선택 알림입니다.",
        }
    }

    #[must_use]
    pub const fn mobile_bg_guide_title(self) -> &'static str {
        match self {
            Self::En => "Background & status setup",
            Self::ZhHans => "后台运行与状态显示引导",
            Self::ZhHant => "背景執行與狀態顯示引導",
            Self::Ja => "バックグラウンド保護と状態表示",
            Self::Ko => "백그라운드 실행 및 상태 표시 안내",
        }
    }

    #[must_use]
    pub const fn mobile_bg_guide_intro(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Configure battery policy and optional silent status alerts so the local encrypted DNS tunnel stays stable in the background."
            }
            (Self::En, true) => {
                "Keep local encrypted DNS and Safari Content Blocker protection active when locked or switched away."
            }
            (Self::ZhHans, false) => {
                "配置电池策略与可选静默状态通知，保持本机加密 DNS 隐私通道在后台稳定运行。"
            }
            (Self::ZhHans, true) => {
                "搭配系统级加密 DNS 描述文件与 Safari 内容拦截器，在锁屏或切换应用后持续保持隐私防护。"
            }
            (Self::ZhHant, false) => {
                "設定電池策略與選用靜默狀態通知，維持本機加密 DNS 隱私通道在背景穩定執行。"
            }
            (Self::ZhHant, true) => {
                "搭配系統級加密 DNS 描述檔與 Safari 內容封鎖器，在鎖屏或切換應用後持續維持隱私防護。"
            }
            (Self::Ja, false) => {
                "バッテリー設定と任意のサイレント状態通知を構成すると、ローカル暗号化 DNS トンネルがバックグラウンドで安定動作します。"
            }
            (Self::Ja, true) => {
                "暗号化 DNS プロファイルと Safari コンテンツブロッカーで、ロック中やバックグラウンドでも保護を維持します。"
            }
            (Self::Ko, false) => {
                "배터리 정책과 선택형 무음 상태 알림을 설정하면 로컬 암호화 DNS 터널이 백그라운드에서 안정적으로 유지됩니다."
            }
            (Self::Ko, true) => {
                "암호화 DNS 프로필과 Safari 콘텐츠 차단기를 함께 설정하면 화면 잠금 중에도 개인정보 보호가 유지됩니다."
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
    pub const fn mobile_bg_badge_confirmed(self) -> &'static str {
        match self {
            Self::En => "Confirmed",
            Self::ZhHans => "已确认",
            Self::ZhHant => "已確認",
            Self::Ja => "確認済み",
            Self::Ko => "확인됨",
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
                "Optional silent status notification in the shade (hidden from lock screen) showing only active/paused state."
            }
            (Self::En, true) => {
                "Optional silent notification showing only active/paused state with zero sound or query details."
            }
            (Self::ZhHans, false) => {
                "可选在通知栏静默显示防护开关状态（锁屏自动隐藏敏感细节，不泄露域名或上游信息）。"
            }
            (Self::ZhHans, true) => {
                "可选在通知中心静默展示防护运行状态，不发声、不暴露查询记录或统计细节。"
            }
            (Self::ZhHant, false) => {
                "選用於通知列靜默顯示防護開關狀態（鎖屏自動隱藏敏感細節，不洩漏網域或上游資訊）。"
            }
            (Self::ZhHant, true) => {
                "選用於通知中心靜默顯示防護執行狀態，不發聲、不暴露查詢記錄或統計細節。"
            }
            (Self::Ja, false) => {
                "通知シェードに稼働状態のみをサイレント表示します（ロック画面には詳細を表示しません）。"
            }
            (Self::Ja, true) => {
                "保護状態のみを無音で通知します（ドメインや統計詳細は含まれません）。"
            }
            (Self::Ko, false) => {
                "알림창에 보호 활성 여부만 무음으로 표시합니다(잠금 화면에서는 민감 정보를 숨깁니다)."
            }
            (Self::Ko, true) => {
                "보호 상태만 무음으로 표시하며 도메인이나 상세 통계는 노출하지 않습니다."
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
                "Set battery usage to Unrestricted in system settings so background DNS filtering stays reliable."
            }
            Self::ZhHans => "在系统设置中允许后台无限制运行，防止省电策略中断本机加密 DNS 防护。",
            Self::ZhHant => "在系統設定中允許背景無限制執行，避免省電策略中斷本機加密 DNS 防護。",
            Self::Ja => {
                "システム設定でバッテリー使用を「制限なし」にするとバックグラウンド保護が安定します。"
            }
            Self::Ko => {
                "시스템 설정에서 배터리 사용을 '제한 없음'으로 설정하면 백그라운드 DNS 보호가 안정적으로 유지됩니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_step_ios_silent_title(self) -> &'static str {
        match self {
            Self::En => "System-level encrypted DNS & Safari shield",
            Self::ZhHans => "系统级加密 DNS 与 Safari 内容拦截",
            Self::ZhHant => "系統級加密 DNS 與 Safari 內容封鎖",
            Self::Ja => "システムレベルの暗号化 DNS と Safari 保護",
            Self::Ko => "시스템 수준 암호화 DNS 및 Safari 보호",
        }
    }

    #[must_use]
    pub const fn mobile_step_ios_silent_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Install AdShield's encrypted .mobileconfig DNS profile and enable the Safari Content Blocker for continuous low-power privacy protection."
            }
            Self::ZhHans => {
                "安装 AdShield 加密 .mobileconfig DNS 描述文件并启用 Safari 内容拦截器，在低功耗下持续保持隐私防护。"
            }
            Self::ZhHant => {
                "安裝 AdShield 加密 .mobileconfig DNS 描述檔並啟用 Safari 內容封鎖器，在低功耗下持續維持隱私防護。"
            }
            Self::Ja => {
                "暗号化 .mobileconfig DNS プロファイルと Safari コンテンツブロッカーを有効にすると省電力で保護を維持できます。"
            }
            Self::Ko => {
                "암호화 .mobileconfig DNS 프로필을 설치하고 Safari 콘텐츠 차단기를 켜면 저전력으로 개인정보 보호가 유지됩니다."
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
                "Optional silent notification showing only active/paused state (hidden on lock screen by default)."
            }
            (Self::En, true) => {
                "Optional silent status summary in Notification Center showing only active/paused state."
            }
            (Self::ZhHans, false) => {
                "可选在通知栏静默显示防护开关状态（默认不在锁屏暴露统计或上游信息）。"
            }
            (Self::ZhHans, true) => "可选在通知中心静默展示防护状态，不显示任何查询域名或计数。",
            (Self::ZhHant, false) => {
                "選用於通知列靜默顯示防護開關狀態（預設不於鎖屏暴露統計或上游資訊）。"
            }
            (Self::ZhHant, true) => "選用於通知中心靜默顯示防護狀態，不顯示任何查詢網域或計數。",
            (Self::Ja, false) => {
                "稼働状態のみを通知シェードに無音表示します（ロック画面には詳細を表示しません）。"
            }
            (Self::Ja, true) => "保護の有効・停止状態のみを通知センターに無音表示します。",
            (Self::Ko, false) => {
                "알림창에 보호 활성 상태만 무음 표시합니다(잠금 화면에는 상세 정보를 숨깁니다)."
            }
            (Self::Ko, true) => "알림 센터에 보호 활성 여부만 무음으로 표시합니다.",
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
                "Pause UI animations when backgrounded while keeping local encrypted DNS filtering alive."
            }
            (Self::En, true) => {
                "Enable VPN On-Demand auto-reconnect and zero-polling background mode so encrypted DNS protection survives screen lock."
            }
            (Self::ZhHans, false) => {
                "退回后台后自动暂停界面渲染以省电，同时保持本地加密 DNS 过滤通道稳定运行。"
            }
            (Self::ZhHans, true) => {
                "开启按需重连与低功耗后台模式，锁屏与切网时自动维持加密 DNS 隐私防护。"
            }
            (Self::ZhHant, false) => {
                "退回背景後自動暫停介面渲染以省電，同時維持本機加密 DNS 過濾通道穩定執行。"
            }
            (Self::ZhHant, true) => {
                "開啟按需重連與低功耗背景模式，鎖屏與切網時自動維持加密 DNS 隱私防護。"
            }
            (Self::Ja, false) => {
                "バックグラウンド時は UI 描画を停止して省電力化し、ローカル暗号化 DNS フィルタを維持します。"
            }
            (Self::Ja, true) => {
                "オンデマンド自動再接続と省電力バックグラウンド動作を有効にし、ロック中も保護を維持します。"
            }
            (Self::Ko, false) => {
                "백그라운드 전환 시 UI 렌더링을 멈춰 배터리를 절약하면서 로컬 암호화 DNS 필터링을 유지합니다."
            }
            (Self::Ko, true) => {
                "온디맨드 자동 재연결 및 저전력 백그라운드 모드로 화면 잠금 중에도 암호화 DNS 보호를 유지합니다."
            }
        }
    }

    #[must_use]
    pub const fn mobile_oem_keepalive_tip(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => {
                "Background tip: On devices with aggressive battery management, set Battery to Unrestricted in System Settings and disable custom Android Private DNS if local DNS filtering is bypassed."
            }
            (Self::En, true) => {
                "Background tip: For low-power continuous DNS privacy on iPhone/iPad, install the .mobileconfig encrypted DNS profile in Filters → Export and enable Safari Content Blocker."
            }
            (Self::ZhHans, false) => {
                "后台提示：在具有严格省电策略的设备上，请在系统设置中将电池策略设为「无限制」；如系统开启了自定义「私人 DNS」，请设为「关闭」以免绕过本机加密 DNS 隧道。"
            }
            (Self::ZhHans, true) => {
                "静默提示：iPhone/iPad 可前往「规则 → 导出」安装 .mobileconfig 加密 DNS 描述文件并在系统设置启用 Safari 内容拦截器，实现持续低功耗隐私防护。"
            }
            (Self::ZhHant, false) => {
                "背景提示：在具有嚴格省電策略的裝置上，請在系統設定中將電池策略設為「無限制」；若系統啟用了自訂「私人 DNS」，請設為「關閉」以免繞過本機加密 DNS 通道。"
            }
            (Self::ZhHant, true) => {
                "靜默提示：iPhone/iPad 可前往「規則 → 匯出」安裝 .mobileconfig 加密 DNS 描述檔並在系統設定啟用 Safari 內容封鎖器，實現持續低功耗隱私防護。"
            }
            (Self::Ja, false) => {
                "ヒント：省電力制限が強い端末ではバッテリー設定を「制限なし」にし、カスタム「プライベート DNS」が有効な場合はオフにするとローカル DNS 保護が安定します。"
            }
            (Self::Ja, true) => {
                "ヒント：iPhone/iPad では「フィルタ → エクスポート」から .mobileconfig 暗号化 DNS を導入し Safari 拡張を有効にすると省電力で保護が安定します。"
            }
            (Self::Ko, false) => {
                "팁: 배터리 절약 제한이 강한 기기에서는 시스템 설정에서 배터리를 '제한 없음'으로 설정하고, 사용자 지정 '프라이빗 DNS'가 켜져 있다면 꺼야 로컬 DNS 보호가 우회되지 않습니다."
            }
            (Self::Ko, true) => {
                "팁: iPhone/iPad에서는 '필터 → 내보내기'에서 .mobileconfig 암호화 DNS 프로필을 설치하고 Safari 콘텐츠 차단기를 켜면 안정적으로 보호됩니다."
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
    pub const fn btn_confirm_battery_unrestricted(self) -> &'static str {
        match self {
            Self::En => "I've Set Unrestricted",
            Self::ZhHans => "已设为无限制",
            Self::ZhHant => "已設為無限制",
            Self::Ja => "制限なしに設定済み",
            Self::Ko => "제한 없음 설정 완료",
        }
    }

    #[must_use]
    pub const fn mobile_battery_oem_confirm_prompt(self) -> &'static str {
        match self {
            Self::En => "Already set Unrestricted in your device Battery settings?",
            Self::ZhHans => "已在系统「省电策略」选择无限制但未自动同步？",
            Self::ZhHant => "已在系統「省電策略」選擇無限制但未自動同步？",
            Self::Ja => "システム設定で「制限なし」にしたのに反映されませんか？",
            Self::Ko => "시스템 배터리 설정에서 '제한 없음'을 선택했는데 반영되지 않나요?",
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
    pub const fn toast_android_battery_enabled(self) -> &'static str {
        match self {
            Self::En => "Unrestricted battery active — silent background protection stays alive",
            Self::ZhHans => "已确认电池无限制，后台静默防护将保持常驻",
            Self::ZhHant => "已確認電池無限制，背景靜默防護將保持常駐",
            Self::Ja => "バッテリー制限なしを確認しました。バックグラウンド保護を維持します",
            Self::Ko => "배터리 제한 없음이 확인되어 백그라운드 보호가 유지됩니다",
        }
    }

    #[must_use]
    pub const fn toast_android_battery_oem_confirm_hint(self) -> &'static str {
        match self {
            Self::En => {
                "Choose Unrestricted in Battery settings, then tap \"I've Set Unrestricted\" if the OS does not report it back."
            }
            Self::ZhHans => {
                "请在电池策略选择「无限制」；若系统返回后未自动同步，请点「已设为无限制」确认"
            }
            Self::ZhHant => {
                "請在電池策略選擇「無限制」；若系統返回後未自動同步，請點「已設為無限制」確認"
            }
            Self::Ja => {
                "バッテリー設定で「制限なし」を選択してください。自動反映されない場合は「制限なしに設定済み」を押してください"
            }
            Self::Ko => {
                "배터리 설정에서 '제한 없음'을 선택하세요. 자동 반영되지 않으면 '제한 없음 설정 완료'를 눌러 주세요"
            }
        }
    }

    #[must_use]
    pub const fn toast_mobile_settings_hint(self, is_ios: bool) -> &'static str {
        match (self, is_ios) {
            (Self::En, false) => "Open Android Settings → Apps → AdShield to adjust permissions",
            (Self::En, true) => {
                "Open iOS Settings → AdShield to enable Notifications & Background Refresh"
            }
            (Self::ZhHans, false) => "请前往手机「设置 → 应用 → AdShield」调整通知与电池策略",
            (Self::ZhHans, true) => "请前往 iPhone「设置 → AdShield」开启通知与后台 App 刷新",
            (Self::ZhHant, false) => "請前往手機「設定 → 應用程式 → AdShield」調整通知與電池策略",
            (Self::ZhHant, true) => "請前往 iPhone「設定 → AdShield」開啟通知與背景 App 重新整理",
            (Self::Ja, false) => "端末の「設定 → アプリ → AdShield」から権限を調整してください",
            (Self::Ja, true) => {
                "iPhone の「設定 → AdShield」で通知とバックグラウンド更新を有効にしてください"
            }
            (Self::Ko, false) => "휴대폰 설정 → 앱 → AdShield에서 알림 및 배터리 권한을 조정하세요",
            (Self::Ko, true) => {
                "iPhone 설정 → AdShield에서 알림 및 백그라운드 앱 새로 고침을 켜세요"
            }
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
                "System Private DNS ({host}) bypasses AdShield's local VPN DNS firewall. Set Private DNS to Off in Network settings to route encrypted DNS through AdShield."
            ),
            Self::ZhHans => format!(
                "当前系统启用了自定义私人 DNS（{host}），会绕过本机 VPN 加密 DNS 防火墙。请前往网络设置将「私人 DNS」设为「关闭」。"
            ),
            Self::ZhHant => format!(
                "目前系統啟用了自訂私人 DNS（{host}），會繞過本機 VPN 加密 DNS 防火牆。請前往網路設定將「私人 DNS」設為「關閉」。"
            ),
            Self::Ja => format!(
                "システムのプライベート DNS（{host}）が AdShield のローカル VPN フィルタを迂回します。ネットワーク設定でプライベート DNS を「オフ」にしてください。"
            ),
            Self::Ko => format!(
                "시스템 프라이빗 DNS({host})가 AdShield 로컬 VPN DNS 방화벽을 우회합니다. 네트워크 설정에서 프라이빗 DNS를 '사용 안 함'으로 변경해 주세요."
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
            Self::En => {
                "Android local VPN permission was not granted. Tap Start and choose OK in the system prompt."
            }
            Self::ZhHans => "未授予系统本地 VPN 连接权限，请点击开启并在系统弹窗中选择「确定」",
            Self::ZhHant => "未授予系統本機 VPN 連線權限，請點擊開啟並在系統視窗中選擇「確定」",
            Self::Ja => {
                "Android のローカル VPN 接続許可がありません。開始を押してシステムダイアログで許可してください"
            }
            Self::Ko => {
                "Android 로컬 VPN 연결 권한이 허용되지 않았습니다. 시작을 누르고 시스템 대화상자에서 확인을 선택하세요"
            }
        }
    }

    #[must_use]
    pub const fn toast_android_private_dns_hint(self) -> &'static str {
        match self {
            Self::En => "Open Settings → Network & internet → Private DNS and select Off",
            Self::ZhHans => "请在手机「设置 → 网络和互联网 / 更多连接 → 私人 DNS」选择「关闭」",
            Self::ZhHant => "請在手機「設定 → 網路與網際網路 → 私人 DNS」選擇「關閉」",
            Self::Ja => {
                "端末の「設定 → ネットワークとインターネット → プライベート DNS」をオフにしてください"
            }
            Self::Ko => {
                "휴대폰 설정 → 네트워크 및 인터넷 → 프라이빗 DNS를 '사용 안 함'으로 설정하세요"
            }
        }
    }

    // -------------------------------------------------------------------------
    // Guideline 5.4 Pre-VPN Privacy Disclosure, Legal & Local Data Controls
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn privacy_consent_title(self) -> &'static str {
        match self {
            Self::En => "Privacy & Local Data Handling",
            Self::ZhHans => "隐私与本地数据处理说明",
            Self::ZhHant => "隱私與本機資料處理說明",
            Self::Ja => "プライバシーとローカルデータ処理",
            Self::Ko => "개인정보 및 로컬 데이터 처리 안내",
        }
    }

    #[must_use]
    pub const fn privacy_consent_intro(self) -> &'static str {
        match self {
            Self::En => {
                "Before enabling AdShield's local DNS privacy protection, please review how your data is handled:"
            }
            Self::ZhHans => "在启用 AdShield 本地 DNS 隐私防护前，请查阅以下数据处理说明：",
            Self::ZhHant => "在啟用 AdShield 本機 DNS 隱私防護前，請檢視以下資料處理說明：",
            Self::Ja => {
                "ローカル DNS プライバシー保護を有効にする前に、データの取り扱いをご確認ください："
            }
            Self::Ko => {
                "로컬 DNS 개인정보 보호를 활성화하기 전에 데이터 처리 방식을 확인해 주세요:"
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_local(self) -> &'static str {
        match self {
            Self::En => {
                "• 100% On-Device Filtering: All DNS rule evaluation runs locally on your device."
            }
            Self::ZhHans => "• 100% 本地处理：所有 DNS 规则匹配与过滤均完全在您的设备本地完成。",
            Self::ZhHant => "• 100% 本機處理：所有 DNS 規則比對與過濾均完全在您的裝置本機完成。",
            Self::Ja => "• 100% 端末内処理：すべての DNS ルール判定はお使いの端末内で完結します。",
            Self::Ko => {
                "• 100% 기기 내 처리: 모든 DNS 규칙 평가와 필터링은 기기 로컬에서 수행됩니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_zero_data(self) -> &'static str {
        match self {
            Self::En => {
                "• Zero Data Collection: AdShield collects no telemetry, analytics, or personal data, and never sells or shares your traffic with third parties."
            }
            Self::ZhHans => {
                "• 零数据收集：不收集任何遥测、统计分析或个人数据，绝不向第三方出售或共享您的网络流量。"
            }
            Self::ZhHant => {
                "• 零資料收集：不收集任何遙測、統計分析或個人資料，絕不向第三方出售或共享您的網路流量。"
            }
            Self::Ja => {
                "• データ収集ゼロ：テレメトリや個人情報を一切収集せず、第三者への販売・共有も行いません。"
            }
            Self::Ko => {
                "• 데이터 수집 없음: 텔레메트리, 분석 정보, 개인정보를 수집하지 않으며 제3자에게 판매하거나 공유하지 않습니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_upstream(self) -> &'static str {
        match self {
            Self::En => {
                "• Encrypted DNS Upstream: Allowed DNS queries are resolved only via your chosen encrypted DNS provider (DoH / DoT)."
            }
            Self::ZhHans => {
                "• 加密上游解析：放行的 DNS 查询仅通过您选择的加密 DNS 提供商（DoH / DoT）解析。"
            }
            Self::ZhHant => {
                "• 加密上游解析：放行的 DNS 查詢僅透過您選擇的加密 DNS 提供商（DoH / DoT）解析。"
            }
            Self::Ja => {
                "• 暗号化アップストリーム DNS：許可された DNS クエリは選択した暗号化 DNS（DoH / DoT）のみで解決されます。"
            }
            Self::Ko => {
                "• 암호화 DNS 업스트림: 허용된 DNS 쿼리는 사용자가 선택한 암호화 DNS(DoH / DoT)로만 전송됩니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_control(self) -> &'static str {
        match self {
            Self::En => {
                "• Full Local Control: You can disable in-memory query logging or wipe all local data at any time in Settings."
            }
            Self::ZhHans => {
                "• 完全自主可控：您可随时在设置中关闭内存查询日志或一键清除所有本地数据与日志。"
            }
            Self::ZhHant => {
                "• 完全自主可控：您可隨時在設定中關閉記憶體查詢日誌或一鍵清除所有本機資料與日誌。"
            }
            Self::Ja => {
                "• 完全なローカル制御：設定からメモリ内ログの無効化やローカルデータの全消去をいつでも行えます。"
            }
            Self::Ko => {
                "• 완전한 로컬 제어: 설정에서 메모리 활동 기록을 끄거나 모든 로컬 데이터를 언제든 삭제할 수 있습니다."
            }
        }
    }

    #[must_use]
    pub const fn btn_agree_and_enable(self) -> &'static str {
        match self {
            Self::En => "Agree & Enable",
            Self::ZhHans => "同意并开启",
            Self::ZhHant => "同意並開啟",
            Self::Ja => "同意して有効化",
            Self::Ko => "동의 및 활성화",
        }
    }

    #[must_use]
    pub const fn btn_close(self) -> &'static str {
        match self {
            Self::En => "Close",
            Self::ZhHans => "关闭",
            Self::ZhHant => "關閉",
            Self::Ja => "閉じる",
            Self::Ko => "닫기",
        }
    }

    #[must_use]
    pub const fn settings_section_privacy_legal(self) -> &'static str {
        match self {
            Self::En => "Privacy & Legal",
            Self::ZhHans => "隐私与法律信息",
            Self::ZhHant => "隱私與法律資訊",
            Self::Ja => "プライバシーと法的情報",
            Self::Ko => "개인정보 및 법적 고지",
        }
    }

    #[must_use]
    pub const fn privacy_legal_card_title(self) -> &'static str {
        match self {
            Self::En => "Privacy & Open-Source Licenses",
            Self::ZhHans => "隐私保护与开源许可",
            Self::ZhHant => "隱私保護與開源授權",
            Self::Ja => "プライバシーとオープンソースライセンス",
            Self::Ko => "개인정보 보호 및 오픈소스 라이선스",
        }
    }

    #[must_use]
    pub const fn privacy_summary_desc(self) -> &'static str {
        match self {
            Self::En => {
                "100% on-device DNS filtering with zero telemetry, zero analytics, and zero personal data collection."
            }
            Self::ZhHans => "100% 本机端加密 DNS 过滤，零遥测、零统计追踪、零个人数据收集。",
            Self::ZhHant => "100% 本機端加密 DNS 過濾，零遙測、零統計追蹤、零個人資料收集。",
            Self::Ja => {
                "100% 端末内 DNS フィルタリング。テレメトリ・分析・個人データの収集は一切ありません。"
            }
            Self::Ko => {
                "100% 기기 내 DNS 필터링으로 텔레메트리, 분석 및 개인정보를 전혀 수집하지 않습니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_badge(self, accepted: bool) -> &'static str {
        match (self, accepted) {
            (Self::En, true) => "Consent accepted",
            (Self::En, false) => "Review required",
            (Self::ZhHans, true) => "已确认隐私说明",
            (Self::ZhHans, false) => "待确认说明",
            (Self::ZhHant, true) => "已確認隱私說明",
            (Self::ZhHant, false) => "待確認說明",
            (Self::Ja, true) => "同意済み",
            (Self::Ja, false) => "確認が必要",
            (Self::Ko, true) => "동의 완료",
            (Self::Ko, false) => "확인 필요",
        }
    }

    #[must_use]
    pub const fn btn_review_privacy_disclosure(self) -> &'static str {
        match self {
            Self::En => "Data Disclosure",
            Self::ZhHans => "查看隐私说明",
            Self::ZhHant => "檢視隱私說明",
            Self::Ja => "データ処理の説明",
            Self::Ko => "데이터 처리 안내",
        }
    }

    #[must_use]
    pub const fn query_logging_title(self) -> &'static str {
        match self {
            Self::En => "In-Memory Activity Log",
            Self::ZhHans => "内存查询活动日志",
            Self::ZhHant => "記憶體查詢活動日誌",
            Self::Ja => "メモリ内アクティビティログ",
            Self::Ko => "메모리 활동 기록",
        }
    }

    #[must_use]
    pub const fn query_logging_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Keep recent DNS queries in RAM only for the Activity tab. Turn off to retain zero queried domains."
            }
            Self::ZhHans => {
                "仅在内存中临时保留最近 DNS 查询以便查看活动页；关闭后不保留任何查询域名。"
            }
            Self::ZhHant => "僅於記憶體中暫存近期 DNS 查詢以供檢視；關閉後不保留任何查詢網域。",
            Self::Ja => {
                "最近の DNS クエリを RAM 内のみに保持します。オフにするとドメインを一切保持しません。"
            }
            Self::Ko => {
                "활동 탭 표시를 위해 최근 DNS 쿼리를 RAM에만 임시 보관합니다. 끄면 도메인을 전혀 보관하지 않습니다."
            }
        }
    }

    #[must_use]
    pub const fn clear_local_data_title(self) -> &'static str {
        match self {
            Self::En => "Clear All Local Data & Logs",
            Self::ZhHans => "清除所有本地数据与日志",
            Self::ZhHant => "清除所有本機資料與日誌",
            Self::Ja => "すべてのローカルデータとログを消去",
            Self::Ko => "모든 로컬 데이터 및 기록 삭제",
        }
    }

    #[must_use]
    pub const fn clear_local_data_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Wipes in-memory query logs, DNS cache, diagnostic disk logs, and local mobile tunnel files."
            }
            Self::ZhHans => "立即清除内存查询日志、DNS 缓存、本地诊断日志文件及移动端隧道数据。",
            Self::ZhHant => "立即清除記憶體查詢日誌、DNS 快取、本機診斷日誌檔及行動端通道資料。",
            Self::Ja => {
                "メモリ内ログ・DNS キャッシュ・診断ログファイル・モバイルトンネルデータをすべて消去します。"
            }
            Self::Ko => {
                "메모리 쿼리 기록, DNS 캐시, 진단 로그 파일 및 모바일 터널 데이터를 모두 삭제합니다."
            }
        }
    }

    #[must_use]
    pub const fn btn_clear_all_data(self) -> &'static str {
        match self {
            Self::En => "Clear Local Data",
            Self::ZhHans => "清除本地数据",
            Self::ZhHant => "清除本機資料",
            Self::Ja => "データを消去",
            Self::Ko => "로컬 데이터 삭제",
        }
    }

    #[must_use]
    pub const fn licenses_title(self) -> &'static str {
        match self {
            Self::En => "Open-Source Licenses",
            Self::ZhHans => "开源许可与声明",
            Self::ZhHant => "開源授權與聲明",
            Self::Ja => "オープンソースライセンス",
            Self::Ko => "오픈소스 라이선스",
        }
    }

    #[must_use]
    pub const fn licenses_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Licensed under Apache-2.0. Third-party library attributions are included in NOTICE and THIRD_PARTY_LICENSES.md."
            }
            Self::ZhHans => {
                "本项目采用 Apache-2.0 许可证，第三方开源组件声明与许可文本详见 NOTICE 与 THIRD_PARTY_LICENSES.md。"
            }
            Self::ZhHant => {
                "本專案採用 Apache-2.0 授權條款，第三方開源元件聲明與授權全文詳見 NOTICE 與 THIRD_PARTY_LICENSES.md。"
            }
            Self::Ja => {
                "Apache-2.0 ライセンスで提供されています。サードパーティ帰属表示は NOTICE および THIRD_PARTY_LICENSES.md に記載されています。"
            }
            Self::Ko => {
                "Apache-2.0 라이선스로 배포됩니다. 서드파티 라이브러리 고지는 NOTICE 및 THIRD_PARTY_LICENSES.md에 포함되어 있습니다."
            }
        }
    }

    #[must_use]
    pub const fn btn_view_open_source_notices(self) -> &'static str {
        match self {
            Self::En => "View Open-Source Notices",
            Self::ZhHans => "查看开源许可声明",
            Self::ZhHant => "檢視開源授權聲明",
            Self::Ja => "オープンソース告知を表示",
            Self::Ko => "오픈소스 고지 보기",
        }
    }

    #[must_use]
    pub const fn open_source_notices_modal_title(self) -> &'static str {
        match self {
            Self::En => "Open-Source Licenses & Notices",
            Self::ZhHans => "开源许可与第三方声明",
            Self::ZhHant => "開源授權與第三方聲明",
            Self::Ja => "オープンソースライセンスと告知",
            Self::Ko => "오픈소스 라이선스 및 고지",
        }
    }

    #[must_use]
    pub const fn activity_logging_paused_title(self) -> &'static str {
        match self {
            Self::En => "In-Memory Activity Log is paused",
            Self::ZhHans => "内存查询日志已关闭",
            Self::ZhHant => "記憶體查詢日誌已關閉",
            Self::Ja => "メモリ内アクティビティログは停止中です",
            Self::Ko => "메모리 활동 기록이 일시중지됨",
        }
    }

    #[must_use]
    pub const fn activity_logging_paused_desc(self) -> &'static str {
        match self {
            Self::En => {
                "DNS filtering continues working locally, and zero queried domains are retained in memory."
            }
            Self::ZhHans => "本地 DNS 防护继续正常运行，内存中不会记录任何查询域名。",
            Self::ZhHant => "本機 DNS 防護繼續正常執行，記憶體中不會記錄任何查詢網域。",
            Self::Ja => {
                "ローカル DNS 保護は継続中ですが、クエリされたドメインはメモリに保存されません。"
            }
            Self::Ko => "로컬 DNS 보호는 계속 동작하며 조회된 도메인은 메모리에 저장되지 않습니다.",
        }
    }

    #[must_use]
    pub const fn btn_enable_logging(self) -> &'static str {
        match self {
            Self::En => "Enable Logging",
            Self::ZhHans => "开启记录",
            Self::ZhHant => "開啟記錄",
            Self::Ja => "ログを有効化",
            Self::Ko => "기록 켜기",
        }
    }

    // -------------------------------------------------------------------------
    // Deep-Link Confirmation Modal
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn deep_link_confirm_title(self) -> &'static str {
        match self {
            Self::En => "Confirm External Link Action",
            Self::ZhHans => "确认外部链接操作",
            Self::ZhHant => "確認外部連結操作",
            Self::Ja => "外部リンク操作の確認",
            Self::Ko => "외부 링크 작업 확인",
        }
    }

    #[must_use]
    pub const fn deep_link_confirm_toggle(self, currently_enabled: bool) -> &'static str {
        match (self, currently_enabled) {
            (Self::En, true) => "An external link requested to pause DNS protection.",
            (Self::En, false) => "An external link requested to enable DNS protection.",
            (Self::ZhHans, true) => "外部链接请求暂停本地 DNS 隐私防护，是否继续？",
            (Self::ZhHans, false) => "外部链接请求开启本地 DNS 隐私防护，是否继续？",
            (Self::ZhHant, true) => "外部連結請求暫停本機 DNS 隱私防護，是否繼續？",
            (Self::ZhHant, false) => "外部連結請求開啟本機 DNS 隱私防護，是否繼續？",
            (Self::Ja, true) => "外部リンクから DNS 保護の一時停止が要求されました。",
            (Self::Ja, false) => "外部リンクから DNS 保護の有効化が要求されました。",
            (Self::Ko, true) => "외부 링크에서 DNS 보호 일시정지를 요청했습니다.",
            (Self::Ko, false) => "외부 링크에서 DNS 보호 활성화를 요청했습니다.",
        }
    }

    #[must_use]
    pub const fn deep_link_confirm_pause(self) -> &'static str {
        match self {
            Self::En => "An external link requested to pause AdShield protection.",
            Self::ZhHans => "外部链接请求暂停 AdShield 防护，是否确认？",
            Self::ZhHant => "外部連結請求暫停 AdShield 防護，是否確認？",
            Self::Ja => "外部リンクから AdShield 保護の一時停止が要求されました。",
            Self::Ko => "외부 링크에서 AdShield 보호 일시정지를 요청했습니다.",
        }
    }

    #[must_use]
    pub const fn deep_link_confirm_resume(self) -> &'static str {
        match self {
            Self::En => "An external link requested to enable AdShield protection.",
            Self::ZhHans => "外部链接请求开启 AdShield 防护，是否确认？",
            Self::ZhHant => "外部連結請求開啟 AdShield 防護，是否確認？",
            Self::Ja => "外部リンクから AdShield 保護の再開が要求されました。",
            Self::Ko => "외부 링크에서 AdShield 보호 활성화를 요청했습니다.",
        }
    }

    #[must_use]
    pub const fn deep_link_confirm_check(self) -> &'static str {
        match self {
            Self::En => "An external link requested to inspect the following domain locally:",
            Self::ZhHans => "外部链接请求在本地规则检测器中检查以下域名：",
            Self::ZhHant => "外部連結請求於本機規則檢測器中檢查以下網域：",
            Self::Ja => "外部リンクから次のドメインのローカル検査が要求されました：",
            Self::Ko => "외부 링크에서 다음 도메인의 로컬 검사를 요청했습니다:",
        }
    }

    #[must_use]
    pub const fn deep_link_confirm_add_list(self) -> &'static str {
        match self {
            Self::En => "An external link requested to add the following remote HTTPS filter list:",
            Self::ZhHans => "外部链接请求添加以下远程 HTTPS 规则订阅，请确认来源可信：",
            Self::ZhHant => "外部連結請求新增以下遠端 HTTPS 規則訂閱，請確認來源可信：",
            Self::Ja => "外部リンクから次のリモート HTTPS フィルタリストの追加が要求されました：",
            Self::Ko => "외부 링크에서 다음 원격 HTTPS 필터 목록 추가를 요청했습니다:",
        }
    }

    #[must_use]
    pub const fn dialog_clear_all_data_title(self) -> &'static str {
        match self {
            Self::En => "Clear all local data & logs?",
            Self::ZhHans => "清除所有本地数据与日志？",
            Self::ZhHant => "清除所有本機資料與日誌？",
            Self::Ja => "すべてのローカルデータとログを消去しますか？",
            Self::Ko => "모든 로컬 데이터와 기록을 삭제할까요?",
        }
    }

    #[must_use]
    pub const fn dialog_clear_all_data_desc(self) -> &'static str {
        match self {
            Self::En => {
                "This immediately wipes in-memory query logs, DNS cache, diagnostic disk logs, and local mobile tunnel files."
            }
            Self::ZhHans => "将立即清除内存查询日志、DNS 缓存、本地诊断日志文件及移动端隧道数据。",
            Self::ZhHant => "將立即清除記憶體查詢日誌、DNS 快取、本機診斷日誌檔及行動端通道資料。",
            Self::Ja => {
                "メモリ内クエリログ・DNS キャッシュ・診断ログ・モバイルトンネルデータがすべて消去されます。"
            }
            Self::Ko => {
                "메모리 쿼리 기록, DNS 캐시, 진단 로그 파일 및 모바일 터널 데이터가 즉시 삭제됩니다."
            }
        }
    }

    #[must_use]
    pub const fn notice_local_data_cleared(self) -> &'static str {
        match self {
            Self::En => "Cleared all local logs, DNS cache, and tunnel data",
            Self::ZhHans => "已清除全部本地日志、DNS 缓存与隧道数据",
            Self::ZhHant => "已清除全部本機日誌、DNS 快取與通道資料",
            Self::Ja => "すべてのローカルログ・キャッシュ・トンネルデータを消去しました",
            Self::Ko => "모든 로컬 기록, DNS 캐시 및 터널 데이터를 삭제했습니다",
        }
    }

    #[must_use]
    pub const fn btn_confirm(self) -> &'static str {
        match self {
            Self::En => "Confirm",
            Self::ZhHans => "确认执行",
            Self::ZhHant => "確認執行",
            Self::Ja => "実行する",
            Self::Ko => "확인",
        }
    }

    // -------------------------------------------------------------------------
    // Phase 5: sdns:// Deep-Link, Layer 2 HTTPS MITM Wizard & Desktop Advanced Panels
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn deep_link_confirm_sdns(self) -> &'static str {
        match self {
            Self::En => {
                "An external link requested to switch your encrypted upstream DNS to the following DNS Stamp:"
            }
            Self::ZhHans => "外部链接请求将加密上游 DNS 切换为以下 DNS Stamp，请确认来源可信：",
            Self::ZhHant => "外部連結請求將加密上游 DNS 切換為以下 DNS Stamp，請確認來源可信：",
            Self::Ja => {
                "外部リンクから暗号化アップストリーム DNS を次の DNS スタンプへ変更する要求がありました："
            }
            Self::Ko => "외부 링크에서 암호화 업스트림 DNS를 다음 DNS 스탬프로 변경하려 합니다:",
        }
    }

    #[must_use]
    pub const fn notice_invalid_sdns_stamp(self) -> &'static str {
        match self {
            Self::En => "Invalid or unsupported sdns:// DNS Stamp",
            Self::ZhHans => "无效或不支持的 sdns:// DNS Stamp",
            Self::ZhHant => "無效或不支援的 sdns:// DNS Stamp",
            Self::Ja => "無効または未対応の sdns:// DNS スタンプです",
            Self::Ko => "유효하지 않거나 지원되지 않는 sdns:// DNS 스탬프입니다",
        }
    }

    #[must_use]
    pub fn notice_sdns_applied(self, label: &str) -> String {
        match self {
            Self::En => format!("Applied custom DNS Stamp: {label}"),
            Self::ZhHans => format!("已应用自定义 DNS Stamp：{label}"),
            Self::ZhHant => format!("已套用自訂 DNS Stamp：{label}"),
            Self::Ja => format!("カスタム DNS スタンプを適用しました：{label}"),
            Self::Ko => format!("사용자 지정 DNS 스탬프를 적용했습니다: {label}"),
        }
    }

    #[must_use]
    pub const fn notice_fallback_domains_reset(self) -> &'static str {
        match self {
            Self::En => "Restored default local & router fallback domains",
            Self::ZhHans => "已恢复默认本地与路由器回退域名列表",
            Self::ZhHant => "已恢復預設本機與路由器回退網域清單",
            Self::Ja => "既定のローカル・ルーター用フォールバックドメインを復元しました",
            Self::Ko => "기본 로컬 및 라우터 폴백 도메인 목록을 복원했습니다",
        }
    }

    #[must_use]
    pub const fn notice_https_mitm_enabled(self) -> &'static str {
        match self {
            Self::En => "Layer 2 local HTTPS filtering enabled (ephemeral 24h intermediate CA)",
            Self::ZhHans => "已开启第二层本地 HTTPS 深度过滤（24 小时临时中间证书）",
            Self::ZhHant => "已開啟第二層本機 HTTPS 深度過濾（24 小時臨時中繼憑證）",
            Self::Ja => "レイヤー2 ローカル HTTPS フィルタリングを有効にしました（24時間一時中間 CA）",
            Self::Ko => "2단계 로컬 HTTPS 필터링이 활성화되었습니다(24시간 임시 중간 CA)",
        }
    }

    #[must_use]
    pub const fn notice_https_mitm_disabled(self) -> &'static str {
        match self {
            Self::En => "Returned to Layer 1 zero-CA mode (HTTPS MITM disabled)",
            Self::ZhHans => "已切回第一层零证书隐私模式（已关闭 HTTPS 深度过滤）",
            Self::ZhHant => "已切回第一層零憑證隱私模式（已關閉 HTTPS 深度過濾）",
            Self::Ja => "レイヤー1 ゼロ CA モードへ戻しました（HTTPS MITM 無効）",
            Self::Ko => "1단계 제로 CA 모드로 복귀했습니다(HTTPS MITM 비활성화)",
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_title(self) -> &'static str {
        match self {
            Self::En => "Enable Local HTTPS Filtering (Layer 2)?",
            Self::ZhHans => "开启本地 HTTPS 深度过滤（第二层）？",
            Self::ZhHant => "開啟本機 HTTPS 深度過濾（第二層）？",
            Self::Ja => "ローカル HTTPS フィルタリング（レイヤー2）を有効にしますか？",
            Self::Ko => "로컬 HTTPS 필터링(2단계)을 활성화할까요?",
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_intro(self) -> &'static str {
        match self {
            Self::En => {
                "By default, AdShield runs in Layer 1 zero-CA mode without decrypting TLS. Enabling Layer 2 enables cosmetic rules, URL path filtering, scriptlets, and Stealth Mode on HTTPS traffic:"
            }
            Self::ZhHans => {
                "默认情况下 AdShield 运行在第一层零证书模式，不解密任何 TLS 流量。开启第二层后可启用 HTTPS 页面元素隐藏、路径拦截、脚本注入与隐身模式："
            }
            Self::ZhHant => {
                "預設情況下 AdShield 執行於第一層零憑證模式，不解密任何 TLS 流量。開啟第二層後可啟用 HTTPS 頁面元素隱藏、路徑攔截、腳本注入與隱身模式："
            }
            Self::Ja => {
                "既定のレイヤー1ではローカル CA を使用せず TLS を復号しません。レイヤー2を有効にすると HTTPS 上で要素非表示・パス遮断・スクリプトレット・ステルスモードが動作します："
            }
            Self::Ko => {
                "기본 1단계에서는 로컬 CA 없이 TLS를 복호화하지 않습니다. 2단계를 활성화하면 HTTPS에서 요소 숨김, 경로 차단, 스크립틀릿 및 스텔스 모드가 동작합니다:"
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_local_ca(self) -> &'static str {
        match self {
            Self::En => {
                "100% On-Device Personal CA: A unique root certificate is generated locally on this Mac/PC and never leaves your device."
            }
            Self::ZhHans => "100% 本地专属根证书：仅在本机生成唯一根证书，永不上传或共享。",
            Self::ZhHant => "100% 本機專屬根憑證：僅於本機產生唯一根憑證，永不上傳或共用。",
            Self::Ja => "100% デバイス内生成の個人用 CA：この端末専用に生成され、外部へ送信されません。",
            Self::Ko => "100% 기기 내 개인 CA: 이 기기에서만 생성되며 외부로 전송되지 않습니다.",
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_three_layer(self) -> &'static str {
        match self {
            Self::En => {
                "3-Layer Key Isolation: The data plane only holds an in-memory 24-hour intermediate key (Zeroized on drop) and verifies upstream OCSP / CT / CRLite."
            }
            Self::ZhHans => {
                "三层密钥隔离：数据面仅在内存中持有 24 小时临时中间证书（释放即擦除），并严格执行上游 OCSP / CT / CRLite 校验。"
            }
            Self::ZhHant => {
                "三層金鑰隔離：資料面僅於記憶體中持有 24 小時臨時中繼憑證（釋放即抹除），並嚴格執行上游 OCSP / CT / CRLite 驗證。"
            }
            Self::Ja => {
                "3層鍵分離：データプレーンはメモリ内24時間中間鍵のみを保持し、上流 OCSP / CT / CRLite を検証します。"
            }
            Self::Ko => {
                "3계층 키 격리: 데이터 플레인은 메모리 내 24시간 임시 중간 키만 유지하며 업스트림 OCSP / CT / CRLite를 검증합니다."
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_exclusions(self) -> &'static str {
        match self {
            Self::En => {
                "Transparent SSL Exclusions: Pinned Apple/OCSP endpoints and EV bank certificates bypass decryption automatically and remain fully user-editable."
            }
            Self::ZhHans => {
                "透明 SSL 排除列表：Apple/OCSP 固定证书域名与银行 EV 证书默认直通放行，且所有排除项均完全透明可编辑。"
            }
            Self::ZhHant => {
                "透明 SSL 排除清單：Apple/OCSP 固定憑證網域與銀行 EV 憑證預設直通放行，且所有排除項均完全透明可編輯。"
            }
            Self::Ja => {
                "透明な SSL 除外リスト：Apple/OCSP ピン留めや EV 証明書は自動でバイパスされ、自由に編集できます。"
            }
            Self::Ko => {
                "투명한 SSL 제외 목록: Apple/OCSP 고정 도메인과 EV 은행 인증서는 자동으로 우회되며 직접 편집할 수 있습니다."
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_revocable(self) -> &'static str {
        match self {
            Self::En => {
                "Revocable Anytime: Turning off HTTPS Filtering immediately clears the ephemeral key and returns to Layer 1 zero-CA protection."
            }
            Self::ZhHans => "随时一键关闭：关闭 HTTPS 过滤后立即销毁内存临时证书并回归第一层零证书防护。",
            Self::ZhHant => "隨時一鍵關閉：關閉 HTTPS 過濾後立即銷毀記憶體臨時憑證並回歸第一層零憑證防護。",
            Self::Ja => "いつでも解除可能：オフにすると一時鍵を即座に破棄しレイヤー1へ戻ります。",
            Self::Ko => "언제든 해제 가능: 끄면 임시 키가 즉시 파기되고 1단계 제로 CA 모드로 복귀합니다.",
        }
    }

    #[must_use]
    pub const fn btn_enable_https_mitm(self) -> &'static str {
        match self {
            Self::En => "Confirm & Enable HTTPS Filtering",
            Self::ZhHans => "确认并开启 HTTPS 过滤",
            Self::ZhHant => "確認並開啟 HTTPS 過濾",
            Self::Ja => "確認して HTTPS フィルタを有効化",
            Self::Ko => "확인 및 HTTPS 필터링 활성화",
        }
    }

    #[must_use]
    pub const fn desktop_https_card_title(self) -> &'static str {
        match self {
            Self::En => "HTTPS Filtering & SSL Exclusions (Desktop)",
            Self::ZhHans => "HTTPS 深度过滤与 SSL 排除列表（桌面端）",
            Self::ZhHant => "HTTPS 深度過濾與 SSL 排除清單（桌面端）",
            Self::Ja => "HTTPS フィルタリングと SSL 除外（デスクトップ）",
            Self::Ko => "HTTPS 필터링 및 SSL 제외 목록 (데스크톱)",
        }
    }

    #[must_use]
    pub const fn desktop_https_toggle_title(self) -> &'static str {
        match self {
            Self::En => "Local HTTPS Filtering (Layer 2 CA)",
            Self::ZhHans => "本地 HTTPS 过滤（第二层专属 CA）",
            Self::ZhHant => "本機 HTTPS 過濾（第二層專屬 CA）",
            Self::Ja => "ローカル HTTPS フィルタリング（レイヤー2 CA）",
            Self::Ko => "로컬 HTTPS 필터링 (2단계 개인 CA)",
        }
    }

    #[must_use]
    pub const fn desktop_https_toggle_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Off by default (Layer 1 zero-CA). Enables cosmetic CSS, scriptlets, URL path rules, and Stealth Mode over HTTPS."
            }
            Self::ZhHans => {
                "默认关闭（第一层零证书模式）。开启后支持 HTTPS 页面元素隐藏、脚本注入、路径拦截与隐身模式。"
            }
            Self::ZhHant => {
                "預設關閉（第一層零憑證模式）。開啟後支援 HTTPS 頁面元素隱藏、腳本注入、路徑攔截與隱身模式。"
            }
            Self::Ja => {
                "既定オフ（ゼロ CA）。有効化すると HTTPS 上で CSS 非表示・スクリプトレット・パス規則が動作します。"
            }
            Self::Ko => {
                "기본 꺼짐(제로 CA). 켜면 HTTPS에서 요소 숨김, 스크립틀릿, 경로 규칙 및 스텔스 모드가 동작합니다."
            }
        }
    }

    #[must_use]
    pub const fn desktop_https_h3_title(self) -> &'static str {
        match self {
            Self::En => "Filter HTTP/3 (QUIC)",
            Self::ZhHans => "过滤 HTTP/3（QUIC）流量",
            Self::ZhHant => "過濾 HTTP/3（QUIC）流量",
            Self::Ja => "HTTP/3（QUIC）をフィルタリング",
            Self::Ko => "HTTP/3 (QUIC) 필터링",
        }
    }

    #[must_use]
    pub const fn desktop_https_h3_desc(self) -> &'static str {
        match self {
            Self::En => "When off, AdShield strips Alt-Svc / HTTPS h3 ALPN so browsers cleanly use HTTP/2.",
            Self::ZhHans => "关闭时自动剥离 Alt-Svc 与 HTTPS h3 标记，使浏览器无缝回退至 HTTP/2 过滤。",
            Self::ZhHant => "關閉時自動剝離 Alt-Svc 與 HTTPS h3 標記，使瀏覽器無縫回退至 HTTP/2 過濾。",
            Self::Ja => "オフ時は Alt-Svc / h3 ALPN を除去し HTTP/2 へ安全にフォールバックします。",
            Self::Ko => "끄면 Alt-Svc / h3 ALPN을 제거하여 브라우저가 안전하게 HTTP/2로 전환됩니다.",
        }
    }

    #[must_use]
    pub const fn desktop_https_ech_title(self) -> &'static str {
        match self {
            Self::En => "Strip ECH from local HTTPS DNS answers",
            Self::ZhHans => "向本机剥离 HTTPS 记录中的 ECH 参数",
            Self::ZhHant => "向本機剝離 HTTPS 記錄中的 ECH 參數",
            Self::Ja => "ローカル HTTPS DNS 応答から ECH を除去",
            Self::Ko => "로컬 HTTPS DNS 응답에서 ECH 제거",
        }
    }

    #[must_use]
    pub const fn desktop_https_ech_desc(self) -> &'static str {
        match self {
            Self::En => "Keeps SNI visible to the local MITM engine while preserving upstream ECH privacy.",
            Self::ZhHans => "确保本地引擎可见 SNI，同时在上游出站侧继续使用缓存 ECH 保护隐私。",
            Self::ZhHant => "確保本機引擎可見 SNI，同時於上游出站側繼續使用快取 ECH 保護隱私。",
            Self::Ja => "ローカル側で SNI を認識しつつ、上流接続ではキャッシュ済み ECH 保護を維持します。",
            Self::Ko => "로컬에서 SNI를 확인하면서 업스트림 연결에서는 ECH 보호를 유지합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_ssl_exclusions_title(self) -> &'static str {
        match self {
            Self::En => "SSL Compatibility Exclusions (transparent & editable)",
            Self::ZhHans => "SSL 兼容性排除列表（完全透明可编辑）",
            Self::ZhHant => "SSL 相容性排除清單（完全透明可編輯）",
            Self::Ja => "SSL 互換性除外リスト（編集可能）",
            Self::Ko => "SSL 호환성 제외 목록 (편집 가능)",
        }
    }

    #[must_use]
    pub const fn desktop_ssl_exclusions_placeholder(self) -> &'static str {
        match self {
            Self::En => "*.bank.example or $app=com.example.app",
            Self::ZhHans => "输入域名如 *.bank.example 或 $app=com.example.app",
            Self::ZhHant => "輸入網域如 *.bank.example 或 $app=com.example.app",
            Self::Ja => "*.bank.example または $app=com.example.app",
            Self::Ko => "*.bank.example 또는 $app=com.example.app",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_card_title(self) -> &'static str {
        match self {
            Self::En => "Stealth Mode & AntiDPI",
            Self::ZhHans => "隐身隐私模式与 AntiDPI",
            Self::ZhHant => "隱身隱私模式與 AntiDPI",
            Self::Ja => "ステルスモードと AntiDPI",
            Self::Ko => "스텔스 모드 및 AntiDPI",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_master_title(self) -> &'static str {
        match self {
            Self::En => "Enable Stealth Mode",
            Self::ZhHans => "开启隐身模式",
            Self::ZhHant => "開啟隱身模式",
            Self::Ja => "ステルスモードを有効化",
            Self::Ko => "스텔스 모드 활성화",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_master_desc(self) -> &'static str {
        match self {
            Self::En => "Strips tracking parameters, hides third-party Referer, and sends DNT/GPC signals locally.",
            Self::ZhHans => "在本地自动剥离追踪参数、隐藏第三方 Referer 并发送 DNT/GPC 隐私信号。",
            Self::ZhHant => "於本機自動剝離追蹤參數、隱藏第三方 Referer 並傳送 DNT/GPC 隱私訊號。",
            Self::Ja => "トラッキングパラメータ除去、第三者 Referer 隠蔽、DNT/GPC 送信をローカルで実行します。",
            Self::Ko => "추적 매개변수 제거, 제3자 Referer 숨김 및 DNT/GPC 신호를 로컬에서 적용합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_tracking_title(self) -> &'static str {
        match self {
            Self::En => "Strip tracking query parameters",
            Self::ZhHans => "剥离 URL 追踪参数（utm_* / fbclid 等）",
            Self::ZhHant => "剝離 URL 追蹤參數（utm_* / fbclid 等）",
            Self::Ja => "URL トラッキングパラメータを除去",
            Self::Ko => "URL 추적 매개변수 제거",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_tracking_desc(self) -> &'static str {
        match self {
            Self::En => "Removes common marketing click IDs before requests leave your device.",
            Self::ZhHans => "在请求离开本机前移除常见广告与营销点击追踪参数。",
            Self::ZhHant => "在請求離開本機前移除常見廣告與行銷點擊追蹤參數。",
            Self::Ja => "リクエスト送信前に一般的な広告クリック ID を除去します。",
            Self::Ko => "요청이 기기를 떠나기 전에 일반 광고 클릭 ID를 제거합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_dnt_title(self) -> &'static str {
        match self {
            Self::En => "Send Do-Not-Track & Global Privacy Control (GPC)",
            Self::ZhHans => "发送 DNT 与 Sec-GPC 隐私信号",
            Self::ZhHant => "傳送 DNT 與 Sec-GPC 隱私訊號",
            Self::Ja => "DNT と Sec-GPC シグナルを送信",
            Self::Ko => "DNT 및 Sec-GPC 신호 전송",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_dnt_desc(self) -> &'static str {
        match self {
            Self::En => "Appends DNT: 1 and Sec-GPC: 1 headers to outgoing HTTP requests.",
            Self::ZhHans => "向出站 HTTP 请求附加 DNT: 1 与 Sec-GPC: 1 请求头。",
            Self::ZhHant => "向出站 HTTP 請求附加 DNT: 1 與 Sec-GPC: 1 請求標頭。",
            Self::Ja => "送信 HTTP リクエストに DNT: 1 と Sec-GPC: 1 ヘッダを付与します。",
            Self::Ko => "발신 HTTP 요청에 DNT: 1 및 Sec-GPC: 1 헤더를 추가합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_ref_title(self) -> &'static str {
        match self {
            Self::En => "Hide Referer from third parties",
            Self::ZhHans => "向第三方域名隐藏 Referer 来源",
            Self::ZhHant => "向第三方網域隱藏 Referer 來源",
            Self::Ja => "サードパーティへの Referer を隠蔽",
            Self::Ko => "제3자에게 Referer 숨김",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_ref_desc(self) -> &'static str {
        match self {
            Self::En => "Rewrites cross-origin Referer headers to the target origin.",
            Self::ZhHans => "将跨域请求的 Referer 自动改写为目标站点源地址。",
            Self::ZhHant => "將跨網域請求的 Referer 自動改寫為目標站點來源位址。",
            Self::Ja => "クロスオリジン Referer を接続先オリジンへ書き換えます。",
            Self::Ko => "교차 출처 Referer 헤더를 대상 출처로 재작성합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_webrtc_title(self) -> &'static str {
        match self {
            Self::En => "Block WebRTC local IP leaks",
            Self::ZhHans => "拦截 WebRTC 本地 IP 泄露",
            Self::ZhHant => "攔截 WebRTC 本機 IP 洩漏",
            Self::Ja => "WebRTC ローカル IP 漏洩をブロック",
            Self::Ko => "WebRTC 로컬 IP 유출 차단",
        }
    }

    #[must_use]
    pub const fn desktop_stealth_webrtc_desc(self) -> &'static str {
        match self {
            Self::En => "Injects an isolated WebRTC stub when HTML content filtering is enabled.",
            Self::ZhHans => "在启用 HTML 过滤时注入轻量脚本阻止页面枚举本地网络地址。",
            Self::ZhHant => "在啟用 HTML 過濾時注入輕量腳本阻止頁面枚舉本機網路位址。",
            Self::Ja => "HTML フィルタ有効時にローカル IP 取得を防ぐスタブを注入します。",
            Self::Ko => "HTML 필터링 활성화 시 로컬 IP 노출을 막는 스텁을 주입합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_antidpi_title(self) -> &'static str {
        match self {
            Self::En => "AntiDPI TLS ClientHello fragmentation",
            Self::ZhHans => "AntiDPI TLS ClientHello 分片抗干扰",
            Self::ZhHant => "AntiDPI TLS ClientHello 分片抗干擾",
            Self::Ja => "AntiDPI TLS ClientHello フラグメント化",
            Self::Ko => "AntiDPI TLS ClientHello 분할",
        }
    }

    #[must_use]
    pub const fn desktop_antidpi_desc(self) -> &'static str {
        match self {
            Self::En => "Splits outbound TLS SNI writes into fragments (automatically skipped for direct/exempt hosts).",
            Self::ZhHans => "对出站 TLS ClientHello SNI 进行智能分片发送（自动跳过不兼容站点）。",
            Self::ZhHant => "對出站 TLS ClientHello SNI 進行智慧分片傳送（自動跳過不相容站點）。",
            Self::Ja => "送信 TLS ClientHello SNI を分割送信します（対象外ホストは自動スキップ）。",
            Self::Ko => "발신 TLS ClientHello SNI를 분할 전송합니다(예외 호스트 자동 건너뜀).",
        }
    }

    #[must_use]
    pub const fn desktop_adv_dns_card_title(self) -> &'static str {
        match self {
            Self::En => "Advanced Desktop DNS, Apps & Diagnostics",
            Self::ZhHans => "高级桌面 DNS、应用过滤与诊断",
            Self::ZhHant => "進階桌面 DNS、應用程式過濾與診斷",
            Self::Ja => "高度なデスクトップ DNS・アプリ・診断",
            Self::Ko => "고급 데스크톱 DNS, 앱 및 진단",
        }
    }

    #[must_use]
    pub const fn desktop_doh_intercept_title(self) -> &'static str {
        match self {
            Self::En => "Intercept browser-built-in DoH",
            Self::ZhHans => "拦截浏览器内置 DoH 请求",
            Self::ZhHant => "攔截瀏覽器內建 DoH 請求",
            Self::Ja => "ブラウザ内蔵 DoH をインターセプト",
            Self::Ko => "브라우저 내장 DoH 가로채기",
        }
    }

    #[must_use]
    pub const fn desktop_doh_intercept_desc(self) -> &'static str {
        match self {
            Self::En => "Answers application/dns-message POST/GET queries in-process via AdShield DNS.",
            Self::ZhHans => "在本地进程内直接接管浏览器发送的 DoH 报文，防止绕过规则。",
            Self::ZhHant => "於本機程序內直接接管瀏覽器傳送的 DoH 封包，防止繞過規則。",
            Self::Ja => "ブラウザの DoH クエリを AdShield DNS でプロセス内処理します。",
            Self::Ko => "브라우저의 DoH 쿼리를 AdShield DNS에서 인프로세스로 처리합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_sequoia_relay_title(self) -> &'static str {
        match self {
            Self::En => "macOS Sequoia Private Relay compatibility",
            Self::ZhHans => "macOS Sequoia 专用代理兼容性开关",
            Self::ZhHant => "macOS Sequoia 私密轉送相容性開關",
            Self::Ja => "macOS Sequoia プライベートリレー互換対策",
            Self::Ko => "macOS Sequoia 비공개 릴레이 호환성",
        }
    }

    #[must_use]
    pub const fn desktop_sequoia_relay_desc(self) -> &'static str {
        match self {
            Self::En => "Returns NXDOMAIN for mask.icloud.com canaries so Safari uses local DNS filtering.",
            Self::ZhHans => "对 mask.icloud.com 探测域名返回 NXDOMAIN，避免 Safari 绕过本机透明过滤。",
            Self::ZhHant => "對 mask.icloud.com 探測網域回傳 NXDOMAIN，避免 Safari 繞過本機透明過濾。",
            Self::Ja => "mask.icloud.com に NXDOMAIN を返し Safari のローカルフィルタ回避を防ぎます。",
            Self::Ko => "mask.icloud.com에 NXDOMAIN을 반환하여 Safari의 로컬 필터 우회를 방지합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_sdns_label(self) -> &'static str {
        match self {
            Self::En => "Custom sdns:// DNS Stamp (DoH / DoT / DoQ / DNSCrypt)",
            Self::ZhHans => "自定义 sdns:// DNS Stamp（支持 DoH / DoT / DoQ / DNSCrypt）",
            Self::ZhHant => "自訂 sdns:// DNS Stamp（支援 DoH / DoT / DoQ / DNSCrypt）",
            Self::Ja => "カスタム sdns:// DNS スタンプ（DoH / DoT / DoQ / DNSCrypt）",
            Self::Ko => "사용자 지정 sdns:// DNS 스탬프 (DoH / DoT / DoQ / DNSCrypt)",
        }
    }

    #[must_use]
    pub const fn desktop_sdns_placeholder(self) -> &'static str {
        match self {
            Self::En => "sdns://...",
            Self::ZhHans => "粘贴 sdns://... 印记字符串",
            Self::ZhHant => "貼上 sdns://... 印記字串",
            Self::Ja => "sdns://... スタンプを貼り付け",
            Self::Ko => "sdns://... 스탬프 입력",
        }
    }

    #[must_use]
    pub const fn btn_apply(self) -> &'static str {
        match self {
            Self::En => "Apply",
            Self::ZhHans => "应用",
            Self::ZhHant => "套用",
            Self::Ja => "適用",
            Self::Ko => "적용",
        }
    }

    #[must_use]
    pub fn desktop_fallback_domains_summary(self, count: usize) -> String {
        match self {
            Self::En => format!("Local / router fallback domains ({count} transparent entries)"),
            Self::ZhHans => format!("本地与路由器回退域名（共 {count} 条透明规则）"),
            Self::ZhHant => format!("本機與路由器回退網域（共 {count} 條透明規則）"),
            Self::Ja => format!("ローカル・ルーター用フォールバックドメイン（{count} 件）"),
            Self::Ko => format!("로컬/라우터 폴백 도메인 ({count}개 항목)"),
        }
    }

    #[must_use]
    pub const fn btn_reset_fallback(self) -> &'static str {
        match self {
            Self::En => "Reset Fallback List",
            Self::ZhHans => "恢复默认列表",
            Self::ZhHant => "恢復預設清單",
            Self::Ja => "既定リストに戻す",
            Self::Ko => "기본 목록 복원",
        }
    }

    #[must_use]
    pub const fn desktop_har_title(self) -> &'static str {
        match self {
            Self::En => "Opt-in HAR traffic recording (0600 local file)",
            Self::ZhHans => "手动开启 HAR 流量抓包诊断（仅 0600 本地文件）",
            Self::ZhHant => "手動開啟 HAR 流量擷取診斷（僅 0600 本機檔案）",
            Self::Ja => "オプトイン HAR 記録（0600 ローカルファイル）",
            Self::Ko => "선택형 HAR 트래픽 기록 (0600 로컬 파일)",
        }
    }

    #[must_use]
    pub const fn desktop_har_desc(self) -> &'static str {
        match self {
            Self::En => "Strictly off by default. Records decrypted HTTP metadata locally only while explicitly enabled.",
            Self::ZhHans => "默认严格关闭，仅在排查网页规则问题时按需开启，绝不上传。",
            Self::ZhHant => "預設嚴格關閉，僅於排查網頁規則問題時按需開啟，絕不上傳。",
            Self::Ja => "既定オフ。手動で有効にした間のみローカルへ診断用 HAR を記録します。",
            Self::Ko => "기본 꺼짐. 명시적으로 켠 동안에만 진단용 HAR을 로컬에 기록합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_apps_title(self) -> &'static str {
        match self {
            Self::En => "Filtered Desktop Applications",
            Self::ZhHans => "桌面端过滤应用列表",
            Self::ZhHant => "桌面端過濾應用程式清單",
            Self::Ja => "フィルタ対象デスクトップアプリ",
            Self::Ko => "필터링 대상 데스크톱 앱",
        }
    }

    #[must_use]
    pub const fn btn_scan_apps(self) -> &'static str {
        match self {
            Self::En => "Scan Apps",
            Self::ZhHans => "扫描应用",
            Self::ZhHant => "掃描應用",
            Self::Ja => "アプリをスキャン",
            Self::Ko => "앱 스캔",
        }
    }

    #[must_use]
    pub const fn har_active_badge(self) -> &'static str {
        match self {
            Self::En => "HAR REC",
            Self::ZhHans => "HAR 录制中",
            Self::ZhHant => "HAR 錄製中",
            Self::Ja => "HAR 記録中",
            Self::Ko => "HAR 기록 중",
        }
    }

    // -------------------------------------------------------------------------
    // Curated Open-Source Catalog (Pure Metadata, 1-Click HTTPS Subscribe)
    // -------------------------------------------------------------------------

    #[must_use]
    pub const fn recommended_catalog_title(self) -> &'static str {
        match self {
            Self::En => "Recommended Open-Source Catalog",
            Self::ZhHans => "精选开源规则目录（一键订阅）",
            Self::ZhHant => "精選開源規則目錄（一鍵訂閱）",
            Self::Ja => "おすすめオープンソースカタログ",
            Self::Ko => "추천 오픈소스 필터 카탈로그",
        }
    }

    #[must_use]
    pub const fn recommended_catalog_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Zero rules are bundled in the app. Pick any community open-source list below to download live over HTTPS:"
            }
            Self::ZhHans => {
                "应用安装包内不含任何硬编码黑名单。按需点击下方开源社区规则即可自动经 HTTPS 拉取并定期更新："
            }
            Self::ZhHant => {
                "應用程式內不含任何硬編碼黑名單。按需點擊下方開源社群規則即可自動經 HTTPS 同步並定期更新："
            }
            Self::Ja => {
                "アプリ本体にはルールを同梱していません。下のコミュニティ一覧から選んで HTTPS 経由で取得できます："
            }
            Self::Ko => {
                "앱에는 규칙이 내장되어 있지 않습니다. 아래 오픈소스 목록을 선택하면 HTTPS로 바로 동기화됩니다:"
            }
        }
    }

    #[must_use]
    pub const fn btn_starter_pack(self) -> &'static str {
        match self {
            Self::En => "One-Tap Starter Pack",
            Self::ZhHans => "一键订阅推荐组合",
            Self::ZhHant => "一鍵訂閱推薦組合",
            Self::Ja => "おすすめセットを一括追加",
            Self::Ko => "추천 스타터 팩 추가",
        }
    }

    #[must_use]
    pub const fn btn_subscribe_now(self) -> &'static str {
        match self {
            Self::En => "Subscribe",
            Self::ZhHans => "订阅",
            Self::ZhHant => "訂閱",
            Self::Ja => "追加",
            Self::Ko => "구독",
        }
    }

    #[must_use]
    pub const fn badge_subscribed(self) -> &'static str {
        match self {
            Self::En => "Added",
            Self::ZhHans => "已添加",
            Self::ZhHant => "已新增",
            Self::Ja => "追加済み",
            Self::Ko => "추가됨",
        }
    }

    #[must_use]
    pub const fn recommended_entry_summary(
        self,
        entry: &adshield_filter::RecommendedListEntry,
    ) -> &'static str {
        match self {
            Self::ZhHans | Self::ZhHant => entry.summary_zh,
            Self::En | Self::Ja | Self::Ko => entry.summary_en,
        }
    }

    #[must_use]
    pub const fn desktop_apps_tier1_hint(self) -> &'static str {
        match self {
            Self::En => {
                "Per-application allowlist applies in macOS System Extension (Tier 1) mode; local system proxy mode filters all apps using system proxy settings."
            }
            Self::ZhHans => {
                "提示：按应用筛选名单在 macOS 系统扩展（Tier 1）模式下生效；当前本地系统代理模式默认接管遵循系统代理的应用。"
            }
            Self::ZhHant => {
                "提示：依應用程式篩選清單於 macOS 系統延伸功能（Tier 1）模式生效；目前本機系統代理模式預設接管遵循系統代理的應用。"
            }
            Self::Ja => {
                "アプリ別フィルタは macOS システム拡張（Tier 1）モードで有効になります。"
            }
            Self::Ko => {
                "앱별 필터 목록은 macOS 시스템 확장(Tier 1) 모드에서 적용됩니다."
            }
        }
    }
}
