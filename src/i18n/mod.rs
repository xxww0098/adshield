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
//! All UI strings are strongly typed methods on [`Lang`], split by domain across submodules
//! while preserving compile-time exhaustiveness across every supported locale.

mod activity;
mod desktop;
mod filters;
mod modals_mobile;
mod notices;
mod protection;
mod settings;

use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};

use crate::state::AppTab;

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
}
