//! Native desktop application menu and system tray localized strings.

use super::Lang;

impl Lang {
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
            Self::ZhHans => "打开活动日志",
            Self::ZhHant => "開啟活動日誌",
            Self::Ja => "アクティビティログを開く",
            Self::Ko => "활동 기록 열기",
        }
    }
}
