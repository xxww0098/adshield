//! Settings, updates, and desktop advanced panel localized strings.

use super::Lang;
use crate::state::{AppAppearance, ThemeAccent};

impl Lang {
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

    #[must_use]
    pub const fn toggle_on_off(self, enabled: bool) -> &'static str {
        match (self, enabled) {
            (Self::En, true) => "ON",
            (Self::En, false) => "OFF",
            (Self::ZhHans, true) => "开启",
            (Self::ZhHans, false) => "关闭",
            (Self::ZhHant, true) => "開啟",
            (Self::ZhHant, false) => "關閉",
            (Self::Ja, true) => "オン",
            (Self::Ja, false) => "オフ",
            (Self::Ko, true) => "켜짐",
            (Self::Ko, false) => "꺼짐",
        }
    }
}
