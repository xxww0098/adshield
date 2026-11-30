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
                "Upstream DNS, filtering engine, GitHub acceleration & local proxy (optional)"
            }
            Self::ZhHans => "上游 DNS、过滤引擎、GitHub 加速与本地代理（默认已优化，按需调整）",
            Self::ZhHant => "上游 DNS、過濾引擎、GitHub 加速與本機代理（預設已最佳化，按需調整）",
            Self::Ja => "アップストリーム DNS・エンジン・GitHub 加速・ローカルプロキシ（任意）",
            Self::Ko => "업스트림 DNS, 필터링 엔진, GitHub 가속 및 로컬 프록시 (선택 사항)",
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
    pub const fn system_proxy_cmd_label(self) -> &'static str {
        match self {
            Self::En => "HTTP/HTTPS proxy setup command",
            Self::ZhHans => "HTTP/HTTPS 代理配置命令",
            Self::ZhHant => "HTTP/HTTPS 代理設定指令",
            Self::Ja => "HTTP/HTTPS プロキシ設定コマンド",
            Self::Ko => "HTTP/HTTPS 프록시 설정 명령",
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
    pub const fn btn_copied(self) -> &'static str {
        match self {
            Self::En => "Copied",
            Self::ZhHans => "已复制",
            Self::ZhHant => "已複製",
            Self::Ja => "コピー済み",
            Self::Ko => "복사됨",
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
            Self::En => "KiB / 15,360 KiB iOS extension limit",
            Self::ZhHans => "KiB / 15,360 KiB iOS 扩展上限",
            Self::ZhHant => "KiB / 15,360 KiB iOS 擴充上限",
            Self::Ja => "KiB / 15,360 KiB iOS 拡張上限",
            Self::Ko => "KiB / 15,360 KiB iOS 확장 한도",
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
            Self::ZhHans => "排除应用",
            Self::ZhHant => "排除應用程式",
            Self::Ja => "除外アプリ",
            Self::Ko => "제외 앱",
        }
    }

    #[must_use]
    pub const fn android_bypass_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Traffic from apps listed here bypasses local DNS filtering (useful for banking or carrier apps)."
            }
            Self::ZhHans => "加入此列表的应用将绕过本地 DNS 过滤（适用于银行或部分特定应用）。",
            Self::ZhHant => "加入此清單的應用程式將略過本機 DNS 過濾（適用於銀行或特定應用程式）。",
            Self::Ja => {
                "登録したアプリはローカル DNS 保護を経由しません（銀行アプリなどに便利です）。"
            }
            Self::Ko => {
                "여기에 추가된 앱은 로컬 DNS 필터링을 거치지 않습니다(금융 또는 특수 앱용)."
            }
        }
    }

    #[must_use]
    pub const fn android_bypass_empty(self) -> &'static str {
        match self {
            Self::En => "No excluded apps. All Android apps route through AdShield.",
            Self::ZhHans => "暂无排除应用，所有 Android 应用均经过 AdShield 过滤。",
            Self::ZhHant => "尚無排除應用程式，所有 Android 應用皆經由 AdShield 過濾。",
            Self::Ja => "除外アプリはありません。すべての Android アプリが AdShield を経由します。",
            Self::Ko => "제외 앱이 없습니다. 모든 Android 앱이 AdShield를 통해 필터링됩니다.",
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
    pub const fn btn_add(self) -> &'static str {
        match self {
            Self::En => "Add",
            Self::ZhHans => "添加",
            Self::ZhHant => "新增",
            Self::Ja => "追加",
            Self::Ko => "추가",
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
            Self::En => "HTTPS Content Filtering",
            Self::ZhHans => "HTTPS 内容过滤",
            Self::ZhHant => "HTTPS 內容過濾",
            Self::Ja => "HTTPS コンテンツフィルタリング",
            Self::Ko => "HTTPS 콘텐츠 필터링",
        }
    }

    #[must_use]
    pub const fn desktop_https_toggle_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Off by default (zero-CA DNS mode). Decrypts HTTPS locally to enable cosmetic rules, URL path filtering, scriptlets, and Stealth Mode."
            }
            Self::ZhHans => {
                "默认关闭（零证书 DNS 模式）。开启后在本地解密 HTTPS，支持元素隐藏、路径过滤、脚本注入与隐身模式。"
            }
            Self::ZhHant => {
                "預設關閉（零憑證 DNS 模式）。開啟後於本機解密 HTTPS，支援元素隱藏、路徑過濾、腳本注入與隱身模式。"
            }
            Self::Ja => {
                "既定オフ（ゼロ CA モード）。有効にするとローカルで HTTPS を復号し、要素非表示・パス遮断・スクリプトレット・ステルスモードが動作します。"
            }
            Self::Ko => {
                "기본 꺼짐(제로 CA 모드). 켜면 로컬에서 HTTPS를 복호화해 요소 숨김, 경로 필터링, 스크립틀릿 및 스텔스 모드가 동작합니다."
            }
        }
    }

    #[must_use]
    pub const fn desktop_https_ca_guide_title(self) -> &'static str {
        match self {
            Self::En => "Local Root CA trust setup required",
            Self::ZhHans => "需要手动安装并信任本地根证书",
            Self::ZhHant => "需要手動安裝並信任本機根憑證",
            Self::Ja => "ローカルルート CA の手動信頼設定が必要です",
            Self::Ko => "로컬 루트 CA 수동 신뢰 설정 필요",
        }
    }

    #[must_use]
    pub const fn desktop_https_ca_guide_body(self) -> &'static str {
        match self {
            Self::En => {
                "In local proxy mode, AdShield persists your personal Root CA locally (0600 private key) and does NOT automatically modify your OS trust store. Download http://local.adshield.internal/cert.cer while the proxy is active (or import the saved root_ca.cer file) and mark it trusted in your OS/browser. Clearing All Local Data deletes the persisted Root CA."
            }
            Self::ZhHans => {
                "在本地系统代理模式下，AdShield 仅在本机持久化您的专属根证书（私钥 0600 权限），不会自动修改系统信任库。请在代理运行期间访问 http://local.adshield.internal/cert.cer 下载（或直接导入下方保存的 root_ca.cer 文件）并在系统/浏览器中设为始终信任。执行「清除所有本地数据」会一并删除该根证书。"
            }
            Self::ZhHant => {
                "在本機系統代理模式下，AdShield 僅於本機持久化您的專屬根憑證（私鑰 0600 權限），不會自動修改系統信任庫。請於代理執行期間存取 http://local.adshield.internal/cert.cer 下載（或直接匯入下方儲存的 root_ca.cer 檔案）並於系統/瀏覽器設為永遠信任。執行「清除所有本機資料」會一併刪除此根憑證。"
            }
            Self::Ja => {
                "ローカルプロキシモードでは個人用ルート CA を端末内のみに保存（秘密鍵 0600）し、OS 信頼ストアは自動変更しません。プロキシ稼働中に http://local.adshield.internal/cert.cer を取得するか下の root_ca.cer を OS／ブラウザにインポートして信頼してください。「すべてのローカルデータを消去」で削除されます。"
            }
            Self::Ko => {
                "로컬 프록시 모드에서 AdShield는 개인 루트 CA를 기기에만 저장(개인키 0600)하며 OS 신뢰 저장소를 자동 수정하지 않습니다. 프록시 활성 상태에서 http://local.adshield.internal/cert.cer 를 받거나 아래 root_ca.cer 파일을 OS/브라우저에 가져와 신뢰하세요. 모든 로컬 데이터 삭제 시 함께 제거됩니다."
            }
        }
    }

    #[must_use]
    pub fn desktop_https_ca_file_label(self, path: &str) -> String {
        match self {
            Self::En => format!("Certificate file: {path}"),
            Self::ZhHans => format!("本地证书路径：{path}"),
            Self::ZhHant => format!("本機憑證路徑：{path}"),
            Self::Ja => format!("証明書ファイル：{path}"),
            Self::Ko => format!("인증서 파일: {path}"),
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
            Self::En => {
                "When off, AdShield strips Alt-Svc / h3 ALPN so browsers fall back cleanly to HTTP/2."
            }
            Self::ZhHans => {
                "关闭时自动移除 Alt-Svc 与 h3 协商标记，让浏览器平稳回退到 HTTP/2 过滤。"
            }
            Self::ZhHant => {
                "關閉時自動移除 Alt-Svc 與 h3 協商標記，讓瀏覽器平穩回退至 HTTP/2 過濾。"
            }
            Self::Ja => {
                "オフ時は Alt-Svc / h3 ALPN を除去し、ブラウザを安全に HTTP/2 へフォールバックします。"
            }
            Self::Ko => {
                "끄면 Alt-Svc / h3 ALPN을 제거하여 브라우저가 안전하게 HTTP/2로 전환됩니다."
            }
        }
    }

    #[must_use]
    pub const fn desktop_https_ech_title(self) -> &'static str {
        match self {
            Self::En => "Strip ECH from local DNS answers",
            Self::ZhHans => "向本机移除 DNS 中的 ECH 参数",
            Self::ZhHant => "向本機移除 DNS 中的 ECH 參數",
            Self::Ja => "ローカル DNS 応答から ECH を除去",
            Self::Ko => "로컬 DNS 응답에서 ECH 제거",
        }
    }

    #[must_use]
    pub const fn desktop_https_ech_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Lets local HTTPS filtering read the domain name (SNI) while keeping upstream connections encrypted."
            }
            Self::ZhHans => {
                "让本机 HTTPS 过滤可识别目标域名（SNI），同时在上游连接中保留 ECH 隐私保护。"
            }
            Self::ZhHant => {
                "讓本機 HTTPS 過濾可辨識目標網域（SNI），同時於上游連線中保留 ECH 隱私保護。"
            }
            Self::Ja => {
                "ローカル側で接続先ドメイン（SNI）を判定しつつ、上流通信では ECH 保護を維持します。"
            }
            Self::Ko => {
                "로컬 필터링이 도메인(SNI)을 확인할 수 있게 하면서 업스트림 연결에서는 ECH 보호를 유지합니다."
            }
        }
    }

    #[must_use]
    pub const fn desktop_ssl_exclusions_title(self) -> &'static str {
        match self {
            Self::En => "SSL exclusions",
            Self::ZhHans => "SSL 排除列表",
            Self::ZhHant => "SSL 排除清單",
            Self::Ja => "SSL 除外リスト",
            Self::Ko => "SSL 제외 목록",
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
            Self::En => {
                "Strips tracking parameters, hides third-party Referer, and sends DNT/GPC signals locally."
            }
            Self::ZhHans => "在本地自动剥离追踪参数、隐藏第三方 Referer 并发送 DNT/GPC 隐私信号。",
            Self::ZhHant => "於本機自動剝離追蹤參數、隱藏第三方 Referer 並傳送 DNT/GPC 隱私訊號。",
            Self::Ja => {
                "トラッキングパラメータ除去、第三者 Referer 隠蔽、DNT/GPC 送信をローカルで実行します。"
            }
            Self::Ko => {
                "추적 매개변수 제거, 제3자 Referer 숨김 및 DNT/GPC 신호를 로컬에서 적용합니다."
            }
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
            Self::En => {
                "Splits outbound TLS SNI writes into fragments (automatically skipped for direct/exempt hosts)."
            }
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
            Self::En => "Intercept browser DNS-over-HTTPS (DoH)",
            Self::ZhHans => "拦截浏览器内置 DoH 请求",
            Self::ZhHant => "攔截瀏覽器內建 DoH 請求",
            Self::Ja => "ブラウザ内蔵 DoH をインターセプト",
            Self::Ko => "브라우저 내장 DoH 가로채기",
        }
    }

    #[must_use]
    pub const fn desktop_doh_intercept_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Routes browser-built-in DoH requests through AdShield DNS so your filter rules still apply."
            }
            Self::ZhHans => "在本地接管浏览器内置 DoH 查询，防止绕过当前过滤规则。",
            Self::ZhHant => "於本機接管瀏覽器內建 DoH 查詢，防止繞過目前過濾規則。",
            Self::Ja => "ブラウザ内蔵 DoH クエリを AdShield DNS で処理し、ルール回避を防ぎます。",
            Self::Ko => "브라우저 내장 DoH 쿼리를 AdShield DNS로 처리해 필터 우회를 방지합니다.",
        }
    }

    #[must_use]
    pub const fn desktop_sequoia_relay_title(self) -> &'static str {
        match self {
            Self::En => "macOS Sequoia Private Relay compatibility",
            Self::ZhHans => "macOS Sequoia iCloud 专用代理兼容",
            Self::ZhHant => "macOS Sequoia iCloud 私密轉送相容性",
            Self::Ja => "macOS Sequoia プライベートリレー互換対策",
            Self::Ko => "macOS Sequoia 비공개 릴레이 호환성",
        }
    }

    #[must_use]
    pub const fn desktop_sequoia_relay_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Blocks Safari's mask.icloud.com probe with NXDOMAIN so local DNS filtering stays active."
            }
            Self::ZhHans => "对 mask.icloud.com 探测返回 NXDOMAIN，避免 Safari 绕过本机 DNS 过滤。",
            Self::ZhHant => "對 mask.icloud.com 探測回傳 NXDOMAIN，避免 Safari 繞過本機 DNS 過濾。",
            Self::Ja => {
                "mask.icloud.com への確認に NXDOMAIN を返し、Safari がローカル保護を迂回するのを防ぎます。"
            }
            Self::Ko => {
                "mask.icloud.com 확인 요청에 NXDOMAIN을 반환해 Safari의 로컬 필터 우회를 방지합니다."
            }
        }
    }

    #[must_use]
    pub fn desktop_sdns_label(self) -> String {
        let protos = compiled_sdns_protocols_label();
        match self {
            Self::En => format!("Custom sdns:// DNS Stamp ({protos})"),
            Self::ZhHans => format!("自定义 sdns:// DNS Stamp（支持 {protos}）"),
            Self::ZhHant => format!("自訂 sdns:// DNS Stamp（支援 {protos}）"),
            Self::Ja => format!("カスタム sdns:// DNS スタンプ（{protos}）"),
            Self::Ko => format!("사용자 지정 sdns:// DNS 스탬프 ({protos})"),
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
            Self::En => "Save HTTP diagnostic log (HAR)",
            Self::ZhHans => "保存 HTTP 诊断抓包（HAR）",
            Self::ZhHant => "儲存 HTTP 診斷擷取（HAR）",
            Self::Ja => "HTTP 診断ログ（HAR）を保存",
            Self::Ko => "HTTP 진단 로그(HAR) 저장",
        }
    }

    #[must_use]
    pub const fn desktop_har_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Off by default. Temporarily writes decrypted HTTP metadata to a private local file (0600) while enabled."
            }
            Self::ZhHans => {
                "默认关闭。开启期间仅将解密后的 HTTP 元数据写入本地私有文件（0600 权限），绝不上传。"
            }
            Self::ZhHant => {
                "預設關閉。開啟期間僅將解密後的 HTTP 中繼資料寫入本機私有檔案（0600 權限），絕不上傳。"
            }
            Self::Ja => {
                "既定オフ。有効な間のみ復号済み HTTP メタデータをローカル専用ファイル（0600）に記録します。"
            }
            Self::Ko => {
                "기본 꺼짐. 켠 동안에만 복호화된 HTTP 메타데이터를 로컬 전용 파일(0600)에 기록합니다."
            }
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
                "Per-app selection applies in macOS System Extension mode. In local proxy mode, all apps using the system proxy are filtered."
            }
            Self::ZhHans => {
                "按应用筛选仅在 macOS 系统扩展模式下生效；当前本地系统代理模式会过滤所有走系统代理的应用。"
            }
            Self::ZhHant => {
                "依應用程式篩選僅於 macOS 系統延伸功能模式生效；目前本機系統代理模式會過濾所有使用系統代理的應用。"
            }
            Self::Ja => {
                "アプリ別選択は macOS システム拡張モードで有効です。ローカルプロキシモードではシステムプロキシ経由の通信が対象になります。"
            }
            Self::Ko => {
                "앱별 선택은 macOS 시스템 확장 모드에서 적용됩니다. 로컬 프록시 모드에서는 시스템 프록시를 사용하는 모든 앱이 필터링됩니다."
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

/// Returns the accurate list of `sdns://` upstream protocols compiled into the active build target.
#[must_use]
fn compiled_sdns_protocols_label() -> &'static str {
    let has_doq = adshield_dns::parse_upstream_uri("quic://127.0.0.1:853", &[])
        .is_ok_and(|p| p.is_supported_in_this_build());
    let has_dnscrypt = adshield_dns::DnsStamp::Dnscrypt {
        props: adshield_dns::StampProps::default(),
        addr: "127.0.0.1:443".to_owned(),
        provider_pk: [0u8; 32],
        provider_name: "2.dnscrypt-cert.example".to_owned(),
    }
    .to_upstream_protocol(&[])
    .is_ok_and(|p| p.is_supported_in_this_build());

    match (has_doq, has_dnscrypt) {
        (true, true) => "DoH / DoT / DoQ / DNSCrypt",
        (true, false) => "DoH / DoT / DoQ",
        (false, true) => "DoH / DoT / DNSCrypt",
        (false, false) => "DoH / DoT",
    }
}
