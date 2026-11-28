//! Protection / Dashboard localized strings.

use adshield_dns::{BlockMode, QueryOutcome};
use nsh_core::platform::Os;

use super::Lang;

impl Lang {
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
            (Self::ZhHans, true) => "暂停",
            (Self::ZhHans, false) => "开启",
            (Self::ZhHant, true) => "暫停",
            (Self::ZhHant, false) => "開啟",
            (Self::Ja, true) => "一時停止",
            (Self::Ja, false) => "オンにする",
            (Self::Ko, true) => "일시정지",
            (Self::Ko, false) => "켜기",
        }
    }

    #[must_use]
    pub const fn hero_subtitle(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::En, true) => "Encrypted DNS & tracker firewall active on this device.",
            (Self::En, false) => "Turn on protection to filter trackers locally.",
            (Self::ZhHans, true) => "本地加密 DNS 与追踪防护正在运行",
            (Self::ZhHans, false) => "开启后将在本机过滤追踪器与遥测请求",
            (Self::ZhHant, true) => "本機加密 DNS 與追蹤防護正在執行",
            (Self::ZhHant, false) => "開啟後將在本機過濾追蹤器與遙測請求",
            (Self::Ja, true) => "ローカル暗号化 DNS とトラッカー保護が動作中",
            (Self::Ja, false) => "オンにするとトラッカー通信を端末内で遮断します",
            (Self::Ko, true) => "로컬 암호화 DNS 및 추적 방화벽 동작 중",
            (Self::Ko, false) => "켜면 기기 내에서 추적기를 로컬로 필터링합니다",
        }
    }

    #[must_use]
    pub const fn data_saved_hint(self, blocked: u64) -> &'static str {
        match (self, blocked > 0) {
            (Self::En, false) => "Estimated savings once blocking starts",
            (Self::En, true) => "Blocked tracker & telemetry traffic",
            (Self::ZhHans, false) => "开启拦截后将统计节省的流量",
            (Self::ZhHans, true) => "已节省的追踪与遥测流量",
            (Self::ZhHant, false) => "開啟封鎖後將統計節省的流量",
            (Self::ZhHant, true) => "已節省的追蹤與遙測流量",
            (Self::Ja, false) => "ブロック開始後に節約量を計算",
            (Self::Ja, true) => "遮断したトラッカー・テレメトリ通信",
            (Self::Ko, false) => "차단이 시작되면 절약량이 표시됩니다",
            (Self::Ko, true) => "차단된 추적기 및 텔레메트리 트래픽",
        }
    }

    #[must_use]
    pub const fn protection_overview_title(self) -> &'static str {
        match self {
            Self::En => "Protection overview",
            Self::ZhHans => "防护概览",
            Self::ZhHant => "防護概覽",
            Self::Ja => "保護の概要",
            Self::Ko => "보호 개요",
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
                "Auto system proxy failed ({err}). Local proxy ready at {addr}."
            ),
            Self::ZhHans => format!(
                "未能自动接管系统代理（{err}），本地代理已就绪于 {addr}。"
            ),
            Self::ZhHant => format!(
                "未能自動接管系統代理（{err}），本機代理已就緒於 {addr}。"
            ),
            Self::Ja => format!(
                "システムプロキシの自動設定に失敗（{err}）。{addr} で待機中です。"
            ),
            Self::Ko => format!(
                "시스템 프록시 자동 설정 실패({err}). {addr}에서 대기 중입니다."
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
            Self::En => "Encrypted DNS & CNAME Protection",
            Self::ZhHans => "加密 DNS 与 CNAME 防护",
            Self::ZhHant => "加密 DNS 與 CNAME 防護",
            Self::Ja => "暗号化 DNS・CNAME 保護",
            Self::Ko => "암호화 DNS 및 CNAME 보호",
        }
    }

    #[must_use]
    pub const fn shield_pillar_url_sources(self) -> &'static str {
        match self {
            Self::En => "Filter Lists & Local Files",
            Self::ZhHans => "规则列表与本地文件",
            Self::ZhHant => "規則清單與本機檔案",
            Self::Ja => "フィルタリスト・ローカルファイル",
            Self::Ko => "필터 목록 및 로컬 파일",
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
            Self::En => "No filter rules active",
            Self::ZhHans => "当前暂无过滤规则",
            Self::ZhHant => "目前尚無過濾規則",
            Self::Ja => "有効なフィルタルールがありません",
            Self::Ko => "활성 필터 규칙이 없습니다",
        }
    }

    #[must_use]
    pub const fn protection_no_rules_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Encrypted DNS is ready, with zero bundled blocklists. Add a filter list URL, import a file, or add custom rules to start filtering."
            }
            Self::ZhHans => {
                "加密 DNS 已就绪，应用不内置任何拦截列表。添加规则列表链接、导入文件或创建自定义规则即可开始过滤。"
            }
            Self::ZhHant => {
                "加密 DNS 已就緒，應用程式不內建任何封鎖清單。新增規則清單連結、匯入檔案或建立自訂規則即可開始過濾。"
            }
            Self::Ja => {
                "暗号化 DNS は準備完了です（同梱リストなし）。フィルタ URL の追加、ファイル読込、またはカスタムルールで保護を開始できます。"
            }
            Self::Ko => {
                "암호화 DNS가 준비되었습니다(내장 목록 없음). 필터 URL 추가, 파일 가져오기 또는 사용자 규칙으로 필터링을 시작하세요."
            }
        }
    }

    #[must_use]
    pub const fn btn_add_rule_source(self) -> &'static str {
        match self {
            Self::En => "Add Filter List",
            Self::ZhHans => "添加规则列表",
            Self::ZhHant => "新增規則清單",
            Self::Ja => "フィルタを追加",
            Self::Ko => "필터 추가",
        }
    }

    #[must_use]
    pub const fn diagnostics_toggle_title(self) -> &'static str {
        match self {
            Self::En => "Rule inspector",
            Self::ZhHans => "规则检测器",
            Self::ZhHant => "規則檢測器",
            Self::Ja => "ルールチェッカー",
            Self::Ko => "규칙 검사기",
        }
    }

    #[must_use]
    pub const fn diagnostics_toggle_subtitle(self) -> &'static str {
        match self {
            Self::En => "Test whether a domain or URL matches your active rules",
            Self::ZhHans => "检测任意域名或链接是否命中当前过滤规则",
            Self::ZhHant => "檢測任意網域或連結是否命中目前過濾規則",
            Self::Ja => "ドメインや URL が有効なルールに一致するか確認",
            Self::Ko => "도메인 또는 URL이 활성 규칙과 일치하는지 확인",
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

    #[must_use]
    pub const fn onboarding_title(self) -> &'static str {
        match self {
            Self::En => "Quick setup",
            Self::ZhHans => "快速开始",
            Self::ZhHant => "快速開始",
            Self::Ja => "クイックセットアップ",
            Self::Ko => "빠른 시작",
        }
    }

    #[must_use]
    pub const fn onboarding_subtitle(self) -> &'static str {
        match self {
            Self::En => {
                "Turn on local encrypted DNS, load a low-breakage filter pack, and verify your first block."
            }
            Self::ZhHans => "开启本机加密 DNS、加载低误杀规则组合，并立即验证首个追踪器拦截效果。",
            Self::ZhHant => "開啟本機加密 DNS、載入低誤殺規則組合，並立即驗證首個追蹤器封鎖效果。",
            Self::Ja => {
                "ローカル暗号化 DNS を有効にし、軽量フィルタセットを追加してブロック動作を確認します。"
            }
            Self::Ko => {
                "로컬 암호화 DNS를 켜고 기본 필터 팩을 불러온 뒤 첫 차단을 바로 확인하세요."
            }
        }
    }

    #[must_use]
    pub fn onboarding_progress_badge(self, done: usize, total: usize) -> String {
        if done >= total {
            return match self {
                Self::En => "All set",
                Self::ZhHans => "已就绪",
                Self::ZhHant => "已就緒",
                Self::Ja => "準備完了",
                Self::Ko => "준비 완료",
            }
            .to_owned();
        }
        format!("{done}/{total}")
    }

    #[must_use]
    pub const fn btn_skip(self) -> &'static str {
        match self {
            Self::En => "Skip",
            Self::ZhHans => "跳过",
            Self::ZhHant => "略過",
            Self::Ja => "スキップ",
            Self::Ko => "건너뛰기",
        }
    }

    #[must_use]
    pub const fn btn_done(self) -> &'static str {
        match self {
            Self::En => "Done",
            Self::ZhHans => "完成",
            Self::ZhHant => "完成",
            Self::Ja => "完了",
            Self::Ko => "완료",
        }
    }

    #[must_use]
    pub const fn onboarding_badge_next(self) -> &'static str {
        match self {
            Self::En => "Next",
            Self::ZhHans => "下一步",
            Self::ZhHant => "下一步",
            Self::Ja => "次へ",
            Self::Ko => "다음",
        }
    }

    #[must_use]
    pub const fn onboarding_badge_waiting(self) -> &'static str {
        match self {
            Self::En => "Pending",
            Self::ZhHans => "待完成",
            Self::ZhHant => "待完成",
            Self::Ja => "待機中",
            Self::Ko => "대기 중",
        }
    }

    #[must_use]
    pub const fn onboarding_badge_syncing(self) -> &'static str {
        match self {
            Self::En => "Syncing…",
            Self::ZhHans => "同步中…",
            Self::ZhHant => "同步中…",
            Self::Ja => "同期中…",
            Self::Ko => "동기화 중…",
        }
    }

    #[must_use]
    pub const fn onboarding_badge_verified(self) -> &'static str {
        match self {
            Self::En => "Verified",
            Self::ZhHans => "已验证",
            Self::ZhHant => "已驗證",
            Self::Ja => "確認済み",
            Self::Ko => "확인됨",
        }
    }

    #[must_use]
    pub const fn onboarding_step1_title(self) -> &'static str {
        match self {
            Self::En => "Enable on-device protection",
            Self::ZhHans => "开启本机隐私防护",
            Self::ZhHant => "開啟本機隱私防護",
            Self::Ja => "端末内プライバシー保護を有効化",
            Self::Ko => "기기 내 개인정보 보호 켜기",
        }
    }

    #[must_use]
    pub const fn onboarding_step1_desc(self) -> &'static str {
        match self {
            Self::En => "Review local-only privacy consent and start encrypted DNS filtering.",
            Self::ZhHans => "确认零云端采集的本地隐私说明，并启动加密 DNS 过滤。",
            Self::ZhHant => "確認零雲端蒐集的本機隱私說明，並啟動加密 DNS 過濾。",
            Self::Ja => "端末内完結のプライバシー同意を確認し、暗号化 DNS 保護を開始します。",
            Self::Ko => "기기 내 처리 개인정보 안내를 확인하고 암호화 DNS 필터링을 시작합니다.",
        }
    }

    #[must_use]
    pub const fn onboarding_step2_title(self) -> &'static str {
        match self {
            Self::En => "Load a filter list",
            Self::ZhHans => "加载拦截规则列表",
            Self::ZhHant => "載入封鎖規則清單",
            Self::Ja => "フィルタリストを追加",
            Self::Ko => "필터 목록 불러오기",
        }
    }

    #[must_use]
    pub const fn onboarding_step2_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Zero rules are bundled. Add the low-breakage Starter Pack or your own HTTPS URL."
            }
            Self::ZhHans => "应用不内置规则。可一键订阅低误杀推荐组合，或添加自定义 HTTPS 规则源。",
            Self::ZhHant => "應用程式不內建規則。可一鍵訂閱低誤殺推薦組合，或新增自訂 HTTPS 規則來源。",
            Self::Ja => {
                "初期ルールは同梱されていません。おすすめセットまたは任意の HTTPS URL を追加します。"
            }
            Self::Ko => {
                "기본 내장 규칙이 없습니다. 추천 스타터 팩이나 직접 HTTPS URL을 추가하세요."
            }
        }
    }

    #[must_use]
    pub fn fmt_onboarding_rules_loaded(self, rules: &str) -> String {
        match self {
            Self::En => format!("{rules} rules"),
            Self::ZhHans => format!("{rules} 条规则"),
            Self::ZhHant => format!("{rules} 條規則"),
            Self::Ja => format!("{rules} 件"),
            Self::Ko => format!("{rules}개 규칙"),
        }
    }

    #[must_use]
    pub const fn btn_use_starter_pack(self) -> &'static str {
        match self {
            Self::En => "Use Starter Pack",
            Self::ZhHans => "一键加载推荐组合",
            Self::ZhHant => "一鍵載入推薦組合",
            Self::Ja => "おすすめを追加",
            Self::Ko => "스타터 팩 사용",
        }
    }

    #[must_use]
    pub const fn btn_custom_url(self) -> &'static str {
        match self {
            Self::En => "Custom URL",
            Self::ZhHans => "自定义链接",
            Self::ZhHant => "自訂連結",
            Self::Ja => "カスタム URL",
            Self::Ko => "직접 URL 입력",
        }
    }

    #[must_use]
    pub const fn onboarding_step3_title(self) -> &'static str {
        match self {
            Self::En => "Verify a tracker block",
            Self::ZhHans => "验证首个追踪器拦截",
            Self::ZhHant => "驗證首個追蹤器封鎖",
            Self::Ja => "トラッカー遮断をテスト",
            Self::Ko => "추적기 차단 확인",
        }
    }

    #[must_use]
    pub const fn onboarding_step3_desc(self) -> &'static str {
        match self {
            Self::En => "Run an instant local check to confirm trackers are blocked on-device.",
            Self::ZhHans => "在本地规则引擎中即时测试一个追踪器域名，确认防护已生效。",
            Self::ZhHant => "於本機規則引擎即時測試一個追蹤器網域，確認防護已生效。",
            Self::Ja => "ローカルエンジンでトラッカーを即時テストし、遮断動作を確認します。",
            Self::Ko => "로컬 엔진에서 추적기 도메인을 즉시 검사해 차단 동작을 확인합니다.",
        }
    }

    #[must_use]
    pub const fn onboarding_step3_hint_prereq(self) -> &'static str {
        match self {
            Self::En => "Turn on protection and load a filter list above to see it block.",
            Self::ZhHans => "先完成上方「开启防护」与「加载规则」，即可看到实时拦截结果。",
            Self::ZhHant => "先完成上方「開啟防護」與「載入規則」，即可看到即時封鎖結果。",
            Self::Ja => "上の保護有効化とフィルタ追加を完了してから再テストすると遮断されます。",
            Self::Ko => "위에서 보호를 켜고 필터 목록을 불러온 뒤 다시 검사하면 차단됩니다.",
        }
    }

    #[must_use]
    pub const fn btn_test_tracker(self) -> &'static str {
        match self {
            Self::En => "Test Tracker",
            Self::ZhHans => "立即测试",
            Self::ZhHant => "立即測試",
            Self::Ja => "テスト実行",
            Self::Ko => "추적기 테스트",
        }
    }

    #[must_use]
    pub const fn btn_open_inspector(self) -> &'static str {
        match self {
            Self::En => "More Tests",
            Self::ZhHans => "更多检测",
            Self::ZhHant => "更多檢測",
            Self::Ja => "詳細検査",
            Self::Ko => "더 검사하기",
        }
    }

    #[must_use]
    pub const fn telemetry_legend_blocked(self) -> &'static str {
        match self {
            Self::En => "Blocked",
            Self::ZhHans => "已拦截",
            Self::ZhHant => "已封鎖",
            Self::Ja => "遮断",
            Self::Ko => "차단",
        }
    }

    #[must_use]
    pub const fn telemetry_legend_allowed(self) -> &'static str {
        match self {
            Self::En => "Allowed",
            Self::ZhHans => "已放行",
            Self::ZhHant => "已放行",
            Self::Ja => "許可",
            Self::Ko => "허용",
        }
    }

    #[must_use]
    pub const fn telemetry_wave_idle(self) -> &'static str {
        match self {
            Self::En => "Live waveform",
            Self::ZhHans => "实时波形",
            Self::ZhHant => "即時波形",
            Self::Ja => "ライブ波形",
            Self::Ko => "실시간 파형",
        }
    }

    #[must_use]
    pub fn fmt_telemetry_bucket(self, blocked: u64, allowed: u64) -> String {
        match self {
            Self::En => format!("{blocked} blocked · {allowed} allowed"),
            Self::ZhHans => format!("拦截 {blocked} · 放行 {allowed}"),
            Self::ZhHant => format!("封鎖 {blocked} · 放行 {allowed}"),
            Self::Ja => format!("遮断 {blocked} · 許可 {allowed}"),
            Self::Ko => format!("차단 {blocked} · 허용 {allowed}"),
        }
    }
}
