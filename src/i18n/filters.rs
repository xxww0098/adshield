//! Filters, custom rules, and catalog localized strings.

use adshield_filter::GithubMirrorMode;

use super::Lang;
use crate::state::FilterSubTab;

impl Lang {
    #[must_use]
    pub const fn filter_subtab(self, tab: FilterSubTab) -> &'static str {
        match (self, tab) {
            (Self::En, FilterSubTab::Subscriptions) => "Lists",
            (Self::En, FilterSubTab::CustomRules) => "Custom Rules",

            (Self::ZhHans, FilterSubTab::Subscriptions) => "订阅列表",
            (Self::ZhHans, FilterSubTab::CustomRules) => "自定义规则",

            (Self::ZhHant, FilterSubTab::Subscriptions) => "訂閱清單",
            (Self::ZhHant, FilterSubTab::CustomRules) => "自訂規則",

            (Self::Ja, FilterSubTab::Subscriptions) => "リスト",
            (Self::Ja, FilterSubTab::CustomRules) => "カスタムルール",

            (Self::Ko, FilterSubTab::Subscriptions) => "구독 목록",
            (Self::Ko, FilterSubTab::CustomRules) => "사용자 규칙",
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
    pub const fn btn_import_file(self) -> &'static str {
        match self {
            Self::En => "Import File",
            Self::ZhHans => "导入文件",
            Self::ZhHant => "匯入檔案",
            Self::Ja => "ファイル読込",
            Self::Ko => "파일 가져오기",
        }
    }

    /// Primary entry-point button that opens the "Add Filter List URL" modal.
    #[must_use]
    pub const fn btn_open_add_list(self) -> &'static str {
        match self {
            Self::En => "Add List",
            Self::ZhHans => "添加链接",
            Self::ZhHant => "新增連結",
            Self::Ja => "リスト追加",
            Self::Ko => "목록 추가",
        }
    }

    /// One-line hint under the "Add Filter List URL" card header.
    #[must_use]
    pub const fn add_list_hint(self) -> &'static str {
        match self {
            Self::En => {
                "Paste a trusted https:// filter list URL — it syncs right after you add it."
            }
            Self::ZhHans => "粘贴受信任的 https:// 规则列表链接，添加后立即同步。",
            Self::ZhHant => "貼上受信任的 https:// 規則清單連結，新增後立即同步。",
            Self::Ja => "信頼できる https:// フィルタリスト URL を貼り付け、追加後すぐ同期します。",
            Self::Ko => {
                "신뢰할 수 있는 https:// 필터 목록 URL을 붙여넣으면 추가 후 바로 동기화됩니다."
            }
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
                "Downloads public GitHub lists directly over HTTPS without mirrors."
            }
            (Self::En, GithubMirrorMode::Custom) => {
                "Routes public GitHub lists through your custom HTTPS mirror with direct fallback. Tokenized URLs and Gists always connect directly."
            }
            (Self::En, _) => {
                "Accelerates public GitHub lists via jsDelivr and GHProxy mirrors with direct HTTPS fallback. Tokenized URLs and Gists always connect directly."
            }
            (Self::ZhHans, GithubMirrorMode::Direct) => {
                "当前通过 HTTPS 直连下载公开 GitHub 规则列表，不使用加速镜像。"
            }
            (Self::ZhHans, GithubMirrorMode::Custom) => {
                "通过自定义 HTTPS 镜像拉取公开 GitHub 规则并支持直连回退；含凭据参数或 Gist 链接始终直连。"
            }
            (Self::ZhHans, _) => {
                "通过 jsDelivr 与 GHProxy 加速下载公开 GitHub 规则并支持直连回退；含凭据参数或 Gist 链接始终直连。"
            }
            (Self::ZhHant, GithubMirrorMode::Direct) => {
                "目前透過 HTTPS 直連下載公開 GitHub 規則清單，不使用加速鏡像。"
            }
            (Self::ZhHant, GithubMirrorMode::Custom) => {
                "透過自訂 HTTPS 鏡像拉取公開 GitHub 規則並支援直連備援；含憑證參數或 Gist 連結一律直連。"
            }
            (Self::ZhHant, _) => {
                "透過 jsDelivr 與 GHProxy 加速下載公開 GitHub 規則並支援直連備援；含憑證參數或 Gist 連結一律直連。"
            }
            (Self::Ja, GithubMirrorMode::Direct) => {
                "ミラーを使わず HTTPS で公開 GitHub リストへ直接接続します。"
            }
            (Self::Ja, GithubMirrorMode::Custom) => {
                "カスタム HTTPS ミラー経由で公開 GitHub リストを取得し、失敗時は直接接続します。トークン付き URL や Gist は常に直接接続します。"
            }
            (Self::Ja, _) => {
                "jsDelivr と GHProxy ミラーで公開 GitHub リストを高速取得し、障害時は直接接続します。トークン付き URL や Gist は常に直接接続します。"
            }
            (Self::Ko, GithubMirrorMode::Direct) => {
                "미러 없이 HTTPS로 공개 GitHub 목록에 직접 연결합니다."
            }
            (Self::Ko, GithubMirrorMode::Custom) => {
                "사용자 HTTPS 미러로 공개 GitHub 목록을 가져오며 실패 시 직접 연결합니다. 토큰 포함 URL 및 Gist는 항상 직접 연결합니다."
            }
            (Self::Ko, _) => {
                "jsDelivr 및 GHProxy 미러로 공개 GitHub 목록을 빠르게 가져오며 실패 시 직접 연결합니다. 토큰 포함 URL 및 Gist는 항상 직접 연결합니다."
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

    #[must_use]
    pub fn fmt_lists_ready_subtitle(self, total_rules: &str, has_rules: bool) -> String {
        match (self, has_rules) {
            (Self::En, true) => {
                format!("{total_rules} active rules from your filter lists & custom rules")
            }
            (Self::En, false) => {
                "0 active rules · Encrypted DNS ready — add a filter list URL below".to_owned()
            }
            (Self::ZhHans, true) => {
                format!("共 {total_rules} 条生效规则 · 来自规则列表与自定义规则")
            }
            (Self::ZhHans, false) => {
                "当前 0 条规则 · 加密 DNS 已就绪，请在下方添加规则列表链接".to_owned()
            }
            (Self::ZhHant, true) => {
                format!("共 {total_rules} 條生效規則 · 來自規則清單與自訂規則")
            }
            (Self::ZhHant, false) => {
                "目前 0 條規則 · 加密 DNS 已就緒，請在下方新增規則清單連結".to_owned()
            }
            (Self::Ja, true) => {
                format!("有効ルール {total_rules} 件 · フィルタリストとカスタムルールから適用中")
            }
            (Self::Ja, false) => {
                "有効ルール 0 件 · 暗号化 DNS 準備完了 — 下からフィルタリスト URL を追加".to_owned()
            }
            (Self::Ko, true) => {
                format!("활성 규칙 {total_rules}개 · 필터 목록 및 사용자 규칙 적용 중")
            }
            (Self::Ko, false) => {
                "활성 규칙 0개 · 암호화 DNS 준비됨 — 아래에서 필터 목록 URL 추가".to_owned()
            }
        }
    }

    #[must_use]
    pub const fn filters_empty_title(self) -> &'static str {
        match self {
            Self::En => "No filter lists added yet",
            Self::ZhHans => "尚未添加规则列表",
            Self::ZhHant => "尚未新增規則清單",
            Self::Ja => "フィルタリストがまだありません",
            Self::Ko => "추가된 필터 목록이 없습니다",
        }
    }

    #[must_use]
    pub const fn filters_empty_desc(self) -> &'static str {
        match self {
            Self::En => {
                "AdShield bundles no blocklists. Paste a trusted https:// filter list URL above, import a file, or add custom rules."
            }
            Self::ZhHans => {
                "AdShield 不内置任何拦截列表。请在上方粘贴受信任的 https:// 规则列表链接，也可导入本地文件或编写自定义规则。"
            }
            Self::ZhHant => {
                "AdShield 不內建任何封鎖清單。請在上方貼上受信任的 https:// 規則清單連結，亦可匯入本機檔案或撰寫自訂規則。"
            }
            Self::Ja => {
                "AdShield にはブロックリストが同梱されていません。上に信頼できる https:// フィルタリスト URL を入力するか、ファイル読込・カスタムルールをご利用ください。"
            }
            Self::Ko => {
                "AdShield에는 차단 목록이 내장되어 있지 않습니다. 위에 신뢰할 수 있는 https:// 필터 목록 URL을 입력하거나 파일 가져오기·사용자 규칙을 이용하세요."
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
            Self::En => "Add Filter List URL",
            Self::ZhHans => "添加规则列表链接",
            Self::ZhHant => "新增規則清單連結",
            Self::Ja => "フィルタリスト URL を追加",
            Self::Ko => "필터 목록 URL 추가",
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
            Self::En => "Filter list URL (https://)",
            Self::ZhHans => "规则列表链接（https://）",
            Self::ZhHant => "規則清單連結（https://）",
            Self::Ja => "フィルタリスト URL（https://）",
            Self::Ko => "필터 목록 URL (https://)",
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
                "Enter a domain to block or allow. Also supports ||example.com^, Hosts, domain rulesets, cosmetic rules, and /regex/."
            }
            Self::ZhHans => {
                "直接输入域名即可生效；也支持 ||example.com^、Hosts、域名规则集、页面样式与 /正则/ 语法。"
            }
            Self::ZhHant => {
                "直接輸入網域即可生效；也支援 ||example.com^、Hosts、網域規則集、元素樣式與 /正規式/ 語法。"
            }
            Self::Ja => {
                "ドメイン名だけで適用できます。||example.com^、Hosts、ルールセット、要素非表示、/正規表現/ にも対応。"
            }
            Self::Ko => {
                "도메인 이름만 입력해도 바로 적용됩니다. ||example.com^, Hosts, 규칙셋, 요소 숨김, /정규식/도 지원합니다."
            }
        }
    }

    #[must_use]
    pub const fn custom_rules_empty(self) -> &'static str {
        match self {
            Self::En => "No custom rules yet",
            Self::ZhHans => "暂无自定义规则",
            Self::ZhHant => "尚無自訂規則",
            Self::Ja => "カスタムルールはまだありません",
            Self::Ko => "사용자 지정 규칙이 없습니다",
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
    pub const fn recommended_catalog_title(self) -> &'static str {
        match self {
            Self::En => "Recommended Open-Source Lists",
            Self::ZhHans => "精选开源规则目录",
            Self::ZhHant => "精選開源規則目錄",
            Self::Ja => "おすすめオープンソースリスト",
            Self::Ko => "추천 오픈소스 필터 목록",
        }
    }

    #[must_use]
    pub const fn recommended_catalog_desc(self) -> &'static str {
        match self {
            Self::En => {
                "No lists are bundled in the app. Choose any open-source list below to download over HTTPS:"
            }
            Self::ZhHans => {
                "应用不内置硬编码黑名单。按需选择下方开源社区列表即可经 HTTPS 拉取并更新："
            }
            Self::ZhHant => {
                "應用程式不內建硬編碼黑名單。按需選擇下方開源社群清單即可經 HTTPS 同步並更新："
            }
            Self::Ja => {
                "アプリ本体にはリストを同梱していません。下から選んで HTTPS 経由で取得できます："
            }
            Self::Ko => {
                "앱에는 목록이 내장되어 있지 않습니다. 아래 오픈소스 목록을 선택하면 HTTPS로 바로 동기화됩니다:"
            }
        }
    }

    #[must_use]
    pub const fn btn_starter_pack(self) -> &'static str {
        match self {
            Self::En => "One-Click Subscribe",
            Self::ZhHans => "一键订阅",
            Self::ZhHant => "一鍵訂閱",
            Self::Ja => "ワンクリックで追加",
            Self::Ko => "원클릭 구독",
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
    pub const fn btn_previous_page(self) -> &'static str {
        match self {
            Self::En => "Previous",
            Self::ZhHans => "上一页",
            Self::ZhHant => "上一頁",
            Self::Ja => "前へ",
            Self::Ko => "이전",
        }
    }

    #[must_use]
    pub const fn btn_next_page(self) -> &'static str {
        match self {
            Self::En => "Next",
            Self::ZhHans => "下一页",
            Self::ZhHant => "下一頁",
            Self::Ja => "次へ",
            Self::Ko => "다음",
        }
    }

    #[must_use]
    pub const fn btn_toggle_catalog(self, expanded: bool) -> &'static str {
        match (self, expanded) {
            (Self::En, true) => "Collapse",
            (Self::En, false) => "Expand",
            (Self::ZhHans, true) => "收起",
            (Self::ZhHans, false) => "展开",
            (Self::ZhHant, true) => "收起",
            (Self::ZhHant, false) => "展開",
            (Self::Ja, true) => "閉じる",
            (Self::Ja, false) => "開く",
            (Self::Ko, true) => "접기",
            (Self::Ko, false) => "펼치기",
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
}
