use super::Lang;
use crate::state::CompatibilityStatus;

impl Lang {
    pub(crate) const fn compat_title(self) -> &'static str {
        match self {
            Self::En => "VPN compatibility mode",
            Self::ZhHans => "VPN 兼容模式",
            Self::ZhHant => "VPN 相容模式",
            Self::Ja => "VPN 互換モード",
            Self::Ko => "VPN 호환 모드",
        }
    }

    pub(crate) const fn compat_entry(self) -> &'static str {
        match self {
            Self::En => "Use with my VPN",
            Self::ZhHans => "与现有 VPN 共用",
            Self::ZhHant => "與現有 VPN 共用",
            Self::Ja => "利用中の VPN と併用",
            Self::Ko => "기존 VPN과 함께 사용",
        }
    }

    pub(crate) const fn compat_mode_local_short(self) -> &'static str {
        match self {
            Self::En => "Local VPN",
            Self::ZhHans => "本机 VPN",
            Self::ZhHant => "本機 VPN",
            Self::Ja => "ローカル VPN",
            Self::Ko => "로컬 VPN",
        }
    }

    pub(crate) const fn compat_pause_local_first(self) -> &'static str {
        match self {
            Self::En => "Pause local VPN first to switch to VPN compatibility mode",
            Self::ZhHans => "请先暂停本机 VPN，再切换到兼容模式",
            Self::ZhHant => "請先暫停本機 VPN，再切換至相容模式",
            Self::Ja => "VPN 互換モードに切り替えるにはローカル VPN を一時停止してください",
            Self::Ko => "VPN 호환 모드로 전환하려면 먼저 로컬 VPN을 일시 중지하세요",
        }
    }

    pub(crate) const fn compat_feed_label(self) -> &'static str {
        match self {
            Self::En => "Local feed",
            Self::ZhHans => "本机规则源",
            Self::ZhHant => "本機規則來源",
            Self::Ja => "ローカル配信",
            Self::Ko => "로컬 피드",
        }
    }

    pub(crate) const fn compat_zero_rules_title(self) -> &'static str {
        match self {
            Self::En => "No filter rules loaded yet",
            Self::ZhHans => "尚未加载过滤规则",
            Self::ZhHant => "尚未載入過濾規則",
            Self::Ja => "フィルタールールが未読込です",
            Self::Ko => "불러온 필터 규칙이 없습니다",
        }
    }

    pub(crate) const fn compat_zero_rules_desc(self) -> &'static str {
        match self {
            Self::En => "Add a filter list or custom rule so your VPN has domains to block.",
            Self::ZhHans => "当前规则数为 0，添加规则列表或自定义规则后 VPN 才会开始拦截。",
            Self::ZhHant => "目前規則數為 0，新增規則清單或自訂規則後 VPN 才會開始封鎖。",
            Self::Ja => {
                "ルール数が 0 件のため、リストまたはカスタムルールを追加すると遮断が始まります。"
            }
            Self::Ko => {
                "규칙이 0개입니다. 필터 목록이나 사용자 지정 규칙을 추가하면 차단이 시작됩니다."
            }
        }
    }

    pub(crate) const fn compat_setup_heading(self) -> &'static str {
        match self {
            Self::En => "Quick setup",
            Self::ZhHans => "3 步完成配置",
            Self::ZhHant => "3 步完成設定",
            Self::Ja => "3 ステップ設定",
            Self::Ko => "3단계 설정",
        }
    }

    pub(crate) const fn compat_setup_toggle(self, expanded: bool) -> &'static str {
        match (self, expanded) {
            (Self::En, true) => "Hide",
            (Self::En, false) => "Show steps",
            (Self::ZhHans, true) => "收起",
            (Self::ZhHans, false) => "展开步骤",
            (Self::ZhHant, true) => "收合",
            (Self::ZhHant, false) => "展開步驟",
            (Self::Ja, true) => "閉じる",
            (Self::Ja, false) => "手順を見る",
            (Self::Ko, true) => "접기",
            (Self::Ko, false) => "단계 보기",
        }
    }

    pub(crate) const fn compat_step1(self, ios: bool) -> &'static str {
        if ios {
            return match self {
                Self::En => {
                    "Share adshield.js to Files and import it as a JS override in Clash Mi."
                }
                Self::ZhHans => "将 adshield.js 存入「文件」，并在 Clash Mi 作为 JS 覆写导入配置。",
                Self::ZhHant => "將 adshield.js 存入「檔案」，並在 Clash Mi 作為 JS 覆寫匯入設定。",
                Self::Ja => {
                    "adshield.js を「ファイル」に保存し、Clash Mi に JS 上書きとして取り込みます。"
                }
                Self::Ko => {
                    "adshield.js를 파일 앱에 저장한 뒤 Clash Mi에서 JS 오버라이드로 가져오세요."
                }
            };
        }
        match self {
            Self::En => "Tap Copy FlClash script above and add it to your active FlClash profile.",
            Self::ZhHans => "点击上方「复制 FlClash 脚本」，将其添加并应用到当前配置。",
            Self::ZhHant => "點擊上方「複製 FlClash 腳本」，將其加入並套用至目前設定。",
            Self::Ja => {
                "上の「FlClash スクリプトをコピー」を押し、使用中のプロファイルに追加します。"
            }
            Self::Ko => "위 'FlClash 스크립트 복사'를 눌러 사용 중인 프로필에 추가하세요.",
        }
    }

    pub(crate) const fn compat_step2(self) -> &'static str {
        match self {
            Self::En => {
                "Using another Mihomo app? Copy Mihomo YAML instead and keep the AdShield rule first."
            }
            Self::ZhHans => {
                "其他 Mihomo 客户端请改用「复制 Mihomo YAML」，并把 AdShield 规则置顶。"
            }
            Self::ZhHant => {
                "其他 Mihomo 用戶端請改用「複製 Mihomo YAML」，並將 AdShield 規則置頂。"
            }
            Self::Ja => {
                "他の Mihomo アプリでは「Mihomo YAML をコピー」を使い、AdShield 規則を先頭に置きます。"
            }
            Self::Ko => {
                "다른 Mihomo 앱은 'Mihomo YAML 복사'를 사용해 AdShield 규칙을 맨 앞에 두세요."
            }
        }
    }

    pub(crate) const fn compat_step3(self) -> &'static str {
        match self {
            Self::En => {
                "Keep Rule mode active in your VPN — it refreshes locally and keeps cached rules when asleep."
            }
            Self::ZhHans => "在 VPN 中保持「规则模式（Rule）」，规则会自动同步且在休眠时保留缓存。",
            Self::ZhHant => "在 VPN 中保持「規則模式（Rule）」，規則會自動同步且於休眠時保留快取。",
            Self::Ja => {
                "VPN 側を「ルール（Rule）」モードに保つと端末から自動同期され、休止中もキャッシュで動作します。"
            }
            Self::Ko => {
                "VPN에서 '규칙(Rule)' 모드를 유지하면 기기에서 자동 동기화되며 휴면 중에도 캐시를 유지합니다."
            }
        }
    }

    pub(crate) const fn compat_preview_toggle(self, expanded: bool) -> &'static str {
        match (self, expanded) {
            (Self::En, true) => "Hide preview",
            (Self::En, false) => "Preview config",
            (Self::ZhHans, true) => "收起预览",
            (Self::ZhHans, false) => "预览配置代码",
            (Self::ZhHant, true) => "收合預覽",
            (Self::ZhHant, false) => "預覽設定代碼",
            (Self::Ja, true) => "プレビューを閉じる",
            (Self::Ja, false) => "設定コードを見る",
            (Self::Ko, true) => "미리보기 닫기",
            (Self::Ko, false) => "설정 코드 미리보기",
        }
    }

    pub(crate) const fn compat_preview_script_tab(self, ios: bool) -> &'static str {
        if ios { "Clash Mi JS" } else { "FlClash JS" }
    }

    pub(crate) const fn compat_preview_yaml_tab(self) -> &'static str {
        "Mihomo YAML"
    }

    pub(crate) const fn compat_overview_note(self) -> &'static str {
        match self {
            Self::En => "Serving active rules locally to your Mihomo VPN for on-device filtering.",
            Self::ZhHans => "正在通过本机规则源向现有 Mihomo / FlClash 客户端实时推送拦截规则。",
            Self::ZhHant => "正透過本機規則來源向現有 Mihomo / FlClash 用戶端即時推送封鎖規則。",
            Self::Ja => {
                "端末内のローカル配信経由で Mihomo / FlClash にフィルタールールを同期しています。"
            }
            Self::Ko => {
                "기기 내 로컬 피드를 통해 Mihomo / FlClash VPN으로 차단 규칙을 실시간 전달하고 있습니다."
            }
        }
    }

    pub(crate) const fn compat_dns_via_vpn_badge(self) -> &'static str {
        match self {
            Self::En => "Via your VPN",
            Self::ZhHans => "由 VPN 接管",
            Self::ZhHant => "由 VPN 接管",
            Self::Ja => "VPN 側で管理",
            Self::Ko => "VPN에서 관리",
        }
    }

    pub(crate) const fn compat_activity_hint(self) -> &'static str {
        match self {
            Self::En => "Traffic is filtered and counted inside your active VPN client",
            Self::ZhHans => "VPN 兼容模式下由现有 VPN 客户端直接拦截并统计流量",
            Self::ZhHant => "VPN 相容模式下由現有 VPN 用戶端直接封鎖並統計流量",
            Self::Ja => "VPN 互換モードでは利用中の VPN アプリ側で通信の遮断と集計を行います",
            Self::Ko => {
                "VPN 호환 모드에서는 사용 중인 VPN 앱에서 트래픽을 직접 차단하고 집계합니다"
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn compat_setup(self, ios: bool) -> &'static str {
        if ios {
            return match self {
                Self::En => {
                    "For Clash Mi, save adshield.js to Files, import it as a JavaScript profile override and apply it to the active profile. Other Mihomo clients can merge the YAML with the AdShield rule first. Use Rule mode. The VPN keeps its last copy while AdShield is asleep."
                }
                Self::ZhHans => {
                    "Clash Mi 用户将 adshield.js 存入「文件」，在自定义覆写中按 JavaScript 文件导入，并应用到当前配置。其他 Mihomo 客户端可合并 YAML，把 AdShield 规则放在首位。选用规则模式后会从本机自动更新，AdShield 休眠时继续使用缓存。"
                }
                Self::ZhHant => {
                    "Clash Mi 用戶將 adshield.js 存入「檔案」，在自訂覆寫中以 JavaScript 檔案匯入，並套用至目前設定。其他 Mihomo 用戶端可合併 YAML，將 AdShield 規則放在首位。選用規則模式後會從本機自動更新，AdShield 休眠時繼續使用快取。"
                }
                Self::Ja => {
                    "Clash Mi では adshield.js を「ファイル」に保存し、JavaScript のカスタム上書きとして読み込み、使用中のプロファイルに適用します。他の Mihomo アプリでは YAML を統合し、AdShield のルールを先頭に置きます。ルールモードで自動更新し、AdShield の休止中はキャッシュを使用します。"
                }
                Self::Ko => {
                    "Clash Mi에서는 adshield.js를 파일 앱에 저장하고 JavaScript 사용자 지정 오버라이드로 가져와 현재 프로필에 적용하세요. 다른 Mihomo 앱에서는 YAML을 병합하고 AdShield 규칙을 맨 앞에 두세요. 규칙 모드에서 자동 갱신하며 AdShield가 휴면 상태면 캐시를 사용합니다."
                }
            };
        }
        match self {
            Self::En => {
                "In FlClash, add the script to your active profile. In other Mihomo clients, merge the YAML with the AdShield rule first. Use Rule mode. Your VPN updates from this device and keeps its last copy while AdShield is asleep."
            }
            Self::ZhHans => {
                "FlClash 用户将脚本添加到当前配置。其他 Mihomo 客户端可合并 YAML，把 AdShield 规则放在首位。选用规则模式后，VPN 会从本机自动更新，AdShield 休眠时继续使用缓存。"
            }
            Self::ZhHant => {
                "在 FlClash 將腳本加入目前的設定。其他 Mihomo 用戶端可合併 YAML，將 AdShield 規則放在首位。選用規則模式後，VPN 會從本機自動更新，AdShield 休眠時繼續使用快取。"
            }
            Self::Ja => {
                "FlClash では使用中のプロファイルにスクリプトを追加します。他の Mihomo クライアントでは YAML を統合し、AdShield のルールを先頭に置きます。ルールモードで端末から自動更新し、AdShield の休止中はキャッシュを使用します。"
            }
            Self::Ko => {
                "FlClash에서는 사용 중인 프로필에 스크립트를 추가하세요. 다른 Mihomo 앱에서는 YAML을 병합하고 AdShield 규칙을 맨 앞에 두세요. 규칙 모드에서 기기로부터 자동 갱신하며 AdShield가 휴면 상태면 캐시를 사용합니다."
            }
        }
    }

    pub(crate) const fn compat_script(self, ios: bool) -> &'static str {
        if ios {
            return match self {
                Self::En => "Share Clash Mi script",
                Self::ZhHans => "分享 Clash Mi 脚本",
                Self::ZhHant => "分享 Clash Mi 腳本",
                Self::Ja => "Clash Mi スクリプトを共有",
                Self::Ko => "Clash Mi 스크립트 공유",
            };
        }
        match self {
            Self::En => "Copy FlClash script",
            Self::ZhHans => "复制 FlClash 脚本",
            Self::ZhHant => "複製 FlClash 腳本",
            Self::Ja => "FlClash スクリプトをコピー",
            Self::Ko => "FlClash 스크립트 복사",
        }
    }

    pub(crate) const fn compat_copy_yaml(self) -> &'static str {
        match self {
            Self::En => "Copy Mihomo YAML",
            Self::ZhHans => "复制 Mihomo YAML",
            Self::ZhHant => "複製 Mihomo YAML",
            Self::Ja => "Mihomo YAML をコピー",
            Self::Ko => "Mihomo YAML 복사",
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn compat_local(self) -> &'static str {
        match self {
            Self::En => "Use local VPN mode",
            Self::ZhHans => "切换到本地 VPN 模式",
            Self::ZhHant => "切換至本機 VPN 模式",
            Self::Ja => "ローカル VPN モードに切り替え",
            Self::Ko => "로컬 VPN 모드로 전환",
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn compat_bind_error(self) -> &'static str {
        match self {
            Self::En => "Local rule subscription unavailable",
            Self::ZhHans => "本机规则订阅无法启动",
            Self::ZhHant => "本機規則訂閱無法啟動",
            Self::Ja => "端末内のルール購読を開始できません",
            Self::Ko => "기기 내 규칙 구독을 시작할 수 없습니다",
        }
    }

    pub(crate) const fn compat_status(
        self,
        status: CompatibilityStatus,
        paused: bool,
    ) -> &'static str {
        use CompatibilityStatus::{Fetched, MissingLists, Preparing, Unavailable, Waiting};
        if paused && !matches!(status, Fetched | Unavailable) {
            return match self {
                Self::En => "Paused · the VPN will clear these rules on refresh",
                Self::ZhHans => "已暂停，VPN 下次刷新时清空这些规则",
                Self::ZhHant => "已暫停，VPN 下次更新時清除這些規則",
                Self::Ja => "一時停止中 · 次回更新で VPN のルールを解除",
                Self::Ko => "일시 중지됨 · 다음 갱신 시 VPN에서 규칙을 비웁니다",
            };
        }
        match (self, status, paused) {
            (Self::En, Unavailable, _) => "Waiting to retry the local subscription",
            (Self::ZhHans, Unavailable, _) => "等待重试本机订阅",
            (Self::ZhHant, Unavailable, _) => "等待重試本機訂閱",
            (Self::Ja, Unavailable, _) => "端末内のルール購読の再試行を待機中",
            (Self::Ko, Unavailable, _) => "기기 내 규칙 구독 재시도 대기 중",
            (Self::En, Preparing, _) => "Preparing rules",
            (Self::ZhHans, Preparing, _) => "正在准备规则",
            (Self::ZhHant, Preparing, _) => "正在準備規則",
            (Self::Ja, Preparing, _) => "ルールを準備中",
            (Self::Ko, Preparing, _) => "규칙 준비 중",
            (Self::En, MissingLists, _) => "Waiting for enabled lists to finish syncing",
            (Self::ZhHans, MissingLists, _) => "等待已启用的规则列表完成同步",
            (Self::ZhHant, MissingLists, _) => "等待已啟用的規則清單完成同步",
            (Self::Ja, MissingLists, _) => "有効なリストの同期を待機中",
            (Self::Ko, MissingLists, _) => "활성 목록 동기화 대기 중",
            (Self::En, Waiting, _) => "Waiting for the VPN to fetch this revision",
            (Self::ZhHans, Waiting, _) => "等待 VPN 获取当前规则",
            (Self::ZhHant, Waiting, _) => "等待 VPN 取得目前規則",
            (Self::Ja, Waiting, _) => "VPN によるルール取得を待機中",
            (Self::Ko, Waiting, _) => "VPN에서 최신 규칙을 가져오기를 기다리는 중",
            (Self::En, Fetched, false) => "Current rules fetched",
            (Self::ZhHans, Fetched, false) => "当前规则已被完整读取",
            (Self::ZhHant, Fetched, false) => "目前規則已完整讀取",
            (Self::Ja, Fetched, false) => "現在のルールは取得済み",
            (Self::Ko, Fetched, false) => "현재 규칙 가져오기 완료",
            (Self::En, Fetched, true) => "Paused · empty rules fetched",
            (Self::ZhHans, Fetched, true) => "已暂停，空规则已被读取",
            (Self::ZhHant, Fetched, true) => "已暫停，空規則已讀取",
            (Self::Ja, Fetched, true) => "一時停止中 · 空のルールは取得済み",
            (Self::Ko, Fetched, true) => "일시 중지됨 · 빈 규칙 가져오기 완료",
        }
    }

    pub(crate) const fn compat_settings_title(self) -> &'static str {
        match self {
            Self::En => "VPN Mode",
            Self::ZhHans => "VPN 运行模式",
            Self::ZhHant => "VPN 運作模式",
            Self::Ja => "VPN 動作モード",
            Self::Ko => "VPN 작동 모드",
        }
    }

    pub(crate) const fn compat_settings_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Use AdShield's encrypted DNS VPN, or share rules with an existing Mihomo / FlClash VPN."
            }
            Self::ZhHans => {
                "选择使用 AdShield 本机加密 DNS VPN，或向现有 Mihomo / FlClash VPN 实时推送规则。"
            }
            Self::ZhHant => {
                "選擇使用 AdShield 本機加密 DNS VPN，或向現有 Mihomo / FlClash VPN 即時推送規則。"
            }
            Self::Ja => {
                "AdShield の暗号化 DNS VPN を使うか、既存の Mihomo / FlClash VPN へルールを配信するかを選びます。"
            }
            Self::Ko => {
                "AdShield 암호화 DNS VPN을 사용하거나 기존 Mihomo / FlClash VPN에 규칙을 실시간 배포할지 선택합니다."
            }
        }
    }

    pub(crate) const fn compat_open_setup_cta(self) -> &'static str {
        match self {
            Self::En => "Open Protection",
            Self::ZhHans => "前往防护页",
            Self::ZhHant => "前往防護頁",
            Self::Ja => "保護画面へ",
            Self::Ko => "보호 탭으로",
        }
    }

    pub(crate) fn compat_limited(self, count: usize) -> String {
        match self {
            Self::En => format!(
                "{count} DNS conditions or regular expressions have limited routing support. Exceptions take precedence over blocking too broadly."
            ),
            Self::ZhHans => format!(
                "有 {count} 个 DNS 条件或正则表达式无法完整用于路由。此时优先放行，避免误拦。"
            ),
            Self::ZhHant => format!(
                "有 {count} 個 DNS 條件或正規表示式無法完整用於路由。此時優先放行，避免誤擋。"
            ),
            Self::Ja => format!(
                "{count} 件の DNS 条件または正規表現を完全には変換できません。過剰なブロックを避けるため例外を優先します。"
            ),
            Self::Ko => format!(
                "DNS 조건 또는 정규식 {count}개를 온전히 변환할 수 없습니다. 과도한 차단을 방지하기 위해 예외를 우선합니다."
            ),
        }
    }
}
