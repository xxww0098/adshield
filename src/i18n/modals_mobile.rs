//! Mobile background guide, lock-screen status, privacy consent, and modal localized strings.

use super::Lang;

impl Lang {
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
            (Self::En, false) => "Notification shade & lock-screen status",
            (Self::En, true) => "Lock-screen & Notification Center status",
            (Self::ZhHans, false) => "通知栏与锁屏常驻状态",
            (Self::ZhHans, true) => "锁屏与通知中心状态显示",
            (Self::ZhHant, false) => "通知列與鎖定畫面常駐狀態",
            (Self::ZhHant, true) => "鎖定畫面與通知中心狀態顯示",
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
                "Optional silent status notification showing only active/paused state (sensitive details hidden on lock screen)."
            }
            (Self::En, true) => {
                "Optional silent notification showing only active/paused state with no sound or query details."
            }
            (Self::ZhHans, false) => {
                "可选在通知栏静默显示防护开关状态（锁屏自动隐藏敏感细节，不显示域名或上游信息）。"
            }
            (Self::ZhHans, true) => {
                "可选在通知中心静默显示防护状态，不发声、不展示查询记录或统计细节。"
            }
            (Self::ZhHant, false) => {
                "選用於通知列靜默顯示防護開關狀態（鎖屏自動隱藏敏感細節，不顯示網域或上游資訊）。"
            }
            (Self::ZhHant, true) => {
                "選用於通知中心靜默顯示防護狀態，不發聲、不展示查詢記錄或統計細節。"
            }
            (Self::Ja, false) => {
                "通知シェードに稼働状態のみを無音表示します（ロック画面には詳細を表示しません）。"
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
            Self::En => "Unrestricted background battery use",
            Self::ZhHans => "允许后台无限制用电",
            Self::ZhHant => "允許背景無限制用電",
            Self::Ja => "バックグラウンドのバッテリー使用を制限しない",
            Self::Ko => "백그라운드 배터리 사용 제한 해제",
        }
    }

    #[must_use]
    pub const fn mobile_step_battery_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Choose Unrestricted in AdShield’s battery settings to keep filtering DNS while the screen is locked."
            }
            Self::ZhHans => {
                "在 AdShield 的「电池」或「省电策略」中选择「无限制」，让锁屏后的 DNS 过滤持续运行。"
            }
            Self::ZhHant => {
                "在 AdShield 的「電池」或「省電策略」中選擇「無限制」，讓 DNS 過濾在鎖定螢幕後繼續運作。"
            }
            Self::Ja => {
                "AdShield のバッテリー設定で「制限なし」を選ぶと、画面ロック中も DNS フィルタリングを続けられます。"
            }
            Self::Ko => {
                "AdShield 배터리 설정에서 '제한 없음'을 선택하면 화면이 잠겨도 DNS 필터링을 계속할 수 있습니다."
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
            Self::ZhHans => "后台静默运行与状态显示",
            Self::ZhHant => "背景靜默執行與狀態顯示",
            Self::Ja => "バックグラウンド保護と常駐表示",
            Self::Ko => "백그라운드 실행 및 상태 표시",
        }
    }

    #[must_use]
    pub const fn mobile_toggle_status_notif_title(self) -> &'static str {
        match self {
            Self::En => "Persistent lock-screen & shade status",
            Self::ZhHans => "通知栏与锁屏常驻状态",
            Self::ZhHant => "通知列與鎖定畫面常駐狀態",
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
            Self::En => "Battery settings",
            Self::ZhHans => "设置省电策略",
            Self::ZhHant => "設定省電策略",
            Self::Ja => "バッテリー設定",
            Self::Ko => "배터리 설정",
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
            Self::ZhHans => "已开启通知栏与锁屏常驻状态显示",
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
            Self::En => "Open Settings → Apps → AdShield → Battery and choose Unrestricted.",
            Self::ZhHans => {
                "请打开「系统设置 → 应用 → AdShield」，在「电池」或「省电策略」中选择「无限制」。"
            }
            Self::ZhHant => {
                "請開啟「系統設定 → 應用程式 → AdShield」，在「電池」或「省電策略」中選擇「無限制」。"
            }
            Self::Ja => "「設定 → アプリ → AdShield → バッテリー」で「制限なし」を選んでください。",
            Self::Ko => "'설정 → 앱 → AdShield → 배터리'에서 '제한 없음'을 선택하세요.",
        }
    }

    #[must_use]
    pub const fn toast_android_battery_enabled(self) -> &'static str {
        match self {
            Self::En => "Unrestricted battery use confirmed for AdShield.",
            Self::ZhHans => "已确认 AdShield 的省电策略为「无限制」。",
            Self::ZhHant => "已確認 AdShield 的省電策略為「無限制」。",
            Self::Ja => "AdShield のバッテリー設定が「制限なし」であることを確認しました。",
            Self::Ko => "AdShield 배터리 설정이 '제한 없음'으로 확인되었습니다.",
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
    pub const fn other_vpn_active(self) -> &'static str {
        match self {
            Self::En => {
                "Another VPN is connected. If it uses Mihomo, select Use with my VPN on the Protection screen."
            }
            Self::ZhHans => {
                "已有 VPN 连接。如果它使用 Mihomo 内核，请在防护页选择「与现有 VPN 共用」。"
            }
            Self::ZhHant => {
                "已有 VPN 連線。如果它使用 Mihomo 核心，請在防護頁選擇「與現有 VPN 共用」。"
            }
            Self::Ja => {
                "別の VPN が接続中です。Mihomo をお使いの場合は保護画面の「利用中の VPN と併用」を選びます。"
            }
            Self::Ko => {
                "다른 VPN이 연결되어 있습니다. Mihomo를 사용한다면 보호 화면에서 ‘기존 VPN과 함께 사용’을 선택하세요."
            }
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
                "100% On-Device Filtering: All DNS rule evaluation runs locally on your device."
            }
            Self::ZhHans => "100% 本地处理：所有 DNS 规则匹配与过滤均完全在您的设备本地完成。",
            Self::ZhHant => "100% 本機處理：所有 DNS 規則比對與過濾均完全在您的裝置本機完成。",
            Self::Ja => "100% 端末内処理：すべての DNS ルール判定はお使いの端末内で完結します。",
            Self::Ko => {
                "100% 기기 내 처리: 모든 DNS 규칙 평가와 필터링은 기기 로컬에서 수행됩니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_zero_data(self) -> &'static str {
        match self {
            Self::En => {
                "Zero Data Collection: AdShield collects no telemetry, analytics, or personal data, and never sells or shares your traffic with third parties."
            }
            Self::ZhHans => {
                "零数据收集：不收集任何遥测、统计分析或个人数据，绝不向第三方出售或共享您的网络流量。"
            }
            Self::ZhHant => {
                "零資料收集：不收集任何遙測、統計分析或個人資料，絕不向第三方出售或共享您的網路流量。"
            }
            Self::Ja => {
                "データ収集ゼロ：テレメトリや個人情報を一切収集せず、第三者への販売・共有も行いません。"
            }
            Self::Ko => {
                "데이터 수집 없음: 텔레메트리, 분석 정보, 개인정보를 수집하지 않으며 제3자에게 판매하거나 공유하지 않습니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_upstream(self) -> &'static str {
        match self {
            Self::En => {
                "AdShield’s VPN uses your chosen encrypted DNS provider (DoH / DoT). In compatibility mode, your existing VPN reads the domain rules on this device and uses its own DNS settings."
            }
            Self::ZhHans => {
                "AdShield 的 VPN 使用您选择的加密 DNS（DoH / DoT）。在兼容模式下，已有 VPN 在本机读取域名规则，并使用它自己的 DNS 设置。"
            }
            Self::ZhHant => {
                "AdShield 的 VPN 使用您選擇的加密 DNS（DoH / DoT）。在相容模式下，既有 VPN 在本機讀取網域規則，並使用它自己的 DNS 設定。"
            }
            Self::Ja => {
                "AdShield の VPN は選択した暗号化 DNS（DoH / DoT）を使用します。互換モードでは利用中の VPN が端末上のドメインルールを読み取り、自身の DNS 設定を使用します。"
            }
            Self::Ko => {
                "AdShield VPN은 선택한 암호화 DNS(DoH / DoT)를 사용합니다. 호환 모드에서는 기존 VPN이 기기에서 도메인 규칙을 읽고 자체 DNS 설정을 사용합니다."
            }
        }
    }

    #[must_use]
    pub const fn privacy_consent_bullet_control(self) -> &'static str {
        match self {
            Self::En => {
                "Full Local Control: You can pause activity logging or erase all local data at any time in Settings."
            }
            Self::ZhHans => {
                "完全自主可控：您可随时在设置中暂停活动日志或一键清除所有本地数据与日志。"
            }
            Self::ZhHant => {
                "完全自主可控：您可隨時在設定中暫停活動日誌或一鍵清除所有本機資料與日誌。"
            }
            Self::Ja => {
                "完全なローカル制御：設定からアクティビティログの停止やローカルデータの全消去をいつでも行えます。"
            }
            Self::Ko => {
                "완전한 로컬 제어: 설정에서 활동 기록을 끄거나 모든 로컬 데이터를 언제든 삭제할 수 있습니다."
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
                "This immediately wipes in-memory query logs, DNS cache, diagnostic disk logs, persisted local HTTPS Root CA files, and local mobile tunnel files."
            }
            Self::ZhHans => {
                "将立即清除内存查询日志、DNS 缓存、本地诊断日志文件、本地持久化的 HTTPS 根证书及移动端隧道数据。"
            }
            Self::ZhHant => {
                "將立即清除記憶體查詢日誌、DNS 快取、本機診斷日誌檔、本機持久化的 HTTPS 根憑證及行動端通道資料。"
            }
            Self::Ja => {
                "メモリ内クエリログ・DNS キャッシュ・診断ログ・保存済みローカル HTTPS ルート CA・モバイルトンネルデータがすべて消去されます。"
            }
            Self::Ko => {
                "메모리 쿼리 기록, DNS 캐시, 진단 로그 파일, 저장된 로컬 HTTPS 루트 CA 및 모바일 터널 데이터가 즉시 삭제됩니다."
            }
        }
    }

    #[must_use]
    pub const fn deep_link_confirm_action(
        self,
        pending: Option<&crate::state::PendingDeepLink>,
    ) -> &'static str {
        use crate::state::PendingDeepLink;
        match pending {
            Some(PendingDeepLink::ToggleProtection {
                currently_enabled: true,
            })
            | Some(PendingDeepLink::PauseProtection) => match self {
                Self::En => "Pause Protection",
                Self::ZhHans => "暂停防护",
                Self::ZhHant => "暫停防護",
                Self::Ja => "保護を一時停止",
                Self::Ko => "보호 일시정지",
            },
            Some(PendingDeepLink::ToggleProtection {
                currently_enabled: false,
            })
            | Some(PendingDeepLink::ResumeProtection) => match self {
                Self::En => "Enable Protection",
                Self::ZhHans => "开启防护",
                Self::ZhHant => "開啟防護",
                Self::Ja => "保護を有効化",
                Self::Ko => "보호 활성화",
            },
            Some(PendingDeepLink::CheckDomain { .. }) => match self {
                Self::En => "Check Domain",
                Self::ZhHans => "检测域名",
                Self::ZhHant => "檢測網域",
                Self::Ja => "ドメインを検査",
                Self::Ko => "도메인 검사",
            },
            Some(PendingDeepLink::AddSubscription { .. }) => match self {
                Self::En => "Add Filter List",
                Self::ZhHans => "添加规则列表",
                Self::ZhHant => "新增規則清單",
                Self::Ja => "リストを追加",
                Self::Ko => "필터 목록 추가",
            },
            Some(PendingDeepLink::ApplyDnsStamp { .. }) => match self {
                Self::En => "Use DNS Server",
                Self::ZhHans => "使用此 DNS",
                Self::ZhHant => "使用此 DNS",
                Self::Ja => "この DNS を使用",
                Self::Ko => "이 DNS 사용",
            },
            None => self.btn_confirm(),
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

    #[must_use]
    pub const fn deep_link_confirm_sdns(self) -> &'static str {
        match self {
            Self::En => {
                "An external link requested to switch your encrypted upstream DNS to this server:"
            }
            Self::ZhHans => "外部链接请求将加密上游 DNS 切换为以下服务器，请确认来源可信：",
            Self::ZhHant => "外部連結請求將加密上游 DNS 切換為以下伺服器，請確認來源可信：",
            Self::Ja => {
                "外部リンクから暗号化アップストリーム DNS を次のサーバーへ変更する要求がありました："
            }
            Self::Ko => "외부 링크에서 암호화 업스트림 DNS를 다음 서버로 변경하려 합니다:",
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_title(self) -> &'static str {
        match self {
            Self::En => "Enable HTTPS Content Filtering?",
            Self::ZhHans => "开启 HTTPS 内容过滤？",
            Self::ZhHant => "開啟 HTTPS 內容過濾？",
            Self::Ja => "HTTPS コンテンツフィルタリングを有効にしますか？",
            Self::Ko => "HTTPS 콘텐츠 필터링을 활성화할까요?",
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_intro(self) -> &'static str {
        match self {
            Self::En => {
                "By default, AdShield filters DNS only without decrypting HTTPS. Turning this on decrypts HTTPS locally to support cosmetic rules, URL path filters, scriptlets, and Stealth Mode:"
            }
            Self::ZhHans => {
                "默认情况下 AdShield 仅过滤 DNS，不解密任何 HTTPS 流量。开启后将在本地解密 HTTPS，以支持页面元素隐藏、路径拦截、脚本注入与隐身模式："
            }
            Self::ZhHant => {
                "預設情況下 AdShield 僅過濾 DNS，不解密任何 HTTPS 流量。開啟後將在本機解密 HTTPS，以支援頁面元素隱藏、路徑攔截、腳本注入與隱身模式："
            }
            Self::Ja => {
                "既定では DNS のみを保護し HTTPS は復号しません。有効にするとローカルで復号し、要素非表示・パス遮断・スクリプトレット・ステルスモードが動作します："
            }
            Self::Ko => {
                "기본적으로는 DNS만 필터링하며 HTTPS를 복호화하지 않습니다. 활성화하면 로컬에서 복호화하여 요소 숨김, 경로 차단, 스크립틀릿 및 스텔스 모드가 동작합니다:"
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_local_ca(self) -> &'static str {
        match self {
            Self::En => {
                "On-Device Root Certificate (Manual Trust Required): A unique CA is generated and stored locally (0600 private key) and never leaves this device. In zero-privilege proxy mode, AdShield does not modify your OS trust store automatically — install and trust the exported certificate (`http://local.adshield.internal/cert.cer` or the saved `root_ca.cer` file) in your OS or browser first."
            }
            Self::ZhHans => {
                "本地专属根证书（需手动信任）：仅在本机生成并持久化唯一根证书（私钥 0600 权限），永不上传。零特权系统代理模式下 AdShield 不会自动修改系统受信任根证书库，开启后请先通过 http://local.adshield.internal/cert.cer 或本地 root_ca.cer 文件手动安装并信任。"
            }
            Self::ZhHant => {
                "本機專屬根憑證（需手動信任）：僅於本機產生並持久化唯一根憑證（私鑰 0600 權限），永不上傳。零特權系統代理模式下 AdShield 不會自動修改系統受信任根憑證庫，開啟後請先透過 http://local.adshield.internal/cert.cer 或本機 root_ca.cer 檔案手動安裝並信任。"
            }
            Self::Ja => {
                "端末内生成の個人用 CA（手動信頼が必要）：この端末専用に生成・保存され（秘密鍵 0600）、外部へ送信されません。ローカルプロキシモードでは OS 信頼ストアを自動変更しないため、http://local.adshield.internal/cert.cer または保存された root_ca.cer を OS／ブラウザへ手動インストールしてください。"
            }
            Self::Ko => {
                "기기 내 개인 CA(수동 신뢰 필요): 이 기기에서만 생성·저장되며(개인키 0600) 외부로 전송되지 않습니다. 로컬 프록시 모드에서는 OS 신뢰 저장소를 자동 수정하지 않으므로 http://local.adshield.internal/cert.cer 또는 저장된 root_ca.cer 파일을 OS나 브라우저에 직접 설치·신뢰해 주세요."
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_three_layer(self) -> &'static str {
        match self {
            Self::En => {
                "Ephemeral 24-Hour Key Isolation: Only an in-memory 24-hour intermediate key handles traffic (cleared on exit) with upstream OCSP / CT / CRLite checks."
            }
            Self::ZhHans => {
                "三层密钥隔离：数据面仅在内存中持有 24 小时临时中间密钥（退出即擦除），并严格校验上游 OCSP / CT / CRLite。"
            }
            Self::ZhHant => {
                "三層金鑰隔離：資料面僅於記憶體中持有 24 小時臨時中繼金鑰（結束即抹除），並嚴格驗證上游 OCSP / CT / CRLite。"
            }
            Self::Ja => {
                "24時間一時鍵の分離：メモリ内の一時中間鍵のみを使用し（終了時に消去）、上流 OCSP / CT / CRLite を検証します。"
            }
            Self::Ko => {
                "24시간 임시 키 격리: 메모리 내 임시 중간 키만 사용하며(종료 시 파기) 업스트림 OCSP / CT / CRLite를 검증합니다."
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_exclusions(self) -> &'static str {
        match self {
            Self::En => {
                "Editable SSL Exclusions: Pinned Apple/OCSP services and bank EV certificates bypass decryption automatically, and you can edit the list anytime."
            }
            Self::ZhHans => {
                "可编辑的 SSL 排除列表：Apple/OCSP 固定证书域名与银行 EV 证书默认直通放行，且随时可自定义增删。"
            }
            Self::ZhHant => {
                "可編輯的 SSL 排除清單：Apple/OCSP 固定憑證網域與銀行 EV 憑證預設直通放行，且隨時可自訂增刪。"
            }
            Self::Ja => {
                "編集可能な SSL 除外リスト：Apple/OCSP ピン留めや銀行 EV 証明書は自動でバイパスされ、いつでも編集できます。"
            }
            Self::Ko => {
                "편집 가능한 SSL 제외 목록: Apple/OCSP 고정 도메인과 EV 은행 인증서는 자동으로 우회되며 언제든 편집할 수 있습니다."
            }
        }
    }

    #[must_use]
    pub const fn https_mitm_wizard_bullet_revocable(self) -> &'static str {
        match self {
            Self::En => {
                "Revocable Anytime: Turning off HTTPS Filtering clears the temporary key immediately and returns to zero-CA DNS protection."
            }
            Self::ZhHans => "随时关闭：关闭 HTTPS 过滤后立即销毁临时密钥并恢复零证书 DNS 防护。",
            Self::ZhHant => "隨時關閉：關閉 HTTPS 過濾後立即銷毀臨時金鑰並恢復零憑證 DNS 防護。",
            Self::Ja => {
                "いつでも解除可能：オフにすると一時鍵を即座に破棄しゼロ CA モードへ戻ります。"
            }
            Self::Ko => "언제든 해제 가능: 끄면 임시 키가 즉시 파기되고 제로 CA 모드로 복귀합니다.",
        }
    }

    #[must_use]
    pub const fn btn_enable_https_mitm(self) -> &'static str {
        match self {
            Self::En => "Enable HTTPS Filtering",
            Self::ZhHans => "开启 HTTPS 过滤",
            Self::ZhHant => "開啟 HTTPS 過濾",
            Self::Ja => "HTTPS フィルタを有効化",
            Self::Ko => "HTTPS 필터링 활성화",
        }
    }
}
