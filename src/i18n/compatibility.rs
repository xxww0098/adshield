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
