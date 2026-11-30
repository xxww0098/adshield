//! Status toast notices, background alerts, and confirmation dialog strings.

use adshield_dns::BlockMode;

use super::Lang;
use crate::state::ExportFormat;

impl Lang {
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
            Self::En => format!("Invalid domain: {domain}. Try example.com or an https:// URL."),
            Self::ZhHans => format!("域名无效: {domain}。请输入如 example.com 或 https:// 链接。"),
            Self::ZhHant => format!("網域無效: {domain}。請輸入如 example.com 或 https:// 連結。"),
            Self::Ja => format!(
                "無効なドメイン: {domain}。example.com や https:// URL を入力してください。"
            ),
            Self::Ko => {
                format!("잘못된 도메인: {domain}. example.com 또는 https:// URL을 입력하세요.")
            }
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
            Self::En => {
                format!("Added {name}, but sync failed — check URL or connection and retry.")
            }
            Self::ZhHans => format!("已添加 {name}，但同步失败 — 请检查链接或网络后重试。"),
            Self::ZhHant => format!("已新增 {name}，但同步失敗 — 請檢查連結或網路後重試。"),
            Self::Ja => format!(
                "{name} を追加しましたが同期に失敗しました。URL や接続を確認して再試行してください。"
            ),
            Self::Ko => format!(
                "{name}을(를) 추가했지만 동기화에 실패했습니다. URL 또는 연결을 확인 후 다시 시도하세요."
            ),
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
            Self::En => "No HTTPS filter list URLs added yet. Paste an https:// URL to sync.",
            Self::ZhHans => "尚未添加 HTTPS 规则列表链接，请先粘贴 https:// 链接再同步。",
            Self::ZhHant => "尚未新增 HTTPS 規則清單連結，請先貼上 https:// 連結再同步。",
            Self::Ja => {
                "HTTPS フィルタリスト URL がまだありません。https:// URL を追加して同期してください。"
            }
            Self::Ko => "추가된 HTTPS 필터 목록 URL이 없습니다. https:// URL을 먼저 추가하세요.",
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
                    "Sync failed — check the HTTPS URL or GitHub mirror settings".to_owned()
                }
                Self::ZhHans => {
                    "同步失败 — 请检查 HTTPS 链接、网络连接或 GitHub 加速设置".to_owned()
                }
                Self::ZhHant => {
                    "同步失敗 — 請檢查 HTTPS 連結、網路連線或 GitHub 加速設定".to_owned()
                }
                Self::Ja => {
                    "同期に失敗しました — HTTPS URL や接続、GitHub ミラー設定をご確認ください"
                        .to_owned()
                }
                Self::Ko => {
                    "동기화 실패 — HTTPS URL, 연결 또는 GitHub 미러 설정을 확인하세요".to_owned()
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
    pub const fn notice_copy_requested(self) -> &'static str {
        match self {
            Self::En => "Copy requested",
            Self::ZhHans => "已向系统请求复制",
            Self::ZhHant => "已向系統要求複製",
            Self::Ja => "システムにコピーを要求しました",
            Self::Ko => "시스템에 복사를 요청했습니다",
        }
    }

    #[must_use]
    pub const fn notice_copy_failed(self) -> &'static str {
        match self {
            Self::En => "Could not write to the clipboard",
            Self::ZhHans => "无法写入剪贴板",
            Self::ZhHant => "無法寫入剪貼簿",
            Self::Ja => "クリップボードに書き込めませんでした",
            Self::Ko => "클립보드에 쓸 수 없습니다",
        }
    }

    #[must_use]
    pub const fn notice_share_cancelled(self) -> &'static str {
        match self {
            Self::En => "Share cancelled",
            Self::ZhHans => "已取消分享",
            Self::ZhHant => "已取消分享",
            Self::Ja => "共有をキャンセルしました",
            Self::Ko => "공유가 취소되었습니다",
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
            Self::En => format!("Could not save file ({err})"),
            Self::ZhHans => format!("无法保存文件（{err}）"),
            Self::ZhHant => format!("無法儲存檔案（{err}）"),
            Self::Ja => format!("ファイルを保存できませんでした（{err}）"),
            Self::Ko => format!("파일을 저장할 수 없습니다({err})"),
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
            Self::En => "Could not open the share sheet",
            Self::ZhHans => "无法打开系统分享面板",
            Self::ZhHant => "無法開啟系統分享面板",
            Self::Ja => "共有シートを開けませんでした",
            Self::Ko => "공유 시트를 열 수 없습니다",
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
            Self::En => format!("{pkg} is already in excluded apps"),
            Self::ZhHans => format!("{pkg} 已在排除应用列表中"),
            Self::ZhHant => format!("{pkg} 已在排除應用程式清單中"),
            Self::Ja => format!("{pkg} は既に除外アプリに登録されています"),
            Self::Ko => format!("{pkg}은(는) 이미 제외 앱 목록에 있습니다"),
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
    pub fn notice_copied_proxy_cmd(self, os_label: &str) -> String {
        match self {
            Self::En => format!("Copied {os_label} proxy command"),
            Self::ZhHans => format!("已复制 {os_label} 代理配置命令"),
            Self::ZhHant => format!("已複製 {os_label} 代理設定指令"),
            Self::Ja => format!("{os_label} のプロキシ設定コマンドをコピーしました"),
            Self::Ko => format!("{os_label} 프록시 설정 명령을 복사했습니다"),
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
            Self::En => format!("Excluded {pkg} from local VPN filtering"),
            Self::ZhHans => format!("已排除 {pkg}（不经过本地 VPN 过滤）"),
            Self::ZhHant => format!("已排除 {pkg}（不經由本機 VPN 過濾）"),
            Self::Ja => format!("{pkg} をローカル VPN 保護から除外しました"),
            Self::Ko => format!("{pkg}을(를) 로컬 VPN 필터링에서 제외했습니다"),
        }
    }

    #[must_use]
    pub fn notice_bypass_removed(self, pkg: &str) -> String {
        match self {
            Self::En => format!("Removed {pkg} from excluded apps"),
            Self::ZhHans => format!("已将 {pkg} 从排除应用移除"),
            Self::ZhHant => format!("已將 {pkg} 從排除應用程式移除"),
            Self::Ja => format!("{pkg} を除外アプリから削除しました"),
            Self::Ko => format!("제외 앱에서 {pkg} 삭제됨"),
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
            Self::En => "Reset All Settings",
            Self::ZhHans => "重置全部设置",
            Self::ZhHant => "重設全部設定",
            Self::Ja => "すべてリセット",
            Self::Ko => "모든 설정 초기화",
        }
    }

    #[must_use]
    pub const fn btn_clear_log_confirm(self) -> &'static str {
        match self {
            Self::En => "Clear Log & Stats",
            Self::ZhHans => "清空日志与统计",
            Self::ZhHant => "清除日誌與統計",
            Self::Ja => "ログと統計を消去",
            Self::Ko => "기록 및 통계 지우기",
        }
    }

    #[must_use]
    pub const fn btn_clear_all_data_confirm(self) -> &'static str {
        match self {
            Self::En => "Clear Local Data",
            Self::ZhHans => "清除本地数据",
            Self::ZhHant => "清除本機資料",
            Self::Ja => "ローカルデータを消去",
            Self::Ko => "로컬 데이터 삭제",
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
            Self::En => "App restored to excluded apps",
            Self::ZhHans => "应用已恢复到排除列表",
            Self::ZhHant => "應用程式已還原至排除清單",
            Self::Ja => "アプリを除外アプリに戻しました",
            Self::Ko => "앱이 제외 목록으로 복원되었습니다",
        }
    }

    #[must_use]
    pub fn toast_allowlisted(self, domain: &str) -> String {
        match self {
            Self::En => format!("Allowed {domain}"),
            Self::ZhHans => format!("已放行 {domain}"),
            Self::ZhHant => format!("已放行 {domain}"),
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
                "Removes your custom rules, filter lists, excluded apps, and theme preferences. This cannot be undone."
            }
            Self::ZhHans => "将清除自定义规则、添加的规则列表、排除应用及外观设置，且无法撤销。",
            Self::ZhHant => "將清除自訂規則、新增的規則清單、排除應用程式與外觀設定，且無法復原。",
            Self::Ja => {
                "カスタムルール、追加リスト、除外アプリ、外観設定がすべて初期化されます。元に戻せません。"
            }
            Self::Ko => {
                "사용자 규칙, 추가된 필터 목록, 제외 앱 및 테마 설정이 모두 초기화되며 되돌릴 수 없습니다."
            }
        }
    }

    #[must_use]
    pub const fn dialog_clear_log_title(self) -> &'static str {
        match self {
            Self::En => "Clear query log & stats?",
            Self::ZhHans => "清空查询日志与统计？",
            Self::ZhHant => "清除查詢日誌與統計？",
            Self::Ja => "クエリログと統計を消去しますか？",
            Self::Ko => "쿼리 기록 및 통계를 지울까요?",
        }
    }

    #[must_use]
    pub const fn dialog_clear_log_desc(self) -> &'static str {
        match self {
            Self::En => {
                "Clears recorded DNS queries, traffic counters, and DNS cache. Your rules and protection stay active."
            }
            Self::ZhHans => {
                "将清除已记录的 DNS 查询、统计计数与 DNS 缓存，当前规则与防护状态保持不变。"
            }
            Self::ZhHant => {
                "將清除已記錄的 DNS 查詢、統計計數與 DNS 快取，目前規則與防護狀態維持不變。"
            }
            Self::Ja => {
                "記録された DNS クエリ、統計、DNS キャッシュを消去します。ルールと保護状態は維持されます。"
            }
            Self::Ko => {
                "기록된 DNS 쿼리, 통계 및 DNS 캐시를 지웁니다. 규칙과 보호 상태는 그대로 유지됩니다."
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
            Self::En => {
                "HTTPS filtering enabled — install & trust the local Root CA to avoid browser TLS warnings"
            }
            Self::ZhHans => {
                "已开启 HTTPS 内容过滤 — 请手动安装并信任本地根证书（/cert.cer）以避免浏览器 TLS 告警"
            }
            Self::ZhHant => {
                "已開啟 HTTPS 內容過濾 — 請手動安裝並信任本機根憑證（/cert.cer）以避免瀏覽器 TLS 警告"
            }
            Self::Ja => {
                "HTTPS フィルタリング有効 — ブラウザの TLS 警告を防ぐためローカルルート CA を手動で信頼してください"
            }
            Self::Ko => {
                "HTTPS 필터링 활성화됨 — 브라우저 TLS 경고를 방지하려면 로컬 루트 CA를 수동으로 신뢰하세요"
            }
        }
    }

    #[must_use]
    pub const fn notice_https_mitm_disabled(self) -> &'static str {
        match self {
            Self::En => "HTTPS content filtering disabled (zero-CA mode)",
            Self::ZhHans => "已关闭 HTTPS 内容过滤（已切回零证书模式）",
            Self::ZhHant => "已關閉 HTTPS 內容過濾（已切回零憑證模式）",
            Self::Ja => "HTTPS コンテンツフィルタリングを無効化（ゼロ CA モード）",
            Self::Ko => "HTTPS 콘텐츠 필터링 비활성화됨 (제로 CA 모드)",
        }
    }
}
