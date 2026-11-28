//! Activity log localized strings.

use super::Lang;
use crate::state::LogFilter;

impl Lang {
    #[must_use]
    pub const fn dns_query_log_title(self) -> &'static str {
        match self {
            Self::En => "Activity Log",
            Self::ZhHans => "活动日志",
            Self::ZhHant => "活動日誌",
            Self::Ja => "アクティビティログ",
            Self::Ko => "활동 기록",
        }
    }

    #[must_use]
    pub const fn btn_clear_log(self) -> &'static str {
        match self {
            Self::En => "Clear Log & Stats",
            Self::ZhHans => "清空日志与统计",
            Self::ZhHant => "清除日誌與統計",
            Self::Ja => "ログと統計を消去",
            Self::Ko => "기록 및 통계 지우기",
        }
    }

    #[must_use]
    pub const fn log_search_placeholder(self) -> &'static str {
        match self {
            Self::En => "Search website or domain…",
            Self::ZhHans => "搜索网站或域名…",
            Self::ZhHant => "搜尋網站或網域…",
            Self::Ja => "サイトやドメインを検索…",
            Self::Ko => "웹사이트 또는 도메인 검색…",
        }
    }

    #[must_use]
    pub const fn log_filter_label(self, filter: LogFilter) -> &'static str {
        match (self, filter) {
            (Self::En, LogFilter::All) => "All",
            (Self::En, LogFilter::Blocked) => "Blocked",
            (Self::En, LogFilter::Allowed) => "Allowed",

            (Self::ZhHans, LogFilter::All) => "全部",
            (Self::ZhHans, LogFilter::Blocked) => "已拦截",
            (Self::ZhHans, LogFilter::Allowed) => "已放行",

            (Self::ZhHant, LogFilter::All) => "全部",
            (Self::ZhHant, LogFilter::Blocked) => "已封鎖",
            (Self::ZhHant, LogFilter::Allowed) => "已放行",

            (Self::Ja, LogFilter::All) => "すべて",
            (Self::Ja, LogFilter::Blocked) => "ブロック",
            (Self::Ja, LogFilter::Allowed) => "許可",

            (Self::Ko, LogFilter::All) => "전체",
            (Self::Ko, LogFilter::Blocked) => "차단됨",
            (Self::Ko, LogFilter::Allowed) => "허용됨",
        }
    }

    #[must_use]
    pub const fn top_blocked_title(self) -> &'static str {
        match self {
            Self::En => "Top blocked domains",
            Self::ZhHans => "高频拦截域名",
            Self::ZhHant => "高頻封鎖網域",
            Self::Ja => "よくブロックされたドメイン",
            Self::Ko => "상위 차단 도메인",
        }
    }

    #[must_use]
    pub const fn activity_empty(self) -> &'static str {
        match self {
            Self::En => {
                "No activity yet. Blocked and allowed requests appear here while protection is running."
            }
            Self::ZhHans => "暂无活动日志。开启防护后，拦截与放行的网络请求会实时显示在这里。",
            Self::ZhHant => "尚無活動日誌。開啟防護後，封鎖與放行的網路請求會即時顯示在這裡。",
            Self::Ja => {
                "まだ履歴はありません。保護が有効になるとブロック・許可された通信がここに表示されます。"
            }
            Self::Ko => {
                "아직 기록이 없습니다. 보호가 활성화되면 차단 및 허용된 요청이 여기에 표시됩니다."
            }
        }
    }

    #[must_use]
    pub const fn activity_empty_filtered(self) -> &'static str {
        match self {
            Self::En => "No queries match the current filter or search.",
            Self::ZhHans => "没有符合当前筛选条件或搜索词的查询记录。",
            Self::ZhHant => "沒有符合目前篩選條件或搜尋字詞的查詢記錄。",
            Self::Ja => "現在のフィルタや検索条件に一致するクエリはありません。",
            Self::Ko => "현재 필터 또는 검색어와 일치하는 쿼리가 없습니다.",
        }
    }

    #[must_use]
    pub const fn btn_clear_filters(self) -> &'static str {
        match self {
            Self::En => "Reset Filters",
            Self::ZhHans => "重置筛选",
            Self::ZhHant => "重設篩選",
            Self::Ja => "フィルタをリセット",
            Self::Ko => "필터 초기화",
        }
    }

    #[must_use]
    pub const fn cached_suffix(self) -> &'static str {
        match self {
            Self::En => " · cached",
            Self::ZhHans => " · 缓存命中",
            Self::ZhHant => " · 快取命中",
            Self::Ja => " · キャッシュ",
            Self::Ko => " · 캐시됨",
        }
    }

    #[must_use]
    pub const fn btn_allow(self) -> &'static str {
        match self {
            Self::En => "Allow",
            Self::ZhHans => "放行",
            Self::ZhHant => "放行",
            Self::Ja => "許可",
            Self::Ko => "허용",
        }
    }

    #[must_use]
    pub const fn btn_block(self) -> &'static str {
        match self {
            Self::En => "Block",
            Self::ZhHans => "拦截",
            Self::ZhHant => "封鎖",
            Self::Ja => "遮断",
            Self::Ko => "차단",
        }
    }

    #[must_use]
    pub const fn activity_logging_paused_title(self) -> &'static str {
        match self {
            Self::En => "Activity Log is paused",
            Self::ZhHans => "活动日志已暂停",
            Self::ZhHant => "活動日誌已暫停",
            Self::Ja => "アクティビティログは一時停止中です",
            Self::Ko => "활동 기록이 일시중지됨",
        }
    }

    #[must_use]
    pub const fn activity_logging_paused_desc(self) -> &'static str {
        match self {
            Self::En => {
                "DNS filtering stays active, and no queried domains are kept in memory."
            }
            Self::ZhHans => "本地 DNS 防护仍在运行，内存中不会保留任何查询域名。",
            Self::ZhHant => "本機 DNS 防護仍在執行，記憶體中不會保留任何查詢網域。",
            Self::Ja => {
                "ローカル DNS 保護は継続中ですが、クエリされたドメインはメモリに保存されません。"
            }
            Self::Ko => "로컬 DNS 보호는 계속 동작하며 조회된 도메인은 메모리에 저장되지 않습니다.",
        }
    }

    #[must_use]
    pub const fn btn_enable_logging(self) -> &'static str {
        match self {
            Self::En => "Enable Logging",
            Self::ZhHans => "开启记录",
            Self::ZhHant => "開啟記錄",
            Self::Ja => "ログを有効化",
            Self::Ko => "기록 켜기",
        }
    }

    #[must_use]
    pub const fn har_active_badge(self) -> &'static str {
        match self {
            Self::En => "HAR REC",
            Self::ZhHans => "HAR 录制中",
            Self::ZhHant => "HAR 錄製中",
            Self::Ja => "HAR 記録中",
            Self::Ko => "HAR 기록 중",
        }
    }

    #[must_use]
    pub const fn btn_inspect_domain(self) -> &'static str {
        match self {
            Self::En => "Inspect a Domain",
            Self::ZhHans => "检测域名",
            Self::ZhHant => "檢測網域",
            Self::Ja => "ドメインを検査",
            Self::Ko => "도메인 검사",
        }
    }
}
