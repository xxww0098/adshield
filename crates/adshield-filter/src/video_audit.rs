//! Built-in real-world video platform ad-blocking audit suite.
//!
//! Verifies both **ad interception** (splash ads, pre-roll / mid-roll / reward video SDKs,
//! mediation waterfall fallbacks, ad creative CDNs, CNAME-cloaked video ad aliases, and
//! path-scoped ad endpoints) and **playback safety** (ensuring core drama/video streaming
//! CDNs, cover posters, and episode APIs are never falsely blocked).

use serde::{Deserialize, Serialize};

use crate::{engine::FilterEngine, rule::DnsRecordType};

/// Probe mechanism used to evaluate a video platform test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VideoProbeKind {
    /// Standard DNS lookup (`A`, `AAAA`, `HTTPS`, `SVCB`, etc.).
    Dns(DnsRecordType),
    /// First-party alias resolved to a CNAME / HTTPS AliasMode target (CNAME uncloaking).
    CnameAlias {
        /// Downstream CNAME or RFC 9460 HTTPS target observed in live DNS answers.
        cname_target: &'static str,
    },
    /// HTTP/HTTPS URL evaluated against both domain rules and path-scoped HTTP rules.
    HttpUrl,
}

/// A single empirically verified ad-block or playback-safety probe case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoProbeCase {
    /// Real domain name or URL under test.
    pub target: &'static str,
    /// Probe mechanism (DNS record type, CNAME uncloaking chain, or HTTP URL).
    pub kind: VideoProbeKind,
    /// `true` if this request MUST be blocked (ad/tracker); `false` if it MUST be allowed (playback/API).
    pub expected_blocked: bool,
    /// Concise role tag explaining what this endpoint serves in the app.
    pub category: &'static str,
}

/// Collection of real-world interception probes for one video or short-drama platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoPlatformSuite {
    /// Stable identifier (e.g. `"hongguo"`, `"bilibili"`, `"youtube"`).
    pub id: &'static str,
    /// Default English display name.
    pub name: &'static str,
    /// Ordered probe cases covering both ad interception and playback preservation.
    pub cases: &'static [VideoProbeCase],
}

/// Detailed failure record when a probe verdict did not match expectation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoProbeFailure {
    /// Platform identifier where the mismatch occurred.
    pub platform_id: String,
    /// Target domain or URL that failed.
    pub target: String,
    /// Probe role category.
    pub category: String,
    /// Expected block verdict.
    pub expected_blocked: bool,
    /// Actual block verdict produced by the engine.
    pub actual_blocked: bool,
    /// Winning rule text, if any.
    pub matched_rule: Option<String>,
}

/// Per-platform summary returned by [`run_video_shield_audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoPlatformReport {
    /// Stable platform identifier.
    pub platform_id: String,
    /// Default English display name.
    pub platform_name: String,
    /// Number of ad probes blocked as expected.
    pub ads_blocked: usize,
    /// Total ad probes tested for this platform.
    pub ads_total: usize,
    /// Number of legitimate playback/API probes preserved (allowed) as expected.
    pub playback_allowed: usize,
    /// Total legitimate playback/API probes tested for this platform.
    pub playback_total: usize,
    /// `true` when every ad probe was blocked AND every playback probe was allowed.
    pub passed: bool,
}

/// Aggregate multi-platform verification result produced by [`run_video_shield_audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoAuditReport {
    /// Per-platform breakdown in [`VIDEO_PLATFORM_SUITES`] order.
    pub platforms: Vec<VideoPlatformReport>,
    /// Total ad probes blocked across all platforms.
    pub total_ads_blocked: usize,
    /// Total ad probes evaluated across all platforms.
    pub total_ads: usize,
    /// Total legitimate playback/API probes preserved across all platforms.
    pub total_playback_allowed: usize,
    /// Total legitimate playback/API probes evaluated across all platforms.
    pub total_playback: usize,
    /// Number of platforms where 100% of ad and playback probes matched expectations.
    pub platforms_passed: usize,
    /// Detailed list of any mismatched probes (empty on a clean pass).
    pub failures: Vec<VideoProbeFailure>,
}

impl VideoAuditReport {
    /// Returns `true` when every ad probe was blocked and zero playback false positives occurred.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.failures.is_empty() && self.platforms_passed == self.platforms.len()
    }
}

/// Built-in multi-platform video ad-blocking and playback-safety verification suites.
///
/// Every domain and CNAME target below corresponds to real production video / short-drama
/// infrastructure verified against live DNS, starting with Hongguo Short Drama (红果短视频).
pub const VIDEO_PLATFORM_SUITES: &[VideoPlatformSuite] = &[
    VideoPlatformSuite {
        id: "hongguo",
        name: "Hongguo Short Drama",
        cases: &[
            // Cold-launch splash & episode-switch Pangle / CSJ / GroMore ad SDKs
            VideoProbeCase {
                target: "api-access.pangolin-sdk-toutiao.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Pangle Splash / Reward Ad API",
            },
            VideoProbeCase {
                target: "api-access.pangolin-sdk-toutiao-b.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Aaaa),
                expected_blocked: true,
                category: "Pangle Backup Ad API (IPv6)",
            },
            VideoProbeCase {
                target: "api-access.pangolin-sdk-toutiao2.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Https),
                expected_blocked: true,
                category: "Pangle Cluster 2 (HTTPS RR)",
            },
            VideoProbeCase {
                target: "api-access.pangolin-sdk-toutiao4.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Pangle Cluster 4 Ad API",
            },
            VideoProbeCase {
                target: "gromore.pangolin-sdk-toutiao.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Ad Mediation",
            },
            VideoProbeCase {
                target: "pangolin.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "ByteDance Pangolin Gateway",
            },
            VideoProbeCase {
                target: "pangolin-lq.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Https),
                expected_blocked: true,
                category: "ByteDance Pangolin Regional Cluster",
            },
            VideoProbeCase {
                target: "sf3-fe-tos.pglstatp-toutiao.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Pangle Ad Template & Asset CDN",
            },
            VideoProbeCase {
                target: "v3-be-pack.pglstatp-toutiao.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Pangle Video Ad Package CDN",
            },
            VideoProbeCase {
                target: "p3-ad-sign.byteimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Signed Ad Creative Image CDN",
            },
            VideoProbeCase {
                target: "p26-ad-sign.byteimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Signed Ad Creative CDN (Cluster 26)",
            },
            VideoProbeCase {
                target: "v3-ad.bytecdn.cn",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "ByteDance Video Ad Stream CDN",
            },
            VideoProbeCase {
                target: "ads3-normal.zijieapi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Dynamic Drama Base Ad Cluster",
            },
            VideoProbeCase {
                target: "ads3-normal-lq.zijieapi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Dynamic Drama In-Feed Ad Cluster",
            },
            VideoProbeCase {
                target: "ads5-normal-hl.zijieapi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Https),
                expected_blocked: true,
                category: "Dynamic Drama Interstitial Ad Cluster",
            },
            VideoProbeCase {
                target: "mon11-misc-lq.fqnovel.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Hongguo / Fanqie Ad & Telemetry Monitor",
            },
            VideoProbeCase {
                target: "dig.bdurl.net",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "ByteDance TTNet HTTPDNS Ad-Bypass Defense",
            },
            VideoProbeCase {
                target: "applog.zijieapi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "ByteDance AppLog Ad Telemetry",
            },
            VideoProbeCase {
                target: "apmplus.volces.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Volcengine APMPlus SDK Telemetry",
            },
            VideoProbeCase {
                target: "toblog.ctobsnssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Ad Impression & Click Telemetry",
            },
            VideoProbeCase {
                target: "extlog.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Ad Event Log Collector",
            },
            VideoProbeCase {
                target: "analytics.oceanengine.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "OceanEngine Ad Attribution",
            },
            // GroMore waterfall fallback SDKs triggered when Pangle is blocked
            VideoProbeCase {
                target: "mi.gdt.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Tencent YLH/GDT",
            },
            VideoProbeCase {
                target: "adsmind.ugdtimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Tencent Ad Media CDN",
            },
            VideoProbeCase {
                target: "adsmind.gdtimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Tencent GDT Video Ad CDN",
            },
            VideoProbeCase {
                target: "open.e.kuaishou.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Kuaishou Ad SDK",
            },
            VideoProbeCase {
                target: "open.e.kuaishou.cn",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Kuaishou CN Ad SDK",
            },
            VideoProbeCase {
                target: "mobads.baidu.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Baidu MobAds",
            },
            VideoProbeCase {
                target: "adservice.sigmob.cn",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Sigmob Ad SDK",
            },
            VideoProbeCase {
                target: "sdk.beizi.biz",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Beizi AdScope",
            },
            VideoProbeCase {
                target: "net.rayjump.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Mintegral SDK",
            },
            VideoProbeCase {
                target: "api.anythinktech.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Short-Drama Mediation: TopOn / AnyThink",
            },
            VideoProbeCase {
                target: "api.toponadss.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Short-Drama Mediation: TopOn Ad Server",
            },
            VideoProbeCase {
                target: "config.tradplusad.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Short-Drama Mediation: TradPlus",
            },
            VideoProbeCase {
                target: "adx.toutiao.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "ByteDance / Toutiao Ad Exchange",
            },
            VideoProbeCase {
                target: "union.baidu.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "GroMore Waterfall: Baidu Union Ad",
            },
            VideoProbeCase {
                target: "dup.baidustatic.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Baidu Union DUP Ad Script",
            },
            VideoProbeCase {
                target: "cpro.baidustatic.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Baidu Union CPRO Ad Asset",
            },
            VideoProbeCase {
                target: "httpdns.baidu.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Baidu SDK HTTPDNS Ad-Bypass Defense",
            },
            VideoProbeCase {
                target: "httpsdns.baidu.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Https),
                expected_blocked: true,
                category: "Baidu SDK HTTPSDNS Ad-Bypass Defense",
            },
            VideoProbeCase {
                target: "httpdns.baidubce.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Baidu BCE HTTPDNS Ad-Bypass Defense",
            },
            // CNAME uncloaking for ByteDance VOD Ad GTM & Baidu Union / HTTPDNS CNAME targets
            VideoProbeCase {
                target: "drama-edge.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "zx-vodad-all.volcgtm.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked ByteDance VOD Ad",
            },
            VideoProbeCase {
                target: "baidu-union-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "union.e.shifen.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked Baidu Union Ad",
            },
            VideoProbeCase {
                target: "baidu-httpdns-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "httpdns.n.shifen.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked Baidu HTTPDNS Bypass",
            },
            VideoProbeCase {
                target: "baidu-httpsdns-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "httpsdns.n.shifen.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked Baidu HTTPSDNS Bypass",
            },
            VideoProbeCase {
                target: "baidu-bce-httpdns-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "bce-httpsdns.n.shifen.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked Baidu BCE HTTPDNS Bypass",
            },
            // HTTP path-level ad endpoint on shared host
            VideoProbeCase {
                target: "https://reading.snssdk.com/api/ad/v1/splash?aid=1967",
                kind: VideoProbeKind::HttpUrl,
                expected_blocked: true,
                category: "Shared-Host Splash Ad HTTP Path",
            },
            // Playback & drama UX preservation (MUST NEVER be overblocked!)
            VideoProbeCase {
                target: "reading.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Hongguo Core Drama & Account API",
            },
            VideoProbeCase {
                target: "api5-normal-sinfonlineb.fqnovel.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Hongguo Episode Metadata API",
            },
            VideoProbeCase {
                target: "v3-novelapp.fqnovelvod.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Hongguo Short-Drama VOD Stream CDN",
            },
            VideoProbeCase {
                target: "v6-novelapp.fqnovelvod.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Aaaa),
                expected_blocked: false,
                category: "Hongguo VOD Stream CDN (IPv6)",
            },
            VideoProbeCase {
                target: "p3-novel.byteimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Hongguo Drama Cover Poster CDN",
            },
            VideoProbeCase {
                target: "p3-reading-sign.fqnovelpic.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Hongguo Signed Poster CDN",
            },
            VideoProbeCase {
                target: "api3-normal-c-hl.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "ByteDance Core Normal API Cluster",
            },
            VideoProbeCase {
                target: "https://reading.snssdk.com/reading/bookapi/detail/v/?book_id=73001",
                kind: VideoProbeKind::HttpUrl,
                expected_blocked: false,
                category: "Drama Episode Detail HTTP API",
            },
        ],
    },
    VideoPlatformSuite {
        id: "douyin",
        name: "Douyin / Xigua",
        cases: &[
            VideoProbeCase {
                target: "ad.zijieapi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Douyin Ad API",
            },
            VideoProbeCase {
                target: "p6-ad-sign.byteimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Douyin Feed Ad Creative CDN",
            },
            VideoProbeCase {
                target: "ad.oceanengine.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "OceanEngine Ad Serving",
            },
            VideoProbeCase {
                target: "ad.douyin.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Douyin Direct Ad Endpoint",
            },
            VideoProbeCase {
                target: "p3-ad-sign.douyinpic.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Douyin Signed Ad Creative CDN",
            },
            VideoProbeCase {
                target: "log-hl.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Douyin Ad Telemetry",
            },
            VideoProbeCase {
                target: "aweme.snssdk.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Douyin Core Feed API",
            },
            VideoProbeCase {
                target: "v26-web.douyinvod.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Douyin Video Stream CDN",
            },
            VideoProbeCase {
                target: "p3-pc-sign.douyinpic.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Douyin Cover Image CDN",
            },
            VideoProbeCase {
                target: "p3-sign.douyinpic.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Douyin Signed Avatar & Poster CDN",
            },
        ],
    },
    VideoPlatformSuite {
        id: "kuaishou",
        name: "Kuaishou",
        cases: &[
            VideoProbeCase {
                target: "e.kuaishou.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Kuaishou Commercial Ad API",
            },
            VideoProbeCase {
                target: "p1-ad.adukwai.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Kuaishou Ad Creative CDN",
            },
            VideoProbeCase {
                target: "tx-ad.a.yximgs.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Kuaishou Video Ad Image CDN",
            },
            VideoProbeCase {
                target: "v1-ad.video.yximgs.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Kuaishou Video Ad Stream CDN",
            },
            VideoProbeCase {
                target: "ad.partner.gifshow.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Kuaishou Partner Ad SDK",
            },
            VideoProbeCase {
                target: "ks-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "adjs-default-scd.e.kuaishou.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked Kuaishou Ad",
            },
            VideoProbeCase {
                target: "v2.kwaicdn.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Kuaishou Video Stream CDN",
            },
            VideoProbeCase {
                target: "txmov2.a.yximgs.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Kuaishou Normal Video Media CDN",
            },
        ],
    },
    VideoPlatformSuite {
        id: "bilibili",
        name: "Bilibili",
        cases: &[
            VideoProbeCase {
                target: "cm.bilibili.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Bilibili Commercial Ad API",
            },
            VideoProbeCase {
                target: "data.bilibili.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Bilibili Ad Analytics",
            },
            VideoProbeCase {
                target: "httpdns.bilivideo.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Bilibili HTTPDNS Ad-Bypass Endpoint",
            },
            VideoProbeCase {
                target: "https://api.bilibili.com/x/ad/splash?mobi_app=iphone",
                kind: VideoProbeKind::HttpUrl,
                expected_blocked: true,
                category: "Bilibili Splash Ad HTTP Path",
            },
            VideoProbeCase {
                target: "api.bilibili.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Bilibili Core API",
            },
            VideoProbeCase {
                target: "upos-sz-mirrorcos.bilivideo.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Bilibili Video Stream CDN",
            },
            VideoProbeCase {
                target: "i0.hdslb.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Bilibili Thumbnail & Avatar CDN",
            },
        ],
    },
    VideoPlatformSuite {
        id: "tencent-video",
        name: "Tencent Video",
        cases: &[
            VideoProbeCase {
                target: "lives.l.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Pre-Roll Ad Server",
            },
            VideoProbeCase {
                target: "livep.l.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Live Pre-Roll Ad",
            },
            VideoProbeCase {
                target: "livec.l.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Live Ad Control",
            },
            VideoProbeCase {
                target: "c.l.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Ad Click Beacon",
            },
            VideoProbeCase {
                target: "vd.l.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Ad Dispatch",
            },
            VideoProbeCase {
                target: "vd6.l.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::Aaaa),
                expected_blocked: true,
                category: "Tencent Video IPv6 Ad Dispatch",
            },
            VideoProbeCase {
                target: "mcgi.v.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Mobile Ad CGI",
            },
            VideoProbeCase {
                target: "ad.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Ad Gateway",
            },
            VideoProbeCase {
                target: "pgdt.gtimg.cn",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent GDT Ad Asset CDN",
            },
            VideoProbeCase {
                target: "btrace.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Tencent Video Ad Beacon",
            },
            VideoProbeCase {
                target: "v.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Tencent Video Portal",
            },
            VideoProbeCase {
                target: "vv.video.qq.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Tencent Video Playback Auth API",
            },
        ],
    },
    VideoPlatformSuite {
        id: "iqiyi",
        name: "iQIYI",
        cases: &[
            VideoProbeCase {
                target: "t7z.cupid.iqiyi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "iQIYI Cupid Ad Engine",
            },
            VideoProbeCase {
                target: "t7z.cupid.ptqy.gitv.tv",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "iQIYI TV Cupid Ad Engine",
            },
            VideoProbeCase {
                target: "msg.71.am",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "iQIYI Ad Tracking Beacon",
            },
            VideoProbeCase {
                target: "doh.iqiyi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "iQIYI In-App DoH Ad-Bypass Defense",
            },
            VideoProbeCase {
                target: "iqiyi-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "apigw-cupid.iqiyi.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked iQIYI Cupid Ad",
            },
            VideoProbeCase {
                target: "www.iqiyi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "iQIYI Main Site",
            },
            VideoProbeCase {
                target: "cache.video.iqiyi.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "iQIYI Playback Dispatch API",
            },
        ],
    },
    VideoPlatformSuite {
        id: "youku",
        name: "Youku",
        cases: &[
            VideoProbeCase {
                target: "ad.mobile.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Youku Mobile Ad API",
            },
            VideoProbeCase {
                target: "valf.atm.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Youku ATM Video Ad Dispatch",
            },
            VideoProbeCase {
                target: "ykad-data.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Youku Ad Telemetry",
            },
            VideoProbeCase {
                target: "ykad-gateway.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Youku Ad Gateway",
            },
            VideoProbeCase {
                target: "adx.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Youku Ad Exchange",
            },
            VideoProbeCase {
                target: "atanx.alicdn.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Alimama Tanx Ad Exchange",
            },
            VideoProbeCase {
                target: "v.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Youku Video Portal",
            },
            VideoProbeCase {
                target: "ups.youku.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Youku Playback Stream API",
            },
        ],
    },
    VideoPlatformSuite {
        id: "mgtv",
        name: "MangoTV",
        cases: &[
            VideoProbeCase {
                target: "mobile.da.mgtv.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "MangoTV Mobile Ad Server",
            },
            VideoProbeCase {
                target: "m2.da.mgtv.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "MangoTV Video Ad Dispatch",
            },
            VideoProbeCase {
                target: "v2.log.mgtv.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "MangoTV Ad Telemetry",
            },
            VideoProbeCase {
                target: "mgtv-alias.example.test",
                kind: VideoProbeKind::CnameAlias {
                    cname_target: "ssp.da.mgtv.com",
                },
                expected_blocked: true,
                category: "CNAME Cloaked MangoTV SSP Ad",
            },
            VideoProbeCase {
                target: "www.mgtv.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "MangoTV Portal",
            },
            VideoProbeCase {
                target: "pcweb.api.mgtv.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "MangoTV Core Playback API",
            },
        ],
    },
    VideoPlatformSuite {
        id: "youtube",
        name: "YouTube",
        cases: &[
            VideoProbeCase {
                target: "googleads.g.doubleclick.net",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "YouTube Ad Delivery",
            },
            VideoProbeCase {
                target: "imasdk.googleapis.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Google IMA Video Ad SDK",
            },
            VideoProbeCase {
                target: "video-ad-stats.googlesyndication.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "YouTube Video Ad Metrics",
            },
            VideoProbeCase {
                target: "https://www.youtube.com/api/stats/ads?adformat=15_2_1",
                kind: VideoProbeKind::HttpUrl,
                expected_blocked: true,
                category: "YouTube Web Ad Stats HTTP Path",
            },
            VideoProbeCase {
                target: "https://www.youtube.com/pagead/interaction/",
                kind: VideoProbeKind::HttpUrl,
                expected_blocked: true,
                category: "YouTube PageAd HTTP Path",
            },
            VideoProbeCase {
                target: "www.youtube.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "YouTube Main App",
            },
            VideoProbeCase {
                target: "i.ytimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "YouTube Video Thumbnails",
            },
            VideoProbeCase {
                target: "rr1---sn-example.googlevideo.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "YouTube Video Stream CDN",
            },
        ],
    },
    VideoPlatformSuite {
        id: "tiktok",
        name: "TikTok",
        cases: &[
            VideoProbeCase {
                target: "ads-sg.tiktok.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "TikTok Regional Ad Server",
            },
            VideoProbeCase {
                target: "analytics-sg.tiktok.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "TikTok Analytics Tracker",
            },
            VideoProbeCase {
                target: "p16-ad-sg.ibyteimg.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "TikTok Ad Creative CDN",
            },
            VideoProbeCase {
                target: "lf16-adcdn-va.ibytedtos.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "TikTok Ad Asset CDN",
            },
            VideoProbeCase {
                target: "log.byteoversea.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "ByteDance Overseas Telemetry",
            },
            VideoProbeCase {
                target: "www.tiktok.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "TikTok Main Portal",
            },
            VideoProbeCase {
                target: "v16-webapp-prime.tiktok.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "TikTok Video Stream Host",
            },
        ],
    },
    VideoPlatformSuite {
        id: "twitch",
        name: "Twitch & SSAI",
        cases: &[
            VideoProbeCase {
                target: "spade.twitch.tv",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Twitch Ad & Telemetry Beacon",
            },
            VideoProbeCase {
                target: "countess.twitch.tv",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Twitch Impression Counter",
            },
            VideoProbeCase {
                target: "pubsync.twitch.tv",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Twitch Ad Sync",
            },
            VideoProbeCase {
                target: "s.innovid.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "VAST / SSAI Video Ad Network",
            },
            VideoProbeCase {
                target: "vid.springserve.com",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: true,
                category: "Connected-TV Video Ad Server",
            },
            VideoProbeCase {
                target: "www.twitch.tv",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Twitch Main Portal",
            },
            VideoProbeCase {
                target: "gql.twitch.tv",
                kind: VideoProbeKind::Dns(DnsRecordType::A),
                expected_blocked: false,
                category: "Twitch Playback GraphQL API",
            },
        ],
    },
];

/// Runs the complete built-in multi-platform video ad-blocking & playback-safety audit
/// against `engine` with CNAME uncloaking enabled.
#[must_use]
pub fn run_video_shield_audit(engine: &FilterEngine) -> VideoAuditReport {
    run_video_shield_audit_with_options(engine, true)
}

/// Runs the built-in multi-platform video ad-blocking & playback-safety audit against `engine`,
/// honoring whether `cname_uncloaking` is currently enabled in the live resolver configuration.
#[must_use]
pub fn run_video_shield_audit_with_options(
    engine: &FilterEngine,
    cname_uncloaking: bool,
) -> VideoAuditReport {
    let mut platforms = Vec::with_capacity(VIDEO_PLATFORM_SUITES.len());
    let mut failures = Vec::new();
    let mut total_ads_blocked = 0usize;
    let mut total_ads = 0usize;
    let mut total_playback_allowed = 0usize;
    let mut total_playback = 0usize;
    let mut platforms_passed = 0usize;

    for suite in VIDEO_PLATFORM_SUITES {
        let mut ads_blocked = 0usize;
        let mut ads_total = 0usize;
        let mut playback_allowed = 0usize;
        let mut playback_total = 0usize;
        let mut platform_ok = true;

        for case in suite.cases {
            let decision = match case.kind {
                VideoProbeKind::Dns(record_type) => engine.evaluate(case.target, record_type),
                VideoProbeKind::CnameAlias { cname_target } => {
                    if cname_uncloaking {
                        engine.evaluate_cname_chain(
                            case.target,
                            &[cname_target.to_owned()],
                            DnsRecordType::A,
                        )
                    } else {
                        engine.evaluate(case.target, DnsRecordType::A)
                    }
                }
                VideoProbeKind::HttpUrl => engine.evaluate_url(case.target),
            };
            let actual_blocked = decision.is_blocked();

            if case.expected_blocked {
                ads_total += 1;
                if actual_blocked {
                    ads_blocked += 1;
                } else {
                    platform_ok = false;
                    failures.push(VideoProbeFailure {
                        platform_id: suite.id.to_owned(),
                        target: case.target.to_owned(),
                        category: case.category.to_owned(),
                        expected_blocked: true,
                        actual_blocked: false,
                        matched_rule: decision.matched_rule().map(|r| r.raw.clone()),
                    });
                }
            } else {
                playback_total += 1;
                if !actual_blocked {
                    playback_allowed += 1;
                } else {
                    platform_ok = false;
                    failures.push(VideoProbeFailure {
                        platform_id: suite.id.to_owned(),
                        target: case.target.to_owned(),
                        category: case.category.to_owned(),
                        expected_blocked: false,
                        actual_blocked: true,
                        matched_rule: decision.matched_rule().map(|r| r.raw.clone()),
                    });
                }
            }
        }

        total_ads_blocked += ads_blocked;
        total_ads += ads_total;
        total_playback_allowed += playback_allowed;
        total_playback += playback_total;
        if platform_ok {
            platforms_passed += 1;
        }

        platforms.push(VideoPlatformReport {
            platform_id: suite.id.to_owned(),
            platform_name: suite.name.to_owned(),
            ads_blocked,
            ads_total,
            playback_allowed,
            playback_total,
            passed: platform_ok,
        });
    }

    VideoAuditReport {
        platforms,
        total_ads_blocked,
        total_ads,
        total_playback_allowed,
        total_playback,
        platforms_passed,
        failures,
    }
}
