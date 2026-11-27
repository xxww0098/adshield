//! Curated open-source filter list presets (AdGuard DNS, OISD, StevenBlack, Anti-AD,
//! Peter Lowe, HaGeZi, Threat Intelligence) with bundled offline starter rules.

use serde::{Deserialize, Serialize};

use crate::rule::{ParseLineResult, parse_rule_line};

/// Maximum remote filter list download payload size (8 MiB) accepted during live refresh
/// to protect mobile memory and reject unexpected large responses.
pub const MAX_SUBSCRIPTION_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Validates a downloaded remote filter subscription payload before compiling or storing it.
///
/// Rejects empty bodies, payloads over [`MAX_SUBSCRIPTION_PAYLOAD_BYTES`] (8 MiB), binary NUL
/// payloads, captive-portal HTML/XML/JSON responses (via `Content-Type` header or body sniffing),
/// and files containing zero parseable filter rules.
///
/// # Errors
///
/// Returns a static diagnostic reason string when the payload is rejected.
pub fn validate_subscription_payload(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<String, &'static str> {
    if body.is_empty() {
        return Err("empty subscription payload");
    }
    if body.len() > MAX_SUBSCRIPTION_PAYLOAD_BYTES {
        return Err("subscription payload exceeds 8 MiB limit");
    }
    if body.contains(&0) {
        return Err("binary payload rejected");
    }
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("text/html")
            || lower.contains("application/xhtml")
            || lower.contains("text/xml")
            || lower.contains("application/xml")
            || lower.contains("application/json")
        {
            return Err("HTML/XML/JSON content-type rejected (possible captive portal)");
        }
    }

    let text = String::from_utf8_lossy(body).into_owned();
    let trimmed_start = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed_start.starts_with('<') || trimmed_start.starts_with('{') {
        return Err("HTML/XML/JSON document rejected (possible captive portal)");
    }

    let has_valid_rule = text.lines().any(|line| match parse_rule_line(line) {
        ParseLineResult::DnsRules(rules) => !rules.is_empty(),
        ParseLineResult::Cosmetic(_) | ParseLineResult::HttpPath(_) => true,
        ParseLineResult::Comment | ParseLineResult::Skipped => false,
    });
    if !has_valid_rule {
        return Err("payload contained zero valid filter rules");
    }

    Ok(text)
}

/// Category of an open-source filter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FilterCategory {
    /// Advertising networks and mobile ad SDKs.
    Ads,
    /// Video streaming, short-drama, and in-player ad shields.
    Video,
    /// Analytics, telemetry, and CNAME-cloaking trackers.
    Trackers,
    /// Chinese mobile app ad SDKs and splash-screen ads.
    RegionalCn,
    /// Malware, phishing, and cryptojacking domains.
    Malware,
    /// Social media widgets and cross-site trackers.
    Social,
}

impl FilterCategory {
    /// Short display label for mobile UI badges.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ads => "Ads",
            Self::Video => "Video",
            Self::Trackers => "Trackers",
            Self::RegionalCn => "CN Mobile",
            Self::Malware => "Security",
            Self::Social => "Social",
        }
    }
}

/// Metadata for a built-in open-source filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterPreset {
    /// Stable identifier (e.g. `"adguard-dns"`).
    pub id: &'static str,
    /// Human-readable list name.
    pub name: &'static str,
    /// Short description of what the list blocks.
    pub description: &'static str,
    /// Public upstream download URL.
    pub url: &'static str,
    /// Primary blocking category.
    pub category: FilterCategory,
    /// Whether this preset is enabled by default on fresh install.
    pub enabled_by_default: bool,
    /// Bundled offline starter rules so protection works immediately with zero network access.
    pub bundled_rules: &'static str,
}

impl FilterPreset {
    /// Returns `true` when this preset's built-in offline rules form a foundational core
    /// (such as curated video/short-drama rules, HTTP path rules, Safari cosmetics, video CNAME
    /// targets, and playback-safety allowlists) that must ALWAYS remain active and be augmented
    /// — never wiped out — when syncing its remote upstream list.
    #[must_use]
    pub const fn retains_bundled_core(&self) -> bool {
        matches!(self.category, FilterCategory::Video)
            || matches!(self.id.as_bytes(), b"cname-trackers")
    }
}

/// Built-in open-source filter list presets inspired by AdGuard Home, uBlock Origin,
/// Pi-hole, AdAway, RethinkDNS, and Lockdown.
pub const BUILTIN_PRESETS: &[FilterPreset] = &[
    FilterPreset {
        id: "adguard-dns",
        name: "AdGuard DNS Filter",
        description: "Official open-source AdGuard DNS filter combining EasyList, EasyPrivacy & mobile ads.",
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        category: FilterCategory::Ads,
        enabled_by_default: true,
        bundled_rules: ADGUARD_DNS_BUNDLED,
    },
    FilterPreset {
        id: "video-ads-shield",
        name: "Video & Short-Drama Ad Shield",
        description: "Built-in ad shield for Hongguo Short Drama, Douyin, Kuaishou, Bilibili, Tencent Video, iQIYI, Youku, MangoTV, YouTube & TikTok.",
        url: "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt",
        category: FilterCategory::Video,
        enabled_by_default: true,
        bundled_rules: VIDEO_ADS_SHIELD_BUNDLED,
    },
    FilterPreset {
        id: "anti-ad-cn",
        name: "Anti-AD (CN Mobile SDKs)",
        description: "Blocks Chinese mobile app splash ads, Pangle/CSJ, Tencent GDT, Baidu MobAds & telemetry.",
        url: "https://anti-ad.net/adguard.txt",
        category: FilterCategory::RegionalCn,
        enabled_by_default: true,
        bundled_rules: ANTI_AD_CN_BUNDLED,
    },
    FilterPreset {
        id: "oisd-small",
        name: "OISD Small (Mobile Safe)",
        description: "Low false-positive domain list tuned for iOS 15 MiB tunnel memory & daily mobile use.",
        url: "https://small.oisd.nl/domainswild2",
        category: FilterCategory::Trackers,
        enabled_by_default: true,
        bundled_rules: OISD_SMALL_BUNDLED,
    },
    FilterPreset {
        id: "stevenblack-hosts",
        name: "StevenBlack Unified Hosts",
        description: "Classic AdAway / Pi-hole hosts blocklist covering ad servers and trackers.",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        category: FilterCategory::Ads,
        enabled_by_default: true,
        bundled_rules: STEVENBLACK_HOSTS_BUNDLED,
    },
    FilterPreset {
        id: "cname-trackers",
        name: "AdGuard CNAME Trackers",
        description: "Uncloaks first-party CNAME tracking aliases (Eulerian, Adobe, Pardot, Criteo).",
        url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_original_trackers.txt",
        category: FilterCategory::Trackers,
        enabled_by_default: true,
        bundled_rules: CNAME_TRACKERS_BUNDLED,
    },
    FilterPreset {
        id: "malware-shield",
        name: "HaGeZi Threat Intelligence",
        description: "Blocks phishing, malware distribution, and crypto-mining domains.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
        category: FilterCategory::Malware,
        enabled_by_default: false,
        bundled_rules: MALWARE_SHIELD_BUNDLED,
    },
    FilterPreset {
        id: "social-trackers",
        name: "Peter Lowe & Social Trackers",
        description: "Blocks cross-site social tracking pixels and telemetry beacons.",
        url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0",
        category: FilterCategory::Social,
        enabled_by_default: false,
        bundled_rules: SOCIAL_TRACKERS_BUNDLED,
    },
];

/// Looks up a built-in preset by its identifier.
#[must_use]
pub fn preset_by_id(id: &str) -> Option<&'static FilterPreset> {
    BUILTIN_PRESETS.iter().find(|preset| preset.id == id)
}

const ADGUARD_DNS_BUNDLED: &str = r#"! Title: AdGuard DNS Filter (Bundled Starter)
! Syntax: AdGuard DNS + Safari cosmetic rules
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adservice.google.com^
||pagead2.googlesyndication.com^
||ads.google.com^
||google-analytics.com^
||app-measurement.com^
||firebase-settings.crashlytics.com^
||ads.facebook.com^
||an.facebook.com^
||pixel.facebook.com^
||graph.instagram.com^$dnstype=HTTPS
||ads-api.twitter.com^
||ads.twitter.com^
||ads.tiktok.com^
||analytics.tiktok.com^
||ad.doubleclick.net^
||amazon-adsystem.com^
||aax.amazon-adsystem.com^
||adnxs.com^
||adsrvr.org^
||applovin.com^
||applvn.com^
||unityads.unity3d.com^
||ironsrc.com^
||vungle.com^
||inmobi.com^
||mopub.com^
||chartboost.com^
||tapjoy.com^
||taboola.com^
||outbrain.com^
||criteo.com^
||criteo.net^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||casalemedia.com^
||moatads.com^
||scorecardresearch.com^
||quantserve.com^
||advertising.apple.com^
||iadsdk.apple.com^
||metrics.icloud.com^
||ads.yahoo.com^
||ads.linkedin.com^
||ads.pinterest.com^
||ads.reddit.com^
||events.redditmedia.com^
||ads.snapchat.com^
||tr.snapchat.com^
! Safari cosmetic rules (exported to Safari Content Blocker, ignored in DNS mode)
##.ad-banner
##.ad-container
##.sponsored-content
##[data-ad-slot]
||example.com/ads/banner.js
"#;

const VIDEO_ADS_SHIELD_BUNDLED: &str = r#"! Title: AdShield Video & Short-Drama Ad Shield (Built-in Core)
! Coverage: Hongguo Short Drama (红果短视频/免费短剧), Douyin/Xigua, Kuaishou, Bilibili,
! Tencent Video, iQIYI, Youku, MangoTV, YouTube, TikTok, Twitch & GroMore waterfall SDKs.
!
! === 1. Hongguo Short Drama / Fanqie / ByteDance / Pangle / GroMore ===
||pangolin-sdk-toutiao.com^
||pangolin-sdk-toutiao-b.com^
||pangolin-sdk-toutiao1.com^
||pangolin-sdk-toutiao2.com^
||pangolin-sdk-toutiao3.com^
||pangolin-sdk-toutiao4.com^
||pangolin-sdk-toutiao*.com^
||pglstatp-toutiao.com^
||pglstatp-sdk-toutiao.com^
||p*-be-pack-sign.pglstatp-toutiao.com^
||sf*-fe-tos.pglstatp-toutiao.com^
||sf*-be-pack.pglstatp-toutiao.com^
||s*-fe-scm.pglstatp-toutiao.com^
||i18n-pglstatp.com^
||csjplatform.com^
||pangle-global.com^
||pangle.io^
||tiktokpangle.us^
||pangolin.snssdk.com^
||pangolin-lf.snssdk.com^
||pangolin-hl.snssdk.com^
||pangolin-lq.snssdk.com^
||pangolin*.snssdk.com^
||pangolin16.sgsnssdk.com^
||pangolin*.sgsnssdk.com^
||gromore*.snssdk.com^
||ad-sdk.snssdk.com^
||is.snssdk.com^
||vas.snssdk.com^
||httpdns.snssdk.com^
||httpdns.bytedance.com^
||httpdns.volcengineapi.com^
||dns.bytedance.com^
||dm.bytedance.com^
||abtest-ch.snssdk.com^
||bds.snssdk.com^
||extlog.snssdk.com^
||mcs.snssdk.com^
||log.snssdk.com^
||log-hl.snssdk.com^
||log-lq.snssdk.com^
||log-lf.snssdk.com^
||mon.snssdk.com^
||mon-hl.snssdk.com^
||mon-lq.snssdk.com^
||mon-lf.snssdk.com^
||ads*-*.snssdk.com^
||ctobsnssdk.com^
||toblog.ctobsnssdk.com^
||tobapplog.ctobsnssdk.com^
||dig.bdurl.net^
||ad.toutiao.com^
||adx.toutiao.com^
||dm.toutiao.com^
||monsetting.toutiao.com^
||ad.douyin.com^
||ad.fqnovel.com^
||ads*.fqnovel.com^
||mon11-misc-lq.fqnovel.com^
||mon*-misc*.fqnovel.com^
||ad.zijieapi.com^
||ads*.zijieapi.com^
||applog.zijieapi.com^
||mssdk.zijieapi.com^
||mssdk.volces.com^
||apmplus.volces.com^
||klink.volceapplog.com^
||log.zijieapi.com^
||mon.zijieapi.com^
||ads3-normal.zijieapi.com^
||ads3-normal-lq.zijieapi.com^
||ads3-normal-hl.zijieapi.com^
||ads3-normal-lf.zijieapi.com^
||ads5-normal.zijieapi.com^
||ads5-normal-lq.zijieapi.com^
||ads5-normal-hl.zijieapi.com^
||ads5-normal-lf.zijieapi.com^
||ads*-normal*.zijieapi.com^
||ad.oceanengine.com^
||analytics.oceanengine.com^
||lf-event-manager.oceanengine.com^
||p3-ad-sign.byteimg.com^
||p6-ad-sign.byteimg.com^
||p9-ad-sign.byteimg.com^
||p26-ad-sign.byteimg.com^
||p3-ad.byteimg.com^
||p6-ad.byteimg.com^
||*-ad-sign.byteimg.com^
||*-ad.byteimg.com^
||p3-ad-sign.douyinpic.com^
||*-ad-sign.douyinpic.com^
||*-ad.douyinpic.com^
||v3-ad.bytecdn.cn^
||*-ad.bytecdn.cn^
||p16-ad-sg.ibyteimg.com^
||*-ad-*.ibyteimg.com^
||lf16-adcdn-va.ibytedtos.com^
||*-adcdn-*.ibytedtos.com^
||zx-vodad-all.volcgtm.com^
||*vodad*.volcgtm.com^
!
! === 2. Short-Drama & Mobile Video Waterfall Ad SDKs (GroMore / ToBid / TopOn / TradPlus Mediation) ===
||anythinktech.com^
||toponadss.com^
||tradplusad.com^
||gdt.qq.com^
||e.qq.com^
||pgdt.gtimg.cn^
||ugdtimg.com^
||gdtimg.com^
||adsmind.gdtimg.com^
||qzs.gdtimg.com^
||e.kuaishou.com^
||open.e.kuaishou.cn^
||ad.v6.kuaishou.com^
||ad.v6.kuaishou.cn^
||open.kuaishouzt.com^
||promotion-partner.kuaishou.com^
||adukwai.com^
||ad.partner.gifshow.com^
||bjm7-promotion.gifshow.com^
||gdfp.gifshow.com^
||log-sdk.gifshow.com^
||ulog-sdk.gifshow.com^
||ulogjs.gifshow.com^
||log-sdk.ksapisrv.com^
||js-ad.a.yximgs.com^
||tx-ad.a.yximgs.com^
||ali-ad.a.yximgs.com^
||bd-ad.a.yximgs.com^
||hw-ad.a.yximgs.com^
||*-ad.a.yximgs.com^
||v1-ad.video.yximgs.com^
||v2-ad.video.yximgs.com^
||v3-ad.video.yximgs.com^
||*-ad.video.yximgs.com^
||mobads.baidu.com^
||mobads-logs.baidu.com^
||mobads.e.shifen.com^
||mobads-logs.e.shifen.com^
||union.baidu.com^
||union.e.shifen.com^
||dup.baidustatic.com^
||cpro.baidustatic.com^
||httpdns.baidu.com^
||httpdns.n.shifen.com^
||httpsdns.baidu.com^
||httpsdns.n.shifen.com^
||httpdns.baidubce.com^
||bce-httpsdns.n.shifen.com^
||httpdns.bcelive.com^
||wn.pos.baidu.com^
||cpro.baidu.com^
||pos.baidu.com^
||als.baidu.com^
||sigmob.cn^
||sigmob.com^
||beizi.biz^
||hubcloud.com.cn^
||rayjump.com^
||mbridge.com^
||atanx.alicdn.com^
||gm.mmstat.com^
||log.mmstat.com^
||x.jd.com^
||janapi.jd.com^
||dsp-x.jd.com^
||adx-drcn.op.dbankcloud.cn^
||events-drcn.op.dbankcloud.cn^
||metrics.data.hicloud.com^
||logservice.hicloud.com^
||sdkconfig.ad.xiaomi.com^
||zeus.ad.xiaomi.com^
||api.ad.xiaomi.com^
||ads.heytapmobile.com^
||adsfs.oppomobile.com^
||adx.ads.oppomobile.com^
||adreq.vivo.com.cn^
||adlog.vivo.com.cn^
||stsdk.vivo.com.cn^
!
! === 3. CN Long Video & Streaming Platforms (Tencent, iQIYI, Youku, MangoTV, Bilibili) ===
||lives.l.qq.com^
||livew.l.qq.com^
||livep.l.qq.com^
||livec.l.qq.com^
||c.l.qq.com^
||p.l.qq.com^
||w.l.qq.com^
||vd.l.qq.com^
||vd6.l.qq.com^
||vi.l.qq.com^
||us.l.qq.com^
||mcgi.v.qq.com^
||ad.qq.com^
||btrace.qq.com^
||mtrace.qq.com^
||dp3.qq.com^
||h.trace.qq.com^
||beacon.qq.com^
||oth.eve.mdt.qq.com^
||cupid.iqiyi.com^
||apigw-cupid.iqiyi.com^
||cupid.ptqy.gitv.tv^
||apigw-cupid-v6.ptqy.gitv.tv^
||doh.iqiyi.com^
||msg.71.am^
||msg.qy.net^
||c.uaa.iqiyi.com^
||ifacelog.iqiyi.com^
||mbdlog.iqiyi.com^
||policy.video.iqiyi.com^
||tpa-hcdn.iqiyi.com^
||cm.iqiyi.com^
||ad.mobile.youku.com^
||ad.api.3g.youku.com^
||atm.youku.com^
||ykad-data.youku.com^
||ykad-gateway.youku.com^
||yk-ssp.ad.youku.com^
||adx.youku.com^
||adx-open-service.youku.com^
||ad.youku.com^
||ykrec.youku.com^
||da.mgtv.com^
||v2.log.mgtv.com^
||log.v2.hunantv.com^
||credits.bz.mgtv.com^
||mobaliyun.res.mgtv.com^
||cm.bilibili.com^
||data.bilibili.com^
||data.bilicdn2.com^
||btrace.bilibili.com^
||log-reporter.biliapi.net^
||httpdns.bilivideo.com^
!
! === 4. Global Video Platforms & VAST / SSAI Ad Networks (YouTube, TikTok, Twitch) ===
||ads.youtube.com^
||googleads.g.doubleclick.net^
||pubads.g.doubleclick.net^
||s0.2mdn.net^
||2mdn.net^
||tpc.googlesyndication.com^
||video-ad-stats.googlesyndication.com^
||imasdk.googleapis.com^
||dai.google.com^
||ads.tiktok.com^
||ads-sg.tiktok.com^
||ads-api.tiktok.com^
||analytics.tiktok.com^
||analytics-sg.tiktok.com^
||business-api.tiktok.com^
||log.byteoversea.com^
||mon.byteoversea.com^
||log-va.tiktokv.com^
||log-ingestion.tiktokv.com^
||spade.twitch.tv^
||countess.twitch.tv^
||pubsync.twitch.tv^
||fwmrm.net^
||innovid.com^
||springserve.com^
||spotxchange.com^
||teads.tv^
||s.amazon-adsystem.com^
!
! === 5. HTTP Path & Safari Cosmetic Video Ad Rules (Never overblock DNS hosts) ===
||snssdk.com/api/ad/
||fqnovel.com/reading/ad/
||zijieapi.com/api/ad/
||api.bilibili.com/x/ad/
||app.bilibili.com/x/v2/splash/
||youtube.com/api/stats/ads
||youtube.com/pagead/
||youtube.com/ptracking
youtube.com##.ytp-ad-module
youtube.com##.ytp-ad-overlay-container
youtube.com##ytd-ad-slot-renderer
youtube.com##ytd-in-feed-ad-layout-renderer
youtube.com##ytd-promoted-sparkles-web-renderer
youtube.com###player-ads
m.youtube.com##ytm-promoted-sparkles-web-renderer
bilibili.com##.ad-report
bilibili.com##.video-card-ad-small
bilibili.com##.bili-video-card__info--ad
iqiyi.com##.qy-ad-container
v.qq.com##.txp_ad
youku.com##.yk-ad-container
mgtv.com##.m-ad-box
!
! === 6. Built-in Playback & Drama API Safety Allowlist (Prevents Overblocking) ===
@@||reading.snssdk.com^
@@||aweme.snssdk.com^
@@||lf3-static.snssdk.com^
@@||p3-sign.snssdk.com^
@@||fqnovelvod.com^
@@||fqnovelpic.com^
@@||douyinvod.com^
@@||p*-pc-sign.douyinpic.com^
@@||p*-dy*.douyinpic.com^
@@||p3-sign.douyinpic.com^
@@||p6-sign.douyinpic.com^
@@||p9-sign.douyinpic.com^
@@||p11-sign.douyinpic.com^
@@||p26-sign.douyinpic.com^
@@||kwaicdn.com^
@@||upos-*.bilivideo.com^
@@||cn-*.bilivideo.com^
@@||xy*.bilivideo.com^
@@||mcdn.bilivideo.com^
@@||vv.video.qq.com^
@@||cache.video.iqiyi.com^
@@||ups.youku.com^
@@||pcweb.api.mgtv.com^
@@||googlevideo.com^
@@||i.ytimg.com^
@@||tiktokcdn.com^
@@||gql.twitch.tv^
"#;

const ANTI_AD_CN_BUNDLED: &str = r#"! Title: Anti-AD Mobile CN (Bundled Starter)
! Mobile splash ads & Chinese ad SDKs (Pangle/CSJ, GDT, Baidu, Kuaishou, Umeng)
||pangle-global.com^
||pangolin-sdk-toutiao.com^
||pangolin-sdk-toutiao-b.com^
||pangolin-sdk-toutiao1.com^
||pangolin-sdk-toutiao2.com^
||pangolin-sdk-toutiao3.com^
||pangolin-sdk-toutiao4.com^
||pglstatp-toutiao.com^
||pangolin.snssdk.com^
||pangolin-lf.snssdk.com^
||pangolin-hl.snssdk.com^
||pangolin-lq.snssdk.com^
||bds.snssdk.com^
||extlog.snssdk.com^
||mcs.snssdk.com^
||log.snssdk.com^
||log-hl.snssdk.com^
||log-lq.snssdk.com^
||log-lf.snssdk.com^
||mon.snssdk.com^
||mon-hl.snssdk.com^
||mon-lq.snssdk.com^
@@||lf3-static.snssdk.com^
@@||p3-sign.snssdk.com^
||ctobsnssdk.com^
||tobapplog.ctobsnssdk.com^
||ad.toutiao.com^
||e.qq.com^
||gdt.qq.com^
||mi.gdt.qq.com^
||v.gdt.qq.com^
||pgdt.gtimg.cn^
||ugdtimg.com^
||bugly.qq.com^
||tpns.tencent.com^
||beacon.qq.com^
||mobads.baidu.com^
||cpro.baidu.com^
||pos.baidu.com^
||hm.baidu.com^
||als.baidu.com^
||ad.weibo.com^
||adimg.uve.weibo.com^
||umeng.com^
||alog.umeng.com^
||ut.taobao.com^
||adash.man.aliyuncs.com^
||ad.xiaomi.com^
||sdkconfig.ad.xiaomi.com^
||api.ad.xiaomi.com^
||ads.heytapmobile.com^
||adsfs.oppomobile.com^
||adx.ads.oppomobile.com^
||open.e.kuaishou.com^
||adukwai.com^
||ad.zijieapi.com^
||sigmob.cn^
||beizi.biz^
||rayjump.com^
"#;

const OISD_SMALL_BUNDLED: &str = r#"# OISD Small (Bundled Starter - wildcard domain format)
*.adjust.com
*.appsflyer.com
*.appsflyersdk.com
*.branch.io
*.braze.com
*.mixpanel.com
*.amplitude.com
*.segment.io
*.segment.com
*.hotjar.com
*.fullstory.com
*.clarity.ms
*.bugsnag.com
*.flurry.com
*.kochava.com
*.singular.net
*.onesignal.com
*.urbanairship.com
*.newrelic.com
*.datadoghq.com
*.sentry.io
*.omtrdc.net
*.demdex.net
*.everesttech.net
*.krxd.net
*.bluekai.com
*.exelator.com
*.tapad.com
*.rlcdn.com
"#;

const STEVENBLACK_HOSTS_BUNDLED: &str = r#"# StevenBlack Unified Hosts (Bundled Starter)
127.0.0.1 localhost
::1 ip6-localhost
0.0.0.0 ad.a-ads.com
0.0.0.0 ads.pubmatic.com
0.0.0.0 adserver.adtechus.com
0.0.0.0 analytics.s3.amazonaws.com
0.0.0.0 banner.ad.nu
0.0.0.0 click.googleanalytics.com
0.0.0.0 creative.ak.fbcdn.net
0.0.0.0 events.gfe.nvidia.com
0.0.0.0 log-ingestion.tiktokv.com
0.0.0.0 media.fastclick.net
0.0.0.0 pagead.l.doubleclick.net
0.0.0.0 partnerad.l.doubleclick.net
0.0.0.0 stats.g.doubleclick.net
0.0.0.0 telemetry.dropbox.com
0.0.0.0 track.hubspot.com
0.0.0.0 tracking.miui.com
"#;

const CNAME_TRACKERS_BUNDLED: &str = r#"! AdGuard CNAME Disguised Trackers & Video Ad CNAMEs (Bundled Starter)
||eulerian.net^
||2o7.net^
||pardot.com^
||dnsdelegation.io^
||storetail.io^
||at-o.net^
||keyade.com^
||webtrekk.net^
||wt-eu02.net^
||wizaly.com^
||np6.com^
||affex.org^
||criteo.com^
||adobedtm.com^
||sc.omtrdc.net^
||trk.klaviyomail.com^
! Live-verified video ad & mobile SDK CNAME targets (ByteDance VOD Ad, iQIYI Cupid, Kuaishou, MangoTV, Baidu, Mintegral)
||zx-vodad-all.volcgtm.com^
||apigw-cupid.iqiyi.com^
||apigw-cupid-v6.ptqy.gitv.tv^
||adjs-default-scd.e.kuaishou.com^
||ad.v6.kuaishou.com^
||ad.v6.kuaishou.cn^
||ssp.da.mgtv.com^
||mobads.e.shifen.com^
||mobads-logs.e.shifen.com^
||union.e.shifen.com^
||httpdns.n.shifen.com^
||httpsdns.n.shifen.com^
||bce-httpsdns.n.shifen.com^
||cn-setting.rayjump.com^
||bjm7-promotion.gifshow.com^
"#;

const MALWARE_SHIELD_BUNDLED: &str = r#"! HaGeZi Threat Intelligence Feeds (Bundled Starter)
||coinhive.com^$important
||coin-hive.com^$important
||jsecoin.com^$important
||cryptoloot.pro^$important
||authedmine.com^$important
||malware-test.adshield.invalid^$important
||phishing-test.adshield.invalid^$important
||evil-tracker.example.invalid^$important
"#;

const SOCIAL_TRACKERS_BUNDLED: &str = r#"! Social Trackers (Shadowrocket + AdGuard syntax)
DOMAIN-SUFFIX,connect.facebook.net,REJECT
DOMAIN-SUFFIX,platform.twitter.com,REJECT
DOMAIN-SUFFIX,syndication.twitter.com,REJECT
DOMAIN-SUFFIX,snap.licdn.com,REJECT
DOMAIN-SUFFIX,px.ads.linkedin.com,REJECT
DOMAIN-SUFFIX,ct.pinterest.com,REJECT
DOMAIN-KEYWORD,adservice,REJECT
DOMAIN-SUFFIX,static.addtoany.com,REJECT
DOMAIN-SUFFIX,s7.addthis.com,REJECT
"#;
