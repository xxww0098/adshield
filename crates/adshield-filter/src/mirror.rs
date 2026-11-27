//! GitHub subscription acceleration channel & mirror failover resolver.
//!
//! Many users cannot reach `raw.githubusercontent.com`, `github.com`, `gist.githubusercontent.com`,
//! or `*.github.io` reliably over direct connections. This module rewrites public GitHub
//! subscription URLs into an ordered failover list of live-verified CDN edges (jsDelivr Fastly /
//! Gcore / Cloudflare / primary) and GitHub reverse proxies (`ghfast.top`, `gh-proxy.com`,
//! `ghproxy.net`), with optional user-defined custom proxy prefixes and automatic direct fallback.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Preferred routing strategy for GitHub-hosted filter list subscriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum GithubMirrorMode {
    /// Automatically route GitHub subscriptions through multiple acceleration channels
    /// (`ghfast.top` + jsDelivr multi-CDN edges + `gh-proxy.com` / `ghproxy.net`) with
    /// transparent failover and direct GitHub fallback.
    #[default]
    Auto,
    /// Prefer jsDelivr multi-CDN edges (`fastly` -> `gcore` -> `testingcf` -> `cdn`),
    /// then GitHub reverse proxies, then direct GitHub fallback.
    JsDelivr,
    /// Prefer GitHub reverse proxies (`ghfast.top` -> `gh-proxy.com` -> `ghproxy.net`),
    /// then jsDelivr CDNs, then direct GitHub fallback.
    GhProxy,
    /// Connect directly to the original GitHub URL without acceleration mirrors.
    Direct,
}

impl GithubMirrorMode {
    /// All selectable modes in UI display order.
    pub const ALL: [Self; 4] = [Self::Auto, Self::JsDelivr, Self::GhProxy, Self::Direct];

    /// Stable English accessibility key for UI controls.
    #[must_use]
    pub const fn a11y_key(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::JsDelivr => "jsDelivr",
            Self::GhProxy => "GHProxy",
            Self::Direct => "Direct",
        }
    }
}

/// One candidate URL to attempt during subscription refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchCandidate {
    /// Concrete HTTP(S) URL to fetch.
    pub url: String,
    /// Concise channel label (e.g. `"ghfast.top"`, `"fastly.jsdelivr.net"`, `"direct"`).
    pub channel: String,
    /// `true` when this candidate routes through a GitHub acceleration mirror/CDN.
    pub is_accelerated: bool,
}

const JSDELIVR_HOSTS: &[&str] = &[
    "fastly.jsdelivr.net",
    "gcore.jsdelivr.net",
    "testingcf.jsdelivr.net",
    "cdn.jsdelivr.net",
];

const GHPROXY_MIRRORS: &[(&str, &str)] = &[
    ("ghfast.top", "https://ghfast.top"),
    ("gh-proxy.com", "https://gh-proxy.com"),
    ("ghproxy.net", "https://ghproxy.net"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedGithubUrl {
    /// Normalized raw/download URL accepted by GitHub reverse proxies (`ghfast.top`, etc.).
    proxy_target_url: String,
    /// Optional jsDelivr `/gh/<owner>/<repo>@<ref>/<path>` relative path when backed by a git ref.
    jsdelivr_gh_path: Option<String>,
    /// Original URL (preserved as final direct fallback).
    direct_url: String,
    /// Optional converted raw direct fallback when the user pasted a `github.com/.../blob/...` link.
    alt_direct_url: Option<String>,
}

/// Validates and normalizes an optional user-supplied custom GitHub mirror prefix
/// (for example `https://ghfast.top/`, `https://my-proxy.example.com`, or
/// `https://proxy.example.com/?url={url}`).
///
/// Returns `None` if empty or invalid (missing `http(s)://`, containing whitespace/control chars,
/// or lacking a valid host).
#[must_use]
pub fn normalize_custom_mirror_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }

    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        host_port
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    if host.is_empty() || (!host.contains('.') && !host.eq_ignore_ascii_case("localhost")) {
        return None;
    }

    if trimmed.contains("{url}") {
        Some(trimmed.to_owned())
    } else {
        Some(trimmed.trim_end_matches('/').to_owned())
    }
}

/// Returns `true` if `url` points to a public GitHub subscription host
/// (`raw.githubusercontent.com`, `raw.github.com`, `github.com`, `gist.githubusercontent.com`,
/// or `*.github.io`) that benefits from acceleration channels.
#[must_use]
pub fn is_github_subscription_url(url: &str) -> bool {
    parse_github_url(url).is_some()
}

/// Resolves an ordered failover list of [`FetchCandidate`] URLs for fetching a subscription.
///
/// - Non-GitHub URLs (such as `https://anti-ad.net/adguard.txt` or `https://small.oisd.nl/...`)
///   always return a single direct candidate unchanged.
/// - Private GitHub raw URLs containing `?token=` are never routed through public mirrors.
/// - When `mode == GithubMirrorMode::Direct`, only the direct URL is returned.
/// - When `custom_mirror` is valid and `mode != Direct`, it is tried first before built-in
///   acceleration channels.
/// - All candidates are deduplicated while preserving priority order.
#[must_use]
pub fn resolve_subscription_fetch_urls(
    url: &str,
    mode: GithubMirrorMode,
    custom_mirror: Option<&str>,
) -> Vec<FetchCandidate> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let Some(parsed) = parse_github_url(trimmed) else {
        return vec![FetchCandidate {
            url: trimmed.to_owned(),
            channel: "direct".to_owned(),
            is_accelerated: false,
        }];
    };

    if mode == GithubMirrorMode::Direct {
        let mut out = Vec::with_capacity(2);
        if let Some(alt) = parsed.alt_direct_url {
            push_unique(&mut out, alt, "direct", false);
        }
        push_unique(&mut out, parsed.direct_url, "direct", false);
        return out;
    }

    let mut out = Vec::with_capacity(10);

    // 1. User-configured custom mirror prefix takes top priority when set.
    if let Some(prefix) = custom_mirror.and_then(normalize_custom_mirror_prefix) {
        let candidate_url = apply_custom_mirror(&prefix, &parsed.proxy_target_url);
        let label = extract_host_label(&prefix).unwrap_or_else(|| "custom-mirror".to_owned());
        push_unique(&mut out, candidate_url, &label, true);
    }

    // 2. Built-in acceleration channels ordered by selected strategy.
    match mode {
        GithubMirrorMode::Auto => {
            // Interleave live-verified reverse proxies and enterprise jsDelivr CDN edges so
            // outage of one provider family fails over immediately to the other.
            push_ghproxy(&mut out, GHPROXY_MIRRORS[0], &parsed.proxy_target_url);
            if let Some(gh_path) = &parsed.jsdelivr_gh_path {
                push_jsdelivr(&mut out, JSDELIVR_HOSTS[0], gh_path);
            }
            push_ghproxy(&mut out, GHPROXY_MIRRORS[1], &parsed.proxy_target_url);
            if let Some(gh_path) = &parsed.jsdelivr_gh_path {
                for &host in &JSDELIVR_HOSTS[1..] {
                    push_jsdelivr(&mut out, host, gh_path);
                }
            }
            push_ghproxy(&mut out, GHPROXY_MIRRORS[2], &parsed.proxy_target_url);
        }
        GithubMirrorMode::JsDelivr => {
            if let Some(gh_path) = &parsed.jsdelivr_gh_path {
                for &host in JSDELIVR_HOSTS {
                    push_jsdelivr(&mut out, host, gh_path);
                }
            }
            for &mirror in GHPROXY_MIRRORS {
                push_ghproxy(&mut out, mirror, &parsed.proxy_target_url);
            }
        }
        GithubMirrorMode::GhProxy => {
            for &mirror in GHPROXY_MIRRORS {
                push_ghproxy(&mut out, mirror, &parsed.proxy_target_url);
            }
            if let Some(gh_path) = &parsed.jsdelivr_gh_path {
                for &host in JSDELIVR_HOSTS {
                    push_jsdelivr(&mut out, host, gh_path);
                }
            }
        }
        GithubMirrorMode::Direct => unreachable!(),
    }

    // 3. Final direct fallback (works when GitHub is directly reachable or in local tests).
    if let Some(alt) = parsed.alt_direct_url {
        push_unique(&mut out, alt, "direct", false);
    }
    push_unique(&mut out, parsed.direct_url, "direct", false);

    out
}

/// Promotes candidates matching `preferred_channel` to the front of an accelerated candidate list
/// (keeping direct fallback last) so subsequent lists in the same refresh batch immediately reuse
/// a mirror that was just proven reachable on the user's network.
pub fn prioritize_channel(candidates: &mut Vec<FetchCandidate>, preferred_channel: &str) {
    if let Some(pos) = candidates
        .iter()
        .position(|c| c.is_accelerated && c.channel == preferred_channel)
        && pos > 0
    {
        let chosen = candidates.remove(pos);
        candidates.insert(0, chosen);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ChannelHealth {
    successes: u32,
    consecutive_failures: u32,
    last_latency_ms: u64,
}

/// Adaptive session ranker that learns which GitHub acceleration channels are reachable and
/// fastest on the user's current network, promoting healthy low-latency mirrors to the front
/// and demoting timed-out, errored, or captive-portal-hijacked mirrors to the back.
#[derive(Debug, Clone, Default)]
pub struct SmartChannelRanker {
    channels: BTreeMap<String, ChannelHealth>,
}

impl SmartChannelRanker {
    /// Creates an empty ranker with no recorded observations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all recorded channel health observations (e.g. when switching mirror mode).
    pub fn reset(&mut self) {
        self.channels.clear();
    }

    /// Records a successful validated download via `channel` with observed `latency_ms`.
    pub fn record_success(&mut self, channel: &str, latency_ms: u64) {
        let entry = self.channels.entry(channel.to_owned()).or_default();
        entry.successes = entry.successes.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.last_latency_ms = latency_ms;
    }

    /// Records a failed, timed-out, or invalid-payload attempt via `channel`.
    pub fn record_failure(&mut self, channel: &str) {
        let entry = self.channels.entry(channel.to_owned()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
    }

    /// Returns `true` when at least one accelerated mirror channel is currently proven healthy.
    #[must_use]
    pub fn has_healthy_accelerated(&self) -> bool {
        self.channels.iter().any(|(name, health)| {
            name != "direct" && health.successes > 0 && health.consecutive_failures == 0
        })
    }

    /// Returns the fastest currently healthy accelerated channel name, if any.
    #[must_use]
    pub fn best_healthy_channel(&self) -> Option<&str> {
        self.channels
            .iter()
            .filter(|(name, health)| {
                name.as_str() != "direct"
                    && health.successes > 0
                    && health.consecutive_failures == 0
            })
            .min_by_key(|(_, health)| health.last_latency_ms)
            .map(|(name, _)| name.as_str())
    }

    /// Reorders `candidates` in place using recorded channel health while preserving relative
    /// priority among untested channels and keeping direct fallback after healthy/untested mirrors
    /// (unless `custom_channel` is specified, which always stays first unless it failed).
    ///
    /// Ranking tiers:
    /// 0. Healthy accelerated mirrors (ordered by lowest observed latency)
    /// 1. Untested accelerated mirrors (in original strategy order)
    /// 2. Direct fallback (when healthy or untested)
    /// 3. Recently failed accelerated mirrors (ordered by fewest consecutive failures)
    /// 4. Recently failed direct fallback
    pub fn rank_candidates(&self, candidates: &mut Vec<FetchCandidate>) {
        if candidates.len() <= 1 || self.channels.is_empty() {
            return;
        }
        let indexed: Vec<(usize, FetchCandidate)> = candidates.drain(..).enumerate().collect();
        let mut scored: Vec<((u8, u32, u64, usize), FetchCandidate)> = indexed
            .into_iter()
            .map(|(orig_idx, cand)| {
                let key = match self.channels.get(&cand.channel) {
                    Some(h) if h.consecutive_failures == 0 && h.successes > 0 => {
                        if cand.is_accelerated {
                            (0u8, 0u32, h.last_latency_ms, orig_idx)
                        } else {
                            (2u8, 0u32, h.last_latency_ms, orig_idx)
                        }
                    }
                    Some(h) if h.consecutive_failures > 0 => {
                        if cand.is_accelerated {
                            (3u8, h.consecutive_failures, u64::MAX, orig_idx)
                        } else {
                            (4u8, h.consecutive_failures, u64::MAX, orig_idx)
                        }
                    }
                    _ => {
                        if cand.is_accelerated {
                            (1u8, 0u32, 0u64, orig_idx)
                        } else {
                            (2u8, 0u32, 1u64, orig_idx)
                        }
                    }
                };
                (key, cand)
            })
            .collect();
        scored.sort_by_key(|(k, _)| *k);
        candidates.extend(scored.into_iter().map(|(_, cand)| cand));
    }
}

fn push_unique(out: &mut Vec<FetchCandidate>, url: String, channel: &str, is_accelerated: bool) {
    if !out.iter().any(|existing| existing.url == url) {
        out.push(FetchCandidate {
            url,
            channel: channel.to_owned(),
            is_accelerated,
        });
    }
}

fn push_jsdelivr(out: &mut Vec<FetchCandidate>, host: &str, gh_path: &str) {
    push_unique(out, format!("https://{host}/gh/{gh_path}"), host, true);
}

fn push_ghproxy(out: &mut Vec<FetchCandidate>, (label, base): (&str, &str), target: &str) {
    push_unique(out, format!("{base}/{target}"), label, true);
}

fn apply_custom_mirror(normalized_prefix: &str, target_url: &str) -> String {
    if normalized_prefix.contains("{url}") {
        normalized_prefix.replace("{url}", target_url)
    } else {
        format!("{normalized_prefix}/{target_url}")
    }
}

fn extract_host_label(url: &str) -> Option<String> {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host_port.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn parse_github_url(raw: &str) -> Option<ParsedGithubUrl> {
    let trimmed = raw.trim();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;

    // Never send URLs carrying private GitHub access tokens (`?token=...`) to third-party mirrors.
    if let Some((_, query)) = after_scheme.split_once('?') {
        let lower_q = query.to_ascii_lowercase();
        if lower_q.starts_with("token=") || lower_q.contains("&token=") {
            return None;
        }
    }

    let without_fragment = after_scheme.split('#').next().unwrap_or(after_scheme);
    let (without_query, query_opt) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_fragment, None),
    };
    let (host_raw, path_raw) = without_query.split_once('/')?;
    let host = host_raw.to_ascii_lowercase();
    let path = path_raw.trim_start_matches('/');
    if path.is_empty() {
        return None;
    }

    // Case 1: `raw.githubusercontent.com/<owner>/<repo>/<ref>/<file...>` (and legacy `raw.github.com`)
    if host == "raw.githubusercontent.com" || host == "raw.github.com" {
        let (owner, repo, git_ref, file_path) = parse_repo_ref_path(path)?;
        let canonical_raw = format!("https://raw.githubusercontent.com/{path}");
        let jsdelivr_gh_path = query_opt
            .is_none()
            .then(|| format!("{owner}/{repo}@{git_ref}/{file_path}"));
        let direct_url = trimmed.to_owned();
        let proxy_target_url = if query_opt.is_some() {
            direct_url.clone()
        } else {
            canonical_raw
        };
        return Some(ParsedGithubUrl {
            proxy_target_url,
            jsdelivr_gh_path,
            direct_url,
            alt_direct_url: None,
        });
    }

    // Case 2: `github.com/<owner>/<repo>/(raw|blob)/<ref>/<file...>` or `/releases/...`
    if host == "github.com" || host == "www.github.com" {
        let segments: Vec<&str> = path.split('/').collect();
        if segments.len() >= 5 && (segments[2] == "raw" || segments[2] == "blob") {
            let owner = segments[0];
            let repo = segments[1];
            let rest = segments[3..].join("/");
            let (git_ref, file_path) = split_ref_and_file(&rest)?;
            let raw_url = format!("https://raw.githubusercontent.com/{owner}/{repo}/{rest}");
            let jsdelivr_gh_path = query_opt
                .is_none()
                .then(|| format!("{owner}/{repo}@{git_ref}/{file_path}"));
            return Some(ParsedGithubUrl {
                proxy_target_url: raw_url.clone(),
                jsdelivr_gh_path,
                direct_url: trimmed.to_owned(),
                // For `/blob/` links, `github.com` returns HTML; try converted raw URL first on direct fallback.
                alt_direct_url: (segments[2] == "blob").then_some(raw_url),
            });
        }
        if segments.len() >= 5 && segments[2] == "releases" {
            return Some(ParsedGithubUrl {
                proxy_target_url: trimmed.to_owned(),
                jsdelivr_gh_path: None,
                direct_url: trimmed.to_owned(),
                alt_direct_url: None,
            });
        }
        return None;
    }

    // Case 3: `gist.githubusercontent.com/<user>/<id>/raw/...`
    if host == "gist.githubusercontent.com" {
        return Some(ParsedGithubUrl {
            proxy_target_url: trimmed.to_owned(),
            jsdelivr_gh_path: None,
            direct_url: trimmed.to_owned(),
            alt_direct_url: None,
        });
    }

    // Case 4: Project GitHub Pages `<owner>.github.io/<repo>/<file...>` (e.g. AdGuardSDNSFilter)
    if let Some(owner) = host.strip_suffix(".github.io")
        && !owner.is_empty()
        && !owner.contains('.')
    {
        let (repo, file_path) = path.split_once('/')?;
        let file_path = file_path.trim_start_matches('/');
        if repo.is_empty() || file_path.is_empty() {
            return None;
        }
        let raw_gh_pages =
            format!("https://raw.githubusercontent.com/{owner}/{repo}/gh-pages/{file_path}");
        let jsdelivr_gh_path = query_opt
            .is_none()
            .then(|| format!("{owner}/{repo}@gh-pages/{file_path}"));
        return Some(ParsedGithubUrl {
            proxy_target_url: raw_gh_pages,
            jsdelivr_gh_path,
            direct_url: trimmed.to_owned(),
            alt_direct_url: None,
        });
    }

    None
}

fn parse_repo_ref_path(path: &str) -> Option<(&str, &str, &str, &str)> {
    let (owner, rest) = path.split_once('/')?;
    let (repo, after_repo) = rest.split_once('/')?;
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    let (git_ref, file_path) = split_ref_and_file(after_repo)?;
    Some((owner, repo, git_ref, file_path))
}

fn split_ref_and_file(after_repo: &str) -> Option<(&str, &str)> {
    let trimmed = after_repo.trim_start_matches('/');
    let body = trimmed
        .strip_prefix("refs/heads/")
        .or_else(|| trimmed.strip_prefix("refs/tags/"))
        .unwrap_or(trimmed);
    let (git_ref, file_path) = body.split_once('/')?;
    let file_path = file_path.trim_start_matches('/');
    if git_ref.is_empty() || file_path.is_empty() {
        return None;
    }
    Some((git_ref, file_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_raw_github_urls_including_refs_heads_and_tags() {
        let standard = "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt";
        assert!(is_github_subscription_url(standard));

        let auto = resolve_subscription_fetch_urls(standard, GithubMirrorMode::Auto, None);
        assert!(auto.len() >= 8);
        assert_eq!(auto[0].channel, "ghfast.top");
        assert_eq!(auto[0].url, format!("https://ghfast.top/{standard}"));
        assert!(auto[0].is_accelerated);
        assert_eq!(auto[1].channel, "fastly.jsdelivr.net");
        assert_eq!(
            auto[1].url,
            "https://fastly.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt"
        );
        assert_eq!(auto[2].channel, "gh-proxy.com");
        assert_eq!(auto.last().unwrap().channel, "direct");
        assert_eq!(auto.last().unwrap().url, standard);
        assert!(!auto.last().unwrap().is_accelerated);

        // `refs/heads/<branch>` and `refs/tags/<tag>` normalize cleanly for jsDelivr `@<ref>`
        let refs_heads =
            "https://raw.githubusercontent.com/owner/repo/refs/heads/main/lists/video.txt";
        let resolved_heads =
            resolve_subscription_fetch_urls(refs_heads, GithubMirrorMode::JsDelivr, None);
        assert_eq!(
            resolved_heads[0].url,
            "https://fastly.jsdelivr.net/gh/owner/repo@main/lists/video.txt"
        );
        assert!(
            resolved_heads
                .iter()
                .any(|c| c.url == format!("https://ghfast.top/{refs_heads}"))
        );

        let refs_tags = "https://raw.githubusercontent.com/owner/repo/refs/tags/v1.2.3/ads.txt";
        let resolved_tags =
            resolve_subscription_fetch_urls(refs_tags, GithubMirrorMode::JsDelivr, None);
        assert_eq!(
            resolved_tags[0].url,
            "https://fastly.jsdelivr.net/gh/owner/repo@v1.2.3/ads.txt"
        );
    }

    #[test]
    fn resolves_github_pages_blob_releases_and_gist_urls() {
        // GitHub Pages (`adguardteam.github.io`) maps to `@gh-pages` + keeps original fallback
        let pages = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt";
        let pages_auto = resolve_subscription_fetch_urls(pages, GithubMirrorMode::Auto, None);
        assert_eq!(
            pages_auto[0].url,
            "https://ghfast.top/https://raw.githubusercontent.com/adguardteam/AdGuardSDNSFilter/gh-pages/Filters/filter.txt"
        );
        assert_eq!(
            pages_auto[1].url,
            "https://fastly.jsdelivr.net/gh/adguardteam/AdGuardSDNSFilter@gh-pages/Filters/filter.txt"
        );
        assert_eq!(pages_auto.last().unwrap().url, pages);

        // Pasted `github.com/.../blob/...` converts to raw + jsDelivr + raw direct fallback
        let blob = "https://github.com/StevenBlack/hosts/blob/master/hosts";
        let blob_auto = resolve_subscription_fetch_urls(blob, GithubMirrorMode::JsDelivr, None);
        assert_eq!(
            blob_auto[0].url,
            "https://fastly.jsdelivr.net/gh/StevenBlack/hosts@master/hosts"
        );
        assert!(blob_auto.iter().any(|c| {
            c.url == "https://ghfast.top/https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
        }));
        assert!(blob_auto.iter().any(|c| {
            !c.is_accelerated
                && c.url == "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
        }));

        // Releases & Gists skip jsDelivr `/gh/` and use ghproxy + direct
        let release = "https://github.com/org/repo/releases/latest/download/filter.txt";
        let rel_res = resolve_subscription_fetch_urls(release, GithubMirrorMode::Auto, None);
        assert_eq!(rel_res[0].url, format!("https://ghfast.top/{release}"));
        assert!(!rel_res.iter().any(|c| c.url.contains("jsdelivr.net")));
        assert_eq!(rel_res.last().unwrap().url, release);

        let gist = "https://gist.githubusercontent.com/user/deadbeef/raw/custom.txt";
        let gist_res = resolve_subscription_fetch_urls(gist, GithubMirrorMode::Auto, None);
        assert_eq!(gist_res[0].url, format!("https://ghfast.top/{gist}"));
        assert!(!gist_res.iter().any(|c| c.url.contains("jsdelivr.net")));
    }

    #[test]
    fn preserves_non_github_urls_private_tokens_direct_mode_and_custom_mirrors() {
        // Non-GitHub URLs are never rewritten
        let anti_ad = "https://anti-ad.net/adguard.txt";
        assert!(!is_github_subscription_url(anti_ad));
        let non_gh = resolve_subscription_fetch_urls(
            anti_ad,
            GithubMirrorMode::Auto,
            Some("https://my-mirror.example.com/"),
        );
        assert_eq!(non_gh.len(), 1);
        assert_eq!(non_gh[0].url, anti_ad);
        assert!(!non_gh[0].is_accelerated);

        // Already-accelerated URLs are never double-wrapped
        let already = "https://ghfast.top/https://raw.githubusercontent.com/a/b/main/c.txt";
        assert!(!is_github_subscription_url(already));
        assert_eq!(
            resolve_subscription_fetch_urls(already, GithubMirrorMode::Auto, None).len(),
            1
        );

        // Private GitHub token URLs must never leak tokens to third-party public mirrors
        let private_url =
            "https://raw.githubusercontent.com/org/private/main/list.txt?token=SECRET123";
        let priv_res = resolve_subscription_fetch_urls(private_url, GithubMirrorMode::Auto, None);
        assert_eq!(priv_res.len(), 1);
        assert_eq!(priv_res[0].url, private_url);
        assert!(!priv_res[0].is_accelerated);

        // Direct mode disables all acceleration mirrors
        let gh = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
        let direct = resolve_subscription_fetch_urls(
            gh,
            GithubMirrorMode::Direct,
            Some("https://my-mirror.example.com/"),
        );
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].url, gh);
        assert!(!direct[0].is_accelerated);

        // Custom mirror prefix (both slash-prefix and `{url}` template) takes top priority & dedups
        let custom = resolve_subscription_fetch_urls(
            gh,
            GithubMirrorMode::Auto,
            Some("https://my-worker.example.dev/"),
        );
        assert_eq!(custom[0].channel, "my-worker.example.dev");
        assert_eq!(custom[0].url, format!("https://my-worker.example.dev/{gh}"));

        let templated = resolve_subscription_fetch_urls(
            gh,
            GithubMirrorMode::Auto,
            Some("https://proxy.example.dev/fetch?u={url}"),
        );
        assert_eq!(
            templated[0].url,
            format!("https://proxy.example.dev/fetch?u={gh}")
        );

        // Setting custom mirror equal to a built-in mirror deduplicates cleanly
        let dedup = resolve_subscription_fetch_urls(
            gh,
            GithubMirrorMode::Auto,
            Some("https://ghfast.top/"),
        );
        let ghfast_count = dedup
            .iter()
            .filter(|c| c.url == format!("https://ghfast.top/{gh}"))
            .count();
        assert_eq!(ghfast_count, 1);

        // `prioritize_channel` moves a proven mirror to slot 0
        let mut prioritized = resolve_subscription_fetch_urls(gh, GithubMirrorMode::Auto, None);
        prioritize_channel(&mut prioritized, "gcore.jsdelivr.net");
        assert_eq!(prioritized[0].channel, "gcore.jsdelivr.net");
    }

    #[test]
    fn smart_channel_ranker_promotes_fastest_healthy_and_demotes_failures() {
        let gh = "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt";
        let mut ranker = SmartChannelRanker::new();
        assert!(!ranker.has_healthy_accelerated());
        assert_eq!(ranker.best_healthy_channel(), None);

        // Simulate primary mirror (`ghfast.top`) failing while `gcore.jsdelivr.net` (220ms) and
        // `fastly.jsdelivr.net` (480ms) both succeed.
        ranker.record_failure("ghfast.top");
        ranker.record_success("fastly.jsdelivr.net", 480);
        ranker.record_success("gcore.jsdelivr.net", 220);

        assert!(ranker.has_healthy_accelerated());
        assert_eq!(ranker.best_healthy_channel(), Some("gcore.jsdelivr.net"));

        let mut candidates = resolve_subscription_fetch_urls(gh, GithubMirrorMode::Auto, None);
        ranker.rank_candidates(&mut candidates);

        // Fastest healthy accelerated mirror goes first, second healthy mirror second,
        // failed `ghfast.top` demoted after untested mirrors & direct!
        assert_eq!(candidates[0].channel, "gcore.jsdelivr.net");
        assert_eq!(candidates[1].channel, "fastly.jsdelivr.net");
        let direct_pos = candidates
            .iter()
            .position(|c| c.channel == "direct")
            .unwrap();
        let failed_pos = candidates
            .iter()
            .position(|c| c.channel == "ghfast.top")
            .unwrap();
        assert!(
            failed_pos > direct_pos,
            "failed mirror must be demoted behind untested mirrors and direct fallback"
        );

        // If `ghfast.top` later recovers with low latency, it is immediately re-promoted
        ranker.record_success("ghfast.top", 90);
        assert_eq!(ranker.best_healthy_channel(), Some("ghfast.top"));
        let mut recovered = resolve_subscription_fetch_urls(gh, GithubMirrorMode::Auto, None);
        ranker.rank_candidates(&mut recovered);
        assert_eq!(recovered[0].channel, "ghfast.top");
    }

    #[test]
    fn validates_custom_mirror_prefixes() {
        assert_eq!(
            normalize_custom_mirror_prefix("  https://ghfast.top/  "),
            Some("https://ghfast.top".to_owned())
        );
        assert_eq!(
            normalize_custom_mirror_prefix("https://my.proxy.test/gh/?url={url}"),
            Some("https://my.proxy.test/gh/?url={url}".to_owned())
        );
        assert_eq!(normalize_custom_mirror_prefix(""), None);
        assert_eq!(normalize_custom_mirror_prefix("ghfast.top"), None);
        assert_eq!(normalize_custom_mirror_prefix("ftp://mirror.test"), None);
        assert_eq!(normalize_custom_mirror_prefix("https://bad host/"), None);
        assert_eq!(normalize_custom_mirror_prefix("https:///path"), None);
    }
}
