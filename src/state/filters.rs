//! BYOL filter list subscriptions, Smart GitHub mirror sync, custom rules, exports, and engine recompilation.

use super::*;

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn share_cache_dir() -> std::io::Result<std::path::PathBuf> {
    #[cfg(target_os = "android")]
    let base = crate::mobile_platform::android_cache_dir()
        .ok_or_else(|| std::io::Error::other("Android cache directory unavailable"))?;
    #[cfg(not(target_os = "android"))]
    let base = std::env::temp_dir();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let base = base.join("adshield-exports");
        std::fs::create_dir_all(&base)?;
        Ok(base)
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Ok(base)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(super) fn clean_shared_exports(cache: &std::path::Path, all: bool) {
    let Ok(entries) = std::fs::read_dir(cache) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("adshield-share-")
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && (all
                || entry.metadata().and_then(|m| m.modified()).is_ok_and(|t| {
                    t.elapsed()
                        .is_ok_and(|age| age >= Duration::from_secs(86_400))
                }))
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_share_attachment(
    cache: &std::path::Path,
    fmt: ExportFormat,
    content: &str,
) -> std::io::Result<std::path::PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = cache.join(format!(
        "adshield-share-{}-{now}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(&dir)?;
    let path = dir.join(fmt.filename());
    if let Err(err) = std::fs::write(&path, content) {
        let _ = std::fs::remove_dir_all(dir);
        return Err(err);
    }
    Ok(path)
}

#[derive(Clone)]
pub(super) struct SubscriptionPayload {
    pub(super) text: Rc<String>,
    pub(super) channel: Option<String>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) needs_save: bool,
}

impl SubscriptionPayload {
    pub(super) fn updated(text: String, channel: Option<String>) -> Self {
        Self {
            text: Rc::new(text),
            channel,
            #[cfg(not(target_arch = "wasm32"))]
            needs_save: true,
        }
    }
}

#[derive(Default)]
pub(super) struct RuleEdit {
    pub(super) rows: Vec<SubscriptionRow>,
    pub(super) user_rules: Vec<String>,
    pub(super) bodies: BTreeMap<String, SubscriptionPayload>,
}

pub(super) fn build_subscription_rows(
    custom_subs: &[CustomSubscription],
    fetched: &BTreeMap<String, SubscriptionPayload>,
) -> Vec<SubscriptionRow> {
    custom_subs
        .iter()
        .filter(|custom| !custom.url.trim().is_empty())
        .map(|custom| {
            let is_local = custom.url.starts_with("local://");
            let (category_label, description) = if is_local {
                let raw_name = custom.url.strip_prefix("local://").unwrap_or(&custom.name);
                let (_, _, desc) = build_local_import_metadata(raw_name);
                ("Local".to_owned(), desc)
            } else {
                ("URL".to_owned(), display_url_without_query(&custom.url))
            };
            SubscriptionRow {
                id: custom.id.clone(),
                name: custom.name.clone(),
                description,
                url: custom.url.clone(),
                category_label,
                enabled: custom.enabled,
                is_custom: true,
                rule_count: 0,
                synced_live: fetched.contains_key(&custom.id),
                synced_via: fetched.get(&custom.id).and_then(|p| p.channel.clone()),
            }
        })
        .collect()
}

/// Derives a clean, human-readable subscription display name from a validated `https://` URL
/// when the user leaves the optional name field blank.
#[must_use]
pub fn derive_subscription_name_from_url(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let without_query = without_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let (authority, path_raw) = without_query.split_once('/').unwrap_or((without_query, ""));
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        host_port
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
    .to_ascii_lowercase();

    let segments: Vec<&str> = path_raw.split('/').filter(|s| !s.is_empty()).collect();
    fn strip_rule_ext(seg: &str) -> &str {
        for ext in [".txt", ".list", ".conf", ".rules", ".hosts", ".adblock"] {
            if let Some(stem) = seg
                .len()
                .checked_sub(ext.len())
                .filter(|&i| seg[i..].eq_ignore_ascii_case(ext))
                .map(|i| &seg[..i])
                && !stem.is_empty()
            {
                return stem;
            }
        }
        seg
    }

    if matches!(
        host.as_str(),
        "raw.githubusercontent.com" | "raw.github.com" | "github.com" | "www.github.com"
    ) && segments.len() >= 2
    {
        let repo = segments[1];
        if let Some(last) = segments.last().filter(|&&l| l != repo) {
            let stem = strip_rule_ext(last);
            return format!("{repo} · {stem}");
        }
        return repo.to_owned();
    }

    if let Some(last) = segments.last() {
        let stem = strip_rule_ext(last);
        if !stem.is_empty() && !host.is_empty() {
            return format!("{host} · {stem}");
        }
    }

    if host.is_empty() {
        "HTTPS Filter List".to_owned()
    } else {
        host
    }
}

/// Strips query parameters and fragments from a URL before displaying it in list subtitles so
/// private tokens or query secrets are never rendered in UI cards.
#[must_use]
pub fn display_url_without_query(url: &str) -> String {
    let trimmed = url.trim();
    trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .to_owned()
}

struct SubscriptionDownload {
    id: String,
    url: String,
    owner: std::rc::Weak<()>,
}

struct SyncedSubscription {
    text: String,
    channel: String,
    is_accelerated: bool,
}

/// Validates a user-provided remote subscription URL, strictly requiring `https://` and a
/// valid hostname while rejecting plaintext `http://`, embedded credentials, and control chars.
#[must_use]
pub fn validate_custom_subscription_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("https://")?;
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    if host.is_empty() || (!host.contains('.') && !host.eq_ignore_ascii_case("localhost")) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Builds basename-only local import metadata (`(basename, "local://<basename>", description)`)
/// so full OS filesystem paths are never persisted or displayed.
#[must_use]
pub fn build_local_import_metadata(raw_path_or_name: &str) -> (String, String, String) {
    let trimmed = raw_path_or_name.trim();
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Local Filter List")
        .to_owned();
    let source_uri = format!("local://{basename}");
    let description = format!("Imported local file ({basename})");
    (basename, source_uri, description)
}

fn redact_url_host(url: &str) -> &str {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("unknown");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() { "unknown" } else { host }
}

async fn fetch_validated_candidate(candidate: &FetchCandidate) -> Result<(String, u64), String> {
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();

    #[cfg(not(target_arch = "wasm32"))]
    let resp = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch(candidate.url.as_str()),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return Err("network request failed".to_owned()),
        Err(_) => return Err("request timed out".to_owned()),
    };

    #[cfg(target_arch = "wasm32")]
    let resp = fetch(candidate.url.as_str())
        .await
        .map_err(|_| "network request failed".to_owned())?;

    if !resp.ok() {
        return Err("non-2xx HTTP response".to_owned());
    }

    let validated = validate_subscription_payload(resp.header("content-type"), &resp.body)
        .map_err(str::to_owned)?;

    #[cfg(not(target_arch = "wasm32"))]
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    #[cfg(target_arch = "wasm32")]
    let latency_ms = 0;

    Ok((validated, latency_ms))
}

fn record_candidate_success(
    candidate: &FetchCandidate,
    text: String,
    latency_ms: u64,
    track_in_ranker: bool,
    ranker: &RefCell<SmartChannelRanker>,
) -> SyncedSubscription {
    if track_in_ranker {
        ranker
            .borrow_mut()
            .record_success(&candidate.channel, latency_ms);
    }
    SyncedSubscription {
        text,
        channel: candidate.channel.clone(),
        is_accelerated: candidate.is_accelerated,
    }
}

fn record_candidate_failure(
    list_id: &str,
    candidate: &FetchCandidate,
    reason: &str,
    track_in_ranker: bool,
    ranker: &RefCell<SmartChannelRanker>,
) {
    tracing::warn!(
        list_id,
        channel = %candidate.channel,
        host = redact_url_host(&candidate.url),
        reason,
        "Rejected remote subscription candidate"
    );
    if track_in_ranker {
        ranker.borrow_mut().record_failure(&candidate.channel);
    }
}

async fn fetch_subscription_smart(
    list_id: &str,
    candidates: &[FetchCandidate],
    allow_staggered_hedge: bool,
    track_in_ranker: bool,
    ranker: &RefCell<SmartChannelRanker>,
) -> Option<SyncedSubscription> {
    if candidates.is_empty() {
        return None;
    }

    #[cfg(not(target_arch = "wasm32"))]
    let mut next_idx = 0usize;
    #[cfg(target_arch = "wasm32")]
    let next_idx = 0usize;

    // On native cold-start when smart GitHub mirror acceleration (`Auto`, `JsDelivr`, `GhProxy`)
    // is active, use a Happy Eyeballs 1.5s staggered hedge between the top two accelerated
    // channels before failing over through the remaining channels and direct HTTPS fallback.
    #[cfg(not(target_arch = "wasm32"))]
    if allow_staggered_hedge
        && candidates.len() >= 2
        && candidates[0].is_accelerated
        && candidates[1].is_accelerated
        && !ranker.borrow().has_healthy_accelerated()
    {
        let c0 = &candidates[0];
        let c1 = &candidates[1];
        let mut fut0 = std::pin::pin!(fetch_validated_candidate(c0));
        let mut hedge = std::pin::pin!(tokio::time::sleep(std::time::Duration::from_millis(1500)));

        let first_stage = tokio::select! {
            res0 = &mut fut0 => Some(res0),
            () = &mut hedge => None,
        };

        match first_stage {
            Some(Ok((text, latency_ms))) => {
                return Some(record_candidate_success(
                    c0,
                    text,
                    latency_ms,
                    track_in_ranker,
                    ranker,
                ));
            }
            Some(Err(reason)) => {
                record_candidate_failure(list_id, c0, &reason, track_in_ranker, ranker);
                next_idx = 1;
            }
            None => {
                let mut fut1 = std::pin::pin!(fetch_validated_candidate(c1));
                let race_outcome = tokio::select! {
                    res0 = &mut fut0 => (true, res0),
                    res1 = &mut fut1 => (false, res1),
                };
                let (winner, loser, winner_res, loser_fut) = match race_outcome {
                    (true, res0) => (c0, c1, res0, fut1),
                    (false, res1) => (c1, c0, res1, fut0),
                };
                match winner_res {
                    Ok((text, latency_ms)) => {
                        return Some(record_candidate_success(
                            winner,
                            text,
                            latency_ms,
                            track_in_ranker,
                            ranker,
                        ));
                    }
                    Err(reason_w) => {
                        record_candidate_failure(
                            list_id,
                            winner,
                            &reason_w,
                            track_in_ranker,
                            ranker,
                        );
                        match loser_fut.await {
                            Ok((text, latency_ms)) => {
                                return Some(record_candidate_success(
                                    loser,
                                    text,
                                    latency_ms,
                                    track_in_ranker,
                                    ranker,
                                ));
                            }
                            Err(reason_l) => {
                                record_candidate_failure(
                                    list_id,
                                    loser,
                                    &reason_l,
                                    track_in_ranker,
                                    ranker,
                                );
                                next_idx = 2;
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = allow_staggered_hedge;

    for candidate in &candidates[next_idx..] {
        match fetch_validated_candidate(candidate).await {
            Ok((text, latency_ms)) => {
                return Some(record_candidate_success(
                    candidate,
                    text,
                    latency_ms,
                    track_in_ranker,
                    ranker,
                ));
            }
            Err(reason) => {
                record_candidate_failure(list_id, candidate, &reason, track_in_ranker, ranker);
            }
        }
    }

    None
}

async fn fetch_subscription_for_url(
    list_id: &str,
    url: &str,
    mirror_mode: GithubMirrorMode,
    custom_mirror: Option<&str>,
    ranker: &RefCell<SmartChannelRanker>,
) -> Option<SyncedSubscription> {
    let is_github = is_github_subscription_url(url);
    let mut candidates = resolve_subscription_fetch_urls(url, mirror_mode, custom_mirror);
    if is_github {
        ranker.borrow().rank_candidates(&mut candidates);
    }
    let allow_staggered_hedge = is_github
        && matches!(
            mirror_mode,
            GithubMirrorMode::Auto | GithubMirrorMode::JsDelivr | GithubMirrorMode::GhProxy
        )
        && custom_mirror.is_none();
    fetch_subscription_smart(
        list_id,
        &candidates,
        allow_staggered_hedge,
        is_github,
        ranker,
    )
    .await
}

pub(super) fn compile_engine(
    subscriptions: &[SubscriptionRow],
    user_rules: &[String],
    fetched: &BTreeMap<String, SubscriptionPayload>,
) -> Result<(FilterEngine, BTreeMap<String, usize>), adshield_filter::FilterError> {
    let mut builder = FilterEngineBuilder::new();
    let mut per_list_counts = BTreeMap::new();

    for sub in subscriptions {
        let dns_rules = match fetched.get(&sub.id).map(|payload| payload.text.as_str()) {
            Some(source) if sub.enabled => builder.add_subscription_list(&sub.id, source).dns_rules,
            Some(source) => {
                // Still compute count for display without activating rules.
                let mut probe = FilterEngineBuilder::new();
                probe.add_subscription_list(&sub.id, source).dns_rules
            }
            None => 0,
        };
        per_list_counts.insert(sub.id.clone(), dns_rules);
    }

    if !user_rules.is_empty() {
        let joined = user_rules.join("\n");
        builder.add_user_rules(&joined);
    }

    let engine = builder.build()?;
    Ok((engine, per_list_counts))
}

fn collect_bootstrap_ips(preset: &adshield_dns::UpstreamPreset) -> Vec<String> {
    let mut ips = vec![preset.bootstrap_ipv4.to_string()];
    if let Some(v6) = preset.bootstrap_ipv6 {
        ips.push(v6.to_string());
    }
    ips
}

fn build_export_text(format: ExportFormat, engine: &FilterEngine, upstream_id: &str) -> String {
    match format {
        ExportFormat::DnsRules => adshield_filter::export_dns_filter_list(engine),
        ExportFormat::SafariJson => export_safari_content_blocker_json(engine, SAFARI_MAX_RULES)
            .unwrap_or_else(|err| format!("Export error: {err}")),
        ExportFormat::IosMobileConfig => {
            let preset = upstream_preset_by_id(upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
            let (effective_preset, protocol) = match preset.kind {
                adshield_dns::UpstreamPresetKind::Dot { host } => (
                    preset,
                    IosDnsProtocol::Dot {
                        server_name: host.to_owned(),
                        bootstrap_ips: collect_bootstrap_ips(preset),
                    },
                ),
                adshield_dns::UpstreamPresetKind::Doh { .. } => (
                    preset,
                    IosDnsProtocol::Doh {
                        server_url: preset.endpoint.to_owned(),
                        bootstrap_ips: collect_bootstrap_ips(preset),
                    },
                ),
                adshield_dns::UpstreamPresetKind::Udp
                | adshield_dns::UpstreamPresetKind::Doq { .. } => {
                    // Apple `com.apple.dnsSettings.managed` supports DoH and DoT profiles only.
                    let fallback = &UPSTREAM_PRESETS[0];
                    (
                        fallback,
                        IosDnsProtocol::Doh {
                            server_url: fallback.endpoint.to_owned(),
                            bootstrap_ips: collect_bootstrap_ips(fallback),
                        },
                    )
                }
            };
            export_ios_mobileconfig(&IosDnsProfileConfig {
                display_name: format!("AdShield ({})", effective_preset.name),
                identifier: format!("com.adshield.app.dns.{}", effective_preset.id),
                protocol,
            })
        }
    }
}

fn take_conflicting_user_rules(
    rules: &mut Vec<String>,
    normalized_domain: &str,
) -> Vec<(usize, String)> {
    let candidates = [
        format!("||{normalized_domain}^"),
        format!("||{normalized_domain}^$important"),
        format!("@@||{normalized_domain}^"),
        format!("@@||{normalized_domain}^$important"),
    ];
    let mut removed = Vec::new();
    let mut idx = 0usize;
    rules.retain(|existing| {
        let hit = candidates.contains(existing);
        if hit {
            removed.push((idx, existing.clone()));
        }
        idx += 1;
        !hit
    });
    removed
}

/// Returns `true` if `normalized_domain` matches any `$important` rule in `engine`
/// across `A`, `AAAA`, `HTTPS`, `SVCB`, or `CNAME` DNS record types.
#[must_use]
pub fn domain_matches_important_rule(engine: &FilterEngine, normalized_domain: &str) -> bool {
    const CHECKED_TYPES: [DnsRecordType; 5] = [
        DnsRecordType::A,
        DnsRecordType::Aaaa,
        DnsRecordType::Https,
        DnsRecordType::Svcb,
        DnsRecordType::Cname,
    ];
    CHECKED_TYPES.into_iter().any(|record_type| {
        engine
            .evaluate(normalized_domain, record_type)
            .matched_rule()
            .is_some_and(|rule| rule.is_important)
    })
}

/// Classifies a custom user rule string for UI badge styling (`Cosmetic`, `Allow`, or `Block`).
#[must_use]
pub fn classify_custom_rule(raw: &str) -> CustomRuleKind {
    if raw.contains("##") || raw.contains("#@#") {
        return CustomRuleKind::Cosmetic;
    }
    let b = raw.as_bytes();
    let has_direct_suffix = b.len() >= 7 && raw[b.len() - 7..].eq_ignore_ascii_case(",direct");
    let has_allow_suffix = b.len() >= 6 && raw[b.len() - 6..].eq_ignore_ascii_case(",allow");
    if raw.starts_with("@@") || has_direct_suffix || has_allow_suffix {
        CustomRuleKind::Allow
    } else {
        CustomRuleKind::Block
    }
}

/// Returns `true` when `domain` can be normalized for one-tap custom Allow/Block overrides.
#[must_use]
pub fn can_quick_override_domain(domain: &str) -> bool {
    normalize_domain(domain).is_some()
}

/// Normalizes and validates user input from the Custom Rules text field into a valid rule string.
#[must_use]
pub fn format_user_rule_input(raw: &str, mode: CustomRuleMode) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Bare domain without explicit rule syntax -> wrap cleanly as `||domain^` or `@@||domain^`.
    // Reject bare IPv4 literals (such as truncated hosts lines like `0.0.0.0 `) so they fall
    // through to the rule parser and are rejected instead of becoming `||0.0.0.0^`.
    if let Some(domain) = normalize_domain(trimmed)
        && domain.contains('.')
        && domain.parse::<std::net::Ipv4Addr>().is_err()
    {
        return match mode {
            CustomRuleMode::Block => Some(format!("||{domain}^")),
            CustomRuleMode::Allow => Some(format!("@@||{domain}^")),
        };
    }

    // Explicit domain-filter, Hosts, wildcard, cosmetic, HTTP path, regex, or ruleset syntax:
    // validate with the real rule parser so malformed lines are never saved as dead rules.
    match parse_rule_line(trimmed) {
        ParseLineResult::DnsRules(rules) if !rules.is_empty() => Some(trimmed.to_owned()),
        ParseLineResult::Cosmetic(_) | ParseLineResult::HttpPath(_) => Some(trimmed.to_owned()),
        ParseLineResult::DnsRules(_) | ParseLineResult::Comment | ParseLineResult::Skipped => None,
    }
}

impl AppController {
    /// Returns curated open-source filter catalog entries applicable to the current platform.
    #[must_use]
    pub fn recommended_catalog_entries(&self) -> Vec<&'static RecommendedListEntry> {
        let is_desktop = self.platform.is_desktop;
        adshield_filter::RECOMMENDED_LIST_CATALOG
            .iter()
            .filter(|entry| {
                is_desktop || entry.scope == adshield_filter::RecommendedPlatformScope::AllPlatforms
            })
            .collect()
    }

    /// Toggles a filter list subscription on or off and recompiles the engine atomically.
    pub fn toggle_subscription(&self, list_id: &str) {
        let mut rows = self.subscriptions.get_untracked();
        if let Some(row) = rows.iter_mut().find(|r| r.id == list_id) {
            row.enabled = !row.enabled;
            if self.edit_rules(|edit| edit.rows = rows) {
                haptic(Haptic::Selection);
            }
        }
    }

    /// Adds a user-provided remote HTTPS filter list URL subscription (optional display name
    /// auto-derived from the URL when blank) and immediately triggers an asynchronous fetch,
    /// payload validation, and live filter engine recompile.
    pub fn add_custom_subscription(&self) {
        let raw_name = self.new_sub_name.get_untracked();
        let raw_url = self.new_sub_url.get_untracked();
        let lang = self.lang_untracked();

        let Some(url) = validate_custom_subscription_url(&raw_url) else {
            self.sub_input_error
                .set(Some(lang.notice_invalid_sub_input().to_owned()));
            return;
        };

        let trimmed_name = raw_name.trim();
        let mut rows = self.subscriptions.get_untracked();
        if rows.iter().any(|r| r.url == url) {
            self.sub_input_error
                .set(Some(lang.notice_duplicate_sub().to_owned()));
            return;
        }

        let name = if trimmed_name.is_empty() {
            let derived = derive_subscription_name_from_url(&url);
            if rows.iter().any(|r| r.name == derived) {
                format!(
                    "{derived} ({:04x})",
                    (adshield_proto::fnv1a_64(url.as_bytes()) & 0xffff) as u16
                )
            } else {
                derived
            }
        } else {
            if rows.iter().any(|r| r.name == trimmed_name) {
                self.sub_input_error
                    .set(Some(lang.notice_duplicate_sub().to_owned()));
                return;
            }
            trimmed_name.to_owned()
        };

        // Cache stems are length-limited on mobile. Keep the source identity inside that limit.
        let id = format!(
            "custom-url-{:016x}",
            adshield_proto::fnv1a_64(url.as_bytes())
        );
        if rows.iter().any(|row| row.id == id) {
            self.sub_input_error
                .set(Some(lang.notice_duplicate_sub().to_owned()));
            return;
        }

        rows.push(SubscriptionRow {
            id: id.clone(),
            name: name.clone(),
            description: display_url_without_query(&url),
            url: url.clone(),
            category_label: "URL".to_owned(),
            enabled: true,
            is_custom: true,
            rule_count: 0,
            synced_live: false,
            synced_via: None,
        });
        if !self.edit_rules(|edit| edit.rows = rows) {
            return;
        }
        self.new_sub_name.set(String::new());
        self.new_sub_url.set(String::new());
        self.sub_input_error.set(None);
        haptic(Haptic::Selection);

        self.sync_single_subscription(id, name, url);
    }

    /// Subscribes to one curated open-source list from [`adshield_filter::RECOMMENDED_LIST_CATALOG`]
    /// with a single click and triggers an immediate HTTPS sync.
    pub fn subscribe_recommended_list(&self, entry: &adshield_filter::RecommendedListEntry) {
        let rows = self.subscriptions.get_untracked();
        if rows.iter().any(|r| r.url == entry.url) {
            return;
        }
        self.new_sub_name.set(entry.name.to_owned());
        self.new_sub_url.set(entry.url.to_owned());
        self.add_custom_subscription();
    }

    /// Subscribes to the recommended low-breakage starter pack for the current platform and locale
    /// (zero built-in rules in binary; fetches live over HTTPS + Smart GitHub Mirror on click).
    pub fn subscribe_recommended_starter_pack(&self) {
        let is_zh = matches!(self.lang_untracked(), Lang::ZhHans | Lang::ZhHant);
        let ids: &[&str] = if is_zh {
            &["rec-hagezi-light", "rec-hagezi-tif-mini", "rec-anti-ad-cn"]
        } else {
            &["rec-hagezi-light", "rec-hagezi-tif-mini"]
        };
        for entry in adshield_filter::RECOMMENDED_LIST_CATALOG {
            if ids.contains(&entry.id) {
                self.subscribe_recommended_list(entry);
            }
        }
    }

    /// Silently refreshes enabled desktop HTTPS filter subscriptions whose `expires_secs` (default
    /// 24 hours, clamped min 1 hour) has elapsed since `last_download_time`.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pub(super) fn refresh_stale_desktop_subscriptions_silently(&self) {
        if !self.protection_enabled.get_untracked() || self.syncing_count.get() > 0 {
            return;
        }
        let Some(flm) = self.flm.as_ref() else {
            return;
        };
        let Ok(records) = flm.list_subscriptions() else {
            return;
        };
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let stale: Vec<_> = records
            .into_iter()
            .filter(|rec| rec.enabled && rec.url.starts_with("https://"))
            .filter(|rec| {
                let ttl = rec.expires_secs.unwrap_or(24 * 3600).max(3600);
                let last = rec.last_download_time.unwrap_or(0);
                now_secs.saturating_sub(last) >= ttl
            })
            .filter_map(|rec| self.reserve_download(rec.id, rec.url))
            .collect();
        if stale.is_empty() {
            return;
        }

        self.begin_sync_op();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            if let Some((refreshed, _, _)) = ctrl.fetch_subscription_batch(stale).await
                && refreshed > 0
            {
                tracing::info!(
                    refreshed,
                    "Completed silent background refresh of stale filter subscriptions"
                );
            }
            ctrl.end_sync_op();
        }));
    }

    fn reserve_download(&self, id: String, url: String) -> Option<SubscriptionDownload> {
        if !self
            .subscriptions
            .with_untracked(|rows| rows.iter().any(|row| row.id == id && row.url == url))
        {
            return None;
        }
        let owner = Rc::new(());
        let request = SubscriptionDownload {
            id: id.clone(),
            url,
            owner: Rc::downgrade(&owner),
        };
        self.download_owners.borrow_mut().insert(id, owner);
        Some(request)
    }

    async fn fetch_subscription_batch(
        &self,
        requests: Vec<SubscriptionDownload>,
    ) -> Option<(usize, usize, usize)> {
        let mirror = self.github_mirror_mode.get_untracked();
        let custom = self.custom_github_mirror.get_untracked();
        let mut replies = Vec::with_capacity(requests.len());
        for request in requests {
            if request.owner.strong_count() == 0 {
                continue;
            }
            let reply = fetch_subscription_for_url(
                &request.id,
                &request.url,
                mirror,
                (!custom.trim().is_empty()).then_some(custom.as_str()),
                &self.github_channel_ranker,
            )
            .await;
            replies.push((request, reply));
        }
        self.apply_download_replies(replies)
    }

    fn apply_download_replies(
        &self,
        replies: Vec<(SubscriptionDownload, Option<SyncedSubscription>)>,
    ) -> Option<(usize, usize, usize)> {
        let mut updates = BTreeMap::new();
        let mut failed = 0;
        for (request, reply) in replies {
            if request.owner.strong_count() == 0 {
                continue;
            }
            if let Some(synced) = reply {
                updates.insert(
                    request.id,
                    SubscriptionPayload::updated(
                        synced.text,
                        synced.is_accelerated.then_some(synced.channel),
                    ),
                );
            } else {
                failed += 1;
            }
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if !crate::uses_ephemeral_storage() && !updates.is_empty() {
            if let Some(dir) = persistence::mobile_subscription_cache_dir() {
                failed += persistence::store_downloaded_bodies(&dir, &mut updates);
            } else {
                failed += updates.len();
                updates.clear();
            }
        }
        let updated = updates.len();
        let accelerated = updates
            .values()
            .filter(|body| body.channel.is_some())
            .count();
        if updated > 0 && !self.edit_rules(|edit| edit.bodies.extend(updates)) {
            return None;
        }
        Some((updated, failed, accelerated))
    }

    fn begin_sync_op(&self) {
        let next = self.syncing_count.get().saturating_add(1);
        self.syncing_count.set(next);
        if !self.refreshing_lists.get_untracked() {
            self.refreshing_lists.set(true);
        }
    }

    fn end_sync_op(&self) {
        let next = self.syncing_count.get().saturating_sub(1);
        self.syncing_count.set(next);
        if next == 0 {
            self.refreshing_lists.set(false);
        }
    }

    fn sync_single_subscription(&self, id: String, name: String, url: String) {
        let Some(request) = self.reserve_download(id, url) else {
            return;
        };
        self.begin_sync_op();
        self.subscriptions_error.set(None);
        let lang = self.lang_untracked();
        let progress_toast_id = self.show_progress_toast(lang.toast_syncing_single(&name));

        let ctrl = self.clone();
        let mirror_mode = self.github_mirror_mode.get_untracked();
        let custom_mirror_raw = self.custom_github_mirror.get_untracked();
        let custom_mirror = (!custom_mirror_raw.trim().is_empty()).then_some(custom_mirror_raw);

        drop(self.spawn_root(async move {
            let result = fetch_subscription_for_url(
                &request.id,
                &request.url,
                mirror_mode,
                custom_mirror.as_deref(),
                &ctrl.github_channel_ranker,
            )
            .await;

            if request.owner.strong_count() == 0 {
                ctrl.end_sync_op();
                ctrl.dismiss_toast_by_id(progress_toast_id);
                return;
            }
            let best_channel = ctrl
                .github_channel_ranker
                .borrow()
                .best_healthy_channel()
                .map(str::to_owned);
            ctrl.active_github_channel.set(best_channel);

            match result {
                Some(synced) => {
                    let accel_channel = synced.is_accelerated.then(|| synced.channel.clone());
                    let id = request.id.clone();
                    ctrl.end_sync_op();
                    if !matches!(
                        ctrl.apply_download_replies(vec![(request, Some(synced))]),
                        Some((1, _, _))
                    ) {
                        ctrl.dismiss_toast_by_id(progress_toast_id);
                        return;
                    }

                    let rule_count = ctrl
                        .subscriptions
                        .get_untracked()
                        .into_iter()
                        .find(|r| r.id == id)
                        .map_or(0, |r| r.rule_count);

                    ctrl.subscriptions_error.set(None);
                    haptic(Haptic::Notification(HapticNotification::Success));
                    let lang = ctrl.lang_untracked();
                    let summary =
                        lang.notice_sub_synced(&name, rule_count, accel_channel.as_deref());
                    let dur = status_toast_duration_ms(&summary);
                    ctrl.morph_toast(progress_toast_id, summary, ToastKind::Status, dur, true);
                }
                None => {
                    ctrl.end_sync_op();
                    haptic(Haptic::Notification(HapticNotification::Error));
                    let lang = ctrl.lang_untracked();
                    let err_msg = lang.notice_sub_sync_failed(&name);
                    ctrl.subscriptions_error.set(Some(err_msg.clone()));
                    ctrl.morph_toast(
                        progress_toast_id,
                        err_msg,
                        ToastKind::Action {
                            action_label: lang.btn_retry().to_owned(),
                            action: ToastActionKind::RefreshSubscriptions,
                        },
                        5500,
                        false,
                    );
                }
            }
        }));
    }

    /// Removes a user-added custom filter list subscription and offers Undo.
    pub fn remove_custom_subscription(&self, list_id: &str) {
        let mut rows = self.subscriptions.get_untracked();
        let Some(index) = rows.iter().position(|r| r.is_custom && r.id == list_id) else {
            return;
        };
        let removed_row = rows.remove(index);
        let mut removed = None;
        if !self.edit_rules(|edit| {
            edit.rows = rows;
            removed = edit.bodies.remove(list_id);
        }) {
            return;
        }
        self.download_owners.borrow_mut().remove(list_id);
        let (rules_text, channel) = removed.map_or((None, None), |p| {
            (Some(Rc::unwrap_or_clone(p.text)), p.channel)
        });

        let lang = self.lang_untracked();
        let name = removed_row.name.clone();
        self.show_action_toast(
            lang.toast_sub_removed(&name),
            lang.btn_undo(),
            ToastActionKind::UndoRemoveCustomSub {
                row: removed_row,
                rules_text,
                channel,
                index,
            },
        );
    }

    /// Selects the GitHub subscription routing strategy (`Auto` / `JsDelivr` / `GhProxy` / `Custom` / `Direct`).
    pub fn select_github_mirror_mode(&self, mode: GithubMirrorMode) {
        self.github_mirror_mode.set(mode);
        self.github_channel_ranker.borrow_mut().reset();
        if mode == GithubMirrorMode::Direct {
            self.active_github_channel.set(None);
        }
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Saves or clears the user-defined custom HTTPS GitHub mirror prefix from `custom_mirror_input`.
    pub fn apply_custom_github_mirror(&self) {
        let raw = self.custom_mirror_input.get_untracked();
        let trimmed = raw.trim();
        let lang = self.lang_untracked();
        if trimmed.is_empty() {
            self.custom_github_mirror.set(String::new());
            self.custom_mirror_input.set(String::new());
            self.mirror_input_error.set(None);
            self.github_channel_ranker.borrow_mut().reset();
            if self.github_mirror_mode.get_untracked() == GithubMirrorMode::Custom {
                self.github_mirror_mode.set(GithubMirrorMode::Auto);
            }
            self.persist();
            haptic(Haptic::Selection);
            self.show_status_toast(lang.notice_custom_mirror_cleared());
            return;
        }
        let Some(normalized) = normalize_custom_mirror_prefix(trimmed) else {
            self.mirror_input_error
                .set(Some(lang.notice_invalid_custom_mirror().to_owned()));
            return;
        };
        self.custom_github_mirror.set(normalized.clone());
        self.custom_mirror_input.set(normalized.clone());
        self.mirror_input_error.set(None);
        self.github_channel_ranker.borrow_mut().reset();
        if self.github_mirror_mode.get_untracked() == GithubMirrorMode::Direct {
            self.github_mirror_mode.set(GithubMirrorMode::Custom);
        }
        self.persist();
        haptic(Haptic::Selection);
        self.show_status_toast(lang.notice_custom_mirror_saved(&normalized));
    }

    /// Fetches updated rules from enabled user-added HTTPS subscription URLs via NSH's async `fetch`.
    /// Local file imports (`local://...`) are skipped.
    pub fn refresh_subscriptions(&self) {
        if self.syncing_count.get() > 0 {
            return;
        }
        let lang = self.lang_untracked();
        let targets: Vec<_> = self
            .subscriptions
            .get_untracked()
            .into_iter()
            .filter(|r| r.enabled && r.url.starts_with("https://"))
            .filter_map(|r| self.reserve_download(r.id, r.url))
            .collect();
        if targets.is_empty() {
            self.subscriptions_error.set(None);
            self.show_status_toast(lang.notice_no_remote_subs());
            return;
        }

        self.begin_sync_op();
        self.subscriptions_error.set(None);
        let progress_toast_id = self.show_progress_toast(lang.toast_syncing_lists());

        let ctrl = self.clone();
        tracing::info!(
            target_count = targets.len(),
            "Starting filter subscription refresh"
        );
        drop(self.spawn_root(async move {
            let Some((updated_count, fallback_count, accelerated_count)) =
                ctrl.fetch_subscription_batch(targets).await
            else {
                ctrl.end_sync_op();
                ctrl.dismiss_toast_by_id(progress_toast_id);
                return;
            };
            if updated_count + fallback_count == 0 {
                ctrl.end_sync_op();
                ctrl.dismiss_toast_by_id(progress_toast_id);
                return;
            }
            let best_channel = ctrl
                .github_channel_ranker
                .borrow()
                .best_healthy_channel()
                .map(str::to_owned);
            ctrl.active_github_channel.set(best_channel);

            ctrl.end_sync_op();
            tracing::info!(
                updated_count,
                fallback_count,
                accelerated_count,
                "Filter subscription refresh completed"
            );
            haptic(Haptic::Notification(HapticNotification::Success));

            let lang = ctrl.lang_untracked();
            let summary = lang.notice_sync_result_with_accel(
                updated_count,
                fallback_count,
                accelerated_count,
            );
            let status_duration = status_toast_duration_ms(&summary);

            if fallback_count == 0 && updated_count > 0 {
                ctrl.subscriptions_error.set(None);
                ctrl.morph_toast(
                    progress_toast_id,
                    summary.clone(),
                    ToastKind::Status,
                    status_duration,
                    true,
                );
                ctrl.send_os_notification_if_backgrounded(
                    "sync.done",
                    lang.notif_sync_done_title(),
                    &summary,
                );
            } else {
                ctrl.subscriptions_error.set(Some(summary.clone()));
                let (action_label, action) = if updated_count > 0 {
                    (lang.btn_view().to_owned(), ToastActionKind::OpenFilters)
                } else {
                    (
                        lang.btn_retry().to_owned(),
                        ToastActionKind::RefreshSubscriptions,
                    )
                };
                ctrl.morph_toast(
                    progress_toast_id,
                    summary.clone(),
                    ToastKind::Action {
                        action_label,
                        action,
                    },
                    5500,
                    updated_count > 0,
                );
                ctrl.send_os_notification_if_backgrounded(
                    "sync.failed",
                    lang.notif_sync_issue_title(),
                    &summary,
                );
            }
        }));
    }

    /// Adds a custom user rule (auto-formatting bare domains according to `custom_rule_mode`).
    pub fn add_custom_rule_from_input(&self) {
        let raw = self.custom_rule_input.get_untracked();
        let mode = self.custom_rule_mode.get_untracked();
        let lang = self.lang_untracked();
        let Some(formatted) = format_user_rule_input(&raw, mode) else {
            self.custom_rule_input_error
                .set(Some(lang.notice_invalid_rule_input().to_owned()));
            return;
        };

        let mut rules = self.user_rules.get_untracked();
        if rules.contains(&formatted) {
            self.custom_rule_input_error
                .set(Some(lang.notice_rule_exists(&formatted)));
            return;
        }
        rules.insert(0, formatted.clone());

        // Validate compilation before committing (catches invalid user regexes cleanly!).
        let subs = self.subscriptions.get_untracked();
        let fetched = self.fetched_rules.borrow();
        if let Err(err) = compile_engine(&subs, &rules, &fetched) {
            self.custom_rule_input_error
                .set(Some(lang.notice_rule_rejected(&err.to_string())));
            return;
        }
        drop(fetched);

        if !self.edit_rules(|edit| edit.user_rules = rules) {
            return;
        }
        self.custom_rule_input.set(String::new());
        self.custom_rule_input_error.set(None);
        haptic(Haptic::Selection);
        self.show_status_toast(lang.notice_rule_added(&formatted));
    }

    /// One-tap allowlist action from the Query Log (immediate apply + Undo toast).
    pub fn quick_allow_domain(&self, domain: &str) {
        self.quick_override_domain(domain, true);
    }

    /// One-tap blocklist action from the Query Log (immediate apply + Undo toast).
    pub fn quick_block_domain(&self, domain: &str) {
        self.quick_override_domain(domain, false);
    }

    fn quick_override_domain(&self, domain: &str, allow: bool) {
        let Some(norm) = normalize_domain(domain) else {
            return;
        };
        let needs_important = domain_matches_important_rule(&self.resolver.engine(), &norm);
        let prefix = if allow { "@@" } else { "" };
        let rule = if needs_important {
            format!("{prefix}||{norm}^$important")
        } else {
            format!("{prefix}||{norm}^")
        };

        let mut rules = self.user_rules.get_untracked();
        let removed_rules = take_conflicting_user_rules(&mut rules, &norm);
        rules.insert(0, rule.clone());
        if !self.edit_rules(|edit| edit.user_rules = rules) {
            return;
        }
        self.sync_last_inspection_after_rule_change(&norm);
        haptic(Haptic::Notification(if allow {
            HapticNotification::Success
        } else {
            HapticNotification::Warning
        }));

        let lang = self.lang_untracked();
        let msg = if allow {
            lang.toast_allowlisted(&norm)
        } else {
            lang.toast_blocklisted(&norm)
        };
        self.show_action_toast(
            msg,
            lang.btn_undo(),
            ToastActionKind::UndoQuickRule {
                domain: norm,
                added_rule: rule,
                removed_rules,
            },
        );
    }

    /// Quietly refreshes `last_inspection` when an Allow/Block override (or its Undo) affects
    /// the currently inspected domain, without recording duplicate DNS log entries.
    pub(super) fn sync_last_inspection_after_rule_change(&self, normalized_domain: &str) {
        let Some(prev) = self.last_inspection.get_untracked() else {
            return;
        };
        if normalize_domain(&prev.domain).as_deref() != Some(normalized_domain) {
            return;
        }
        let (outcome, matched_rule, list_id) = if self.protection_enabled.get_untracked() {
            match self
                .resolver
                .engine()
                .evaluate(normalized_domain, prev.record_type)
            {
                Decision::Blocked { matched_rule } => (
                    QueryOutcome::Blocked,
                    Some(matched_rule.raw),
                    Some(matched_rule.list_id),
                ),
                Decision::Allowed { matched_rule } => (
                    QueryOutcome::Allowed,
                    matched_rule.as_ref().map(|r| r.raw.clone()),
                    matched_rule.map(|r| r.list_id),
                ),
            }
        } else {
            (QueryOutcome::Allowed, None, None)
        };

        self.last_inspection.set(Some(DomainInspection {
            domain: prev.domain,
            record_type: prev.record_type,
            outcome,
            matched_rule,
            list_id,
            latency_us: prev.latency_us,
        }));
    }

    /// Deletes a single user custom rule by exact text and offers Undo.
    pub fn remove_user_rule(&self, rule_text: &str) {
        let mut rules = self.user_rules.get_untracked();
        let Some(index) = rules.iter().position(|r| r == rule_text) else {
            return;
        };
        let removed = rules.remove(index);
        if !self.edit_rules(|edit| edit.user_rules = rules) {
            return;
        }
        let lang = self.lang_untracked();
        self.show_action_toast(
            lang.notice_rule_removed(&removed),
            lang.btn_undo(),
            ToastActionKind::UndoRemoveUserRule {
                rule: removed,
                index,
            },
        );
    }

    /// Ensures `export_content` reflects the latest filter engine & selected export format.
    pub fn ensure_export_ready(&self) {
        if self.export_dirty.get() || self.export_content.get_untracked().is_empty() {
            self.refresh_export();
        }
    }

    /// Selects an export format and regenerates the export preview immediately.
    pub fn select_export_format(&self, format: ExportFormat) {
        self.export_format.set(format);
        self.export_error.set(None);
        self.refresh_export();
    }

    /// Copies the selected rules or encrypted DNS profile to the clipboard.
    pub fn copy_export_to_clipboard(&self) {
        self.ensure_export_ready();
        let content = self.export_content.get_untracked();
        let fmt = self.export_format.get_untracked();
        let write = set_clipboard(content);
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let lang = ctrl.lang_untracked();
            match write.await {
                ClipboardWrite::Written => {
                    ctrl.export_error.set(None);
                    haptic(Haptic::Notification(HapticNotification::Success));
                    ctrl.show_status_toast(lang.notice_copied_export(fmt));
                }
                ClipboardWrite::Requested => {
                    ctrl.export_error.set(None);
                    ctrl.show_status_toast(lang.notice_copy_requested());
                }
                ClipboardWrite::Failed => ctrl
                    .export_error
                    .set(Some(lang.notice_copy_failed().into())),
            }
        }));
    }

    /// Shares the active export artifact via the platform's native Share Sheet
    /// (iOS `UIActivityViewController`, Android share chooser, macOS share picker, Web `navigator.share`).
    pub fn share_export(&self) {
        self.ensure_export_ready();
        let content = self.export_content.get_untracked();
        let fmt = self.export_format.get_untracked();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let req = ShareRequest::new().title(format!("AdShield {}", fmt.label()));
            #[cfg(not(target_arch = "wasm32"))]
            let (req, attachment) = if ctrl.is_mobile() && content.len() > MOBILE_EXPORT_TEXT_LIMIT
            {
                let result = tokio::task::spawn_blocking(move || {
                    let cache = share_cache_dir()?;
                    #[cfg(any(target_os = "android", target_os = "ios"))]
                    clean_shared_exports(&cache, false);
                    write_share_attachment(&cache, fmt, &content)
                })
                .await
                .map_err(std::io::Error::other)
                .and_then(|result| result);
                match result {
                    Ok(path) => (req.file(path.clone()), Some(path)),
                    Err(err) => {
                        ctrl.export_error.set(Some(
                            ctrl.lang_untracked()
                                .notice_file_write_failed(&err.to_string()),
                        ));
                        return;
                    }
                }
            } else {
                (req.text(content), None)
            };
            #[cfg(target_arch = "wasm32")]
            let req = req.text(content);
            let result = share(req).await;
            let shared = result
                .as_ref()
                .is_ok_and(|outcome| outcome.action == nsh_core::share::ShareAction::Shared);
            // A mobile share target can open the granted file after the chooser returns.
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(path) = attachment
                && (!shared || !cfg!(any(target_os = "android", target_os = "ios")))
                && let Some(dir) = path.parent()
            {
                let _ = std::fs::remove_dir_all(dir);
            }
            match result {
                Ok(_) if shared => {
                    ctrl.export_error.set(None);
                    haptic(Haptic::Notification(HapticNotification::Success));
                    ctrl.show_status_toast(ctrl.lang_untracked().notice_shared_export(fmt));
                }
                Ok(_) => {
                    ctrl.export_error.set(None);
                    ctrl.show_status_toast(ctrl.lang_untracked().notice_share_cancelled());
                }
                Err(_) => {
                    ctrl.export_error
                        .set(Some(ctrl.lang_untracked().notice_share_failed().to_owned()));
                }
            }
        }));
    }

    /// Saves the active export artifact using the platform's native Save File dialog
    /// (macOS `NSSavePanel`, Windows `IFileSaveDialog`, Linux `GtkFileDialog`).
    pub fn save_export_to_file(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            self.export_error
                .set(Some(self.lang_untracked().notice_share_failed().to_owned()));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.ensure_export_ready();
            let content = self.export_content.get_untracked();
            let fmt = self.export_format.get_untracked();
            let dialog_title = self.lang_untracked().dialog_save_title(fmt.label());
            let ctrl = self.clone();
            drop(self.spawn_root(async move {
                let dialog = SaveDialog::new()
                    .title(dialog_title)
                    .file_name(fmt.filename())
                    .filter(FileFilter::new(fmt.label(), [fmt.extension()]));
                match pick_save_path(dialog).await {
                    Ok(Some(path)) => match std::fs::write(&path, content.as_bytes()) {
                        Ok(()) => {
                            tracing::info!(
                                ?fmt,
                                bytes = content.len(),
                                "Exported rules saved to file"
                            );
                            ctrl.export_error.set(None);
                            haptic(Haptic::Notification(HapticNotification::Success));
                            let display_name = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(fmt.filename());
                            ctrl.show_status_toast(
                                ctrl.lang_untracked().notice_saved_file(display_name),
                            );
                        }
                        Err(err) => {
                            tracing::warn!(?fmt, error = %err, "Failed saving exported rules");
                            ctrl.export_error.set(Some(
                                ctrl.lang_untracked()
                                    .notice_file_write_failed(&err.to_string()),
                            ));
                        }
                    },
                    Ok(None) => {}
                    Err(_) => {
                        ctrl.export_error
                            .set(Some(ctrl.lang_untracked().notice_share_failed().to_owned()));
                    }
                }
            }));
        }
    }

    /// Imports a local `.txt`, `.hosts`, or `.conf` rule file via the OS native Open File dialog
    /// (macOS, Windows, Linux, iOS Files, Android Storage Access Framework).
    pub fn import_local_rule_file(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            self.subscriptions_error.set(Some(
                self.lang_untracked()
                    .notice_local_import_native_only()
                    .to_owned(),
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dialog_title = self.lang_untracked().dialog_import_title();
            let ctrl = self.clone();
            drop(self.spawn_root(async move {
                let dialog = OpenDialog::files()
                    .title(dialog_title)
                    .filter(FileFilter::new(
                        "Filter Lists",
                        ["txt", "hosts", "conf", "list"],
                    ));
                match pick_paths(dialog).await {
                    Ok(Some(paths)) => {
                        let Some(path) = paths.into_iter().next() else {
                            return;
                        };
                        let bytes = match std::fs::read(&path) {
                            Ok(b) => b,
                            Err(err) => {
                                ctrl.subscriptions_error.set(Some(
                                    ctrl.lang_untracked()
                                        .notice_file_read_failed(&err.to_string()),
                                ));
                                return;
                            }
                        };
                        let validated = match validate_subscription_payload(None, &bytes) {
                            Ok(text) => text,
                            Err(reason) => {
                                ctrl.subscriptions_error.set(Some(
                                    ctrl.lang_untracked().notice_invalid_filter_file(reason),
                                ));
                                return;
                            }
                        };
                        let file_name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Local Filter List")
                            .to_owned();
                        ctrl.subscriptions_error.set(None);
                        ctrl.add_local_imported_list(&file_name, validated);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        ctrl.subscriptions_error.set(Some(
                            ctrl.lang_untracked()
                                .notice_file_picker_unavailable(&err.to_string()),
                        ));
                    }
                }
            }));
        }
    }

    /// Registers a validated local rule file using basename-only `local://<filename>` metadata
    /// so OS filesystem paths are never stored in persisted state or logs.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn add_local_imported_list(&self, raw_path_or_name: &str, rules_text: String) {
        let (basename, source_uri, description) = build_local_import_metadata(raw_path_or_name);
        let mut rows = self.subscriptions.get_untracked();
        let id = format!(
            "local-{:08x}",
            adshield_proto::fnv1a_64(format!("{basename}\0{source_uri}").as_bytes()) as u32
        );
        if let Some(existing) = rows.iter_mut().find(|r| r.id == id) {
            existing.enabled = true;
            existing.synced_live = true;
        } else {
            rows.push(SubscriptionRow {
                id: id.clone(),
                name: basename.clone(),
                description,
                url: source_uri,
                category_label: "Local".to_owned(),
                enabled: true,
                is_custom: true,
                rule_count: 0,
                synced_live: true,
                synced_via: None,
            });
        }
        if !self.edit_rules(|edit| {
            edit.rows = rows;
            edit.bodies
                .insert(id, SubscriptionPayload::updated(rules_text, None));
        }) {
            return;
        }
        haptic(Haptic::Notification(HapticNotification::Success));
        self.show_status_toast(self.lang_untracked().notice_imported_file(&basename));
    }

    fn is_export_visible(&self) -> bool {
        self.active_tab.get_untracked() == AppTab::Filters
            && self.filter_subtab.get_untracked() == FilterSubTab::Export
    }

    pub(super) fn mark_export_dirty(&self) {
        if self.is_export_visible() {
            self.refresh_export();
        } else {
            self.export_dirty.set(true);
            // Release any previously materialized export payload while the user is away from Export.
            if !self.export_content.get_untracked().is_empty() {
                self.export_content.set(String::new());
            }
        }
    }

    fn refresh_export(&self) {
        let format = self.export_format.get_untracked();
        let upstream_id = self.upstream_id.get_untracked();
        let text = build_export_text(format, &self.resolver.engine(), &upstream_id);
        tracing::debug!(?format, bytes = text.len(), "Generated export artifact");
        self.export_content.set(text);
        self.export_dirty.set(false);
    }

    pub(super) fn edit_rules(&self, change: impl FnOnce(&mut RuleEdit)) -> bool {
        let mut edit = RuleEdit {
            rows: self.subscriptions.get_untracked(),
            user_rules: self.user_rules.get_untracked(),
            bodies: self.fetched_rules.borrow().clone(),
        };
        change(&mut edit);
        if !self.install_rule_edit(edit, false) {
            return false;
        }
        self.push_vpn_config_sync();
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.persist(); // FLM already committed this revision and can replay a refused host save.
        true
    }

    pub(super) fn install_rule_edit(&self, edit: RuleEdit, reset: bool) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        let started = std::time::Instant::now();
        let RuleEdit {
            mut rows,
            user_rules,
            mut bodies,
        } = edit;
        let (engine, counts) = match compile_engine(&rows, &user_rules, &bodies) {
            Ok(result) => result,
            Err(err) => {
                self.subscriptions_error.set(Some(
                    self.lang_untracked().notice_rule_rejected(&err.to_string()),
                ));
                return false;
            }
        };
        for row in &mut rows {
            row.rule_count = counts.get(&row.id).copied().unwrap_or(0);
            row.synced_live = bodies.contains_key(&row.id);
            row.synced_via = bodies.get(&row.id).and_then(|p| p.channel.clone());
        }
        let stored = if reset {
            self.clear_stored_rules()
        } else {
            self.persist_rule_sources(&rows, &user_rules, &mut bodies)
        };
        if let Err(err) = stored {
            tracing::warn!(error = %err, "Failed storing rule revision");
            let message = self.lang_untracked().notice_file_write_failed(&err);
            self.subscriptions_error.set(Some(message.clone()));
            self.show_status_toast(message);
            return false;
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        if !reset
            && (self.subscriptions.with_untracked(|prior| {
                persistence::configured_lists(prior) != persistence::configured_lists(&rows)
            }) || self.user_rules.with_untracked(|prior| *prior != user_rules))
            && !self.save_preferences(&rows, user_rules.clone())
        {
            return false;
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if !reset && let Some(dir) = persistence::mobile_subscription_cache_dir() {
            persistence::prune_subscription_dir(
                &dir,
                &rows.iter().map(|row| row.id.as_str()).collect(),
            );
        }
        self.subscriptions_error.set(None);
        let stats = engine.stats();
        #[cfg(not(target_arch = "wasm32"))]
        tracing::info!(
            dns_rules = stats.total_dns_rules(),
            http_path_rules = stats.http_path_rules,
            cosmetic_rules = stats.cosmetic_rules,
            engine_mem_kb = stats.estimated_memory_bytes / 1024,
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "Filter engine recompiled"
        );
        let engine = Arc::new(engine);
        self.resolver.replace_engine(Arc::clone(&engine));
        *self.fetched_rules.borrow_mut() = bodies;
        self.user_rules.set(user_rules);
        self.subscriptions.set(rows);
        self.engine_stats.set(stats);
        self.mark_export_dirty();
        self.refresh_telemetry();
        if !reset {
            self.push_safari_rules_sync(&engine);
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.sync_desktop_proxy_rules();
            if let Some(desc) = self.stage_desktop_snapshot()
                && let Err(err) = self.control_plane.borrow_mut().reload_snapshot(&desc)
            {
                tracing::warn!(error = %err, "Failed reloading control-plane snapshot");
            }
        }
        true
    }

    /// Compiles active BYOL subscriptions and custom user rules into a full 23-bit
    /// [`HttpRuleIndex`] for the desktop Tier 3 `DesktopProxyServer`.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[must_use]
    pub(super) fn build_desktop_http_rule_index(&self) -> Arc<HttpRuleIndex> {
        let rows = self.subscriptions.get_untracked();
        let fetched = self.fetched_rules.borrow();
        let user_joined = self.user_rules.get_untracked().join("\n");
        let lists = rows.iter().filter(|row| row.enabled).filter_map(|row| {
            fetched
                .get(&row.id)
                .map(|payload| (row.id.as_str(), payload.text.as_str()))
        });
        let user = (!user_joined.trim().is_empty()).then_some(("user-rules", user_joined.as_str()));
        Arc::new(HttpRuleIndex::from_sources(lists.chain(user)))
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn sync_desktop_proxy_rules(&self) {
        let rules = self.build_desktop_http_rule_index();
        let cfg = self.build_service_config();
        self.control_plane.borrow_mut().set_http_rules(rules, &cfg);
    }

    pub(super) fn push_safari_rules_sync(&self, engine: &FilterEngine) {
        if !self.platform.is_ios {
            return;
        }
        // Guard against wiping already-synced Safari Content Blocker rules with `[]` on cold
        // restart if the user has enabled remote subscriptions whose local cache is missing.
        let stats = engine.stats();
        let has_unloaded_enabled_subs = self
            .subscriptions
            .get_untracked()
            .iter()
            .any(|r| r.enabled && !r.synced_live);
        if stats.total_dns_rules() == 0
            && stats.cosmetic_rules == 0
            && stats.http_path_rules == 0
            && has_unloaded_enabled_subs
        {
            return;
        }
        if let Ok(safari_json) = export_safari_content_blocker_json(engine, SAFARI_MAX_RULES) {
            host_post(
                "safari.syncRules",
                serde_json::json!({ "rulesJson": safari_json }),
            );
        }
    }

    pub(super) fn push_bypass_apps_sync(&self) {
        if !self.platform.is_ios && !self.platform.is_android {
            return;
        }
        #[cfg(target_os = "ios")]
        if self.platform.is_ios {
            return;
        } // iOS does not support per-app bypass for personal tunnels.
        let apps = self.bypassed_apps.get_untracked();
        if self.platform.is_android {
            let _ = crate::mobile_platform::android_update_vpn_bypass(&apps);
        }
        host_post("vpn.setBypassApps", serde_json::json!({ "packages": apps }));
    }

    /// Pushes updated resolver configuration, user rules, and active subscription payloads
    /// over NSH's host channel so iOS `PacketTunnelProvider` and Android `AdShieldVpnService`
    /// hot-reload rules without tearing down the VPN tunnel.
    pub(super) fn push_vpn_config_sync(&self) {
        self.sync_vpn_config(false);
    }

    pub(super) fn sync_vpn_config(&self, update_on_demand: bool) {
        // Only mobile shells host a PacketTunnel/VpnService bridge; desktop uses the in-process
        // proxy directly, so skip cloning & serializing multi-MB rule payloads on desktop/web.
        if !self.platform.is_ios && !self.platform.is_android {
            return;
        }
        let rows = self.subscriptions.get_untracked();
        let active_list_ids: Vec<String> = rows
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.id.clone())
            .collect();
        let fetched = self.fetched_rules.borrow();
        let mut subscriptions = BTreeMap::new();
        for row in rows.iter().filter(|r| r.enabled) {
            if let Some(payload) = fetched.get(&row.id) {
                subscriptions.insert(row.id.clone(), payload.text.as_ref().clone());
            }
        }
        drop(fetched);

        let upstream_id = self.upstream_id.get_untracked();
        let custom_sdns_stamp = self.custom_sdns_stamp.get_untracked();
        let config = serde_json::json!({
            "protection_enabled": self.requested_protection(),
            "block_mode": self.block_mode.get_untracked(),
            "cname_uncloaking": self.cname_uncloaking.get_untracked(),
            "cache_enabled": self.cache_enabled.get_untracked(),
            // Headless iOS PacketTunnelProvider runs in compact no-log mode and never retains domains.
            "query_logging_enabled": !self.platform.is_ios && self.query_logging_enabled.get_untracked(),
            "upstream_id": upstream_id,
            "custom_sdns_stamp": custom_sdns_stamp,
            "silent_background": self.background_silent_mode.get_untracked(),
            "update_on_demand": update_on_demand,
            "show_status_notification": self.show_status_notification.get_untracked(),
        });
        let user_rules = self.user_rules.get_untracked().join("\n");

        if self.platform.is_android {
            crate::mobile_platform::android_persist_vpn_fallback_state(
                &upstream_id,
                custom_sdns_stamp.as_deref(),
                self.block_mode.get_untracked(),
                self.cname_uncloaking.get_untracked(),
                self.cache_enabled.get_untracked(),
                &self.user_rules.get_untracked(),
                &active_list_ids,
            );
            let _ = crate::mobile_platform::android_update_vpn_upstream(
                &upstream_id,
                custom_sdns_stamp.as_deref(),
            );
        }

        host_post(
            "vpn.syncConfig",
            serde_json::json!({
                "config": config,
                "userRules": user_rules,
                "activeListIds": active_list_ids,
                "subscriptions": subscriptions,
            }),
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod export_tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[test]
    fn rule_edits_publish_the_current_generation() {
        use nsh_core::{
            Core, Points,
            element::{Environment, Root},
            geometry::size,
        };

        thread_local! {
            static COMPLETED: Cell<bool> = const { Cell::new(false) };
            static REFUSE_WRITES: Cell<bool> = const { Cell::new(false) };
        }

        struct Preferences;
        impl nsh_core::storage::StorageBackend for Preferences {
            fn load(&self) -> Result<BTreeMap<String, String>, String> {
                Ok(BTreeMap::new())
            }
            fn write(&self, _: nsh_core::storage::StorageChange) -> Result<(), String> {
                if REFUSE_WRITES.get() {
                    Err("read-only test store".into())
                } else {
                    Ok(())
                }
            }
        }
        #[nsh_core::prelude::component]
        fn RuleEditProbe() -> impl nsh_core::prelude::IntoElement {
            let mut ctrl = AppController::init();
            let backend = ctrl.control_plane.clone();
            let published_count = || backend.borrow().status().active_rule_count;
            let store = ctrl.flm.take();
            ctrl.add_local_imported_list("test.txt", "||one.test^".into());
            assert!(ctrl.subscriptions_error.get_untracked().is_some());
            assert_eq!(
                published_count(),
                0,
                "failed edit leaves the active revision"
            );
            assert!(ctrl.subscriptions.get_untracked().is_empty());
            ctrl.persist();
            assert!(
                persistence::load_persisted_state()
                    .custom_subscriptions
                    .is_empty()
            );
            ctrl.flm = store;
            let stored = Storage::get_item(STORAGE_KEY).unwrap();
            let padding =
                nsh_core::storage::QUOTA - STORAGE_KEY.len() - stored.len() - "quota".len();
            Storage::set_item("quota", "x".repeat(padding)).unwrap();
            ctrl.add_local_imported_list("recovered.txt", "||durable.test^".into());
            let mut restarted = persistence::load_persisted_state();
            assert!(restarted.custom_subscriptions.is_empty());
            assert!(
                persistence::recover_rule_preferences(&mut restarted, ctrl.flm.as_deref())
                    .is_some()
            );
            assert_eq!(restarted.custom_subscriptions[0].name, "recovered.txt");
            let cached = persistence::restore_desktop_flm_payloads(
                ctrl.flm.as_ref(),
                &restarted.custom_subscriptions,
            );
            assert_eq!(
                cached.values().next().unwrap().text.as_str(),
                "||durable.test^"
            );
            Storage::remove_item("quota");
            assert!(ctrl.persist());
            assert!(
                ctrl.flm
                    .as_ref()
                    .unwrap()
                    .pending_rule_preferences()
                    .unwrap()
                    .is_none()
            );
            ctrl.privacy_consent_accepted.set(true);
            assert!(ctrl.persist());
            REFUSE_WRITES.set(true);
            ctrl.reset_defaults();
            ctrl.quick_block_domain("after-reset.test");
            let mut restarted = persistence::load_persisted_state();
            assert!(restarted.privacy_consent_accepted);
            assert!(
                persistence::recover_rule_preferences(&mut restarted, ctrl.flm.as_deref())
                    .is_some()
            );
            assert!(!restarted.privacy_consent_accepted);
            assert!(restarted.custom_subscriptions.is_empty());
            assert_eq!(restarted.user_rules.len(), 1);
            REFUSE_WRITES.set(false);
            assert!(ctrl.persist());
            let store = ctrl.flm.take();
            ctrl.reset_defaults();
            assert_eq!(
                published_count(),
                1,
                "failed reset preserves the active rules"
            );
            ctrl.flm = store;
            ctrl.reset_defaults();
            ctrl.add_local_imported_list("test.txt", "||one.test^".into());
            assert_eq!(published_count(), 1, "first import");
            let id = ctrl.subscriptions.get_untracked()[0].id.clone();
            ctrl.toggle_subscription(&id);
            assert_eq!(published_count(), 0, "disable");
            ctrl.toggle_subscription(&id);
            ctrl.quick_block_domain("two.test");
            assert_eq!(published_count(), 2, "user rule");
            ctrl.remove_custom_subscription(&id);
            assert_eq!(published_count(), 1, "delete");
            ctrl.trigger_toast_action();
            assert_eq!(published_count(), 2, "undo");
            let url = ctrl.subscriptions.get_untracked()[0].url.clone();
            assert!(
                ctrl.reserve_download(id.clone(), "https://wrong.invalid".into())
                    .is_none()
            );
            let old = ctrl.reserve_download(id.clone(), url.clone()).unwrap();
            let replaced = ctrl.reserve_download(id.clone(), url.clone()).unwrap();
            assert_eq!(
                old.owner.strong_count(),
                0,
                "newer request supersedes the old one"
            );
            ctrl.remove_custom_subscription(&id);
            ctrl.trigger_toast_action();
            let current = ctrl.reserve_download(id, url).unwrap();
            let stale = SyncedSubscription {
                text: "||stale.test^".into(),
                channel: String::new(),
                is_accelerated: false,
            };
            assert_eq!(
                ctrl.apply_download_replies(vec![(replaced, Some(stale))]),
                Some((0, 0, 0))
            );
            assert_eq!(
                ctrl.fetched_rules.borrow()[&current.id].text.as_str(),
                "||one.test^"
            );
            assert_eq!(published_count(), 2);
            ctrl.reset_defaults();
            assert_eq!(
                current.owner.strong_count(),
                0,
                "reset invalidates pending publication"
            );
            assert_eq!(published_count(), 0, "reset");
            COMPLETED.set(true);
            nsh_core::prelude::view()
        }

        let window = size(Points(1040.0), Points(720.0));
        let mut core = Core::new(crate::app_tests::TestTextEngine::Intrinsic, window);
        core.set_storage(Some(Arc::new(Preferences)));
        core.set_environment(Environment {
            os: nsh_core::platform::Os::MacOs,
            window,
            ..Default::default()
        });
        core.mount_root(&Root::of::<RuleEditProbe>());
        core.commit().expect("exercise rule edits");
        assert!(
            COMPLETED.get(),
            "the rule edit assertions must finish inside the mounted component"
        );
    }

    #[test]
    fn large_attachments_keep_every_byte_and_isolate_concurrent_shares() {
        let text: String = (0..40_000)
            .map(|i| format!("||ad{i}.long-test.example.invalid^\n"))
            .collect();
        assert_eq!(text.len(), 1_468_890);
        let cache = std::env::temp_dir();
        let first = write_share_attachment(&cache, ExportFormat::DnsRules, &text).unwrap();
        let second = write_share_attachment(&cache, ExportFormat::DnsRules, "例外\n").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read(&first).unwrap(), text.as_bytes());
        assert_eq!(std::fs::read(&second).unwrap(), "例外\n".as_bytes());
        assert!(write_share_attachment(&first, ExportFormat::DnsRules, "").is_err());
        for path in [first, second] {
            assert_eq!(path.file_name().unwrap(), "adshield-dns-rules.txt");
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }
}
