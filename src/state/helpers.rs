//! Pure state parsing, URL validation, subscription fetching, rule compilation, and export helpers.

use super::*;

/// Parses a persisted JSON snapshot, prunes all legacy built-in preset IDs and empty-URL
/// rows (pure BYOL migration), preserves user-added `https://` URL sources, `local://`
/// imported files, and `user_rules`, migrates unknown upstreams to `cloudflare-doh`, and
/// enforces explicit privacy consent before allowing protection to start active.
#[must_use]
pub fn parse_persisted_state(raw: &str) -> PersistedState {
    let Ok(mut state) = serde_json::from_str::<PersistedState>(raw) else {
        return PersistedState::default();
    };

    // Pure BYOL migration: remove any legacy built-in preset references and empty-URL rows.
    state.enabled_presets.clear();
    state.known_presets.clear();
    state
        .custom_subscriptions
        .retain(|sub| !sub.url.trim().is_empty());

    if upstream_preset_by_id(&state.upstream_id).is_none() {
        state.upstream_id = UPSTREAM_PRESETS[0].id.to_owned();
    }

    if !state.privacy_consent_accepted {
        state.protection_enabled = false;
    }
    if !state.https_mitm_consent_accepted {
        state.https_mitm_enabled = false;
    }

    state
}

/// Formats a concise human-readable summary of a validated `sdns://` DNS Stamp for confirmation modals.
#[must_use]
pub fn summarize_dns_stamp(stamp: &adshield_dns::DnsStamp) -> String {
    match stamp {
        adshield_dns::DnsStamp::Doh { hostname, path, .. } => {
            if path.is_empty() || path == "/dns-query" {
                format!("DoH · {hostname}")
            } else {
                format!("DoH · {hostname}{path}")
            }
        }
        adshield_dns::DnsStamp::Dot { hostname, .. } => format!("DoT · {hostname}"),
        adshield_dns::DnsStamp::Doq { hostname, .. } => format!("DoQ · {hostname}"),
        adshield_dns::DnsStamp::Dnscrypt {
            provider_name,
            addr,
            ..
        } => format!("DNSCrypt · {provider_name} ({addr})"),
        adshield_dns::DnsStamp::Plain { addr, .. } => format!("Plain DNS · {addr}"),
        adshield_dns::DnsStamp::OdohTarget { hostname, .. } => format!("ODoH · {hostname}"),
        adshield_dns::DnsStamp::DnscryptRelay { addr } => format!("DNSCrypt Relay · {addr}"),
        adshield_dns::DnsStamp::OdohRelay { hostname, .. } => format!("ODoH Relay · {hostname}"),
    }
}

/// Selects the default encrypted upstream DNS preset for the active UI language/locale.
///
/// Simplified Chinese (`zh-CN` / `Lang::ZhHans`) defaults to `alidns-doh` (`223.5.5.5` over HTTPS)
/// for fast, reliable direct connections in Mainland China; all other locales default to
/// `cloudflare-doh` (`1.1.1.1` over HTTPS). Users can switch to any preset at any time.
#[must_use]
pub fn default_upstream_id_for_lang(lang: Lang) -> &'static str {
    match lang {
        Lang::ZhHans => "alidns-doh",
        Lang::En | Lang::ZhHant | Lang::Ja | Lang::Ko => UPSTREAM_PRESETS[0].id,
    }
}

pub(super) fn default_upstream_id_for_locale() -> &'static str {
    default_upstream_id_for_lang(AppLanguage::System.resolve())
}

pub(super) fn load_persisted_state() -> PersistedState {
    Storage::get_item(STORAGE_KEY)
        .map(|raw| parse_persisted_state(&raw))
        .unwrap_or_else(|| PersistedState {
            upstream_id: default_upstream_id_for_locale().to_owned(),
            ..PersistedState::default()
        })
}

pub(super) fn detect_platform() -> PlatformSummary {
    match try_os().unwrap_or(Os::Ios) {
        Os::Ios => PlatformSummary {
            os: Os::Ios,
            os_badge: "iOS",
            tunnel_mode: "NEPacketTunnelProvider + Safari Blocker",
            detail: "Local VPN DNS firewall (<15 MiB budget) + Safari Content Blocker JSON + encrypted .mobileconfig DNS profile.",
            is_ios: true,
            is_android: false,
            is_desktop: false,
            is_web: false,
        },
        Os::Android => PlatformSummary {
            os: Os::Android,
            os_badge: "Android",
            tunnel_mode: "VpnService Local TUN (Non-Root)",
            detail: "System-wide IPv4/IPv6 TUN DNS interception across all apps with per-app split-tunnel bypass.",
            is_ios: false,
            is_android: true,
            is_desktop: false,
            is_web: false,
        },
        Os::MacOs => PlatformSummary {
            os: Os::MacOs,
            os_badge: "macOS",
            tunnel_mode: "Native macOS Shield + System Tray",
            detail: "AppKit desktop app with Menu Bar tray, global hotkey (Cmd+Shift+A), local UDP DNS proxy, and .mobileconfig/Safari exporter.",
            is_ios: false,
            is_android: false,
            is_desktop: true,
            is_web: false,
        },
        Os::Linux => PlatformSummary {
            os: Os::Linux,
            os_badge: "Linux",
            tunnel_mode: "Native Linux Shield + System Tray",
            detail: "GTK desktop app with StatusNotifier tray, global hotkey (Ctrl+Shift+A), local UDP DNS proxy, and XDG autostart.",
            is_ios: false,
            is_android: false,
            is_desktop: true,
            is_web: false,
        },
        Os::Windows => PlatformSummary {
            os: Os::Windows,
            os_badge: "Windows",
            tunnel_mode: "Native Windows Shield + System Tray",
            detail: "Win32 desktop app with notification-area tray, global hotkey (Ctrl+Shift+A), local UDP DNS proxy, and login startup.",
            is_ios: false,
            is_android: false,
            is_desktop: true,
            is_web: false,
        },
        Os::Web => PlatformSummary {
            os: Os::Web,
            os_badge: "Web",
            tunnel_mode: "WebAssembly Filter Engine Studio",
            detail: "In-browser Rust/WASM filter compiler, rule inspector, HTTPS subscription sync, and Safari / Apple .mobileconfig DNS exporter.",
            is_ios: false,
            is_android: false,
            is_desktop: false,
            is_web: true,
        },
    }
}

/// Decodes simple URL percent-escapes (`%XX`) and `+` spaces in deep-link query parameters.
#[must_use]
pub fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn build_subscription_rows(
    custom_subs: &[CustomSubscription],
    counts: &BTreeMap<String, usize>,
    fetched: &BTreeMap<String, String>,
    synced_channels: &BTreeMap<String, String>,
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
                rule_count: counts.get(&custom.id).copied().unwrap_or(0),
                synced_live: fetched.contains_key(&custom.id),
                synced_via: synced_channels.get(&custom.id).cloned(),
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

pub(super) struct SyncedSubscription {
    pub(super) text: String,
    pub(super) channel: String,
    pub(super) is_accelerated: bool,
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

pub(super) async fn fetch_subscription_smart(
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
                if track_in_ranker {
                    ranker.borrow_mut().record_success(&c0.channel, latency_ms);
                }
                return Some(SyncedSubscription {
                    text,
                    channel: c0.channel.clone(),
                    is_accelerated: c0.is_accelerated,
                });
            }
            Some(Err(reason)) => {
                tracing::warn!(
                    list_id,
                    channel = %c0.channel,
                    host = redact_url_host(&c0.url),
                    reason = %reason,
                    "Rejected remote subscription candidate"
                );
                if track_in_ranker {
                    ranker.borrow_mut().record_failure(&c0.channel);
                }
                next_idx = 1;
            }
            None => {
                let mut fut1 = std::pin::pin!(fetch_validated_candidate(c1));
                let race_outcome = tokio::select! {
                    res0 = &mut fut0 => (true, res0),
                    res1 = &mut fut1 => (false, res1),
                };
                match race_outcome {
                    (true, Ok((text, latency_ms))) => {
                        if track_in_ranker {
                            ranker.borrow_mut().record_success(&c0.channel, latency_ms);
                        }
                        return Some(SyncedSubscription {
                            text,
                            channel: c0.channel.clone(),
                            is_accelerated: c0.is_accelerated,
                        });
                    }
                    (false, Ok((text, latency_ms))) => {
                        if track_in_ranker {
                            ranker.borrow_mut().record_success(&c1.channel, latency_ms);
                        }
                        return Some(SyncedSubscription {
                            text,
                            channel: c1.channel.clone(),
                            is_accelerated: c1.is_accelerated,
                        });
                    }
                    (true, Err(reason0)) => {
                        tracing::warn!(
                            list_id,
                            channel = %c0.channel,
                            host = redact_url_host(&c0.url),
                            reason = %reason0,
                            "Rejected remote subscription candidate"
                        );
                        if track_in_ranker {
                            ranker.borrow_mut().record_failure(&c0.channel);
                        }
                        match fut1.await {
                            Ok((text, latency_ms)) => {
                                if track_in_ranker {
                                    ranker.borrow_mut().record_success(&c1.channel, latency_ms);
                                }
                                return Some(SyncedSubscription {
                                    text,
                                    channel: c1.channel.clone(),
                                    is_accelerated: c1.is_accelerated,
                                });
                            }
                            Err(reason1) => {
                                tracing::warn!(
                                    list_id,
                                    channel = %c1.channel,
                                    host = redact_url_host(&c1.url),
                                    reason = %reason1,
                                    "Rejected remote subscription candidate"
                                );
                                if track_in_ranker {
                                    ranker.borrow_mut().record_failure(&c1.channel);
                                }
                                next_idx = 2;
                            }
                        }
                    }
                    (false, Err(reason1)) => {
                        tracing::warn!(
                            list_id,
                            channel = %c1.channel,
                            host = redact_url_host(&c1.url),
                            reason = %reason1,
                            "Rejected remote subscription candidate"
                        );
                        if track_in_ranker {
                            ranker.borrow_mut().record_failure(&c1.channel);
                        }
                        match fut0.await {
                            Ok((text, latency_ms)) => {
                                if track_in_ranker {
                                    ranker.borrow_mut().record_success(&c0.channel, latency_ms);
                                }
                                return Some(SyncedSubscription {
                                    text,
                                    channel: c0.channel.clone(),
                                    is_accelerated: c0.is_accelerated,
                                });
                            }
                            Err(reason0) => {
                                tracing::warn!(
                                    list_id,
                                    channel = %c0.channel,
                                    host = redact_url_host(&c0.url),
                                    reason = %reason0,
                                    "Rejected remote subscription candidate"
                                );
                                if track_in_ranker {
                                    ranker.borrow_mut().record_failure(&c0.channel);
                                }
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
                if track_in_ranker {
                    ranker
                        .borrow_mut()
                        .record_success(&candidate.channel, latency_ms);
                }
                return Some(SyncedSubscription {
                    text,
                    channel: candidate.channel.clone(),
                    is_accelerated: candidate.is_accelerated,
                });
            }
            Err(reason) => {
                tracing::warn!(
                    list_id,
                    channel = %candidate.channel,
                    host = redact_url_host(&candidate.url),
                    reason = %reason,
                    "Rejected remote subscription candidate"
                );
                if track_in_ranker {
                    ranker.borrow_mut().record_failure(&candidate.channel);
                }
            }
        }
    }

    None
}

/// Returns the live-synced or locally imported rule payload for subscription `list_id`.
///
/// AdShield ships zero built-in blocklist rules; every subscription derives rules strictly from
/// its fetched HTTPS payload or imported local file.
pub(super) fn effective_subscription_source<'a>(
    list_id: &str,
    fetched: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    fetched.get(list_id).map(String::as_str)
}

pub(super) fn compile_engine(
    subscriptions: &[SubscriptionRow],
    user_rules: &[String],
    fetched: &BTreeMap<String, String>,
) -> Result<(FilterEngine, BTreeMap<String, usize>), adshield_filter::FilterError> {
    let mut builder = FilterEngineBuilder::new();
    let mut per_list_counts = BTreeMap::new();

    for sub in subscriptions {
        let dns_rules = match effective_subscription_source(&sub.id, fetched) {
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

pub(super) fn build_export_text(format: ExportFormat, engine: &FilterEngine, upstream_id: &str) -> String {
    match format {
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

fn collect_bootstrap_ips(preset: &adshield_dns::UpstreamPreset) -> Vec<String> {
    let mut ips = vec![preset.bootstrap_ipv4.to_string()];
    if let Some(v6) = preset.bootstrap_ipv6 {
        ips.push(v6.to_string());
    }
    ips
}

pub(super) fn take_conflicting_user_rules(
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

pub(super) fn status_toast_duration_ms(message: &str) -> u64 {
    let chars = message.chars().count() as u64;
    (3000 + chars.saturating_sub(24) * 45).clamp(3000, 5000)
}

pub(super) fn clear_error_on_edit(input: Signal<String>, err: Signal<Option<String>>) {
    let prev = RefCell::new(input.get_untracked());
    effect(move || {
        let next = input.get();
        let mut guard = prev.borrow_mut();
        if *guard != next {
            *guard = next;
            if err.get_untracked().is_some() {
                err.set(None);
            }
        }
    });
}

pub(super) fn fnv1a_64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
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

/// Returns `true` only on desktop builds explicitly compiled with the `desktop-updater` feature
/// AND packaged with an `nsh-updater.json` manifest alongside the binary.
/// Always returns `false` on iOS, Android, Web, and App Store / default builds.
#[must_use]
pub fn has_packaged_updater() -> bool {
    #[cfg(all(
        feature = "desktop-updater",
        not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
    ))]
    {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let Some(dir) = exe.parent() else {
            return false;
        };
        [
            dir.join("nsh/assets/nsh-updater.json"),
            dir.join("assets/nsh-updater.json"),
            dir.join("../Resources/nsh/assets/nsh-updater.json"),
            dir.join("../Resources/assets/nsh-updater.json"),
            dir.join("../Resources/nsh-updater.json"),
        ]
        .into_iter()
        .any(|p| p.is_file())
    }
    #[cfg(not(all(
        feature = "desktop-updater",
        not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
    )))]
    {
        false
    }
}

#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
async fn fetch_text_url(url: &str) -> Result<String, String> {
    let resp = match tokio::time::timeout(Duration::from_secs(10), fetch(url)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return Err("network request failed".to_owned()),
        Err(_) => return Err("request timed out".to_owned()),
    };

    if !resp.ok() {
        return Err("non-2xx HTTP response".to_owned());
    }
    String::from_utf8(resp.body).map_err(|_| "invalid UTF-8 response".to_owned())
}

#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
pub(super) async fn fetch_latest_github_release() -> Result<(String, String), String> {
    // Always fetch release metadata directly from GitHub without third-party mirrors.
    let urls = [GITHUB_LATEST_MANIFEST_URL, GITHUB_LATEST_API_URL];

    let mut last_err = String::from("no reachable update endpoint");
    for url in urls {
        match fetch_text_url(url).await {
            Ok(body) => {
                if let Some(parsed) = parse_github_release_version(&body) {
                    return Ok(parsed);
                }
                last_err = "invalid release metadata".to_owned();
            }
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Parses either an NSH `latest.json` manifest (`{"version":"0.0.2"}`) or a GitHub Releases API
/// response (`{"tag_name":"v0.0.2","html_url":"https://github.com/xxww0098/adshield/..."}`)
/// into `(version, release_url)`, rejecting any `html_url` outside the official repository.
#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
#[must_use]
pub fn parse_github_release_version(body: &str) -> Option<(String, String)> {
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    let raw_ver = val
        .get("version")
        .or_else(|| val.get("tag_name"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .trim_start_matches(['v', 'V']);
    parse_semver_key(raw_ver)?;
    let url = match val.get("html_url") {
        Some(raw_url) => {
            let u = raw_url.as_str()?;
            if !u.starts_with(GITHUB_RELEASE_URL_PREFIX) {
                return None;
            }
            u.to_owned()
        }
        None => format!("{GITHUB_RELEASE_URL_PREFIX}releases/tag/v{raw_ver}"),
    };
    Some((raw_ver.to_owned(), url))
}

#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
fn parse_semver_key(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = clean.split('+').next()?;
    let (core, is_stable) = match without_build.split_once('-') {
        Some((c, _)) => (c, false),
        None => (without_build, true),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_stable))
}

/// Returns `true` when `candidate` is strictly newer than `current` under semantic versioning.
#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
#[must_use]
pub fn is_newer_semver(current: &str, candidate: &str) -> bool {
    let Some(cur) = parse_semver_key(current) else {
        return false;
    };
    let Some(cand) = parse_semver_key(candidate) else {
        return false;
    };
    cand > cur
}
