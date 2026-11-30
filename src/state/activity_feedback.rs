//! Window/background visibility, telemetry refresh, toast lifecycle, updater, and mobile status notifications.

use super::*;

pub(super) fn status_toast_duration_ms(message: &str) -> u64 {
    let chars = message.chars().count() as u64;
    (3000 + chars.saturating_sub(24) * 45).clamp(3000, 5000)
}

/// Returns `true` only on desktop builds packaged with an `nsh-updater.json` manifest
/// alongside the binary. Always returns `false` on iOS, Android, Web, and unpackaged/test builds.
#[must_use]
pub fn has_packaged_updater() -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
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
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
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

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
async fn fetch_latest_github_release() -> Result<(String, String), String> {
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
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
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

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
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
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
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

/// Formats the secondary metadata line for an Activity query-log row (`record_type · detail · latency`).
#[must_use]
pub fn format_query_log_detail(entry: &QueryLogEntry, cached_suffix: &str) -> String {
    let detail = if let Some(cname) = &entry.cname_target {
        format!("CNAME → {cname}")
    } else if let Some(rule) = &entry.matched_rule {
        rule.clone()
    } else {
        entry.upstream_label.clone()
    };
    format!(
        "{} · {detail} · {} µs{cached_suffix}",
        entry.record_type, entry.latency_us
    )
}

impl AppController {
    /// Registers the live desktop [`WindowRef`] when the main window content mounts.
    pub fn bind_main_window(&self, win: WindowRef) {
        *self.main_window_ref.borrow_mut() = Some(win);
    }

    /// Clears the cached [`WindowRef`] when the main window unmounts into quiet background mode.
    pub fn unbind_main_window(&self) {
        *self.main_window_ref.borrow_mut() = None;
    }

    /// Reopens (if closed to tray) and focuses the main desktop window, restoring foreground telemetry.
    pub fn show_main_window(&self) {
        if !self.window_open.get_untracked() {
            self.window_open.set(true);
        }
        if let Some(win) = self.main_window_ref.borrow().clone() {
            win.show();
            win.focus();
        }
        self.set_ui_visible(true);
    }

    /// Called when the user closes the desktop window: keeps the Rust blocking core & tray alive
    /// while unmounting the UI tree and releasing transient UI buffers.
    pub fn enter_window_closed_background(&self) {
        self.window_open.set(false);
        self.unbind_main_window();
        self.set_ui_visible(false);
    }

    /// Transitions between foreground UI mode and quiet background core mode.
    ///
    /// When backgrounded (window closed, minimized, hidden, or mobile `Lifecycle::Background`):
    /// - Cancels UI toast timers (0 Hz idle wakeups)
    /// - Drops UI-cloned query logs, top-blocked lists, and export text caches
    /// - Prunes expired DNS cache entries while keeping the blocking proxy/resolver at full speed
    pub fn set_ui_visible(&self, visible: bool) {
        if self.ui_visible.get_untracked() == visible {
            return;
        }
        self.ui_visible.set(visible);

        if !visible {
            self.stop_toast_timer();
            self.stop_battery_recheck_timer();
            if self.active_toast.get_untracked().is_some_and(|t| t.exiting) {
                self.stop_toast_exit_timer();
                self.active_toast.set(None);
                self.toast_hovered.set(false);
                self.toast_focused.set(false);
            }
            if !self.logs.get_untracked().is_empty() {
                self.logs.set(Vec::new());
            }
            if !self.top_blocked.get_untracked().is_empty() {
                self.top_blocked.set(Vec::new());
            }
            if !self.export_content.get_untracked().is_empty() {
                self.export_content.set(String::new());
                self.export_dirty.set(true);
            }
            let pruned = self.resolver.prune_expired_cache();
            let blocked = self.resolver.traffic_stats().blocked_queries;
            if self.tray_blocked_queries.get_untracked() != blocked {
                self.tray_blocked_queries.set(blocked);
            }
            tracing::info!(
                window_open = self.window_open.get_untracked(),
                pruned_cache_entries = pruned,
                "Entered quiet background mode; keeping core filter engine active"
            );
        } else {
            self.refresh_ios_vpn_status();
            self.refresh_proxy_ownership();
            tracing::info!("Returned to foreground mode; synchronizing UI telemetry");
            if self.active_toast.get_untracked().is_some_and(|t| t.exiting) {
                self.stop_toast_exit_timer();
                self.active_toast.set(None);
                self.toast_hovered.set(false);
                self.toast_focused.set(false);
            }
            self.refresh_telemetry();
            self.ensure_toast_timer();
        }
    }

    /// Lightweight background telemetry tick: zero query-log cloning, zero UI redraws.
    /// Only syncs the coalesced tray blocked counter and checks for upstream DNS error bursts.
    pub fn refresh_background_tick(&self) {
        let blocked = self.resolver.traffic_stats().blocked_queries;
        if self.tray_blocked_queries.get_untracked() != blocked {
            self.tray_blocked_queries.set(blocked);
        }
        self.check_upstream_error_burst();
        self.sync_mobile_status_notification(false);
    }

    /// Pulls fresh query logs and stats from [`DnsResolver`] into UI signals, tailored to the
    /// currently visible tab to avoid redundant cloning and list diffs.
    pub fn refresh_telemetry(&self) {
        let traffic = self.resolver.traffic_stats();
        if self.tray_blocked_queries.get_untracked() != traffic.blocked_queries {
            self.tray_blocked_queries.set(traffic.blocked_queries);
        }
        self.check_upstream_error_burst();
        self.sync_mobile_status_notification(false);

        if !self.ui_visible.get_untracked() {
            return;
        }

        if self.traffic_stats.get_untracked() != traffic {
            self.traffic_stats.set(traffic);
        }
        self.record_telemetry_wave_sample(traffic);
        let cache = self.resolver.cache_stats();
        if self.cache_stats.get_untracked() != cache {
            self.cache_stats.set(cache);
        }

        match self.active_tab.get_untracked() {
            AppTab::Activity => {
                self.logs.set(self.resolver.recent_logs(120));
                self.top_blocked.set(self.resolver.top_blocked_domains(5));
            }
            AppTab::Protection => {
                // Wide Bento Home card only displays up to 8 recent rows; avoid cloning 120.
                self.logs.set(self.resolver.recent_logs(8));
            }
            AppTab::Filters | AppTab::Settings => {}
        }
    }

    fn record_telemetry_wave_sample(&self, traffic: TrafficStats) {
        let prev = self.last_wave_traffic.get();
        if traffic.total_queries < prev.total_queries {
            self.last_wave_traffic.set(traffic);
            self.last_wave_bucket_at.set(None);
            self.telemetry_wave.set(TelemetryWaveHistory::default());
            return;
        }
        let d_blocked = traffic.blocked_queries.saturating_sub(prev.blocked_queries);
        let d_allowed = traffic.allowed_queries.saturating_sub(prev.allowed_queries);
        if d_blocked == 0 && d_allowed == 0 {
            return;
        }
        self.last_wave_traffic.set(traffic);
        let current_ts = now();
        let elapsed_ms = self.last_wave_bucket_at.get().map_or(u64::MAX, |prev_ts| {
            u64::try_from(current_ts.saturating_duration_since(prev_ts).as_millis())
                .unwrap_or(u64::MAX)
        });

        let mut history = self.telemetry_wave.get_untracked();
        let active_total = history.buckets[TELEMETRY_WAVE_BUCKETS - 1].total();
        let start_new = !history.has_activity() || elapsed_ms >= 1200 || active_total >= 8;
        if start_new {
            self.last_wave_bucket_at.set(Some(current_ts));
        }
        history.record_delta(d_blocked, d_allowed, start_new);
        self.telemetry_wave.set(history);
    }

    fn check_upstream_error_burst(&self) {
        let last_seen = self.last_dns_error_notified.get();
        if let Some((err_id, _domain)) = self.resolver.check_error_burst_since(last_seen, 12, 3) {
            self.last_dns_error_notified.set(err_id);
            tracing::warn!(error_id = err_id, "Upstream DNS error burst detected");
            let lang = self.lang_untracked();
            let body = lang.notif_upstream_error_body();
            self.send_os_notification_if_backgrounded(
                "upstream.error",
                lang.notif_upstream_error_title(),
                body,
            );
        }
    }

    /// Returns filtered query log entries honoring `log_filter` and `log_search`.
    #[must_use]
    pub fn filtered_logs(&self) -> Vec<QueryLogEntry> {
        let filter = self.log_filter.get();
        let search = self.log_search.get().trim().to_ascii_lowercase();
        self.logs
            .get()
            .into_iter()
            .filter(|entry| match filter {
                LogFilter::All => true,
                LogFilter::Blocked => entry.outcome.is_blocked(),
                LogFilter::Allowed => !entry.outcome.is_blocked(),
            })
            .filter(|entry| {
                search.is_empty()
                    || entry.domain.contains(&search)
                    || entry
                        .matched_rule
                        .as_deref()
                        .is_some_and(|r| r.to_ascii_lowercase().contains(&search))
            })
            .collect()
    }

    // -------------------------------------------------------------------------
    // Toast Lifecycle & Undo
    // -------------------------------------------------------------------------

    /// Shows a short Status toast (3–5s depending on length, sheen on enter).
    pub fn show_status_toast(&self, message: impl Into<String>) {
        let msg = message.into();
        let dur = status_toast_duration_ms(&msg);
        self.set_toast(msg, ToastKind::Status, dur, true);
    }

    /// Shows an Action toast (stays >= 5s with countdown ring, no sheen on enter).
    pub fn show_action_toast(
        &self,
        message: impl Into<String>,
        action_label: impl Into<String>,
        action: ToastActionKind,
    ) {
        self.set_toast(
            message.into(),
            ToastKind::Action {
                action_label: action_label.into(),
                action,
            },
            5500,
            false,
        );
    }

    /// Shows an in-progress toast and returns its ID for later `morph_toast`.
    pub fn show_progress_toast(&self, message: impl Into<String>) -> u64 {
        self.set_toast(message.into(), ToastKind::Progress, 0, false)
    }

    fn set_toast(
        &self,
        message: String,
        kind: ToastKind,
        duration_ms: u64,
        play_sheen: bool,
    ) -> u64 {
        self.stop_toast_timer();
        self.stop_toast_exit_timer();
        let id = self.toast_seq.get().wrapping_add(1);
        self.toast_seq.set(id);
        self.toast_hovered.set(false);
        self.toast_focused.set(false);
        self.last_toast_tick.set(Some(now()));
        self.active_toast.set(Some(ToastItem {
            id,
            content_rev: 0,
            message,
            kind,
            duration_ms,
            remaining_ms: duration_ms,
            exiting: false,
            play_sheen,
        }));
        self.ensure_toast_timer();
        id
    }

    /// Morphs an existing toast in place (e.g., Progress -> Result, Action -> Restored).
    pub fn morph_toast(
        &self,
        id: u64,
        message: String,
        kind: ToastKind,
        duration_ms: u64,
        play_sheen: bool,
    ) {
        let Some(mut current) = self.active_toast.get_untracked() else {
            self.set_toast(message, kind, duration_ms, play_sheen);
            return;
        };
        if current.id != id || current.exiting {
            self.set_toast(message, kind, duration_ms, play_sheen);
            return;
        }
        self.stop_toast_timer();
        self.stop_toast_exit_timer();
        current.content_rev = current.content_rev.wrapping_add(1);
        current.message = message;
        current.kind = kind;
        current.duration_ms = duration_ms;
        current.remaining_ms = duration_ms;
        current.play_sheen = play_sheen;
        self.last_toast_tick.set(Some(now()));
        self.active_toast.set(Some(current));
        self.ensure_toast_timer();
    }

    /// Triggers the action button inside the currently visible Action toast.
    pub fn trigger_toast_action(&self) {
        let Some(current) = self.active_toast.get_untracked() else {
            return;
        };
        let ToastKind::Action { action, .. } = current.kind else {
            return;
        };
        let id = current.id;
        let lang = self.lang_untracked();
        match action {
            ToastActionKind::UndoRemoveUserRule { rule, index } => {
                let mut rules = self.user_rules.get_untracked();
                if !rules.contains(&rule) {
                    let pos = index.min(rules.len());
                    rules.insert(pos, rule);
                    self.user_rules.set(rules);
                    self.recompile_and_persist();
                }
                self.morph_toast(
                    id,
                    lang.toast_rule_restored().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::UndoRemoveCustomSub {
                row,
                rules_text,
                channel,
                index,
            } => {
                let mut rows = self.subscriptions.get_untracked();
                if !rows.iter().any(|r| r.id == row.id) {
                    let row_id = row.id.clone();
                    let pos = index.min(rows.len());
                    rows.insert(pos, row);
                    if let Some(txt) = rules_text.as_ref() {
                        self.fetched_rules
                            .borrow_mut()
                            .insert(row_id.clone(), txt.clone());
                    }
                    if let Some(ch) = channel.as_ref() {
                        self.synced_channels
                            .borrow_mut()
                            .insert(row_id.clone(), ch.clone());
                    }
                    self.subscriptions.set(rows);
                    self.recompile_and_persist();
                    if let Some(txt) = rules_text
                        && let Some(restored) = self
                            .subscriptions
                            .get_untracked()
                            .iter()
                            .find(|r| r.id == row_id)
                    {
                        self.persist_subscription_body(restored, &txt, channel.as_deref());
                    }
                }
                self.morph_toast(
                    id,
                    lang.toast_sub_restored().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::UndoRemoveBypassApp { pkg, index } => {
                let mut apps = self.bypassed_apps.get_untracked();
                if !apps.contains(&pkg) {
                    let pos = index.min(apps.len());
                    apps.insert(pos, pkg);
                    self.bypassed_apps.set(apps);
                    self.persist();
                    self.push_bypass_apps_sync();
                }
                self.morph_toast(
                    id,
                    lang.toast_bypass_restored().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::UndoQuickRule {
                domain,
                added_rule,
                removed_rules,
            } => {
                let mut rules = self.user_rules.get_untracked();
                rules.retain(|r| r != &added_rule);
                for (pos, prev_rule) in removed_rules {
                    if !rules.contains(&prev_rule) {
                        let insert_at = pos.min(rules.len());
                        rules.insert(insert_at, prev_rule);
                    }
                }
                self.user_rules.set(rules);
                self.recompile_and_persist();
                self.sync_last_inspection_after_rule_change(&domain);
                self.morph_toast(
                    id,
                    lang.toast_changes_reverted().to_owned(),
                    ToastKind::Restored,
                    1500,
                    true,
                );
            }
            ToastActionKind::RefreshSubscriptions => {
                self.dismiss_toast_by_id(id);
                self.refresh_subscriptions();
            }
            ToastActionKind::RetryVpnEnable => {
                self.dismiss_toast_by_id(id);
                if !self.protection_enabled.get_untracked() {
                    self.toggle_protection();
                } else {
                    self.push_vpn_config_sync();
                }
            }
            ToastActionKind::OpenFilters => {
                self.dismiss_toast_by_id(id);
                self.active_tab.set(AppTab::Filters);
                self.filter_subtab.set(FilterSubTab::Subscriptions);
            }
            ToastActionKind::OpenActivity => {
                self.dismiss_toast_by_id(id);
                self.active_tab.set(AppTab::Activity);
                self.refresh_telemetry();
            }
            ToastActionKind::OpenUrl(url) => {
                self.dismiss_toast_by_id(id);
                drop(self.spawn_root(async move {
                    let _ = open_url(url).await;
                }));
            }
        }
    }

    /// Opens AdShield's latest GitHub Releases page on desktop and Android.
    /// No-op on iOS and Web builds.
    pub fn open_github_releases(&self) {
        #[cfg(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux",
            target_os = "android"
        ))]
        if self.platform.is_desktop || self.platform.is_android {
            drop(self.spawn_root(async {
                let _ = open_url(GITHUB_RELEASES_URL).await;
            }));
        }
    }

    /// Checks for updates on desktop and Android.
    ///
    /// A packaged desktop build uses the native NSH updater. Otherwise both
    /// platforms read GitHub `latest.json`, then the Releases API. A quiet
    /// Android check runs at startup and only speaks when a newer release
    /// exists. iOS and Web stay a no-op.
    pub fn check_for_updates(&self, quiet: bool) {
        #[cfg(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux",
            target_os = "android"
        ))]
        {
            let android = self.platform.is_android;
            if !self.platform.is_desktop && !android {
                return;
            }
            let lang = self.lang_untracked();

            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            if has_packaged_updater() {
                let options = nsh_core::runtime::UpdatePromptOptions::default()
                    .locale(lang.bcp47_tag())
                    .quiet(quiet);
                drop(self.spawn_root(nsh_core::runtime::prompt_for_update(options)));
                return;
            }

            // Unpackaged desktop startup stays silent. Android startup still asks GitHub.
            if (quiet && !android) || self.checking_updates.get_untracked() {
                return;
            }

            self.checking_updates.set(true);
            let toast_id = if quiet {
                0
            } else {
                self.show_progress_toast(lang.toast_checking_updates())
            };
            let ctrl = self.clone();

            drop(self.spawn_root(async move {
                let result = fetch_latest_github_release().await;
                ctrl.checking_updates.set(false);
                let active_lang = ctrl.lang_untracked();
                match result {
                    Ok((latest_ver, release_url)) if is_newer_semver(APP_VERSION, &latest_ver) => {
                        ctrl.available_update_version.set(Some(latest_ver.clone()));
                        let message = active_lang.fmt_toast_update_available(&latest_ver);
                        let label = active_lang.btn_download_update().to_owned();
                        if quiet {
                            ctrl.show_action_toast(
                                message,
                                label,
                                ToastActionKind::OpenUrl(release_url),
                            );
                        } else {
                            ctrl.morph_toast(
                                toast_id,
                                message,
                                ToastKind::Action {
                                    action_label: label,
                                    action: ToastActionKind::OpenUrl(release_url),
                                },
                                6500,
                                true,
                            );
                        }
                    }
                    Ok(_) => {
                        ctrl.available_update_version.set(None);
                        if !quiet {
                            ctrl.morph_toast(
                                toast_id,
                                active_lang.fmt_toast_up_to_date(APP_VERSION),
                                ToastKind::Status,
                                3500,
                                true,
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "GitHub release check failed");
                        if !quiet {
                            ctrl.morph_toast(
                                toast_id,
                                active_lang.toast_update_check_failed().to_owned(),
                                ToastKind::Action {
                                    action_label: active_lang.btn_github_releases().to_owned(),
                                    action: ToastActionKind::OpenUrl(
                                        GITHUB_RELEASES_URL.to_owned(),
                                    ),
                                },
                                5500,
                                false,
                            );
                        }
                    }
                }
            }));
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux",
            target_os = "android"
        )))]
        {
            let _ = quiet;
        }
    }

    /// Dismisses the active toast with exit motion.
    pub fn dismiss_toast(&self) {
        if let Some(current) = self.active_toast.get_untracked() {
            self.dismiss_toast_by_id(current.id);
        }
    }

    /// Updates pointer-hover pause state on the active toast (desktop/web pointer devices only;
    /// mobile touchscreens never freeze toast auto-dismiss).
    pub fn set_toast_hovered(&self, hovered: bool) {
        if !self.platform.is_desktop && !self.platform.is_web {
            return;
        }
        let was_paused = self.toast_hovered.get_untracked() || self.toast_focused.get_untracked();
        self.toast_hovered.set(hovered);
        self.handle_toast_pause_change(was_paused);
    }

    /// Updates keyboard-focus pause state inside the active toast.
    pub fn set_toast_focused(&self, focused: bool) {
        let was_paused = self.toast_hovered.get_untracked() || self.toast_focused.get_untracked();
        self.toast_focused.set(focused);
        self.handle_toast_pause_change(was_paused);
    }

    fn handle_toast_pause_change(&self, was_paused: bool) {
        let now_paused = self.toast_hovered.get_untracked() || self.toast_focused.get_untracked();
        if now_paused == was_paused {
            return;
        }
        if now_paused {
            // Snapshot remaining time and pause any one-shot Status/Restored timeout while hovered/focused.
            let t_now = now();
            if let Some(prev) = self.last_toast_tick.replace(Some(t_now))
                && let Some(mut current) = self.active_toast.get_untracked()
                && !current.exiting
                && !matches!(current.kind, ToastKind::Action { .. })
                && current.duration_ms > 0
            {
                let elapsed =
                    u64::try_from(t_now.saturating_duration_since(prev).as_millis()).unwrap_or(0);
                current.remaining_ms = current.remaining_ms.saturating_sub(elapsed).max(400);
                self.active_toast.set(Some(current));
                self.stop_toast_timer();
            }
        } else {
            self.last_toast_tick.set(Some(now()));
            self.ensure_toast_timer();
        }
    }

    fn stop_toast_timer(&self) {
        if let Some(timer) = self.toast_timer.borrow_mut().take() {
            timer.cancel();
        }
        self.last_toast_tick.set(None);
    }

    fn stop_toast_exit_timer(&self) {
        if let Some(timer) = self.toast_exit_timer.borrow_mut().take() {
            timer.cancel();
        }
    }

    pub(super) fn stop_battery_recheck_timer(&self) {
        if let Some(timer) = self.battery_recheck_timer.borrow_mut().take() {
            timer.cancel();
        }
    }

    /// Reads Android's live battery-exemption and strict background-restriction states.
    /// A definitive system policy supersedes any previous manual OEM confirmation.
    fn sync_android_battery_signals(&self) -> (Option<bool>, Option<bool>) {
        let bg_restricted = crate::mobile_platform::android_is_background_restricted();
        let os_ok = if bg_restricted == Some(true) {
            Some(false)
        } else {
            crate::mobile_platform::android_is_ignoring_battery_optimizations()
        };
        self.battery_unrestricted.set(os_ok);
        if os_ok == Some(true) || bg_restricted == Some(true) {
            self.battery_setup_visited.set(false);
            if self.battery_unrestricted_confirmed.get_untracked() {
                self.battery_unrestricted_confirmed.set(false);
                self.persist();
            }
        }
        (os_ok, bg_restricted)
    }

    /// Schedules a single short follow-up battery-status check after returning to foreground
    /// because some device power managers commit policy changes asynchronously after leaving Settings.
    fn schedule_android_battery_recheck(&self) {
        if !self.platform.is_android || !self.ui_visible.get_untracked() {
            return;
        }
        self.stop_battery_recheck_timer();
        let ctrl = self.clone();
        let timer = self.set_root_timeout(Duration::from_millis(500), move || {
            let _ = ctrl.battery_recheck_timer.borrow_mut().take();
            if ctrl.ui_visible.get_untracked() {
                let _ = ctrl.sync_android_battery_signals();
            }
        });
        *self.battery_recheck_timer.borrow_mut() = Some(timer);
    }

    fn ensure_toast_timer(&self) {
        let Some(current) = self.active_toast.get_untracked() else {
            self.stop_toast_timer();
            return;
        };
        let needs_timer =
            self.ui_visible.get_untracked() && !current.exiting && current.duration_ms > 0;
        if !needs_timer {
            self.stop_toast_timer();
            return;
        }
        if self.toast_timer.borrow().is_some() {
            return;
        }
        let is_action = matches!(current.kind, ToastKind::Action { .. });
        let paused = self.toast_hovered.get_untracked() || self.toast_focused.get_untracked();
        if !is_action && paused {
            return;
        }
        self.last_toast_tick.set(Some(now()));
        let ctrl = self.clone();
        // Attach timer to the root `App` owner so switching tabs or deleting list rows
        // never cancels the global toast auto-dismiss timer.
        let timer = if is_action {
            // Action toasts animate the circular countdown ring at 10 Hz.
            self.set_root_interval(Duration::from_millis(100), move || {
                ctrl.tick_toast();
            })
        } else {
            // Status / Restored toasts have no countdown ring: use a single low-power one-shot
            // timeout instead of waking the reactive graph at 10 Hz.
            let target_id = current.id;
            let delay_ms = current.remaining_ms.max(1);
            self.set_root_timeout(Duration::from_millis(delay_ms), move || {
                let _ = ctrl.toast_timer.borrow_mut().take();
                ctrl.dismiss_toast_by_id(target_id);
            })
        };
        *self.toast_timer.borrow_mut() = Some(timer);
    }

    pub(super) fn dismiss_toast_by_id(&self, id: u64) {
        let Some(mut current) = self.active_toast.get_untracked() else {
            self.stop_toast_timer();
            self.stop_toast_exit_timer();
            return;
        };
        if current.id != id || current.exiting {
            return;
        }
        self.stop_toast_timer();
        self.stop_toast_exit_timer();
        current.exiting = true;
        self.active_toast.set(Some(current));
        let ctrl = self.clone();
        let exit_ms = if reduce_motion() { 150 } else { 220 };
        let exit_timer = self.set_root_timeout(Duration::from_millis(exit_ms), move || {
            let _ = ctrl.toast_exit_timer.borrow_mut().take();
            if ctrl
                .active_toast
                .get_untracked()
                .is_some_and(|t| t.id == id && t.exiting)
            {
                ctrl.active_toast.set(None);
                ctrl.toast_hovered.set(false);
                ctrl.toast_focused.set(false);
            }
        });
        *self.toast_exit_timer.borrow_mut() = Some(exit_timer);
    }

    fn tick_toast(&self) {
        if !self.ui_visible.get_untracked() {
            self.stop_toast_timer();
            return;
        }
        let t_now = now();
        if self.toast_hovered.get_untracked() || self.toast_focused.get_untracked() {
            self.last_toast_tick.set(Some(t_now));
            return;
        }
        let dt_ms = self
            .last_toast_tick
            .replace(Some(t_now))
            .map_or(100, |prev| {
                let elapsed = u64::try_from(t_now.saturating_duration_since(prev).as_millis())
                    .unwrap_or(u64::MAX);
                elapsed.max(1)
            });
        let Some(mut current) = self.active_toast.get_untracked() else {
            self.stop_toast_timer();
            return;
        };
        if current.exiting || current.duration_ms == 0 {
            self.stop_toast_timer();
            return;
        }
        if current.remaining_ms <= dt_ms {
            self.dismiss_toast_by_id(current.id);
        } else {
            current.remaining_ms -= dt_ms;
            self.active_toast.set(Some(current));
        }
    }

    // -------------------------------------------------------------------------
    // Background OS Notifications
    // -------------------------------------------------------------------------

    pub(super) fn send_os_notification_if_backgrounded(&self, id: &str, title: &str, body: &str) {
        if self.ui_visible.get_untracked() && lifecycle() == Lifecycle::Active {
            return;
        }
        let id = format!("adshield.{id}");
        let title = title.to_owned();
        let body = body.to_owned();
        drop(self.spawn_root(async move {
            let perm = notification_permission().await;
            let allowed = match perm {
                NotificationPermission::Granted => true,
                NotificationPermission::Default => {
                    request_notification_permission().await == NotificationPermission::Granted
                }
                NotificationPermission::Denied | NotificationPermission::Unavailable => false,
            };
            if allowed {
                let _ = show_notification(Notification::new(id, title, body)).await;
            }
        }));
    }

    // -------------------------------------------------------------------------
    // Mobile Persistent Lock-Screen / Notification-Shade Status & Silent Background
    // -------------------------------------------------------------------------

    /// Refreshes OS notification authorization, Android battery-optimization whitelist status,
    /// and Android Private DNS state on mobile startup and whenever returning from System Settings.
    pub fn refresh_mobile_runtime_status(&self) {
        if !self.is_mobile() {
            return;
        }
        if self.platform.is_android {
            let (os_ok, _) = self.sync_android_battery_signals();
            if os_ok != Some(true) {
                self.schedule_android_battery_recheck();
            }
            self.private_dns_host
                .set(crate::mobile_platform::android_is_private_dns_active());
        }
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let perm = notification_permission().await;
            ctrl.notif_permission.set(perm);
            ctrl.sync_mobile_status_notification(false);
        }));
    }

    pub(super) fn build_mobile_status_notif_copy(&self) -> (String, String) {
        let active = self.protection_enabled.get_untracked();
        let lang = self.lang_untracked();
        (
            lang.mobile_status_notif_title(active).to_owned(),
            lang.mobile_status_notif_body(active).to_owned(),
        )
    }

    /// Synchronizes AdShield's optional silent status notification on mobile devices using
    /// privacy-preserving copy (never exposing upstream provider names or live blocked counters
    /// on the lock screen).
    ///
    /// - **Android**: posts a low-importance ongoing notification (`VISIBILITY_SECRET`) or
    ///   updates `AdShieldVpnService`'s foreground notification when the local VPN tunnel runs.
    /// - **iOS**: posts a silent notification on background transitions (or immediately when
    ///   `allow_ios_foreground` is true after explicit user opt-in).
    /// - **Native Host Bridge**: also posts `vpn.updateStatus` so embedded Android
    ///   `AdShieldVpnService` and iOS `AdShieldHostBridge` / `PacketTunnelProvider` stay in sync.
    pub fn sync_mobile_status_notification(&self, allow_ios_foreground: bool) {
        if !self.is_mobile() {
            return;
        }
        let active = self.protection_enabled.get_untracked();
        let show_enabled = self.show_status_notification.get_untracked();
        let silent_bg = self.background_silent_mode.get_untracked();
        let should_show = active && show_enabled;

        let lang = self.lang_untracked();
        let traffic = self.resolver.traffic_stats();
        let (title, body) = self.build_mobile_status_notif_copy();

        let perm_granted = self.notif_permission.get_untracked() == NotificationPermission::Granted;
        let in_background = !self.ui_visible.get_untracked() || lifecycle() != Lifecycle::Active;
        let will_post_os_notif = should_show
            && if self.platform.is_android {
                true
            } else if self.platform.is_ios {
                perm_granted && (in_background || allow_ios_foreground)
            } else {
                false
            };

        let next_sig = MobileStatusNotifSignature {
            should_show,
            silent_bg,
            will_post_os_notif,
            title: title.clone(),
            body: body.clone(),
        };
        let changed = self.last_status_notif_sig.borrow().as_ref() != Some(&next_sig);
        if !changed && !allow_ios_foreground {
            return;
        }
        *self.last_status_notif_sig.borrow_mut() = Some(next_sig);

        host_post(
            "vpn.updateStatus",
            serde_json::json!({
                "active": active,
                "showStatusNotification": show_enabled,
                "silentBackground": silent_bg,
                "title": title,
                "body": body,
                "blockedQueries": traffic.blocked_queries,
                "savedBytes": traffic.estimated_bytes_saved,
                "activeRules": self.engine_stats.get_untracked().total_dns_rules(),
            }),
        );

        if !should_show {
            crate::mobile_platform::clear_android_ongoing_status();
            close_notification("adshield.status");
            return;
        }

        if self.platform.is_android {
            let ch_name = lang.android_status_channel_name();
            let ch_desc = lang.android_status_channel_desc();
            if crate::mobile_platform::show_android_ongoing_status(&title, &body, ch_name, ch_desc)
            {
                return;
            }
            if perm_granted {
                drop(self.spawn_root(async move {
                    let _ = show_notification(
                        Notification::new("adshield.status", title, body).silent(true),
                    )
                    .await;
                }));
            }
            return;
        }

        if self.platform.is_ios && will_post_os_notif {
            drop(self.spawn_root(async move {
                let _ = show_notification(
                    Notification::new("adshield.status", title, body).silent(true),
                )
                .await;
            }));
        }
    }

    /// Reactively classifies the OS mobile notification permission state for Settings badges.
    #[must_use]
    pub fn mobile_notif_permission_status(&self) -> MobileNotifStatusKind {
        match self.notif_permission.get() {
            NotificationPermission::Granted => MobileNotifStatusKind::Ready,
            NotificationPermission::Denied => MobileNotifStatusKind::Denied,
            NotificationPermission::Default | NotificationPermission::Unavailable => {
                MobileNotifStatusKind::Pending
            }
        }
    }

    /// Reactively classifies the combined lock-screen status readiness (permission + toggle).
    #[must_use]
    pub fn lockscreen_notif_guide_status(&self) -> MobileNotifStatusKind {
        match (
            self.notif_permission.get(),
            self.show_status_notification.get(),
        ) {
            (NotificationPermission::Granted, true) => MobileNotifStatusKind::Ready,
            (NotificationPermission::Denied, _) => MobileNotifStatusKind::Denied,
            _ => MobileNotifStatusKind::Pending,
        }
    }

    /// Synchronizes lock-screen status immediately if already granted & enabled, or requests permission.
    pub fn trigger_lockscreen_status_action(&self) {
        if self.notif_permission.get_untracked() == NotificationPermission::Granted
            && self.show_status_notification.get_untracked()
        {
            self.sync_mobile_status_notification(true);
            self.show_status_toast(self.lang_untracked().toast_status_notif_enabled());
        } else {
            self.request_mobile_notification_permission();
        }
    }

    /// Toggles persistent lock-screen / notification-shade status display ("负屏显示").
    pub fn toggle_status_notification(&self) {
        let next = !self.show_status_notification.get_untracked();
        self.show_status_notification.set(next);
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);

        if !next {
            self.sync_mobile_status_notification(false);
            return;
        }

        if !self.is_mobile() {
            return;
        }
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let mut perm = notification_permission().await;
            if perm == NotificationPermission::Default {
                perm = request_notification_permission().await;
            }
            ctrl.notif_permission.set(perm);
            let lang = ctrl.lang_untracked();
            match perm {
                NotificationPermission::Granted => {
                    ctrl.sync_mobile_status_notification(true);
                    ctrl.show_status_toast(lang.toast_status_notif_enabled());
                }
                NotificationPermission::Denied => {
                    ctrl.show_status_toast(lang.toast_notif_permission_denied());
                    if ctrl.platform.is_android {
                        if !crate::mobile_platform::android_open_notification_settings() {
                            let _ = open_app_settings().await;
                        }
                    } else {
                        let _ = open_app_settings().await;
                    }
                }
                NotificationPermission::Default | NotificationPermission::Unavailable => {
                    ctrl.sync_mobile_status_notification(true);
                }
            }
        }));
    }

    /// Toggles mobile silent background keep-alive mode (Android ongoing service / iOS VPN On-Demand).
    pub fn toggle_background_silent_mode(&self) {
        let next = !self.background_silent_mode.get_untracked();
        self.background_silent_mode.set(next);
        self.persist();
        self.sync_vpn_config(true);
        self.sync_mobile_status_notification(false);
        haptic(Haptic::Selection);
    }

    /// Requests OS notification permission in the foreground so lock-screen & notification-shade
    /// live status ("负屏显示") works immediately on Android 13+ and iOS 15+.
    pub fn request_mobile_notification_permission(&self) {
        haptic(Haptic::Selection);
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let current = notification_permission().await;
            let perm = if current == NotificationPermission::Default {
                request_notification_permission().await
            } else {
                current
            };
            ctrl.notif_permission.set(perm);
            let lang = ctrl.lang_untracked();
            match perm {
                NotificationPermission::Granted => {
                    if !ctrl.show_status_notification.get_untracked() {
                        ctrl.show_status_notification.set(true);
                        ctrl.persist();
                    }
                    ctrl.sync_mobile_status_notification(true);
                    ctrl.show_status_toast(lang.toast_status_notif_enabled());
                }
                NotificationPermission::Denied => {
                    ctrl.show_status_toast(lang.toast_notif_permission_denied());
                    if ctrl.platform.is_android {
                        if !crate::mobile_platform::android_open_notification_settings() {
                            let _ = open_app_settings().await;
                        }
                    } else {
                        let _ = open_app_settings().await;
                    }
                }
                NotificationPermission::Default | NotificationPermission::Unavailable => {
                    ctrl.show_status_toast(lang.toast_notif_open_settings_hint());
                    let _ = open_app_settings().await;
                }
            }
        }));
    }

    /// Guides Android users to exempt AdShield from battery optimization (Doze / OEM background killers).
    pub fn request_android_battery_whitelist(&self) {
        haptic(Haptic::Selection);
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let opened = crate::mobile_platform::android_request_ignore_battery_optimizations()
                .await
                || open_app_settings().await.is_ok_and(|ok| ok);
            let (os_ok, bg_restricted) = ctrl.sync_android_battery_signals();
            let lang = ctrl.lang_untracked();
            if os_ok == Some(true) {
                ctrl.show_status_toast(lang.toast_android_battery_enabled());
            } else if bg_restricted == Some(true) {
                ctrl.show_status_toast(lang.toast_android_battery_guide());
            } else {
                // Reopening an OEM policy page can invalidate the previous manual confirmation.
                if opened && ctrl.battery_unrestricted_confirmed.get_untracked() {
                    ctrl.battery_unrestricted_confirmed.set(false);
                    ctrl.persist();
                }
                ctrl.battery_setup_visited.set(true);
                ctrl.schedule_android_battery_recheck();
                ctrl.show_status_toast(if opened {
                    lang.toast_android_battery_oem_confirm_hint()
                } else {
                    lang.toast_android_battery_guide()
                });
            }
        }));
    }

    /// Confirms that the user set AdShield to "Unrestricted" in a device-specific battery settings
    /// screen whose policy is isolated from stock `PowerManager.isIgnoringBatteryOptimizations()`.
    pub fn confirm_android_battery_unrestricted(&self) {
        haptic(Haptic::Selection);
        let (os_ok, bg_restricted) = self.sync_android_battery_signals();
        let lang = self.lang_untracked();
        if bg_restricted == Some(true) {
            self.show_status_toast(lang.toast_android_battery_guide());
            return;
        }
        if os_ok != Some(true) {
            self.battery_unrestricted_confirmed.set(true);
            self.persist();
        }
        self.battery_setup_visited.set(false);
        self.show_status_toast(lang.toast_android_battery_enabled());
    }

    /// Opens the app's native page in Android App Info or iOS Settings so the user can configure
    /// notifications, background refresh, or battery policy in one tap.
    pub fn open_mobile_system_settings(&self) {
        haptic(Haptic::Selection);
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let opened = open_app_settings().await.is_ok_and(|ok| ok);
            if opened && ctrl.platform.is_android {
                let (os_ok, bg_restricted) = ctrl.sync_android_battery_signals();
                if os_ok != Some(true)
                    && bg_restricted != Some(true)
                    && !ctrl.battery_unrestricted_confirmed.get_untracked()
                {
                    ctrl.battery_setup_visited.set(true);
                    ctrl.schedule_android_battery_recheck();
                }
            }
            let lang = ctrl.lang_untracked();
            if !opened {
                ctrl.show_status_toast(lang.toast_mobile_settings_hint(ctrl.platform.is_ios));
            }
        }));
    }

    /// Opens Android Network & Internet settings so users can turn off Strict Private DNS when
    /// it bypasses local VPN DNS ad filtering.
    pub fn open_android_network_settings(&self) {
        haptic(Haptic::Selection);
        let opened = crate::mobile_platform::android_open_network_settings();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            if !opened {
                let _ = open_app_settings().await;
            }
            ctrl.private_dns_host
                .set(crate::mobile_platform::android_is_private_dns_active());
            let lang = ctrl.lang_untracked();
            ctrl.show_status_toast(lang.toast_android_private_dns_hint());
        }));
    }

    /// Folds the Home mobile background guidance card (always reopenable from Settings).
    pub fn dismiss_mobile_background_guide(&self) {
        crate::ui::motion::animate_disclosure_layout();
        self.mobile_guide_dismissed.set(true);
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Reopens the Home mobile background guidance card and navigates to Protection.
    pub fn reopen_mobile_background_guide(&self) {
        self.mobile_guide_dismissed.set(false);
        self.active_tab.set(AppTab::Protection);
        self.persist();
        haptic(Haptic::Selection);
    }
}
