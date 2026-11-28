//! BYOL filter list subscriptions, Smart GitHub mirror sync, custom rules, exports, and engine recompilation.

use super::*;

impl AppController {
    /// Toggles a filter list subscription on or off and recompiles the engine atomically.
    pub fn toggle_subscription(&self, list_id: &str) {
        let mut rows = self.subscriptions.get_untracked();
        let mut found = false;
        for row in &mut rows {
            if row.id == list_id {
                row.enabled = !row.enabled;
                found = true;
                break;
            }
        }
        if found {
            self.subscriptions.set(rows);
            self.recompile_and_persist();
            haptic(Haptic::Selection);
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
                format!("{derived} ({:04x})", (fnv1a_64(&url) & 0xffff) as u16)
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

        let slug: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let candidate_id = if slug.is_empty() {
            format!("custom-{:08x}", fnv1a_64(&format!("{name}\0{url}")) as u32)
        } else {
            format!("custom-{slug}")
        };
        let id = if rows.iter().any(|r| r.id == candidate_id) {
            format!("{candidate_id}-{:04x}", (fnv1a_64(&url) & 0xffff) as u16)
        } else {
            candidate_id
        };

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
        self.subscriptions.set(rows);
        self.new_sub_name.set(String::new());
        self.new_sub_url.set(String::new());
        self.sub_input_error.set(None);
        self.recompile_and_persist();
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
        let stale: Vec<(String, String)> = records
            .into_iter()
            .filter(|rec| rec.enabled && rec.url.starts_with("https://"))
            .filter(|rec| {
                let ttl = rec.expires_secs.unwrap_or(24 * 3600).max(3600);
                let last = rec.last_download_time.unwrap_or(0);
                now_secs.saturating_sub(last) >= ttl
            })
            .map(|rec| (rec.id, rec.url))
            .collect();
        if stale.is_empty() {
            return;
        }

        self.begin_sync_op();
        let ctrl = self.clone();
        let mirror_mode = self.github_mirror_mode.get_untracked();
        let custom_mirror_raw = self.custom_github_mirror.get_untracked();
        let custom_mirror = (!custom_mirror_raw.trim().is_empty()).then_some(custom_mirror_raw);

        drop(self.spawn_root(async move {
            let mut updated_ids: Vec<(String, String, Option<String>)> = Vec::new();
            for (id, url) in stale {
                let is_github = is_github_subscription_url(&url);
                let mut candidates =
                    resolve_subscription_fetch_urls(&url, mirror_mode, custom_mirror.as_deref());
                if is_github {
                    ctrl.github_channel_ranker
                        .borrow()
                        .rank_candidates(&mut candidates);
                }
                let allow_hedge = is_github
                    && matches!(
                        mirror_mode,
                        GithubMirrorMode::Auto
                            | GithubMirrorMode::JsDelivr
                            | GithubMirrorMode::GhProxy
                    )
                    && custom_mirror.is_none();
                if let Some(synced) = fetch_subscription_smart(
                    &id,
                    &candidates,
                    allow_hedge,
                    is_github,
                    &ctrl.github_channel_ranker,
                )
                .await
                {
                    let accel = synced.is_accelerated.then_some(synced.channel);
                    updated_ids.push((id, synced.text, accel));
                }
            }

            if !updated_ids.is_empty() {
                for (id, text, accel) in &updated_ids {
                    if !ctrl
                        .subscriptions
                        .get_untracked()
                        .iter()
                        .any(|r| r.id == *id)
                    {
                        continue;
                    }
                    ctrl.fetched_rules
                        .borrow_mut()
                        .insert(id.clone(), text.clone());
                    if let Some(ch) = accel {
                        ctrl.synced_channels.borrow_mut().insert(id.clone(), ch.clone());
                    } else {
                        ctrl.synced_channels.borrow_mut().remove(id);
                    }
                }
                ctrl.recompile_and_persist();
                let current_rows = ctrl.subscriptions.get_untracked();
                for (id, text, accel) in &updated_ids {
                    if let Some(row) = current_rows.iter().find(|r| r.id == *id) {
                        ctrl.persist_subscription_body(row, text, accel.as_deref());
                    }
                }
                tracing::info!(
                    refreshed = updated_ids.len(),
                    "Completed silent background refresh of stale filter subscriptions"
                );
            }
            ctrl.end_sync_op();
        }));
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
        self.begin_sync_op();
        self.subscriptions_error.set(None);
        let lang = self.lang_untracked();
        let progress_toast_id = self.show_progress_toast(lang.toast_syncing_single(&name));

        let ctrl = self.clone();
        let mirror_mode = self.github_mirror_mode.get_untracked();
        let custom_mirror_raw = self.custom_github_mirror.get_untracked();
        let custom_mirror = (!custom_mirror_raw.trim().is_empty()).then_some(custom_mirror_raw);

        drop(self.spawn_root(async move {
            let is_github = is_github_subscription_url(&url);
            let mut candidates =
                resolve_subscription_fetch_urls(&url, mirror_mode, custom_mirror.as_deref());
            if is_github {
                ctrl.github_channel_ranker
                    .borrow()
                    .rank_candidates(&mut candidates);
            }

            let allow_staggered_hedge = is_github
                && matches!(
                    mirror_mode,
                    GithubMirrorMode::Auto | GithubMirrorMode::JsDelivr | GithubMirrorMode::GhProxy
                )
                && custom_mirror.is_none();

            let result = fetch_subscription_smart(
                &id,
                &candidates,
                allow_staggered_hedge,
                is_github,
                &ctrl.github_channel_ranker,
            )
            .await;

            let best_channel = ctrl
                .github_channel_ranker
                .borrow()
                .best_healthy_channel()
                .map(str::to_owned);
            ctrl.active_github_channel.set(best_channel);

            let still_present = ctrl
                .subscriptions
                .get_untracked()
                .iter()
                .any(|r| r.id == id);

            if !still_present {
                ctrl.end_sync_op();
                ctrl.dismiss_toast_by_id(progress_toast_id);
                return;
            }

            match result {
                Some(synced) => {
                    let accel_channel = synced.is_accelerated.then(|| synced.channel.clone());
                    let synced_body = synced.text;
                    ctrl.fetched_rules
                        .borrow_mut()
                        .insert(id.clone(), synced_body.clone());
                    if synced.is_accelerated {
                        ctrl.synced_channels
                            .borrow_mut()
                            .insert(id.clone(), synced.channel);
                    } else {
                        ctrl.synced_channels.borrow_mut().remove(&id);
                    }
                    ctrl.recompile_and_persist();
                    if let Some(row) = ctrl
                        .subscriptions
                        .get_untracked()
                        .iter()
                        .find(|r| r.id == id)
                    {
                        ctrl.persist_subscription_body(
                            row,
                            &synced_body,
                            accel_channel.as_deref(),
                        );
                    }
                    ctrl.end_sync_op();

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
        let rules_text = self.fetched_rules.borrow_mut().remove(list_id);
        let channel = self.synced_channels.borrow_mut().remove(list_id);
        self.subscriptions.set(rows);
        self.recompile_and_persist();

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
        let targets: Vec<(String, String)> = self
            .subscriptions
            .get_untracked()
            .into_iter()
            .filter(|r| r.enabled && r.url.starts_with("https://"))
            .map(|r| (r.id, r.url))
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
        let mirror_mode = self.github_mirror_mode.get_untracked();
        let custom_mirror_raw = self.custom_github_mirror.get_untracked();
        let custom_mirror = (!custom_mirror_raw.trim().is_empty()).then_some(custom_mirror_raw);
        tracing::info!(
            target_count = targets.len(),
            ?mirror_mode,
            has_custom_mirror = custom_mirror.is_some(),
            "Starting filter subscription refresh"
        );

        drop(self.spawn_root(async move {
            let mut updated_count = 0usize;
            let mut fallback_count = 0usize;
            let mut accelerated_count = 0usize;
            let mut newly_synced: Vec<(String, String, Option<String>)> = Vec::new();

            for (id, url) in targets {
                let is_github = is_github_subscription_url(&url);
                let mut candidates =
                    resolve_subscription_fetch_urls(&url, mirror_mode, custom_mirror.as_deref());
                if is_github {
                    ctrl.github_channel_ranker
                        .borrow()
                        .rank_candidates(&mut candidates);
                }

                let allow_staggered_hedge = is_github
                    && matches!(
                        mirror_mode,
                        GithubMirrorMode::Auto
                            | GithubMirrorMode::JsDelivr
                            | GithubMirrorMode::GhProxy
                    )
                    && custom_mirror.is_none();

                match fetch_subscription_smart(
                    &id,
                    &candidates,
                    allow_staggered_hedge,
                    is_github,
                    &ctrl.github_channel_ranker,
                )
                .await
                {
                    Some(synced) => {
                        if !ctrl
                            .subscriptions
                            .get_untracked()
                            .iter()
                            .any(|r| r.id == id)
                        {
                            continue;
                        }
                        let accel = synced.is_accelerated.then(|| synced.channel.clone());
                        ctrl.fetched_rules
                            .borrow_mut()
                            .insert(id.clone(), synced.text.clone());
                        if synced.is_accelerated {
                            ctrl.synced_channels
                                .borrow_mut()
                                .insert(id.clone(), synced.channel);
                            accelerated_count += 1;
                        } else {
                            ctrl.synced_channels.borrow_mut().remove(&id);
                        }
                        newly_synced.push((id, synced.text, accel));
                        updated_count += 1;
                    }
                    None => {
                        fallback_count += 1;
                    }
                }
            }

            let best_channel = ctrl
                .github_channel_ranker
                .borrow()
                .best_healthy_channel()
                .map(str::to_owned);
            ctrl.active_github_channel.set(best_channel);

            ctrl.recompile_and_persist();
            let current_rows = ctrl.subscriptions.get_untracked();
            for (id, text, accel) in &newly_synced {
                if let Some(row) = current_rows.iter().find(|r| r.id == *id) {
                    ctrl.persist_subscription_body(row, text, accel.as_deref());
                }
            }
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

        self.user_rules.set(rules);
        self.custom_rule_input.set(String::new());
        self.custom_rule_input_error.set(None);
        self.recompile_and_persist();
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
        self.user_rules.set(rules);
        self.recompile_and_persist();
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

    /// Deletes a single user custom rule by exact text and offers Undo.
    pub fn remove_user_rule(&self, rule_text: &str) {
        let mut rules = self.user_rules.get_untracked();
        let Some(index) = rules.iter().position(|r| r == rule_text) else {
            return;
        };
        let removed = rules.remove(index);
        self.user_rules.set(rules);
        self.recompile_and_persist();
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

    /// Copies the active export artifact (Safari JSON or `.mobileconfig`) to clipboard.
    pub fn copy_export_to_clipboard(&self) {
        self.ensure_export_ready();
        let content = self.export_content.get_untracked();
        let fmt = self.export_format.get_untracked();
        drop(set_clipboard(content));
        self.export_error.set(None);
        haptic(Haptic::Notification(HapticNotification::Success));
        self.show_status_toast(self.lang_untracked().notice_copied_export(fmt));
    }

    /// Shares the active export artifact via the platform's native Share Sheet
    /// (iOS `UIActivityViewController`, Android share chooser, macOS share picker, Web `navigator.share`).
    pub fn share_export(&self) {
        self.ensure_export_ready();
        let content = self.export_content.get_untracked();
        let fmt = self.export_format.get_untracked();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let req = ShareRequest::new()
                .title(format!("AdShield {}", fmt.label()))
                .text(content);
            match share(req).await {
                Ok(_) => {
                    ctrl.export_error.set(None);
                    haptic(Haptic::Notification(HapticNotification::Success));
                    ctrl.show_status_toast(ctrl.lang_untracked().notice_shared_export(fmt));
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
            fnv1a_64(&format!("{basename}\0{source_uri}")) as u32
        );
        let id_for_persist = id.clone();
        self.fetched_rules
            .borrow_mut()
            .insert(id.clone(), rules_text.clone());
        if let Some(existing) = rows.iter_mut().find(|r| r.id == id) {
            existing.enabled = true;
            existing.synced_live = true;
        } else {
            rows.push(SubscriptionRow {
                id,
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
        self.subscriptions.set(rows);
        self.recompile_and_persist();
        if let Some(row) = self
            .subscriptions
            .get_untracked()
            .iter()
            .find(|r| r.id == id_for_persist)
        {
            self.persist_subscription_body(row, &rules_text, None);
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

    pub(super) fn recompile_and_persist(&self) {
        self.recompile_local_engine(true);
        self.push_vpn_config_sync();
        self.persist();
    }

    pub(super) fn recompile_local_engine(&self, sync_mobile_hosts: bool) {
        #[cfg(not(target_arch = "wasm32"))]
        let started = std::time::Instant::now();
        let mut rows = self.subscriptions.get_untracked();
        let user_rules = self.user_rules.get_untracked();
        let fetched = self.fetched_rules.borrow();
        let synced_channels = self.synced_channels.borrow();

        match compile_engine(&rows, &user_rules, &fetched) {
            Ok((engine, counts)) => {
                for row in &mut rows {
                    row.rule_count = counts.get(&row.id).copied().unwrap_or(0);
                    row.synced_live = fetched.contains_key(&row.id);
                    row.synced_via = synced_channels.get(&row.id).cloned();
                }
                let stats = engine.stats();
                #[cfg(not(target_arch = "wasm32"))]
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                #[cfg(target_arch = "wasm32")]
                let elapsed_ms = 0u64;
                tracing::info!(
                    dns_rules = stats.total_dns_rules(),
                    http_path_rules = stats.http_path_rules,
                    cosmetic_rules = stats.cosmetic_rules,
                    engine_mem_kb = stats.estimated_memory_bytes / 1024,
                    elapsed_ms,
                    "Filter engine recompiled"
                );
                let engine_arc = Arc::new(engine);
                self.resolver.replace_engine(Arc::clone(&engine_arc));
                self.subscriptions.set(rows);
                self.engine_stats.set(stats);
                self.mark_export_dirty();
                self.refresh_telemetry();

                if sync_mobile_hosts {
                    // Push compiled Safari Content Blocker JSON to iOS host container first if embedded.
                    self.push_safari_rules_sync(&engine_arc);
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "Failed to recompile filter engine");
            }
        }
        drop(synced_channels);
        drop(fetched);

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.sync_desktop_proxy_rules();
    }

    /// Compiles active BYOL subscriptions and custom user rules into a full 23-bit
    /// [`HttpRuleIndex`] for the desktop Tier 3 `DesktopProxyServer`.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[must_use]
    pub(super) fn build_desktop_http_rule_index(&self) -> Arc<HttpRuleIndex> {
        let rows = self.subscriptions.get_untracked();
        let fetched = self.fetched_rules.borrow();
        let user_joined = self.user_rules.get_untracked().join("\n");
        let mut owned_sources: Vec<(String, String)> = Vec::new();
        for row in rows.iter().filter(|r| r.enabled) {
            if let Some(src) = effective_subscription_source(&row.id, &fetched) {
                owned_sources.push((row.id.clone(), src.to_owned()));
            }
        }
        drop(fetched);
        if !user_joined.trim().is_empty() {
            owned_sources.push(("user-rules".to_owned(), user_joined));
        }
        let borrowed: Vec<(&str, &str)> = owned_sources
            .iter()
            .map(|(id, text)| (id.as_str(), text.as_str()))
            .collect();
        Arc::new(HttpRuleIndex::from_sources(borrowed))
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn sync_desktop_proxy_rules(&self) {
        if let Some(srv) = self.http_proxy_server.borrow().as_ref() {
            srv.set_rules(self.build_desktop_http_rule_index());
            srv.set_config(self.build_service_config());
        }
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
            if let Some(source) = effective_subscription_source(&row.id, &fetched) {
                subscriptions.insert(row.id.clone(), source.to_owned());
            }
        }
        drop(fetched);

        let config = serde_json::json!({
            "protection_enabled": self.protection_enabled.get_untracked(),
            "block_mode": self.block_mode.get_untracked(),
            "cname_uncloaking": self.cname_uncloaking.get_untracked(),
            "cache_enabled": self.cache_enabled.get_untracked(),
            // Headless iOS PacketTunnelProvider runs in compact no-log mode and never retains domains.
            "query_logging_enabled": !self.platform.is_ios && self.query_logging_enabled.get_untracked(),
            "upstream_id": self.upstream_id.get_untracked(),
            "silent_background": self.background_silent_mode.get_untracked(),
            "show_status_notification": self.show_status_notification.get_untracked(),
        });
        let user_rules = self.user_rules.get_untracked().join("\n");

        if self.platform.is_android {
            crate::mobile_platform::android_persist_vpn_fallback_state(
                &self.upstream_id.get_untracked(),
                self.block_mode.get_untracked(),
                self.cname_uncloaking.get_untracked(),
                self.cache_enabled.get_untracked(),
                &self.user_rules.get_untracked(),
                &active_list_ids,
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
