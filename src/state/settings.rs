//! DNS upstream/block mode preferences, privacy data clearing, bypass apps, appearance, and defaults reset.

use super::*;

/// Formats a concise human-readable summary of a validated `sdns://` DNS Stamp for confirmation modals.
#[must_use]
pub fn summarize_dns_stamp(stamp: &adshield_dns::DnsStamp) -> String {
    stamp.summary_label()
}

/// Parses and validates an `sdns://` stamp string against compiled transport support without
/// injecting unrelated fallback IPs (letting `adshield-dns` handle embedded IPs or hostname-only
/// stamps cleanly), returning `(summary_label, UpstreamProtocol)` on success.
pub(crate) fn parse_validated_sdns_stamp(
    raw: &str,
) -> Option<(String, adshield_dns::UpstreamProtocol)> {
    let parsed = adshield_dns::DnsStamp::parse(raw.trim()).ok()?;
    let proto = parsed.to_upstream_protocol(&[]).ok()?;
    if !proto.is_supported_in_this_build() {
        return None;
    }
    Some((summarize_dns_stamp(&parsed), proto))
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

impl AppController {
    /// Switches the active upstream encrypted DNS preset (selection highlights in place).
    pub fn select_upstream(&self, preset_id: &str) {
        let Some(preset) = upstream_preset_by_id(preset_id) else {
            return;
        };
        tracing::info!(
            upstream_id = preset.id,
            upstream_name = preset.name,
            "Upstream DNS changed"
        );
        self.upstream_id.set(preset.id.to_owned());
        self.custom_sdns_stamp.set(None);
        self.sdns_stamp_input.set(String::new());
        self.sdns_input_error.set(None);
        self.resolver.replace_upstream(
            preset.name.to_owned(),
            Arc::new(NetworkUpstream::new(preset.to_protocol())),
        );
        self.refresh_telemetry();
        self.persist();
        self.push_desktop_service_config();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
    }

    /// Applies a validated `sdns://` DNS Stamp as the active encrypted upstream resolver.
    pub fn apply_custom_dns_stamp(&self, stamp_raw: &str, label_override: Option<&str>) -> bool {
        let trimmed = stamp_raw.trim();
        let Some((default_label, proto)) = parse_validated_sdns_stamp(trimmed) else {
            self.sdns_input_error.set(Some(
                self.lang_untracked().notice_invalid_sdns_stamp().to_owned(),
            ));
            return false;
        };
        let label = label_override.map_or(default_label, str::to_owned);
        self.custom_sdns_stamp.set(Some(trimmed.to_owned()));
        self.sdns_stamp_input.set(trimmed.to_owned());
        self.sdns_input_error.set(None);
        self.resolver
            .replace_upstream(label.clone(), Arc::new(NetworkUpstream::new(proto)));
        self.refresh_telemetry();
        self.persist();
        self.push_desktop_service_config();
        self.push_vpn_config_sync();
        self.show_status_toast(self.lang_untracked().notice_sdns_applied(&label));
        haptic(Haptic::Selection);
        true
    }

    /// Parses and applies whatever `sdns://` stamp is entered in `sdns_stamp_input`.
    pub fn apply_sdns_stamp_from_input(&self) {
        let raw = self.sdns_stamp_input.get_untracked();
        if raw.trim().is_empty() {
            self.clear_custom_sdns_stamp();
            return;
        }
        let _ = self.apply_custom_dns_stamp(&raw, None);
    }

    /// Clears a custom `sdns://` DNS stamp and restores the currently selected encrypted preset.
    pub fn clear_custom_sdns_stamp(&self) {
        self.custom_sdns_stamp.set(None);
        self.sdns_stamp_input.set(String::new());
        self.sdns_input_error.set(None);
        let preset_id = self.upstream_id.get_untracked();
        self.select_upstream(&preset_id);
    }

    /// Toggles HTTP/3 (QUIC) MITM filtering when Layer 2 HTTPS filtering is enabled.
    pub fn toggle_https_filter_http3(&self) {
        let next = !self.https_filter_http3.get_untracked();
        self.https_filter_http3.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles stripping the `ech` SvcParam from HTTPS DNS records while Layer 2 MITM is active.
    pub fn toggle_https_strip_ech(&self) {
        let next = !self.https_strip_ech.get_untracked();
        self.https_strip_ech.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Adds a transparent user-editable SSL compatibility exclusion pattern.
    pub fn add_ssl_exclusion_from_input(&self) {
        let raw = self.new_ssl_exclusion_input.get_untracked();
        let clean = raw.trim().to_ascii_lowercase();
        if clean.is_empty() || clean.contains(char::is_whitespace) {
            return;
        }
        let mut list = self.ssl_exclusions.get_untracked();
        if !list.iter().any(|item| item == &clean) {
            list.push(clean);
            self.ssl_exclusions.set(list);
            self.persist();
            self.push_desktop_service_config();
        }
        self.new_ssl_exclusion_input.set(String::new());
        haptic(Haptic::Selection);
    }

    /// Removes one pattern from the user-editable SSL compatibility exclusion list.
    pub fn remove_ssl_exclusion(&self, pattern: &str) {
        let mut list = self.ssl_exclusions.get_untracked();
        let before = list.len();
        list.retain(|item| item != pattern);
        if list.len() != before {
            self.ssl_exclusions.set(list);
            self.persist();
            self.push_desktop_service_config();
            haptic(Haptic::Selection);
        }
    }

    /// Toggles desktop Stealth Mode master privacy switch.
    pub fn toggle_stealth_enabled(&self) {
        let next = !self.stealth_enabled.get_untracked();
        self.stealth_enabled.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles Stealth Mode tracking query-parameter stripping.
    pub fn toggle_stealth_strip_tracking(&self) {
        let next = !self.stealth_strip_tracking.get_untracked();
        self.stealth_strip_tracking.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles Stealth Mode `DNT: 1` & `Sec-GPC: 1` headers.
    pub fn toggle_stealth_dnt_gpc(&self) {
        let next = !self.stealth_dnt_gpc.get_untracked();
        self.stealth_dnt_gpc.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles Stealth Mode third-party Referer hiding.
    pub fn toggle_stealth_hide_referrer(&self) {
        let next = !self.stealth_hide_referrer.get_untracked();
        self.stealth_hide_referrer.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles Stealth Mode WebRTC IP leak protection.
    pub fn toggle_stealth_block_webrtc(&self) {
        let next = !self.stealth_block_webrtc.get_untracked();
        self.stealth_block_webrtc.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles AntiDPI TLS ClientHello fragmentation.
    pub fn toggle_antidpi_enabled(&self) {
        let next = !self.antidpi_enabled.get_untracked();
        self.antidpi_enabled.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles browser-initiated DoH interception on TCP/443.
    pub fn toggle_dns_filter_browser_doh(&self) {
        let next = !self.dns_filter_browser_doh.get_untracked();
        self.dns_filter_browser_doh.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles macOS Sequoia Apple Private Relay canary workaround.
    pub fn toggle_dns_sequoia_private_relay(&self) {
        let next = !self.dns_sequoia_private_relay.get_untracked();
        self.dns_sequoia_private_relay.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Restores the transparent, user-editable local/router/VoWiFi fallback domains list to defaults.
    pub fn reset_dns_fallback_domains(&self) {
        self.dns_fallback_domains.set(default_fallback_domains());
        self.persist();
        self.push_desktop_service_config();
        self.show_status_toast(self.lang_untracked().notice_fallback_domains_reset());
        haptic(Haptic::Selection);
    }

    /// Toggles strictly opt-in desktop HAR traffic capture (`0600` local file permissions).
    pub fn toggle_har_recording(&self) {
        let next = !self.har_recording_enabled.get_untracked();
        self.har_recording_enabled.set(next);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Scans local desktop applications (macOS `/Applications` or common browser presets) for the
    /// per-application filtering allowlist without invoking privileged helpers or external shells.
    pub fn scan_desktop_applications(&self) {
        let mut existing = self.filtered_apps.get_untracked();
        let mut discovered = discover_desktop_apps();
        for entry in discovered.drain(..) {
            if !existing.iter().any(|e| e.bundle_id == entry.bundle_id) {
                existing.push(entry);
            }
        }
        self.filtered_apps.set(existing);
        self.persist();
        self.push_desktop_service_config();
        haptic(Haptic::Selection);
    }

    /// Toggles filtering on or off for one desktop application entry.
    pub fn toggle_filtered_app(&self, bundle_id: &str) {
        let mut list = self.filtered_apps.get_untracked();
        let mut changed = false;
        for item in &mut list {
            if item.bundle_id == bundle_id {
                item.enabled = !item.enabled;
                changed = true;
                break;
            }
        }
        if changed {
            self.filtered_apps.set(list);
            self.persist();
            self.push_desktop_service_config();
            haptic(Haptic::Selection);
        }
    }

    /// Switches the blocked DNS response synthesis policy (in-page control updates in place).
    pub fn select_block_mode(&self, mode: BlockMode) {
        self.select_block_mode_inner(mode, false);
    }

    /// Switches block mode from external menu/tray and confirms with a Status toast.
    pub fn select_block_mode_from_shell(&self, mode: BlockMode) {
        self.select_block_mode_inner(mode, true);
    }

    fn select_block_mode_inner(&self, mode: BlockMode, show_toast: bool) {
        tracing::info!(?mode, from_shell = show_toast, "Block mode changed");
        self.block_mode.set(mode);
        self.resolver.update_config(|cfg| {
            cfg.block_mode = mode;
        });
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
        if show_toast {
            self.show_status_toast(self.lang_untracked().notice_block_mode(mode));
        }
    }

    /// Toggles CNAME cloaking inspection.
    pub fn toggle_cname_uncloaking(&self) {
        let next = !self.cname_uncloaking.get_untracked();
        self.cname_uncloaking.set(next);
        self.resolver.update_config(|cfg| {
            cfg.cname_uncloaking = next;
        });
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
    }

    /// Toggles the TTL-aware DNS cache.
    pub fn toggle_cache_enabled(&self) {
        let next = !self.cache_enabled.get_untracked();
        self.cache_enabled.set(next);
        self.resolver.update_config(|cfg| {
            cfg.cache_enabled = next;
        });
        self.persist();
        self.push_vpn_config_sync();
        haptic(Haptic::Selection);
    }

    /// Flushes cached DNS entries.
    pub fn clear_dns_cache(&self) {
        self.resolver.clear_cache();
        self.refresh_telemetry();
        self.show_status_toast(self.lang_untracked().notice_cache_cleared());
    }

    /// Prompts for confirmation before clearing the session query log and traffic counters.
    pub fn request_clear_query_log(&self) {
        let lang = self.lang_untracked();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let options = AlertDialogOptions {
                title: Some(SharedString::from(lang.dialog_clear_log_title())),
                description: Some(SharedString::from(lang.dialog_clear_log_desc())),
                actions: vec![
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_cancel()),
                        role: AlertDialogRole::Cancel,
                        id: SharedString::from("cancel"),
                    },
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_clear_log_confirm()),
                        role: AlertDialogRole::Destructive,
                        id: SharedString::from("clear"),
                    },
                ],
                presentation: AlertDialogPresentation::Alert,
                close_on_escape: Some(true),
                close_on_backdrop_press: Some(true),
                input: None,
            };
            if let Ok(res) = AlertDialog::show(options).await
                && res.action.as_deref() == Some("clear")
            {
                ctrl.clear_query_log();
            }
        }));
    }

    /// Toggles in-memory DNS query logging (when disabled, buffered domains are immediately
    /// dropped from RAM and zero new domain names are retained).
    pub fn toggle_query_logging(&self) {
        let next = !self.query_logging_enabled.get_untracked();
        self.query_logging_enabled.set(next);
        self.resolver.update_config(|cfg| {
            cfg.query_logging_enabled = next;
        });
        if !next {
            self.resolver.clear_logs();
            self.logs.set(Vec::new());
            self.top_blocked.set(Vec::new());
        }
        self.persist();
        self.push_vpn_config_sync();
        self.refresh_telemetry();
        haptic(Haptic::Selection);
    }

    /// Prompts for confirmation before erasing all local query logs, DNS cache, and diagnostic files.
    pub fn request_clear_all_local_data(&self) {
        let lang = self.lang_untracked();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let options = AlertDialogOptions {
                title: Some(SharedString::from(lang.dialog_clear_all_data_title())),
                description: Some(SharedString::from(lang.dialog_clear_all_data_desc())),
                actions: vec![
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_cancel()),
                        role: AlertDialogRole::Cancel,
                        id: SharedString::from("cancel"),
                    },
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_clear_all_data_confirm()),
                        role: AlertDialogRole::Destructive,
                        id: SharedString::from("clear"),
                    },
                ],
                presentation: AlertDialogPresentation::Alert,
                close_on_escape: Some(true),
                close_on_backdrop_press: Some(true),
                input: None,
            };
            if let Ok(res) = AlertDialog::show(options).await
                && res.action.as_deref() == Some("clear")
            {
                ctrl.clear_all_local_data();
            }
        }));
    }

    /// Cleanly stops any active protection tunnel/proxy first, then erases all in-memory query
    /// logs, DNS cache, disk diagnostic logs, Android VPN prefs/files, and iOS App Group data.
    pub fn clear_all_local_data(&self) {
        self.forget_compatibility();
        let seq = self.toggle_seq.get().wrapping_add(1);
        self.toggle_seq.set(seq);
        self.ios_requested.set(None);
        self.protection_enabled.set(false);
        self.https_mitm_enabled.set(false);
        self.https_mitm_consent_accepted.set(false);
        self.https_ca_cert_path.set(None);
        self.vpn_error.set(None);
        self.resolver.update_config(|cfg| {
            cfg.protection_enabled = false;
            cfg.strip_ech_param = false;
            cfg.strip_h3_alpn = false;
        });
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.tls_mitm_engine.clear_intermediate_ca();
            self.control_plane.borrow_mut().set_root_ca_der(None);
            persistence::clear_desktop_root_ca();
        }
        self.persist();
        if self.platform.is_desktop {
            self.sync_desktop_system_proxy(false);
        }
        self.sync_mobile_status_notification(false);
        self.clear_query_log_and_cache_only();
        self.stop_mobile_tunnel_and_clear_data();
        self.show_status_toast(self.lang_untracked().notice_local_data_cleared());
    }

    /// Clears the in-memory session query log, DNS cache, and local disk logs immediately
    /// without interrupting an active VPN tunnel or deleting VPN configuration/bypass preferences.
    pub fn clear_query_log(&self) {
        self.clear_query_log_and_cache_only();
        self.show_status_toast(self.lang_untracked().notice_log_cleared());
    }

    fn clear_query_log_and_cache_only(&self) {
        self.resolver.clear_logs();
        self.resolver.clear_cache();
        let _ = crate::logging::clear_disk_logs();
        self.last_inspection.set(None);
        self.last_dns_error_notified.set(0);
        self.logs.set(Vec::new());
        self.top_blocked.set(Vec::new());
        self.last_wave_traffic.set(TrafficStats::default());
        self.last_wave_bucket_at.set(None);
        self.telemetry_wave.set(TelemetryWaveHistory::default());
        self.refresh_telemetry();
    }

    fn stop_mobile_tunnel_and_clear_data(&self) {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if let Ok(cache) = filters::share_cache_dir() {
            filters::clean_share_attachments(&cache, true);
        }
        if crate::mobile_platform::is_embedded_android_vpn_supported() {
            let _ = crate::mobile_platform::android_stop_vpn();
            let _ = crate::mobile_platform::android_clear_vpn_data();
            host_post("vpn.clearData", serde_json::json!({}));
            return;
        }
        if self.is_mobile() {
            let is_android = self.platform.is_android;
            drop(self.spawn_root(async move {
                let _ = host_call("vpn.setEnabled", serde_json::json!({ "enabled": false })).await;
                if is_android {
                    let _ = crate::mobile_platform::android_clear_vpn_data();
                }
                host_post("vpn.clearData", serde_json::json!({}));
            }));
        }
    }

    /// Adds an Android package name to the VPN split-tunnel bypass list.
    pub fn add_bypassed_app_name(&self, package_name: &str) {
        let pkg = package_name.trim().to_owned();
        let lang = self.lang_untracked();
        if pkg.is_empty() || !pkg.contains('.') {
            self.bypass_input_error
                .set(Some(lang.notice_invalid_pkg().to_owned()));
            return;
        }
        let mut apps = self.bypassed_apps.get_untracked();
        if apps.contains(&pkg) {
            self.bypass_input_error
                .set(Some(lang.notice_bypass_already_exists(&pkg)));
            return;
        }
        apps.push(pkg.clone());
        self.bypassed_apps.set(apps);
        self.new_bypass_app.set(String::new());
        self.bypass_input_error.set(None);
        self.persist();
        self.push_bypass_apps_sync();
        self.show_status_toast(lang.notice_bypass_added(&pkg));
    }

    /// Adds whatever Android package is typed into `new_bypass_app`.
    pub fn add_bypassed_app_from_input(&self) {
        let pkg = self.new_bypass_app.get_untracked();
        self.add_bypassed_app_name(&pkg);
    }

    /// Adds the launcher app the user selects in Android's system picker.
    pub fn choose_bypassed_app(&self) {
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let title = ctrl.lang_untracked().choose_installed_app();
            match crate::mobile_platform::pick_bypass_app(title).await {
                Ok(Some(package)) => ctrl.add_bypassed_app_name(&package),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(%err, "Could not pick an Android app");
                    ctrl.bypass_input_error.set(Some(
                        ctrl.lang_untracked().app_picker_unavailable().to_owned(),
                    ));
                }
            }
        }));
    }

    /// Removes an Android package name from the VPN bypass list and offers Undo.
    pub fn remove_bypassed_app(&self, package_name: &str) {
        let mut apps = self.bypassed_apps.get_untracked();
        let Some(index) = apps.iter().position(|p| p == package_name) else {
            return;
        };
        let removed = apps.remove(index);
        self.bypassed_apps.set(apps);
        self.persist();
        self.push_bypass_apps_sync();
        let lang = self.lang_untracked();
        self.show_action_toast(
            lang.notice_bypass_removed(&removed),
            lang.btn_undo(),
            ToastActionKind::UndoRemoveBypassApp {
                pkg: removed,
                index,
            },
        );
    }

    /// Switches app appearance (`System` / `Light` / `Dark`).
    pub fn select_appearance(&self, next: AppAppearance) {
        self.appearance.set(next);
        set_color_scheme(next.to_nsh());
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Switches the Material You accent palette (`Auto` / `Blue` / `Amber` / `Emerald` / `Violet`).
    pub fn select_accent(&self, next: ThemeAccent) {
        self.accent.set(next);
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Prompts for confirmation before resetting all settings, rules, and subscriptions.
    pub fn request_reset_defaults(&self) {
        let lang = self.lang_untracked();
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let options = AlertDialogOptions {
                title: Some(SharedString::from(lang.dialog_reset_title())),
                description: Some(SharedString::from(lang.dialog_reset_desc())),
                actions: vec![
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_cancel()),
                        role: AlertDialogRole::Cancel,
                        id: SharedString::from("cancel"),
                    },
                    AlertDialogAction {
                        label: SharedString::from(lang.btn_reset_confirm()),
                        role: AlertDialogRole::Destructive,
                        id: SharedString::from("reset"),
                    },
                ],
                presentation: AlertDialogPresentation::Alert,
                close_on_escape: Some(true),
                close_on_backdrop_press: Some(true),
                input: None,
            };
            if let Ok(res) = AlertDialog::show(options).await
                && res.action.as_deref() == Some("reset")
            {
                ctrl.reset_defaults();
            }
        }));
    }

    /// Resets settings, custom rules, local logs/caches, and subscriptions back to clean defaults.
    pub fn reset_defaults(&self) {
        let defaults = PersistedState {
            upstream_id: default_upstream_id_for_locale().to_owned(),
            ..PersistedState::default()
        };
        let default_upstream =
            upstream_preset_by_id(&defaults.upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
        if !self.reset_rules() {
            return;
        }
        self.forget_compatibility();
        let seq = self.toggle_seq.get().wrapping_add(1);
        self.toggle_seq.set(seq);
        self.ios_requested.set(None);
        self.download_owners.borrow_mut().clear();
        self.github_channel_ranker.borrow_mut().reset();
        self.active_github_channel.set(None);
        self.domain_input_error.set(None);
        self.sub_input_error.set(None);
        self.mirror_input_error.set(None);
        self.custom_rule_input_error.set(None);
        self.bypass_input_error.set(None);
        self.vpn_error.set(None);
        self.subscriptions_error.set(None);
        self.launch_login_error.set(None);
        self.proxy_error.set(None);
        self.system_proxy_error.set(None);
        self.system_proxy_retry_enable.set(None);
        self.protection_enabled.set(defaults.protection_enabled);
        self.privacy_consent_accepted
            .set(defaults.privacy_consent_accepted);
        self.onboarding_dismissed.set(defaults.onboarding_dismissed);
        self.show_privacy_consent_modal.set(false);
        self.show_open_source_notices_modal.set(false);
        self.show_add_list_modal.set(false);
        self.pending_consent_action.set(None);
        self.pending_deep_link.set(None);
        self.block_mode.set(defaults.block_mode);
        self.upstream_id.set(defaults.upstream_id.clone());
        self.cname_uncloaking.set(defaults.cname_uncloaking);
        self.cache_enabled.set(defaults.cache_enabled);
        self.query_logging_enabled
            .set(defaults.query_logging_enabled);
        self.appearance.set(defaults.appearance);
        self.accent.set(defaults.accent);
        self.language.set(defaults.language);
        self.github_mirror_mode.set(defaults.github_mirror_mode);
        self.custom_github_mirror
            .set(defaults.custom_github_mirror.clone());
        self.custom_mirror_input.set(defaults.custom_github_mirror);
        set_color_scheme(defaults.appearance.to_nsh());
        self.bypassed_apps.set(defaults.bypassed_apps);
        self.show_status_notification
            .set(defaults.show_status_notification);
        self.background_silent_mode
            .set(defaults.background_silent_mode);
        self.mobile_guide_dismissed
            .set(defaults.mobile_guide_dismissed);
        self.battery_unrestricted_confirmed
            .set(defaults.battery_unrestricted_confirmed);
        self.battery_setup_visited.set(false);
        self.stop_battery_recheck_timer();

        self.https_mitm_enabled.set(defaults.https_mitm_enabled);
        self.https_mitm_consent_accepted
            .set(defaults.https_mitm_consent_accepted);
        self.show_https_mitm_wizard_modal.set(false);
        self.https_ca_cert_path.set(None);
        self.https_filter_http3.set(defaults.https_filter_http3);
        self.https_strip_ech.set(defaults.https_strip_ech);
        self.ssl_exclusions.set(defaults.ssl_exclusions);
        self.new_ssl_exclusion_input.set(String::new());
        self.stealth_enabled.set(defaults.stealth_enabled);
        self.stealth_strip_tracking
            .set(defaults.stealth_strip_tracking);
        self.stealth_dnt_gpc.set(defaults.stealth_dnt_gpc);
        self.stealth_hide_referrer
            .set(defaults.stealth_hide_referrer);
        self.stealth_block_webrtc.set(defaults.stealth_block_webrtc);
        self.antidpi_enabled.set(defaults.antidpi_enabled);
        self.dns_filter_browser_doh
            .set(defaults.dns_filter_browser_doh);
        self.dns_sequoia_private_relay
            .set(defaults.dns_sequoia_private_relay);
        self.dns_fallback_domains
            .set(defaults.dns_fallback_domains.clone());
        self.custom_sdns_stamp.set(defaults.custom_sdns_stamp);
        self.sdns_stamp_input.set(String::new());
        self.sdns_input_error.set(None);
        self.filtered_apps.set(defaults.filtered_apps);
        self.har_recording_enabled
            .set(defaults.har_recording_enabled);
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.tls_mitm_engine.clear_intermediate_ca();
            self.control_plane.borrow_mut().set_root_ca_der(None);
            persistence::clear_desktop_root_ca();
        }

        self.resolver.update_config(|cfg| {
            cfg.protection_enabled = defaults.protection_enabled;
            cfg.block_mode = defaults.block_mode;
            cfg.cname_uncloaking = defaults.cname_uncloaking;
            cfg.cache_enabled = defaults.cache_enabled;
            cfg.strip_ech_param = false;
            cfg.strip_h3_alpn = false;
            cfg.sequoia_private_relay_workaround = defaults.dns_sequoia_private_relay;
            cfg.fallback_domains = defaults.dns_fallback_domains;
            cfg.query_logging_enabled = defaults.query_logging_enabled;
        });
        self.resolver.replace_upstream(
            default_upstream.name.to_owned(),
            Arc::new(NetworkUpstream::new(default_upstream.to_protocol())),
        );
        if self.platform.is_desktop {
            self.sync_desktop_system_proxy(false);
        }
        // Recompile and persist clean defaults WITHOUT re-creating mobile VPN/Safari files;
        // then stop any active mobile tunnel and wipe mobile + local runtime data cleanly.
        let saved = self.persist();
        self.sync_mobile_status_notification(false);
        self.clear_query_log_and_cache_only();
        self.stop_mobile_tunnel_and_clear_data();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if let Some(dir) = persistence::mobile_subscription_cache_dir()
            && let Err(err) = persistence::clear_subscription_dir(&dir)
        {
            self.show_status_toast(
                self.lang_untracked()
                    .notice_file_write_failed(&err.to_string()),
            );
            return;
        }
        if saved {
            self.show_status_toast(self.lang_untracked().notice_defaults_restored());
        }
    }
}

fn discover_desktop_apps() -> Vec<adshield_proto::FilteredAppEntry> {
    #[cfg(target_os = "macos")]
    {
        if !crate::system_proxy::is_headless_fake() {
            let mut found = Vec::new();
            for base_dir in ["/System/Applications", "/Applications"] {
                let Ok(entries) = std::fs::read_dir(base_dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("app") {
                        continue;
                    }
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let plist_path = path.join("Contents/Info.plist");
                    let bundle_id = read_plist_bundle_id(&plist_path).unwrap_or_else(|| {
                        let slug: String = stem
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .map(|c| c.to_ascii_lowercase())
                            .collect();
                        format!("app.local.{slug}")
                    });
                    if found
                        .iter()
                        .any(|e: &adshield_proto::FilteredAppEntry| e.bundle_id == bundle_id)
                    {
                        continue;
                    }
                    found.push(adshield_proto::FilteredAppEntry {
                        bundle_id,
                        display_name: stem.to_owned(),
                        enabled: true,
                        path_globs: vec![format!("{}/*", path.display())],
                    });
                    if found.len() >= 24 {
                        break;
                    }
                }
            }
            if !found.is_empty() {
                found.sort_by(|a, b| a.display_name.cmp(&b.display_name));
                return found;
            }
        }
    }

    vec![
        adshield_proto::FilteredAppEntry {
            bundle_id: "com.apple.Safari".to_owned(),
            display_name: "Safari".to_owned(),
            enabled: true,
            path_globs: vec!["/System/Applications/Safari.app/*".to_owned()],
        },
        adshield_proto::FilteredAppEntry {
            bundle_id: "com.google.Chrome".to_owned(),
            display_name: "Google Chrome".to_owned(),
            enabled: true,
            path_globs: vec!["/Applications/Google Chrome.app/*".to_owned()],
        },
        adshield_proto::FilteredAppEntry {
            bundle_id: "org.mozilla.firefox".to_owned(),
            display_name: "Firefox".to_owned(),
            enabled: true,
            path_globs: vec!["/Applications/Firefox.app/*".to_owned()],
        },
    ]
}

#[cfg(target_os = "macos")]
fn read_plist_bundle_id(plist_path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(plist_path).ok()?;
    let idx = text.find("<key>CFBundleIdentifier</key>")?;
    let after = &text[idx + "<key>CFBundleIdentifier</key>".len()..];
    let start = after.find("<string>")? + "<string>".len();
    let end = after[start..].find("</string>")?;
    let id = after[start..start + end].trim();
    (!id.is_empty()).then(|| id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_DOH_STAMP: &str =
        "sdns://AgAAAAAAAAAABzEuMS4xLjEAEGRucy5leGFtcGxlLnRlc3QKL2Rucy1xdWVyeQ";
    const VALID_DNSCRYPT_STAMP: &str = "sdns://AQAAAAAAAAAADTEyNy4wLjAuMTo0NDMgEREREREREREREREREREREREREREREREREREREREREREcMi5kbnNjcnlwdC1jZXJ0LmV4YW1wbGUudGVzdA";
    const VALID_DOQ_STAMP: &str = "sdns://BAAAAAAAAAAABzEuMS4xLjEAEGRucy5leGFtcGxlLnRlc3Q";
    const HOSTNAME_ONLY_DOH_STAMP: &str =
        "sdns://AgAAAAAAAAAAAAAPZG5zLmN1c3RvbS50ZXN0Ci9kbnMtcXVlcnk";

    #[test]
    fn desktop_sdns_validation_supports_compiled_protocols_and_avoids_hardcoded_fallback_ips() {
        let (doh_label, _) =
            parse_validated_sdns_stamp(VALID_DOH_STAMP).expect("DoH stamp must be valid");
        assert_eq!(doh_label, "DoH · dns.example.test");

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            let (doq_label, _) = parse_validated_sdns_stamp(VALID_DOQ_STAMP)
                .expect("Desktop builds must compile and accept DoQ sdns:// stamps");
            assert_eq!(doq_label, "DoQ · dns.example.test");

            let (dnscrypt_label, _) = parse_validated_sdns_stamp(VALID_DNSCRYPT_STAMP)
                .expect("Desktop builds must compile and accept DNSCrypt sdns:// stamps");
            assert_eq!(
                dnscrypt_label,
                "DNSCrypt · 2.dnscrypt-cert.example.test (127.0.0.1:443)"
            );

            let label = Lang::En.desktop_sdns_label();
            assert!(
                label.contains("DoQ") && label.contains("DNSCrypt"),
                "desktop sdns label should reflect compiled protocols: {label}"
            );
        }

        // Hostname-only stamps must be accepted cleanly without injecting hardcoded fallback IPs.
        let (host_only_label, proto) = parse_validated_sdns_stamp(HOSTNAME_ONLY_DOH_STAMP)
            .expect("hostname-only DoH sdns:// stamp must be accepted cleanly");
        assert_eq!(host_only_label, "DoH · dns.custom.test");
        assert!(
            matches!(
                proto,
                adshield_dns::UpstreamProtocol::Doh {
                    ref server_name,
                    bootstrap_ip: None,
                    ref bootstrap_resolvers,
                    port: 443,
                    ..
                } if server_name == "dns.custom.test" && bootstrap_resolvers.is_empty()
            ),
            "hostname-only stamp must keep server IP unset without hardcoded fallbacks: {proto:?}"
        );
    }
}
