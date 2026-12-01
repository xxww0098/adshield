//! Protection lifecycle, privacy consent gating, deep links, and desktop proxy/DNS control.

use super::*;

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

impl AppController {
    /// Toggles local encrypted DNS privacy protection from the on-screen Protection hero card.
    pub fn toggle_protection(&self) {
        self.toggle_protection_inner(false);
    }

    /// Toggles local encrypted DNS privacy protection from external triggers (global hotkey, menu, tray, deep link)
    /// and confirms via a brief Status toast.
    pub fn toggle_protection_from_shell(&self) {
        self.toggle_protection_inner(true);
    }

    /// Records explicit user acceptance of the Privacy & Data-Handling Disclosure and executes
    /// the gated protection or local-proxy action that requested consent.
    pub fn accept_privacy_consent_and_enable(&self) {
        self.privacy_consent_accepted.set(true);
        self.show_privacy_consent_modal.set(false);
        self.persist();
        let pending = self.pending_consent_action.take();
        match pending {
            Some(ConsentPendingAction::StartCompatibility) => {
                self.set_compatibility_mode(CompatibilityMode::Sharing);
            }
            Some(ConsentPendingAction::EnableProtection { show_toast }) => {
                if !self.requested_protection() {
                    self.toggle_protection_inner(show_toast);
                }
            }
            Some(ConsentPendingAction::StartLocalProxy { from_shell }) => {
                self.toggle_local_dns_proxy_inner(from_shell);
            }
            None => {
                if !self.requested_protection() {
                    self.toggle_protection_inner(false);
                }
            }
        }
    }

    /// Dismisses the Privacy & Data-Handling Disclosure modal without activating protection.
    pub fn cancel_privacy_consent(&self) {
        self.show_privacy_consent_modal.set(false);
        self.pending_consent_action.set(None);
    }

    /// Opens the Privacy & Data-Handling Disclosure modal for review from Settings.
    pub fn open_privacy_disclosure(&self) {
        self.pending_consent_action.set(None);
        self.show_privacy_consent_modal.set(true);
    }

    /// Opens the scrollable in-app Open-Source Licenses & Notices viewer modal.
    pub fn open_open_source_notices(&self) {
        self.show_open_source_notices_modal.set(true);
    }

    /// Closes the in-app Open-Source Licenses & Notices viewer modal.
    pub fn close_open_source_notices(&self) {
        self.show_open_source_notices_modal.set(false);
    }

    /// Dismisses the Home first-run Getting Started checklist and persists the choice.
    pub fn dismiss_onboarding(&self) {
        crate::ui::motion::animate_disclosure_layout();
        self.onboarding_dismissed.set(true);
        self.persist();
        haptic(Haptic::Selection);
    }

    /// Picks a tracker domain blocked by the active local ruleset (falling back to a standard
    /// tracker domain) and runs an instant on-device lookup for the onboarding verification step.
    pub fn run_onboarding_sample_test(&self) {
        let sample = self.pick_onboarding_sample_domain();
        self.test_domain_input.set(sample.clone());
        self.inspect_domain_text(&sample);
    }

    /// Expands the Protection Rule Inspector drawer, switches to the Protection tab if needed,
    /// and requests scrolling the inspector section into view.
    pub fn open_rule_inspector(&self) {
        crate::ui::motion::animate_disclosure_layout();
        let next = self.diagnostics_reveal_seq.get_untracked().wrapping_add(1);
        batch(|| {
            self.show_diagnostics.set(true);
            self.diagnostics_reveal_seq.set(next);
            self.active_tab.set(AppTab::Protection);
        });
        haptic(Haptic::Selection);
    }

    /// Consumes a pending programmatic request to scroll the Rule Inspector into view.
    pub(crate) fn take_pending_diagnostics_reveal(&self) -> bool {
        let seq = self.diagnostics_reveal_seq.get_untracked();
        if seq == self.diagnostics_reveal_handled.get() {
            return false;
        }
        self.diagnostics_reveal_handled.set(seq);
        true
    }

    /// Consumes a pending programmatic request to focus the Rule Inspector domain input on desktop.
    pub(crate) fn take_pending_diagnostics_focus(&self) -> bool {
        let seq = self.diagnostics_reveal_seq.get_untracked();
        if seq == self.diagnostics_focus_handled.get() {
            return false;
        }
        self.diagnostics_focus_handled.set(seq);
        self.platform.is_desktop
    }

    fn pick_onboarding_sample_domain(&self) -> String {
        const CANDIDATES: &[&str] = &[
            "doubleclick.net",
            "pagead2.googlesyndication.com",
            "google-analytics.com",
            "app-measurement.com",
            "adservice.google.com",
            "analytics.tiktok.com",
            "ads.twitter.com",
            "ads.facebook.com",
            "hm.baidu.com",
            "log.aliyuncs.com",
            "track.hubspot.com",
        ];

        let engine = self.resolver.engine();
        for &domain in CANDIDATES {
            if engine.evaluate(domain, DnsRecordType::A).is_blocked() {
                return domain.to_owned();
            }
        }

        for raw in self.user_rules.get_untracked() {
            if let ParseLineResult::DnsRules(rules) = parse_rule_line(&raw) {
                for rule in rules {
                    if rule.kind == adshield_filter::RuleKind::Block {
                        let candidate = match rule.pattern {
                            adshield_filter::MatcherPattern::DomainSuffix(d)
                            | adshield_filter::MatcherPattern::ExactDomain(d) => Some(d),
                            _ => None,
                        };
                        if let Some(domain) = candidate
                            && engine.evaluate(&domain, DnsRecordType::A).is_blocked()
                        {
                            return domain;
                        }
                    }
                }
            }
        }

        CANDIDATES[0].to_owned()
    }

    /// Requests toggling Layer 2 desktop HTTPS MITM filtering.
    ///
    /// Enabling HTTPS MITM for the first time NEVER generates or installs a Root CA silently:
    /// it opens the separate Layer 2 risk confirmation wizard (`show_https_mitm_wizard_modal`).
    pub fn request_toggle_https_mitm(&self) {
        let currently_on = self.https_mitm_enabled.get_untracked();
        if currently_on {
            self.https_mitm_enabled.set(false);
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            {
                self.tls_mitm_engine.clear_intermediate_ca();
                self.control_plane.borrow_mut().set_root_ca_der(None);
            }
            self.persist();
            self.push_desktop_service_config();
            self.show_status_toast(self.lang_untracked().notice_https_mitm_disabled());
            haptic(Haptic::Selection);
            return;
        }
        if !self.https_mitm_consent_accepted.get_untracked() {
            self.show_https_mitm_wizard_modal.set(true);
            return;
        }
        self.activate_https_mitm_layer2();
    }

    /// Confirms the explicit Layer 2 HTTPS MITM Risk & Certificate Wizard and activates local TLS filtering.
    pub fn confirm_https_mitm_wizard(&self) {
        self.https_mitm_consent_accepted.set(true);
        self.show_https_mitm_wizard_modal.set(false);
        self.activate_https_mitm_layer2();
    }

    /// Cancels the Layer 2 HTTPS MITM wizard without generating any CA or enabling TLS interception.
    pub fn cancel_https_mitm_wizard(&self) {
        self.show_https_mitm_wizard_modal.set(false);
    }

    fn activate_https_mitm_layer2(&self) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            if !crate::system_proxy::is_headless_fake()
                && let Some(persisted_ca) = persistence::load_or_create_desktop_root_ca()
            {
                if !self.tls_mitm_engine.is_mitm_ready()
                    && let Ok(inter) = persisted_ca
                        .material
                        .mint_intermediate_ca(DEFAULT_INTERMEDIATE_CA_TTL)
                {
                    self.tls_mitm_engine.install_intermediate_ca(inter);
                }
                self.control_plane
                    .borrow_mut()
                    .set_root_ca_der(Some(persisted_ca.cert_der));
                self.https_ca_cert_path
                    .set(persisted_ca.cert_path.map(|p| p.display().to_string()));
            }
            self.tls_mitm_engine
                .set_exclusion_policy(SslExclusionPolicy::from_rules(
                    self.ssl_exclusions.get_untracked(),
                    std::iter::empty(),
                ));
        }
        self.https_mitm_enabled.set(true);
        self.persist();
        self.push_desktop_service_config();
        self.show_status_toast(self.lang_untracked().notice_https_mitm_enabled());
        haptic(Haptic::Selection);
    }

    /// Pushes live desktop `ServiceConfig` updates (DNS SVCB/ECH/H3 flags, fallback domains,
    /// HTTPS MITM, Stealth, AntiDPI, SSL exclusions, HAR) to [`DnsResolver`] and the active
    /// [`ControlPlaneBackend`](crate::control_plane::ControlPlaneBackend) without restarting connections.
    pub fn push_desktop_service_config(&self) {
        let https_mitm = self.https_mitm_enabled.get_untracked()
            && self.https_mitm_consent_accepted.get_untracked();
        let strip_ech = https_mitm && self.https_strip_ech.get_untracked();
        let strip_h3 = https_mitm && !self.https_filter_http3.get_untracked();
        let sequoia_relay = self.dns_sequoia_private_relay.get_untracked();
        let fallback_domains = self.dns_fallback_domains.get_untracked();

        self.resolver.update_config(|cfg| {
            cfg.strip_ech_param = strip_ech;
            cfg.strip_h3_alpn = strip_h3;
            cfg.sequoia_private_relay_workaround = sequoia_relay;
            cfg.fallback_domains = fallback_domains;
        });

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.tls_mitm_engine
                .set_exclusion_policy(SslExclusionPolicy::from_rules(
                    self.ssl_exclusions.get_untracked(),
                    std::iter::empty(),
                ));
            let cfg = self.build_service_config();
            if let Err(err) = self.control_plane.borrow_mut().apply_config(&cfg) {
                tracing::warn!(error = %err, "Control-plane backend rejected service config");
            }
        }
    }

    pub(super) fn requested_protection(&self) -> bool {
        self.ios_requested
            .get_untracked()
            .unwrap_or_else(|| self.protection_enabled.get_untracked())
    }

    fn toggle_protection_inner(&self, show_toast: bool) {
        if self.is_mobile() {
            let mode = self
                .mobile_pairing
                .with_untracked(|p| p.as_ref().map(|p| p.mode));
            match mode {
                Some(CompatibilityMode::Sharing) => {
                    self.set_compatibility_mode(CompatibilityMode::Paused);
                    return;
                }
                Some(CompatibilityMode::Paused) => {
                    self.set_compatibility_mode(CompatibilityMode::Sharing);
                    return;
                }
                _ => {}
            }
        }
        let prev = self.protection_enabled.get_untracked();
        let next = !self.requested_protection();
        if next && !self.privacy_consent_accepted.get_untracked() {
            self.pending_consent_action
                .set(Some(ConsentPendingAction::EnableProtection { show_toast }));
            self.show_privacy_consent_modal.set(true);
            self.show_main_window();
            return;
        }
        let seq = self.toggle_seq.get().wrapping_add(1);
        self.toggle_seq.set(seq);
        tracing::info!(
            enabled = next,
            from_shell = show_toast,
            "Protection state toggled"
        );

        if self.platform.is_ios {
            self.ios_requested.set(Some(next));
        } else {
            self.protection_enabled.set(next);
            self.resolver
                .update_config(|cfg| cfg.protection_enabled = next);
        }
        self.vpn_error.set(None);
        haptic(Haptic::Impact(if next {
            HapticImpact::Medium
        } else {
            HapticImpact::Light
        }));
        self.persist();

        // Always sync latest config & active rules BEFORE requesting the native tunnel start/stop.
        self.push_vpn_config_sync();
        if self.platform.is_desktop {
            self.sync_desktop_system_proxy(next);
        }
        self.sync_mobile_status_notification(false);

        if show_toast && !self.platform.is_ios {
            let lang = self.lang_untracked();
            self.show_status_toast(lang.notice_shield_toggled(next));
        }

        // On real Android APKs with the embedded in-process `AdShieldVpnService`, drive the
        // system VPN consent dialog and TUN lifecycle directly via JNI instead of `host_call`.
        #[cfg(target_os = "android")]
        if self.platform.is_android {
            if next {
                self.start_embedded_android_vpn(seq);
            } else {
                let _ = crate::mobile_platform::android_stop_vpn();
            }
            return;
        }

        // Notify native iOS/Android embedding shell if present (standalone returns `Unavailable`).
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            if seq != ctrl.toggle_seq.get() {
                return;
            }
            #[cfg(target_os = "ios")]
            let args = serde_json::json!({ "enabled": next, "request": seq });
            #[cfg(not(target_os = "ios"))]
            let args = serde_json::json!({ "enabled": next });
            let call_res = host_call("vpn.setEnabled", args).await;
            if seq != ctrl.toggle_seq.get() {
                return;
            }
            let rejection_reason: Option<String> = match call_res {
                Ok(val) => {
                    let explicitly_failed =
                        val.get("ok").and_then(nsh_core::JsonValue::as_bool) == Some(false);
                    let mismatched_enabled = val
                        .get("enabled")
                        .and_then(nsh_core::JsonValue::as_bool)
                        .is_some_and(|actual| actual != next);
                    if explicitly_failed || mismatched_enabled {
                        let detail = val
                            .get("error")
                            .or_else(|| val.get("reason"))
                            .or_else(|| val.get("message"))
                            .and_then(nsh_core::JsonValue::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| {
                                ctrl.lang_untracked()
                                    .default_vpn_rejected_reason()
                                    .to_owned()
                            });
                        Some(detail)
                    } else if ctrl.platform.is_ios {
                        if let Some(active) = val["active"].as_bool() {
                            ctrl.receive_ios_status(active, val["pending"].as_bool() == Some(true));
                            None
                        } else {
                            Some(ctrl.lang_untracked().ios_vpn_unavailable().to_owned())
                        }
                    } else {
                        None
                    }
                }
                Err(HostError::Unavailable) if ctrl.platform.is_ios => {
                    Some(ctrl.lang_untracked().ios_vpn_unavailable().to_owned())
                }
                Err(HostError::Unavailable) => None,
                Err(err) => Some(err.to_string()),
            };

            if let Some(reason) = rejection_reason
                && ctrl.toggle_seq.get() == seq
            {
                tracing::warn!(reason = %reason, "Native host rejected protection toggle");
                ctrl.ios_requested.set(None);
                if ctrl.platform.is_ios {
                    ctrl.refresh_ios_vpn_status();
                } else {
                    ctrl.protection_enabled.set(prev);
                    ctrl.resolver
                        .update_config(|cfg| cfg.protection_enabled = prev);
                }
                ctrl.persist();
                ctrl.push_vpn_config_sync();
                ctrl.sync_mobile_status_notification(false);
                haptic(Haptic::Notification(HapticNotification::Error));
                let lang = ctrl.lang_untracked();
                let msg = lang.notice_vpn_rejected(&reason);
                ctrl.vpn_error.set(Some(msg.clone()));
                ctrl.send_os_notification_if_backgrounded(
                    "vpn.error",
                    lang.notif_vpn_rejected_title(),
                    &msg,
                );
            }
        }));
    }

    /// Requests Android VPN consent (if not already granted) and launches the embedded in-process
    /// `AdShieldVpnService`. If consent is denied or startup fails, truthfully reverts the shield
    /// state and surfaces an actionable error banner instead of falsely reporting "Running".
    #[cfg(target_os = "android")]
    fn start_embedded_android_vpn(&self, seq: u64) {
        use crate::mobile_platform::{AndroidVpnConsent, request_vpn_consent, start_prepared_vpn};
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            if ctrl.toggle_seq.get() != seq {
                return;
            }
            let consent = request_vpn_consent().await;
            if ctrl.toggle_seq.get() != seq {
                return;
            }
            let lang = ctrl.lang_untracked();
            let rejection_reason = match consent {
                Ok(AndroidVpnConsent::Granted) => {
                    let (title, body) = ctrl.build_mobile_status_notif_copy();
                    let started = start_prepared_vpn(
                        &ctrl.bypassed_apps.get_untracked(),
                        (&title, &body),
                        (
                            &ctrl.upstream_id.get_untracked(),
                            ctrl.custom_sdns_stamp.get_untracked().as_deref(),
                        ),
                    );
                    (!started).then(|| lang.default_vpn_rejected_reason().to_owned())
                }
                Ok(AndroidVpnConsent::Declined) => {
                    Some(lang.android_vpn_permission_denied_reason().to_owned())
                }
                Ok(AndroidVpnConsent::OtherVpnActive) => Some(lang.other_vpn_active().to_owned()),
                Err(err) => Some(err),
            };
            if let Some(reason) = rejection_reason {
                tracing::warn!(reason = %reason, "Android embedded VpnService start rejected");
                ctrl.protection_enabled.set(false);
                ctrl.resolver.update_config(|cfg| {
                    cfg.protection_enabled = false;
                });
                ctrl.persist();
                ctrl.push_vpn_config_sync();
                ctrl.sync_mobile_status_notification(false);
                haptic(Haptic::Notification(HapticNotification::Error));
                let msg = lang.notice_vpn_rejected(&reason);
                ctrl.vpn_error.set(Some(msg.clone()));
                ctrl.send_os_notification_if_backgrounded(
                    "vpn.error",
                    lang.notif_vpn_rejected_title(),
                    &msg,
                );
            } else {
                ctrl.vpn_error.set(None);
                ctrl.sync_mobile_status_notification(false);
            }
        }));
    }

    /// Evaluates `domain_input` (plain domain or `http(s)://...` URL) against the live Rust
    /// filter engine and records domain lookups in the query log.
    pub fn inspect_domain_text(&self, domain_input: &str) {
        let trimmed = domain_input.trim();
        let lang = self.lang_untracked();
        if trimmed.is_empty() {
            self.domain_input_error
                .set(Some(lang.notice_enter_domain().to_owned()));
            return;
        }

        // Support inspecting full HTTP/HTTPS tracker URLs (e.g. `https://tracker-path.example.invalid/telemetry/beacon.js`)
        // and bare `host/path` or `host?query` inputs in addition to standard RFC 1035 domain names.
        if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('?') {
            #[cfg(not(target_arch = "wasm32"))]
            let started = std::time::Instant::now();
            let engine = self.resolver.engine();
            if let Some(raw_decision) = engine.try_evaluate_url(trimmed) {
                let decision = if self.is_rule_filtering_active_untracked() {
                    raw_decision
                } else {
                    Decision::Allowed { matched_rule: None }
                };
                #[cfg(not(target_arch = "wasm32"))]
                let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                #[cfg(target_arch = "wasm32")]
                let latency_us = 0;

                let result = DomainInspection::from_decision(
                    trimmed.to_owned(),
                    DnsRecordType::A,
                    decision,
                    latency_us,
                );
                haptic(Haptic::Notification(if result.outcome.is_blocked() {
                    HapticNotification::Warning
                } else {
                    HapticNotification::Success
                }));
                self.last_inspection.set(Some(result));
                self.domain_input_error.set(None);
                return;
            }
        }

        match self.resolver.inspect_domain_with_active(
            trimmed,
            DnsRecordType::A,
            self.is_rule_filtering_active_untracked(),
        ) {
            Ok(result) => {
                if result.outcome.is_blocked() {
                    haptic(Haptic::Notification(HapticNotification::Warning));
                } else {
                    haptic(Haptic::Notification(HapticNotification::Success));
                }
                self.last_inspection.set(Some(result));
                self.refresh_telemetry();
                self.domain_input_error.set(None);
            }
            Err(_) => {
                self.domain_input_error
                    .set(Some(lang.notice_invalid_domain(trimmed)));
            }
        }
    }

    /// Evaluates whatever domain is currently in `test_domain_input`.
    pub fn inspect_current_input(&self) {
        let input = self.test_domain_input.get_untracked();
        self.inspect_domain_text(&input);
    }

    /// Toggles OS Launch-at-Login on desktop platforms (`SMAppService`, Windows `Run`, Linux XDG).
    pub fn toggle_launch_at_login(&self) {
        let prev = self.launch_at_login.get_untracked();
        let next = !prev;
        self.launch_at_login.set(next);
        self.launch_login_error.set(None);
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            match set_launch_at_login(next).await {
                Ok(()) => {}
                Err(err) => {
                    ctrl.launch_at_login.set(prev);
                    ctrl.launch_login_error.set(Some(
                        ctrl.lang_untracked()
                            .notice_launch_at_login_failed(&err.to_string()),
                    ));
                }
            }
        }));
    }

    /// Handles `adshield://`, `abp:subscribe`, and `sdns://` URL scheme deep links across mobile & desktop.
    ///
    /// Pure tab navigation (`filters`, `activity`, `settings`) opens immediately.
    /// Mutating or sensitive actions (`toggle`, `pause`, `resume`, `check`, `add-list`,
    /// `abp:subscribe`, `sdns://`) never execute silently — they queue [`PendingDeepLink`] for
    /// explicit user confirmation.
    pub fn handle_deep_link(&self, url: &str) {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();

        // 1. `sdns://...` DNS Stamp deep link (validates stamp, always requires explicit confirmation).
        if lower.starts_with("sdns://") {
            if let Some((summary, _proto)) = parse_validated_sdns_stamp(trimmed) {
                self.pending_deep_link
                    .set(Some(PendingDeepLink::ApplyDnsStamp {
                        stamp: trimmed.to_owned(),
                        summary,
                    }));
                self.show_main_window();
            } else {
                self.show_status_toast(self.lang_untracked().notice_invalid_sdns_stamp());
                self.show_main_window();
            }
            return;
        }

        let abp = lower.starts_with("abp:");
        let rest = if abp {
            trimmed["abp:".len()..].trim_start_matches('/')
        } else if lower.starts_with("adshield://") {
            &trimmed["adshield://".len()..]
        } else {
            return;
        };
        let (action, query) = rest.split_once('?').unwrap_or((rest, ""));
        if abp
            && !action
                .trim_end_matches('/')
                .eq_ignore_ascii_case("subscribe")
        {
            return;
        }
        let params: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.to_ascii_lowercase(), percent_decode_simple(v)))
            .collect();

        let param = |key: &str| params.get(key).map(String::as_str);
        if abp {
            self.queue_subscription_link(
                param("location").or_else(|| param("url")),
                param("title").or_else(|| param("name")),
            );
            return;
        }
        match action.trim_end_matches('/').to_ascii_lowercase().as_str() {
            "toggle" => {
                self.pending_deep_link
                    .set(Some(PendingDeepLink::ToggleProtection {
                        currently_enabled: self.requested_protection(),
                    }));
                self.show_main_window();
            }
            "pause" => {
                if self.requested_protection() {
                    self.pending_deep_link
                        .set(Some(PendingDeepLink::PauseProtection));
                    self.show_main_window();
                }
            }
            "resume" => {
                if !self.requested_protection() {
                    self.pending_deep_link
                        .set(Some(PendingDeepLink::ResumeProtection));
                    self.show_main_window();
                }
            }
            "filters" => {
                self.active_tab.set(AppTab::Filters);
                self.show_main_window();
            }
            "activity" => {
                self.active_tab.set(AppTab::Activity);
                self.show_main_window();
                self.refresh_telemetry();
            }
            "settings" => {
                self.active_tab.set(AppTab::Settings);
                self.show_main_window();
            }
            "check" => {
                if let Some(domain) = params
                    .get("domain")
                    .map(|d| d.trim())
                    .filter(|d| !d.is_empty())
                {
                    self.pending_deep_link
                        .set(Some(PendingDeepLink::CheckDomain {
                            domain: domain.to_owned(),
                        }));
                    self.show_main_window();
                }
            }
            "add-list" => self.queue_subscription_link(param("url"), param("name")),
            _ => {}
        }
    }

    fn queue_subscription_link(&self, url: Option<&str>, name: Option<&str>) {
        let Some(url) = url else { return };
        if let Some(url) = validate_custom_subscription_url(url) {
            let name = name
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| derive_subscription_name_from_url(&url));
            self.pending_deep_link
                .set(Some(PendingDeepLink::AddSubscription { name, url }));
        } else {
            self.active_tab.set(AppTab::Filters);
            self.filter_subtab.set(FilterSubTab::Subscriptions);
            self.sub_input_error.set(Some(
                self.lang_untracked().notice_invalid_sub_input().to_owned(),
            ));
        }
        self.show_main_window();
    }

    /// Executes the currently queued [`PendingDeepLink`] after explicit user confirmation.
    pub fn confirm_pending_deep_link(&self) {
        let Some(pending) = self.pending_deep_link.get_untracked() else {
            return;
        };
        self.pending_deep_link.set(None);
        match pending {
            PendingDeepLink::ToggleProtection { .. } => self.toggle_protection_from_shell(),
            PendingDeepLink::PauseProtection => {
                if self.requested_protection() {
                    self.toggle_protection_from_shell();
                }
            }
            PendingDeepLink::ResumeProtection => {
                if !self.requested_protection() {
                    self.toggle_protection_from_shell();
                }
            }
            PendingDeepLink::CheckDomain { domain } => {
                self.open_rule_inspector();
                self.test_domain_input.set(domain.clone());
                self.inspect_domain_text(&domain);
            }
            PendingDeepLink::AddSubscription { name, url } => {
                self.active_tab.set(AppTab::Filters);
                self.filter_subtab.set(FilterSubTab::Subscriptions);
                self.new_sub_name.set(name);
                self.new_sub_url.set(url);
                if !self.add_custom_subscription() {
                    // Validation/duplicate rejection: surface the form (with its inline error)
                    // instead of failing silently behind a now-modal form.
                    self.show_add_list_modal.set(true);
                }
            }
            PendingDeepLink::ApplyDnsStamp { stamp, summary } => {
                self.active_tab.set(AppTab::Settings);
                self.show_advanced_settings.set(true);
                self.apply_custom_dns_stamp(&stamp, Some(&summary));
            }
        }
    }

    /// Discards any pending deep-link action without modifying application state.
    pub fn cancel_pending_deep_link(&self) {
        self.pending_deep_link.set(None);
    }

    /// Returns an OS-specific command to verify/configure desktop DNS against the local DNS server.
    #[must_use]
    pub fn system_dns_command(&self) -> Option<(&'static str, String)> {
        let addr = self
            .local_proxy_addr
            .get()
            .unwrap_or_else(|| "127.0.0.1:5353".to_owned());
        let port = addr.rsplit_once(':').map_or("5353", |(_, p)| p);
        match self.platform.os {
            Os::MacOs => Some((
                "macOS (dig)",
                format!(
                    "dig @127.0.0.1 -p {port} tracker-test.example.invalid  # local DNS on 127.0.0.1:{port}"
                ),
            )),
            Os::Windows => Some((
                "Windows (PowerShell)",
                format!(
                    "nslookup -port={port} tracker-test.example.invalid 127.0.0.1  # Resolve-DnsName only queries port 53"
                ),
            )),
            Os::Linux => Some((
                "Linux (dig / resolvectl)",
                format!(
                    "dig @127.0.0.1 -p {port} tracker-test.example.invalid  # resolvectl dns eth0 127.0.0.1:{port}"
                ),
            )),
            _ => None,
        }
    }

    /// Copies the desktop system DNS verification command to the clipboard.
    pub fn copy_system_dns_command(&self) {
        if let Some((label, cmd)) = self.system_dns_command() {
            drop(set_clipboard(cmd));
            haptic(Haptic::Notification(HapticNotification::Success));
            self.show_status_toast(self.lang_untracked().notice_copied_dns_cmd(label));
        }
    }

    /// Returns an OS-specific one-line command to configure HTTP/HTTPS proxy environment variables
    /// pointing at AdShield's local desktop proxy (shown on Windows & Linux manual proxy mode).
    #[must_use]
    pub fn system_proxy_command(&self) -> Option<(&'static str, String)> {
        let addr = self
            .system_proxy_addr
            .get()
            .unwrap_or_else(|| format!("127.0.0.1:{}", adshield_proto::DEFAULT_SYSTEM_PROXY_PORT));
        match self.platform.os {
            Os::Windows => Some((
                "Windows (PowerShell)",
                format!(
                    "$env:HTTP_PROXY=\"http://{addr}\"; $env:HTTPS_PROXY=\"http://{addr}\"; $env:NO_PROXY=\"localhost,127.0.0.1,::1,.local,.lan,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16\""
                ),
            )),
            Os::Linux => Some((
                "Linux (Shell)",
                format!(
                    "export HTTP_PROXY=http://{addr} HTTPS_PROXY=http://{addr} NO_PROXY=localhost,127.0.0.1,::1,.local,.lan,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
                ),
            )),
            _ => None,
        }
    }

    /// Copies the Windows/Linux local proxy setup command to the clipboard.
    pub fn copy_system_proxy_command(&self) {
        if let Some((label, cmd)) = self.system_proxy_command() {
            drop(set_clipboard(cmd));
            haptic(Haptic::Notification(HapticNotification::Success));
            self.show_status_toast(self.lang_untracked().notice_copied_proxy_cmd(label));
        }
    }

    /// Copies the desktop local proxy address (e.g. `127.0.0.1:17890`) so it can be pasted
    /// straight into a browser or system proxy field. The calling chip confirms in place, so this
    /// deliberately skips the toast used by the longer command copies.
    pub fn copy_browser_proxy_addr(&self) {
        if let Some(addr) = self.system_proxy_addr.get_untracked() {
            drop(set_clipboard(addr));
            haptic(Haptic::Selection);
        }
    }

    /// Starts or stops the real in-process local UDP DNS proxy from Settings.
    pub fn toggle_local_dns_proxy(&self) {
        self.toggle_local_dns_proxy_inner(false);
    }

    /// Starts or stops the local UDP DNS proxy from external menu/tray triggers.
    pub fn toggle_local_dns_proxy_from_shell(&self) {
        self.toggle_local_dns_proxy_inner(true);
    }

    fn toggle_local_dns_proxy_inner(&self, from_shell: bool) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = from_shell;
            self.proxy_error.set(Some(
                self.lang_untracked()
                    .notice_local_proxy_native_only()
                    .to_owned(),
            ));
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.local_proxy_addr.get_untracked().is_none()
                && !self.privacy_consent_accepted.get_untracked()
            {
                self.pending_consent_action
                    .set(Some(ConsentPendingAction::StartLocalProxy { from_shell }));
                self.show_privacy_consent_modal.set(true);
                self.show_main_window();
                return;
            }

            let action = self
                .control_plane
                .borrow_mut()
                .prepare_local_dns_toggle(Arc::clone(&self.resolver));
            match action {
                crate::control_plane::LocalDnsToggleAction::Unsupported
                | crate::control_plane::LocalDnsToggleAction::Busy => {}
                crate::control_plane::LocalDnsToggleAction::Stopped(stop_fut) => {
                    self.local_proxy_addr.set(None);
                    self.proxy_error.set(None);
                    drop(self.spawn_root(stop_fut));
                    if from_shell {
                        self.show_status_toast(self.lang_untracked().notice_proxy_stopped());
                    }
                }
                crate::control_plane::LocalDnsToggleAction::Starting(start_fut) => {
                    self.proxy_error.set(None);
                    let lang = self.lang_untracked();
                    let progress_id = self.show_progress_toast(lang.toast_starting_proxy());
                    let ctrl = self.clone();
                    drop(self.spawn_root(async move {
                        match start_fut.await {
                            Ok(addr) => {
                                ctrl.local_proxy_addr.set(Some(addr.clone()));
                                ctrl.proxy_error.set(None);
                                let msg = ctrl.lang_untracked().notice_proxy_listening(&addr);
                                let dur = status_toast_duration_ms(&msg);
                                ctrl.morph_toast(progress_id, msg, ToastKind::Status, dur, true);
                            }
                            Err(err) => {
                                ctrl.dismiss_toast_by_id(progress_id);
                                ctrl.proxy_error.set(Some(
                                    ctrl.lang_untracked().notice_proxy_start_failed(&err),
                                ));
                            }
                        }
                    }));
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pub(crate) async fn refresh_proxy_ownership_once(&self) {
        let read =
            if self.platform.os == Os::MacOs && self.system_proxy_addr.get_untracked().is_some() {
                self.control_plane.borrow().observe_proxy_ownership()
            } else {
                None
            };
        if let Some(read) = read
            && let Some(status) = read.await
        {
            if self.system_proxy_active.get_untracked() != status.running {
                self.system_proxy_active.set(status.running);
            }
            if self.chained_upstream_proxy.get_untracked() != status.chained_upstream_proxy {
                self.chained_upstream_proxy
                    .set(status.chained_upstream_proxy);
            }
        }
    }

    pub(crate) fn refresh_proxy_ownership(&self) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if self.platform.os == Os::MacOs && self.system_proxy_addr.get_untracked().is_some() {
            let ctrl = self.clone();
            drop(self.spawn_root(async move {
                ctrl.refresh_proxy_ownership_once().await;
            }));
        }
    }

    /// Retries desktop proxy activation or pause/restore from the Home error banner.
    pub fn retry_desktop_system_proxy(&self) {
        if self.platform.is_desktop && self.system_proxy_error.get_untracked().is_some() {
            self.system_proxy_error.set(None);
            match self.system_proxy_retry_enable.get() {
                Some(false) => self.sync_desktop_system_proxy(false),
                Some(true) | None => {
                    if self.protection_enabled.get_untracked() {
                        self.sync_desktop_system_proxy(true);
                    } else {
                        self.toggle_protection();
                    }
                }
            }
        }
    }

    /// Starts or stops AdShield's built-in mixed HTTP/1.1 Keep-Alive, HTTP/2, HTTPS `CONNECT`,
    /// and SOCKS5 filtering proxy (`adshield-proxy::DesktopProxyServer`) via the active
    /// [`ControlPlaneBackend`](crate::control_plane::ControlPlaneBackend).
    pub fn sync_desktop_system_proxy(&self, enable: bool) {
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = enable;
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            if !self.platform.is_desktop {
                return;
            }
            if !enable {
                self.system_proxy_error.set(None);
            }
            let sync_fut = self.control_plane.borrow_mut().prepare_proxy_sync(
                enable,
                Arc::clone(&self.resolver),
                Arc::clone(&self.tls_mitm_engine),
                self.build_service_config(),
                self.build_desktop_http_rule_index(),
            );
            if let Some(fut) = sync_fut {
                let ctrl = self.clone();
                drop(self.spawn_root(async move {
                    match fut.await {
                        Some(Ok(status)) => {
                            let has_local_proxy = status.local_proxy_addr.is_some();
                            ctrl.system_proxy_addr.set(status.local_proxy_addr);
                            ctrl.system_proxy_active.set(status.running);
                            ctrl.chained_upstream_proxy
                                .set(status.chained_upstream_proxy);
                            ctrl.system_proxy_error.set(None);
                            ctrl.system_proxy_retry_enable.set(None);
                            if !enable && ctrl.protection_enabled.get_untracked() {
                                ctrl.protection_enabled.set(false);
                                ctrl.resolver
                                    .update_config(|cfg| cfg.protection_enabled = false);
                                ctrl.persist();
                                ctrl.push_vpn_config_sync();
                                ctrl.sync_mobile_status_notification(false);
                            }
                            if enable && has_local_proxy {
                                ctrl.refresh_proxy_ownership();
                            }
                        }
                        Some(Err((addr_str, err))) => {
                            if enable {
                                ctrl.system_proxy_addr.set(None);
                                ctrl.system_proxy_active.set(false);
                                ctrl.chained_upstream_proxy.set(None);
                                ctrl.protection_enabled.set(false);
                                ctrl.resolver
                                    .update_config(|cfg| cfg.protection_enabled = false);
                                ctrl.persist();
                                ctrl.system_proxy_retry_enable.set(Some(true));
                                let lang = ctrl.lang_untracked();
                                ctrl.system_proxy_error
                                    .set(Some(lang.notice_system_proxy_failed(&addr_str, &err)));
                            } else {
                                let status = ctrl.control_plane.borrow().status();
                                ctrl.system_proxy_addr.set(status.local_proxy_addr.clone());
                                ctrl.system_proxy_active.set(status.running);
                                ctrl.chained_upstream_proxy
                                    .set(status.chained_upstream_proxy);
                                if ctrl.privacy_consent_accepted.get_untracked()
                                    && status.local_proxy_addr.is_some()
                                {
                                    ctrl.protection_enabled.set(true);
                                    ctrl.resolver
                                        .update_config(|cfg| cfg.protection_enabled = true);
                                    ctrl.persist();
                                    ctrl.push_vpn_config_sync();
                                    ctrl.sync_mobile_status_notification(false);
                                }
                                ctrl.push_desktop_service_config();
                                if status.local_proxy_addr.is_some() {
                                    ctrl.refresh_proxy_ownership();
                                }
                                ctrl.system_proxy_retry_enable.set(Some(false));
                                let lang = ctrl.lang_untracked();
                                ctrl.system_proxy_error.set(Some(
                                    lang.notice_system_proxy_restore_failed(&addr_str, &err),
                                ));
                            }
                        }
                        None => {}
                    }
                }));
            }
        }
    }
}
